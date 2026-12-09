import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ClaudeVerificationFailure } from '../../src/shared/types';
import { CliLeaseAcquireInput } from '../cli';
import { callWin32Helper } from '../system';

export const CLAUDE_VERIFICATION_RETRY_MS = 5000;
const PROBE_URL_RE = /https?:\/\/(?:\[[^\]]+\]|[^\s：:)\[/?#]+)(?:(?::\d+)?[/?#][^\s：:)]*(?:：|:\s*)|:\d+(?:：|:\s*)|(?:：|:(?!\d)\s*))/gi;
const EXIT_UNREACHABLE_RE = /^(?:Claude\s+)?专属节点出口不可达\s*\((.*)\)$/s;
const normalizeSingleErrorDetail = (raw: string): string => raw.trim().replace(PROBE_URL_RE, '<probe-url>:').replace(/\s+/g, ' ');

export function normalizeVerificationFailureSignature(reason: string): string {
  const trimmed = reason.trim(), exitUnreachable = EXIT_UNREACHABLE_RE.exec(trimmed);
  if (exitUnreachable) {
    const inner = exitUnreachable[1].trim().replace(/^Claude 专属节点 \[[^\]]+\] \([^)]+\)：/, '');
    const details = new Set(inner.split('；').map((part) => {
      const normalized = normalizeSingleErrorDetail(part), sepIdx = normalized.indexOf('：');
      return sepIdx > 0 ? normalized.slice(sepIdx + 1).trim() : normalized;
    }).filter(Boolean));
    return `Claude 专属节点出口不可达:${[...details].sort().join('；')}`;
  }
  return normalizeSingleErrorDetail(trimmed);
}

export interface VerificationFailureRecordResult { shouldLog: boolean; stateChanged: boolean; }

export class ClaudeVerificationRecovery {
  private failure: ClaudeVerificationFailure | null = null;
  private readonly loggedSignatures = new Set<string>();
  private retryTimer: NodeJS.Timeout | null = null;
  private retryInProgress = false;
  private epoch = 0;
  private activeAbort: AbortController | null = null;

  constructor(
    private readonly retry: (signal: AbortSignal) => Promise<void>,
    private readonly retryMs = CLAUDE_VERIFICATION_RETRY_MS,
    private readonly onRetryError?: (error: unknown) => void
  ) {}

  private abortActiveAttempt(reason: string): void {
    if (this.activeAbort && !this.activeAbort.signal.aborted) this.activeAbort.abort(Object.assign(new Error(reason), { name: 'AbortError' }));
    this.activeAbort = null;
  }

  get snapshot(): ClaudeVerificationFailure | null { return this.failure ? { ...this.failure } : null; }

  recordFailure(reason: string): VerificationFailureRecordResult {
    const nextSignature = normalizeVerificationFailureSignature(reason);
    if (this.failure) {
      const reasonChanged = this.failure.reason !== reason, sigIsNew = !this.loggedSignatures.has(nextSignature);
      this.failure.reason = reason;
      this.loggedSignatures.add(nextSignature);
      return { shouldLog: sigIsNew, stateChanged: reasonChanged };
    }

    const attemptEpoch = ++this.epoch;
    this.retryInProgress = false;
    this.abortActiveAttempt('启动新一轮后台复核');
    const failure = { startedAt: Date.now(), reason };
    this.failure = failure;
    this.loggedSignatures.clear();
    this.loggedSignatures.add(nextSignature);

    this.retryTimer = setInterval(() => {
      if (this.epoch !== attemptEpoch || this.failure !== failure || this.retryInProgress) return;
      this.retryInProgress = true;
      const ctrl = new AbortController();
      this.activeAbort = ctrl;
      const releaseIfCurrent = () => {
        if (this.activeAbort === ctrl) this.activeAbort = null;
        if (this.epoch === attemptEpoch) this.retryInProgress = false;
      };
      const attempt = this.retry(ctrl.signal);
      if (this.onRetryError) {
        attempt.then(releaseIfCurrent, (error: unknown) => {
          const stillCurrent = this.epoch === attemptEpoch && this.failure === failure && !ctrl.signal.aborted;
          releaseIfCurrent();
          if (stillCurrent) this.onRetryError!(error);
        });
        return;
      }
      void attempt.catch((error: unknown) => {
        if (ctrl.signal.aborted && error instanceof Error && error.name === 'AbortError') return;
        if (this.retryTimer && this.epoch === attemptEpoch) { clearInterval(this.retryTimer); this.retryTimer = null; }
        throw error;
      }).finally(releaseIfCurrent);
    }, this.retryMs);

    return { shouldLog: true, stateChanged: true };
  }

  clear(): ClaudeVerificationFailure | null {
    const previous = this.failure ? { ...this.failure } : null;
    this.epoch++;
    this.retryInProgress = false;
    this.abortActiveAttempt('清除后台复核状态');
    this.failure = null;
    this.loggedSignatures.clear();
    if (this.retryTimer) clearInterval(this.retryTimer);
    this.retryTimer = null;
    return previous;
  }
}

const PROXY_OVERRIDE_ENV_KEYS = new Set([
  'http_proxy', 'https_proxy', 'all_proxy', 'ws_proxy', 'wss_proxy', 'grpc_proxy',
  'npm_config_proxy', 'npm_config_http_proxy', 'npm_config_https_proxy',
  'global_agent_http_proxy', 'global_agent_https_proxy', 'bun_config_proxy',
]);
const NO_PROXY_ENV_KEYS = new Set(['no_proxy', 'npm_config_no_proxy', 'npm_config_noproxy', 'global_agent_no_proxy']);
const ALLOWED_LOOPBACK_NO_PROXY_TOKENS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '<-loopback>']);

function isLoopbackUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const host = new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`).hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return host === 'localhost' || host === 'localhost.' || host.endsWith('.localhost') || host.endsWith('.localhost.') || host === '127.0.0.1' || host.startsWith('127.') || host === '::1' || host === '0.0.0.0' || host === '::';
  } catch { return false; }
}

function inspectParsedSettingsObject(sourceLabel: string, parsed: unknown, dedicatedPort: number): string | null {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const envField = (parsed as Record<string, unknown>).env;
  if (!envField || typeof envField !== 'object' || Array.isArray(envField)) return null;
  const expectedHttp = `http://127.0.0.1:${dedicatedPort}`, expectedSocks = `socks5h://127.0.0.1:${dedicatedPort}`;

  for (const [rawKey, rawVal] of Object.entries(envField as Record<string, unknown>)) {
    const keyLower = rawKey.trim().toLowerCase(), valStr = rawVal === null || rawVal === undefined ? '' : String(rawVal).trim();
    if (PROXY_OVERRIDE_ENV_KEYS.has(keyLower)) {
      const norm = valStr.replace(/\/+$/, '').toLowerCase();
      if (norm !== expectedHttp && norm !== expectedSocks) {
        return `检测到 ${sourceLabel} 的 env.${rawKey} ("${valStr}") 会覆盖卫士专属代理端口 (${expectedHttp})，请先移除 env.${rawKey} 后再运行`;
      }
    }
    if (NO_PROXY_ENV_KEYS.has(keyLower)) {
      const unsafeToken = valStr.split(/[,\s;]+/).map((t) => t.trim().toLowerCase()).filter(Boolean).find((t) => !ALLOWED_LOOPBACK_NO_PROXY_TOKENS.has(t));
      if (unsafeToken) return `检测到 ${sourceLabel} 的 env.${rawKey} 包含非回环免代理项 "${unsafeToken}"，会导致 Claude 流量直连泄露，请先移除该配置项`;
    }
    if (keyLower === 'anthropic_base_url' && isLoopbackUrl(valStr)) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 指向本地回环地址 (${valStr})，会命中回环免代理绕过锁区通道，请先移除该配置项`;
    }
    if (keyLower === 'node_options' && valStr.toLowerCase().includes('--no-use-env-proxy')) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 包含 --no-use-env-proxy，会导致代理失效泄露流量，请先移除该配置项`;
    }
    if (keyLower === 'node_use_env_proxy' && valStr !== '1' && valStr.toLowerCase() !== 'true') {
      return `检测到 ${sourceLabel} 的 env.${rawKey} ("${valStr}") 禁用了 Node 环境变量代理，会导致流量直连泄露，请先移除该配置项`;
    }
    if (keyLower === 'global_agent_environment_variable_namespace' && valStr.length > 0) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 自定义了代理变量命名空间，可能架空卫士代理注入，请先移除该配置项`;
    }
  }
  return null;
}

function inspectSettingsJsonFile(filePath: string, mustExist: boolean, dedicatedPort: number): string | null {
  let stat: fs.Stats | undefined;
  try { stat = fs.statSync(filePath, { throwIfNoEntry: false }); }
  catch (err) { return `无法读取 Claude 配置文件 "${filePath}" (${err instanceof Error ? err.message : String(err)})，为防代理配置被覆盖已阻断启动`; }
  if (!stat) return mustExist ? `未找到指定的 Claude --settings 配置文件 "${filePath}"，已阻断启动` : null;
  if (stat.isDirectory()) return `Claude 配置路径 "${filePath}" 为目录而非 JSON 文件，已阻断启动`;

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(filePath, 'utf-8').replace(/^\uFEFF/, '');
    if (!raw.trim()) return null;
    parsed = JSON.parse(raw);
  } catch (err) {
    return `Claude 配置文件 "${filePath}" JSON 格式无效 (${err instanceof Error ? err.message : String(err)})，为防安全策略失效已阻断启动`;
  }
  return inspectParsedSettingsObject(`"${filePath}"`, parsed, dedicatedPort);
}

async function inspectWindowsRegistryManagedPoliciesReadOnly(dedicatedPort: number, signal?: AbortSignal): Promise<string | null> {
  if (process.platform !== 'win32' || process.env.GUARD_TEST_DATA) return null;
  const hives = ['HKLM', 'HKCU'] as const, subKey = 'SOFTWARE\\Policies\\ClaudeCode';
  try {
    const res = await callWin32Helper('regRead', { regQueries: hives.map((hive) => ({ hive, subKey, valueName: 'Settings' })) }, { timeoutMs: 1500, signal });
    const items = res.regResults || [];
    for (let i = 0; i < hives.length; i++) {
      const item = items[i];
      if (!item?.found || !item.value?.trim()) continue;
      const regKey = `${hives[i]}\\${subKey}`;
      let parsed: unknown;
      try { parsed = JSON.parse(item.value.trim()); }
      catch (err) { return `Windows 托管策略注册表 "${regKey}\\Settings" JSON 无效 (${err instanceof Error ? err.message : String(err)})，已阻断启动`; }
      const policyErr = inspectParsedSettingsObject(`Windows 托管策略 "${regKey}\\Settings"`, parsed, dedicatedPort);
      if (policyErr) return policyErr;
    }
  } catch { /* absent or inaccessible */ }
  return null;
}

export async function validateClaudeCliExternalSettingsReadOnly(input: CliLeaseAcquireInput, dedicatedPort: number): Promise<string | null> {
  if (input.nodeOptions && input.nodeOptions.toLowerCase().includes('--no-use-env-proxy')) {
    return '检测到环境变量 NODE_OPTIONS 包含 --no-use-env-proxy，会导致代理失效泄露流量，已阻断启动';
  }
  if (input.anthropicBaseUrl && isLoopbackUrl(input.anthropicBaseUrl)) {
    return `检测到环境变量 ANTHROPIC_BASE_URL 指向本地回环地址 (${input.anthropicBaseUrl})，可能绕过专属锁区通道，已阻断启动`;
  }

  const regPolicyErr = await inspectWindowsRegistryManagedPoliciesReadOnly(dedicatedPort, input.signal);
  if (regPolicyErr) return regPolicyErr;

  const candidateFiles: Array<{ path: string; mustExist: boolean }> = [
    { path: path.join(process.env.ProgramData || 'C:\\ProgramData', 'ClaudeCode', 'managed-settings.json'), mustExist: false },
  ];
  for (const pfDir of [process.env.ProgramFiles || 'C:\\Program Files', process.env['ProgramFiles(x86)']]) {
    if (pfDir?.trim()) candidateFiles.push({ path: path.join(pfDir, 'ClaudeCode', 'managed-settings.json'), mustExist: false });
  }

  const configDir = input.claudeConfigDir?.trim() ? path.resolve(input.cwd || os.homedir(), input.claudeConfigDir.trim()) : path.join(os.homedir(), '.claude');
  candidateFiles.push({ path: path.join(configDir, 'settings.json'), mustExist: false });
  if (input.cwd?.trim()) {
    const resolvedCwd = path.resolve(input.cwd.trim());
    candidateFiles.push({ path: path.join(resolvedCwd, '.claude', 'settings.json'), mustExist: false }, { path: path.join(resolvedCwd, '.claude', 'settings.local.json'), mustExist: false });
  }

  const allSettingsArgs = Array.isArray(input.settingsPaths) && input.settingsPaths.length > 0
    ? input.settingsPaths.map((s) => (typeof s === 'string' ? s.trim() : '')).filter(Boolean)
    : input.settingsPath?.trim() ? [input.settingsPath.trim()] : [];
  const baseCwd = input.cwd?.trim() ? path.resolve(input.cwd.trim()) : process.cwd();
  for (const arg of allSettingsArgs) {
    if (arg.startsWith('{')) {
      let inlineObj: unknown;
      try { inlineObj = JSON.parse(arg); } catch { return '命令行 --settings 参数不是有效的 JSON 或文件路径，已阻断启动'; }
      const inlineErr = inspectParsedSettingsObject('命令行 --settings 内联 JSON', inlineObj, dedicatedPort);
      if (inlineErr) return inlineErr;
    } else candidateFiles.push({ path: path.resolve(baseCwd, arg), mustExist: true });
  }

  const checked = new Set<string>();
  for (const item of candidateFiles) {
    const key = item.path.replace(/\//g, '\\').toLowerCase();
    if (checked.has(key) && !item.mustExist) continue;
    checked.add(key);
    const err = inspectSettingsJsonFile(item.path, item.mustExist, dedicatedPort);
    if (err) return err;
  }
  return null;
}
