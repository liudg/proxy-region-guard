import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { CliLeaseAcquireInput } from '../cli';

const PROXY_OVERRIDE_ENV_KEYS = new Set([
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'ws_proxy',
  'wss_proxy',
  'grpc_proxy',
  'npm_config_proxy',
  'npm_config_http_proxy',
  'npm_config_https_proxy',
  'global_agent_http_proxy',
  'global_agent_https_proxy',
  'bun_config_proxy',
]);

const NO_PROXY_ENV_KEYS = new Set([
  'no_proxy',
  'npm_config_no_proxy',
  'npm_config_noproxy',
  'global_agent_no_proxy',
]);

const ALLOWED_LOOPBACK_NO_PROXY_TOKENS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '<-loopback>',
]);

function isLoopbackUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  const withScheme = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return (
      host === 'localhost' ||
      host === 'localhost.' ||
      host.endsWith('.localhost') ||
      host.endsWith('.localhost.') ||
      host === '127.0.0.1' ||
      host.startsWith('127.') ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host === '::'
    );
  } catch {
    return false;
  }
}

function normalizeProxyEndpointForCompare(raw: string): string {
  return raw.trim().replace(/\/+$/, '').toLowerCase();
}

function inspectParsedSettingsObject(
  sourceLabel: string,
  parsed: unknown,
  dedicatedPort: number
): string | null {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  const envField = record.env;
  if (!envField || typeof envField !== 'object' || Array.isArray(envField)) {
    return null;
  }

  const expectedHttp = `http://127.0.0.1:${dedicatedPort}`;
  const expectedSocks = `socks5h://127.0.0.1:${dedicatedPort}`;

  for (const [rawKey, rawVal] of Object.entries(envField as Record<string, unknown>)) {
    const keyLower = rawKey.trim().toLowerCase();
    const valStr = rawVal === null || rawVal === undefined ? '' : String(rawVal).trim();

    if (PROXY_OVERRIDE_ENV_KEYS.has(keyLower)) {
      const norm = normalizeProxyEndpointForCompare(valStr);
      if (norm !== expectedHttp && norm !== expectedSocks) {
        return `检测到 ${sourceLabel} 的 env.${rawKey} ("${valStr}") 会覆盖卫士专属代理端口 (${expectedHttp})，请先移除 env.${rawKey} 后再运行`;
      }
    }

    if (NO_PROXY_ENV_KEYS.has(keyLower)) {
      const tokens = valStr
        .split(/[,\s;]+/)
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      const unsafeToken = tokens.find((t) => !ALLOWED_LOOPBACK_NO_PROXY_TOKENS.has(t));
      if (unsafeToken) {
        return `检测到 ${sourceLabel} 的 env.${rawKey} 包含非回环免代理项 "${unsafeToken}"，会导致 Claude 流量直连泄露，请先移除该配置项`;
      }
    }

    if (keyLower === 'anthropic_base_url' && isLoopbackUrl(valStr)) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 指向本地回环地址 (${valStr})，会命中回环免代理绕过锁区通道，请先移除该配置项`;
    }

    if (keyLower === 'node_options' && valStr.toLowerCase().includes('--no-use-env-proxy')) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 包含 --no-use-env-proxy，会导致代理失效泄露流量，请先移除该配置项`;
    }

    if (
      keyLower === 'node_use_env_proxy' &&
      valStr !== '1' &&
      valStr.toLowerCase() !== 'true'
    ) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} ("${valStr}") 禁用了 Node 环境变量代理，会导致流量直连泄露，请先移除该配置项`;
    }

    if (keyLower === 'global_agent_environment_variable_namespace' && valStr.length > 0) {
      return `检测到 ${sourceLabel} 的 env.${rawKey} 自定义了代理变量命名空间，可能架空卫士代理注入，请先移除该配置项`;
    }
  }

  return null;
}

function inspectSettingsJsonFile(
  filePath: string,
  mustExist: boolean,
  dedicatedPort: number
): string | null {
  let stat: fs.Stats | undefined;
  try {
    stat = fs.statSync(filePath, { throwIfNoEntry: false });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return `无法读取 Claude 配置文件 "${filePath}" (${detail})，为防代理配置被覆盖已阻断启动`;
  }
  if (!stat) {
    if (mustExist) {
      return `未找到指定的 Claude --settings 配置文件 "${filePath}"，已阻断启动`;
    }
    return null;
  }
  if (stat.isDirectory()) {
    return `Claude 配置路径 "${filePath}" 为目录而非 JSON 文件，已阻断启动`;
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(filePath, 'utf-8').replace(/^\uFEFF/, '');
    if (!raw.trim()) return null;
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return `Claude 配置文件 "${filePath}" JSON 格式无效 (${detail})，为防安全策略失效已阻断启动`;
  }

  return inspectParsedSettingsObject(`"${filePath}"`, parsed, dedicatedPort);
}

function inspectWindowsRegistryManagedPoliciesReadOnly(dedicatedPort: number): string | null {
  if (process.platform !== 'win32' || process.env.GUARD_TEST_DATA) {
    return null;
  }
  const regExe = path.join(
    process.env.SystemRoot || 'C:\\Windows',
    'System32',
    'reg.exe'
  );
  if (!fs.existsSync(regExe)) return null;

  const policyKeys = [
    'HKLM\\SOFTWARE\\Policies\\ClaudeCode',
    'HKCU\\SOFTWARE\\Policies\\ClaudeCode',
  ];
  for (const regKey of policyKeys) {
    let rawOut = '';
    try {
      rawOut = execFileSync(regExe, ['query', regKey, '/v', 'Settings'], {
        encoding: 'utf-8',
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 1500,
      });
    } catch {
      // 策略注册表项不存在属于常规状态
      continue;
    }
    const match = rawOut.match(/Settings\s+REG_(?:EXPAND_)?SZ\s+(.+)/i);
    const jsonPayload = match?.[1]?.trim();
    if (!jsonPayload) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonPayload);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return `Windows 托管策略注册表 "${regKey}\\Settings" JSON 无效 (${detail})，已阻断启动`;
    }
    const policyErr = inspectParsedSettingsObject(
      `Windows 托管策略 "${regKey}\\Settings"`,
      parsed,
      dedicatedPort
    );
    if (policyErr) return policyErr;
  }
  return null;
}

/**
 * 只读预检 Claude Code CLI 的进程启动参数、各级 settings.json 与 Windows 托管配置（绝不修改外部文件）：
 * 防止 settings.json / 托管策略中的 "env"（优先级高于进程环境变量）或回环 ANTHROPIC_BASE_URL 架空卫士注入的专属代理
 */
export function validateClaudeCliExternalSettingsReadOnly(
  input: CliLeaseAcquireInput,
  dedicatedPort: number
): string | null {
  if (
    input.nodeOptions &&
    input.nodeOptions.toLowerCase().includes('--no-use-env-proxy')
  ) {
    return '检测到环境变量 NODE_OPTIONS 包含 --no-use-env-proxy，会导致代理失效泄露流量，已阻断启动';
  }

  if (input.anthropicBaseUrl && isLoopbackUrl(input.anthropicBaseUrl)) {
    return `检测到环境变量 ANTHROPIC_BASE_URL 指向本地回环地址 (${input.anthropicBaseUrl})，可能绕过专属锁区通道，已阻断启动`;
  }

  const regPolicyErr = inspectWindowsRegistryManagedPoliciesReadOnly(dedicatedPort);
  if (regPolicyErr) {
    return regPolicyErr;
  }

  const candidateFiles: Array<{ path: string; mustExist: boolean }> = [];

  const programData = process.env.ProgramData || 'C:\\ProgramData';
  candidateFiles.push({
    path: path.join(programData, 'ClaudeCode', 'managed-settings.json'),
    mustExist: false,
  });

  const programFilesDirs = [
    process.env.ProgramFiles || 'C:\\Program Files',
    process.env['ProgramFiles(x86)'],
  ].filter((d): d is string => Boolean(d && d.trim()));
  for (const pfDir of programFilesDirs) {
    candidateFiles.push({
      path: path.join(pfDir, 'ClaudeCode', 'managed-settings.json'),
      mustExist: false,
    });
  }

  const configDir = input.claudeConfigDir?.trim()
    ? path.resolve(input.cwd || os.homedir(), input.claudeConfigDir.trim())
    : path.join(os.homedir(), '.claude');
  candidateFiles.push({
    path: path.join(configDir, 'settings.json'),
    mustExist: false,
  });

  if (input.cwd && input.cwd.trim()) {
    const resolvedCwd = path.resolve(input.cwd.trim());
    candidateFiles.push({
      path: path.join(resolvedCwd, '.claude', 'settings.json'),
      mustExist: false,
    });
    candidateFiles.push({
      path: path.join(resolvedCwd, '.claude', 'settings.local.json'),
      mustExist: false,
    });
  }

  const allSettingsArgs: string[] = [];
  if (Array.isArray(input.settingsPaths) && input.settingsPaths.length > 0) {
    for (const s of input.settingsPaths) {
      if (typeof s === 'string' && s.trim()) {
        allSettingsArgs.push(s.trim());
      }
    }
  } else if (input.settingsPath && input.settingsPath.trim()) {
    allSettingsArgs.push(input.settingsPath.trim());
  }

  const baseCwd = input.cwd?.trim() ? path.resolve(input.cwd.trim()) : process.cwd();
  for (const trimmedSettings of allSettingsArgs) {
    if (trimmedSettings.startsWith('{')) {
      let inlineObj: unknown;
      try {
        inlineObj = JSON.parse(trimmedSettings);
      } catch {
        return '命令行 --settings 参数不是有效的 JSON 或文件路径，已阻断启动';
      }
      const inlineErr = inspectParsedSettingsObject(
        '命令行 --settings 内联 JSON',
        inlineObj,
        dedicatedPort
      );
      if (inlineErr) {
        return inlineErr;
      }
    } else {
      candidateFiles.push({
        path: path.resolve(baseCwd, trimmedSettings),
        mustExist: true,
      });
    }
  }

  const checked = new Set<string>();
  for (const item of candidateFiles) {
    const key = item.path.replace(/\//g, '\\').toLowerCase();
    if (checked.has(key) && !item.mustExist) continue;
    checked.add(key);
    const err = inspectSettingsJsonFile(item.path, item.mustExist, dedicatedPort);
    if (err) {
      return err;
    }
  }

  return null;
}
