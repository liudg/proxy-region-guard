import { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { AntigravityRuntimeState, ClaudeRuntimeState } from '../../src/shared/types';
import {
  canonicalizeWinFsPathLower, decodeWinConsoleBuffer, getIsolatedTestProcessScopeRoot, isPidAlive, isProcessWithinTestScope,
  listRunningProcesses, type PidKillTarget, type ProcessKillReport, queryWin32ProcessDetailsBatch, spawnDetachedWithProxyCheck,
  terminateProcessesByPids, terminateVerifiedPidsSync,
} from './processGuard';

export const CLAUDE_DESKTOP_HELPER_PATTERNS = [
  'claude-desktop.exe', 'claude-ssh-proxy.exe', 'claude-ssh-broker.exe',
  'claude-ssh-askpass.exe', 'claude-make-data-folder.exe', 'cowork-svc.exe',
];

const CLAUDE_DESKTOP_HELPER_SET = new Set(CLAUDE_DESKTOP_HELPER_PATTERNS.map((n) => n.toLowerCase()));
const NODE_RUNTIME_IMAGE_SET = new Set(['node.exe', 'bun.exe']);
const ANTIGRAVITY_UI_SET = new Set(['antigravity.exe']);
const ANTIGRAVITY_LS_SET = new Set(['language_server.exe', 'language_server_windows_x64.exe']);
const CLAUDE_CODE_ENTRY_SCRIPT_REGEX = /(?:^|[\\/])(?:@anthropic-ai[\\/]claude-code(?:[\\/]|$)|claude-code[\\/](?:cli\.[mc]?js|bin[\\/])|node_modules[\\/]\.bin[\\/]claude(?:-code)?(?:\.[A-Za-z0-9]+)?$)/i;
const NODE_FLAGS_WITH_SEPARATE_VALUE = new Set(
  '-r --require --import --loader --experimental-loader -c --conditions --title --redirect-warnings --diagnostic-dir --heapsnapshot-signal --openssl-config --icu-data-dir --env-file --env-file-if-exists --watch-path --cpu-prof-dir --cpu-prof-name --heap-prof-dir --heap-prof-name --config --cwd --dns-result-order --disable-warning --localstorage-file --inspect-port --debug-port --preload --smol'.split(' ')
);
const NODE_INLINE_EVAL_FLAGS = new Set(['-e', '--eval', '-p', '--print']);
const CLI_INSTALL_MARKERS = ['\\.local\\bin\\', '\\claude-code\\', '\\npm\\', '\\pnpm\\', '\\bun\\', '\\scoop\\', '\\.vscode\\extensions\\', '\\.antigravity\\extensions\\', '\\.cursor\\extensions\\'];
const DESKTOP_MARKERS = ['\\anthropicclaude\\', '\\windowsapps\\claude_', '\\programs\\claude\\'];
// Claude Desktop 自动下载的内置 Claude Code 内核：MSIX 版位于 %LOCALAPPDATA%\Claude-Data\claude_<发布者哈希>\claude-code\<版本>\<哈希>\claude.exe，
// Squirrel 版位于 %APPDATA%\Claude\claude-code\<版本>\claude.exe（路径已统一为小写反斜杠）
const DESKTOP_EMBEDDED_CLAUDE_CODE_REGEX = /\\(?:claude-data\\claude_[a-z0-9]+|claude)\\claude-code\\\d+\.\d+\.\d+[^\\]*\\(?:[0-9a-f]{6,64}\\)?claude\.exe$/;

export function isDesktopEmbeddedClaudeCodePath(executablePath: string): boolean {
  const lower = canonicalizeWinFsPathLower(executablePath || '');
  return Boolean(lower) && DESKTOP_EMBEDDED_CLAUDE_CODE_REGEX.test(lower);
}

export function tokenizeWinCommandLine(commandLine: string): string[] {
  const tokens: string[] = [], s = commandLine.trim(), n = s.length;
  let i = 0;
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i++;
    if (i >= n) break;
    let cur = '', inQuotes = false;
    while (i < n) {
      const ch = s[i];
      if (ch === '\\') {
        let bs = 0;
        while (i < n && s[i] === '\\') { bs++; i++; }
        if (i < n && s[i] === '"') {
          cur += '\\'.repeat(Math.floor(bs / 2));
          if (bs % 2 === 0) inQuotes = !inQuotes;
          else cur += '"';
          i++;
          continue;
        }
        cur += '\\'.repeat(bs);
        continue;
      }
      if (ch === '"') {
        if (inQuotes && i + 1 < n && s[i + 1] === '"') { cur += '"'; i += 2; continue; }
        inQuotes = !inQuotes;
        i++;
        continue;
      }
      if (!inQuotes && /\s/.test(ch)) break;
      cur += ch;
      i++;
    }
    tokens.push(cur);
  }
  return tokens;
}

export function extractNodeRuntimeEntryScript(commandLine: string): string | null {
  const tokens = tokenizeWinCommandLine(commandLine);
  if (tokens.length < 2) return null;
  const exeBase = path.basename(tokens[0].replace(/\//g, '\\')).toLowerCase();
  let idx = (exeBase === 'bun.exe' || exeBase === 'bun') && tokens[1] === 'run' ? 2 : 1;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (!tok) { idx++; continue; }
    if (tok === '--') return idx + 1 < tokens.length ? tokens[idx + 1] : null;
    if (tok.startsWith('-')) {
      const lower = tok.toLowerCase();
      if (NODE_INLINE_EVAL_FLAGS.has(lower) || lower.startsWith('--eval=') || lower.startsWith('--print=')) return null;
      idx += NODE_FLAGS_WITH_SEPARATE_VALUE.has(lower) ? 2 : 1;
      continue;
    }
    return tok;
  }
  return null;
}

export function isClaudeCodeRuntimeCommandLine(commandLine: string): boolean {
  const entry = extractNodeRuntimeEntryScript(commandLine);
  if (!entry) return false;
  const normalized = entry.replace(/\//g, '\\').trim(), base = path.basename(normalized).toLowerCase();
  if (base.startsWith('npm-cli.') || base.startsWith('npx-cli.') || base.startsWith('pnpm.') || base.startsWith('yarn') || base === 'tsserver.js') return false;
  return CLAUDE_CODE_ENTRY_SCRIPT_REGEX.test(normalized);
}

interface CachedProcessIdentity {
  pid: number;
  parentPid: number;
  imageNameLower: string;
  executablePath: string;
  commandLine: string;
  creationTimeMs: number;
}

const pidIdentityCache = new Map<number, CachedProcessIdentity>();
const parentPidOnlyCache = new Map<number, number>();
let cachedMsixDirectExe: string | null = null;
let launchedClaudePort: number | null = null;

export function fileOrReparseExists(filePath: string | null | undefined): boolean {
  if (!filePath) return false;
  try { return Boolean(fs.lstatSync(filePath, { throwIfNoEntry: false })); } catch { return false; }
}
export function markClaudeLaunchedByGuard(port: number | null): void { launchedClaudePort = port; }
export function getLaunchedClaudePort(): number | null { return launchedClaudePort; }

function queryMsixInstallDirectExe(forceRefresh = false): Promise<string | null> {
  if (!forceRefresh && cachedMsixDirectExe && fileOrReparseExists(cachedMsixDirectExe)) return Promise.resolve(cachedMsixDirectExe);
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '(Get-AppxPackage -Name "*Claude*" | Select-Object -First 1).InstallLocation'],
      { encoding: 'buffer', windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err || !stdout) return resolve(null);
        const loc = decodeWinConsoleBuffer(stdout).trim().split(/\r?\n/)[0]?.trim();
        if (loc) {
          for (const rel of [path.join('app', 'claude.exe'), 'claude.exe']) {
            const p = path.join(loc, rel);
            if (fileOrReparseExists(p)) { cachedMsixDirectExe = p; return resolve(p); }
          }
        }
        resolve(null);
      }
    );
  });
}

export async function detectClaudeInstallation(
  customExePath?: string, forceRefresh = false
): Promise<{ exePath: string | null; fallbackDirectPath: string | null; installType: ClaudeRuntimeState['installType'] }> {
  if (forceRefresh) cachedMsixDirectExe = null;
  const trimmedCustom = (customExePath || '').trim();
  if (trimmedCustom && fileOrReparseExists(trimmedCustom)) return { exePath: trimmedCustom, fallbackDirectPath: null, installType: 'custom' };
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  for (const p of [
    path.join(localAppData, 'AnthropicClaude', 'claude.exe'),
    path.join(localAppData, 'AnthropicClaude', 'Claude.exe'),
    path.join(localAppData, 'Programs', 'claude', 'Claude.exe'),
    path.join(localAppData, 'Programs', 'AnthropicClaude', 'Claude.exe'),
  ]) {
    if (fileOrReparseExists(p)) return { exePath: p, fallbackDirectPath: null, installType: 'squirrel' };
  }
  for (const alias of [
    path.join(localAppData, 'Microsoft', 'WindowsApps', 'claude-desktop.exe'),
    path.join(localAppData, 'Microsoft', 'WindowsApps', 'Claude_pzs8sxrjxfjjc', 'claude-desktop.exe'),
  ]) {
    if (fileOrReparseExists(alias)) return { exePath: alias, fallbackDirectPath: cachedMsixDirectExe, installType: 'msix-alias' };
  }
  const msixDirect = await queryMsixInstallDirectExe(forceRefresh);
  return msixDirect ? { exePath: msixDirect, fallbackDirectPath: null, installType: 'msix-direct' } : { exePath: null, fallbackDirectPath: null, installType: 'not-found' };
}

export function areAnyPidsAlive(pids: number[]): { aliveCount: number; alivePids: number[] } {
  const alivePids = pids.filter(isPidAlive);
  return { aliveCount: alivePids.length, alivePids };
}

function isLikelyClaudeDesktopProcess(info: CachedProcessIdentity, customNorm: string, customBase: string): boolean {
  if (info.imageNameLower === 'claude-desktop.exe') return true;
  if (info.imageNameLower === 'claude-code.exe') return false;
  if (info.imageNameLower !== 'claude.exe' && (!customBase || info.imageNameLower !== customBase)) return false;
  const exeLower = canonicalizeWinFsPathLower(info.executablePath), cmdLower = info.commandLine.toLowerCase();
  if (customNorm && exeLower === customNorm) return true;
  if (customBase && info.imageNameLower === customBase && info.imageNameLower !== 'claude.exe') return !customNorm || !exeLower || exeLower === customNorm;
  if (CLI_INSTALL_MARKERS.some((m) => exeLower.includes(m))) return false;
  if (DESKTOP_MARKERS.some((m) => exeLower.includes(m)) || cmdLower.includes('--type=') || cmdLower.includes('--proxy-server=') || cmdLower.includes('--squirrel-')) return true;
  return !exeLower && !cmdLower;
}

export interface ClaudeProcessInspection {
  desktopRunning: boolean;
  desktopUiPids: number[];
  desktopUiTargets: PidKillTarget[];
  desktopHelperPids: number[];
  unmanagedCliPids: Array<PidKillTarget & { label: string }>;
  desktopEmbeddedCliPids: number[];
  lookupFailed?: boolean;
}

export interface InspectClaudeProcessesOptions {
  shimsDir?: string;
  authorizedCliPids?: ReadonlySet<number>;
  customDesktopExePath?: string;
  scanNodeUnmanagedCli?: boolean;
  forceFresh?: boolean;
  /** 仅当卫士已校验放行当前 Claude Desktop 会话时为 true：其直接拉起的内置 Claude Code 内核随桌面会话受管 */
  desktopSessionAuthorized?: boolean;
}

export async function inspectClaudeProcesses(options: InspectClaudeProcessesOptions = {}): Promise<ClaudeProcessInspection> {
  if (process.platform !== 'win32') return { desktopRunning: false, desktopUiPids: [], desktopUiTargets: [], desktopHelperPids: [], unmanagedCliPids: [], desktopEmbeddedCliPids: [] };
  const testScopeRoot = getIsolatedTestProcessScopeRoot(), procs = await listRunningProcesses(Boolean(options.forceFresh));
  const livePidSet = new Set<number>();
  for (const p of procs) {
    livePidSet.add(p.pid);
    if (typeof p.parentPid === 'number') parentPidOnlyCache.set(p.pid, p.parentPid);
  }
  for (const cachedPid of pidIdentityCache.keys()) if (!livePidSet.has(cachedPid)) pidIdentityCache.delete(cachedPid);
  for (const cachedPid of parentPidOnlyCache.keys()) if (!livePidSet.has(cachedPid)) parentPidOnlyCache.delete(cachedPid);

  const customNorm = options.customDesktopExePath?.trim() ? canonicalizeWinFsPathLower(options.customDesktopExePath.trim()) : '';
  const customBase = customNorm ? path.basename(customNorm) : '', authorizedSet = options.authorizedCliPids || new Set<number>();
  const rawHelperPids: number[] = [], candidates: Array<{ pid: number; imageLower: string }> = [];

  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (CLAUDE_DESKTOP_HELPER_SET.has(lower) && lower !== 'claude-desktop.exe') rawHelperPids.push(p.pid);
    else if (
      lower === 'claude.exe' || lower === 'claude-desktop.exe' || lower === 'claude-code.exe' ||
      (customBase && lower === customBase) || ((options.scanNodeUnmanagedCli ?? true) && NODE_RUNTIME_IMAGE_SET.has(lower))
    ) candidates.push({ pid: p.pid, imageLower: lower });
  }

  const missingPids: number[] = [];
  for (const item of candidates) {
    if (authorizedSet.has(item.pid)) continue;
    const cached = pidIdentityCache.get(item.pid);
    if (!cached || cached.imageNameLower !== item.imageLower) missingPids.push(item.pid);
  }
  if (testScopeRoot) { for (const hPid of rawHelperPids) if (!pidIdentityCache.has(hPid)) missingPids.push(hPid); }

  let lookupFailed = false;
  if (missingPids.length > 0) {
    const procByPid = new Map(procs.map((p) => [p.pid, p]));
    const { records, queryFailed } = await queryWin32ProcessDetailsBatch(missingPids);
    if (queryFailed) lookupFailed = true;
    for (const pid of missingPids) {
      const detail = records.get(pid);
      if (!detail) continue;
      pidIdentityCache.set(pid, {
        pid, parentPid: detail.parentPid || 0,
        imageNameLower: procByPid.get(pid)?.imageName.toLowerCase() || '',
        executablePath: detail.executablePath || '', commandLine: detail.commandLine || '', creationTimeMs: detail.creationTimeMs || 0,
      });
      parentPidOnlyCache.set(pid, detail.parentPid || 0);
    }
  }

  if (authorizedSet.size > 0 && candidates.length > 0) {
    for (let depth = 0; depth < 6; depth++) {
      const unknownParents = new Set<number>();
      for (const item of candidates) {
        let cur = item.pid;
        for (let step = 0; step <= depth; step++) {
          if (authorizedSet.has(cur) || cur <= 4) break;
          const knownParent = pidIdentityCache.get(cur)?.parentPid ?? parentPidOnlyCache.get(cur);
          if (knownParent === undefined) { if (livePidSet.has(cur)) unknownParents.add(cur); break; }
          cur = knownParent;
        }
      }
      if (unknownParents.size === 0) break;
      const { records, queryFailed } = await queryWin32ProcessDetailsBatch([...unknownParents]);
      if (queryFailed) lookupFailed = true;
      for (const pid of unknownParents) { const d = records.get(pid); if (d) parentPidOnlyCache.set(pid, d.parentPid || 0); }
      if (records.size === 0) break;
    }
  }

  const desktopHelperPids = testScopeRoot
    ? rawHelperPids.filter((hPid) => { const info = pidIdentityCache.get(hPid); return Boolean(info && isProcessWithinTestScope(info, testScopeRoot)); })
    : rawHelperPids;
  const normShimsPrefix = options.shimsDir ? `${canonicalizeWinFsPathLower(options.shimsDir)}\\` : '';

  const isAuthorizedAncestor = (pid: number): boolean => {
    let cur = pid;
    const visited = new Set<number>();
    for (let depth = 0; depth < 7; depth++) {
      if (authorizedSet.has(cur)) return true;
      if (visited.has(cur)) break;
      visited.add(cur);
      const nextParent = pidIdentityCache.get(cur)?.parentPid ?? parentPidOnlyCache.get(cur);
      if (!nextParent || nextParent <= 4) break;
      cur = nextParent;
    }
    return false;
  };

  const desktopUiPids: number[] = [], desktopUiTargets: PidKillTarget[] = [], unmanagedCliPids: Array<PidKillTarget & { label: string }> = [];
  const embeddedCandidates: Array<{ target: PidKillTarget & { label: string }; info: CachedProcessIdentity }> = [];
  for (const item of candidates) {
    if (isAuthorizedAncestor(item.pid)) continue;
    const info = pidIdentityCache.get(item.pid);
    if (!info) { if (isPidAlive(item.pid)) lookupFailed = true; continue; }
    if (testScopeRoot && !isProcessWithinTestScope(info, testScopeRoot)) continue;
    const exeLower = canonicalizeWinFsPathLower(info.executablePath);
    if (normShimsPrefix && exeLower?.startsWith(normShimsPrefix)) continue;

    const targetMeta = {
      pid: item.pid, expectedImageNames: [item.imageLower],
      ...(info.executablePath ? { expectedExecutablePath: info.executablePath } : {}),
      ...(info.creationTimeMs > 0 ? { maxCreationTimeMs: info.creationTimeMs } : {}),
    };
    if (!NODE_RUNTIME_IMAGE_SET.has(item.imageLower)) {
      if (isLikelyClaudeDesktopProcess(info, customNorm, customBase)) {
        desktopUiPids.push(item.pid);
        desktopUiTargets.push({ ...targetMeta, label: 'Claude.exe' });
      } else if (item.imageLower === 'claude.exe' && isDesktopEmbeddedClaudeCodePath(info.executablePath)) {
        embeddedCandidates.push({ target: { ...targetMeta, label: `${item.imageLower} (未受管 Claude Desktop 内置 Claude Code)` }, info });
      } else unmanagedCliPids.push({ ...targetMeta, label: `${item.imageLower} (未受管 CLI)` });
    } else if (info.commandLine && isClaudeCodeRuntimeCommandLine(info.commandLine)) {
      unmanagedCliPids.push({ ...targetMeta, label: `${item.imageLower} (未受管 claude-code)` });
    }
  }
  const desktopEmbeddedCliPids = resolveDesktopEmbeddedCliPids(embeddedCandidates, desktopUiPids, Boolean(options.desktopSessionAuthorized));
  for (const { target } of embeddedCandidates) if (!desktopEmbeddedCliPids.includes(target.pid)) unmanagedCliPids.push(target);
  return { desktopRunning: desktopUiPids.length > 0, desktopUiPids, desktopUiTargets, desktopHelperPids, unmanagedCliPids, desktopEmbeddedCliPids, lookupFailed };
}

/**
 * 内置 Claude Code 内核仅在同时满足以下条件时随已授权桌面会话受管，否则一律按未受管 CLI 处置：
 * 1) 卫士已校验放行当前桌面会话；2) 可执行文件位于桌面端内置 claude-code 版本目录；
 * 3) 直接父进程是本轮核验通过的桌面主/子进程（或已受管的内置内核），且父进程创建时间不晚于自身（防 PID 复用）。
 */
function resolveDesktopEmbeddedCliPids(
  embedded: ReadonlyArray<{ target: PidKillTarget; info: CachedProcessIdentity }>,
  desktopUiPids: readonly number[],
  desktopSessionAuthorized: boolean
): number[] {
  if (!desktopSessionAuthorized || embedded.length === 0 || desktopUiPids.length === 0) return [];
  const trustedParents = new Set<number>(desktopUiPids), accepted: number[] = [];
  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const { target, info } of embedded) {
      if (trustedParents.has(target.pid) || info.creationTimeMs <= 0 || !trustedParents.has(info.parentPid)) continue;
      const parentCreated = pidIdentityCache.get(info.parentPid)?.creationTimeMs ?? 0;
      if (parentCreated <= 0 || parentCreated > info.creationTimeMs) continue;
      trustedParents.add(target.pid);
      accepted.push(target.pid);
      progressed = true;
    }
  }
  return accepted;
}

export async function countRunningClaudeProcesses(forceFresh = false, customDesktopExePath?: string) {
  const res = await inspectClaudeProcesses({ forceFresh, customDesktopExePath, scanNodeUnmanagedCli: true });
  return { running: res.desktopRunning, count: res.desktopUiPids.length, pids: res.desktopUiPids, unmanagedCliPids: res.unmanagedCliPids };
}

export function terminateClaudeDesktopProcessesSync(knownDesktopPids: readonly number[] = [], knownUnmanagedCliPids: readonly number[] = []): void {
  if (process.platform !== 'win32') return;
  const allowedExitImages = new Set<string>(['claude.exe', 'claude-desktop.exe', 'claude-code.exe', 'node.exe', 'bun.exe', ...CLAUDE_DESKTOP_HELPER_PATTERNS.map((p) => p.toLowerCase())]);
  terminateVerifiedPidsSync([...knownDesktopPids, ...knownUnmanagedCliPids], { forbidAntigravity: true, allowedImageNames: allowedExitImages });
  if (getIsolatedTestProcessScopeRoot()) return;
  try {
    const args = ['/F', '/T'];
    for (const name of CLAUDE_DESKTOP_HELPER_PATTERNS) args.push('/IM', name);
    execFileSync('taskkill.exe', args, { windowsHide: true, stdio: 'ignore', timeout: 3000 });
  } catch { /* ignore */ }
}

function buildProxyProcessEnv(hostPort: string, includeGrpc: boolean): NodeJS.ProcessEnv {
  const hp = `http://${hostPort}`, sp = `socks5h://${hostPort}`, np = 'localhost,127.0.0.1,::1';
  return {
    ...process.env, HTTP_PROXY: hp, HTTPS_PROXY: hp, ALL_PROXY: sp, http_proxy: hp, https_proxy: hp, all_proxy: sp, NO_PROXY: np, no_proxy: np,
    ...(includeGrpc ? { WS_PROXY: hp, WSS_PROXY: hp, GRPC_PROXY: hp, ws_proxy: hp, wss_proxy: hp, grpc_proxy: hp } : {}),
  };
}

export async function spawnClaudeWithDedicatedProxy(exePath: string, fallbackDirectPath: string | null, proxyUrl: string): Promise<{ ok: boolean; error?: string }> {
  const hostPort = proxyUrl.trim().replace(/^[a-z0-9+.-]+:\/\//i, '');
  const args = [`--proxy-server=http://${hostPort}`, '--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'];
  const env = buildProxyProcessEnv(hostPort, false);
  const primaryRes = await spawnDetachedWithProxyCheck(exePath, args, env);
  if (primaryRes.ok) return primaryRes;
  const fallback = fallbackDirectPath || (exePath.toLowerCase().includes('windowsapps') ? await queryMsixInstallDirectExe(true) : null);
  return fallback && fallback !== exePath ? spawnDetachedWithProxyCheck(fallback, args, env) : primaryRes;
}

let agLaunchedPort: number | null = null, agLaunchedAt = 0, agCachedUiSig = '', agCachedPort = 0, agCachedProxied = false;

export function markAntigravityLaunchedByGuard(port: number | null): void {
  agLaunchedPort = port;
  agLaunchedAt = port !== null ? Date.now() : 0;
  if (port === null) { agCachedUiSig = ''; agCachedPort = 0; agCachedProxied = false; }
}

export async function detectAntigravityInstallation(customExePath?: string): Promise<{ exePath: string | null; installType: AntigravityRuntimeState['installType'] }> {
  const trimmed = (customExePath || '').trim();
  if (trimmed && fileOrReparseExists(trimmed)) return { exePath: trimmed, installType: 'custom' };
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const pf = process.env.ProgramFiles || 'C:\\Program Files', pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  for (const candidate of [
    path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'antigravity', 'Antigravity.exe'),
    path.join(pf, 'Antigravity', 'Antigravity.exe'),
    path.join(pf86, 'Antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Microsoft', 'WindowsApps', 'Antigravity.exe'),
  ]) {
    if (fileOrReparseExists(candidate)) return { exePath: candidate, installType: 'standard' };
  }
  return { exePath: null, installType: 'not-found' };
}

async function resolveVerifiedAntigravityPids(expectedExePath?: string | null): Promise<PidKillTarget[]> {
  const procs = await listRunningProcesses(true), uiPids: number[] = [], lsCandidates: Array<{ pid: number; imageName: string }> = [];
  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (ANTIGRAVITY_UI_SET.has(lower)) uiPids.push(p.pid);
    else if (ANTIGRAVITY_LS_SET.has(lower)) lsCandidates.push({ pid: p.pid, imageName: p.imageName });
  }
  if (uiPids.length === 0 && lsCandidates.length === 0) return [];

  const resolvedExe = (expectedExePath || '').trim() || (await detectAntigravityInstallation()).exePath || '';
  const expectedNorm = resolvedExe ? canonicalizeWinFsPathLower(resolvedExe) : '';
  const expectedDirPrefix = expectedNorm ? `${path.dirname(expectedNorm)}\\` : '', isWinAppsAlias = expectedNorm.includes('\\microsoft\\windowsapps\\');
  const { records, queryFailed } = await queryWin32ProcessDetailsBatch([...uiPids, ...lsCandidates.map((c) => c.pid)]);
  if (queryFailed) throw new Error('无法核验 Antigravity 进程路径与命令行身份，为防误杀其他实例已取消操作');

  const testScopeRoot = getIsolatedTestProcessScopeRoot(), targets: PidKillTarget[] = [], verifiedUiPids = new Set<number>();
  for (const uiPid of uiPids) {
    const d = records.get(uiPid);
    if (!d?.executablePath) throw new Error(`无法读取 Antigravity 进程 (PID=${uiPid}) 的完整可执行路径，已取消操作`);
    if (testScopeRoot && !isProcessWithinTestScope(d, testScopeRoot)) continue;
    const actualNorm = canonicalizeWinFsPathLower(d.executablePath);
    const matched = expectedNorm
      ? actualNorm === expectedNorm || (expectedDirPrefix.length > 0 && actualNorm.startsWith(expectedDirPrefix)) || (isWinAppsAlias && actualNorm.includes('\\windowsapps\\'))
      : actualNorm.includes('\\antigravity\\');
    if (!matched) continue;
    verifiedUiPids.add(uiPid);
    targets.push({
      pid: uiPid, label: 'Antigravity.exe', expectedImageNames: ['antigravity.exe'], expectedExecutablePath: d.executablePath,
      ...(d.creationTimeMs > 0 ? { maxCreationTimeMs: d.creationTimeMs } : {}),
    });
  }

  for (const cand of lsCandidates) {
    const d = records.get(cand.pid);
    if (!d || (testScopeRoot && !isProcessWithinTestScope(d, testScopeRoot))) continue;
    const exeNorm = canonicalizeWinFsPathLower(d.executablePath || ''), cmdNorm = (d.commandLine || '').replace(/\//g, '\\').toLowerCase();
    const owned =
      (d.parentPid > 4 && verifiedUiPids.has(d.parentPid)) ||
      (expectedDirPrefix.length > 0 && (exeNorm.startsWith(expectedDirPrefix) || cmdNorm.includes(expectedDirPrefix))) ||
      (!expectedNorm && (exeNorm.includes('\\antigravity\\') || exeNorm.includes('\\.antigravity\\') || cmdNorm.includes('\\antigravity\\') || cmdNorm.includes('\\.antigravity\\')));
    if (owned) {
      targets.push({
        pid: cand.pid, label: cand.imageName, expectedImageNames: [cand.imageName.toLowerCase()],
        ...(d.executablePath ? { expectedExecutablePath: d.executablePath } : {}),
        ...(d.creationTimeMs > 0 ? { maxCreationTimeMs: d.creationTimeMs } : {}),
      });
    }
  }
  return targets;
}

export async function terminateAntigravityProcessesVerified(expectedExePath?: string | null): Promise<ProcessKillReport> {
  return terminateProcessesByPids(await resolveVerifiedAntigravityPids(expectedExePath), { forbidAntigravity: false });
}

export async function assertAntigravityProcessesStopped(expectedExePath: string | null | undefined, report: ProcessKillReport): Promise<void> {
  if (report.failedPids.length > 0) throw new Error(report.errorDetail || 'Antigravity 关联进程未能终止，操作已取消');
  const remaining = await resolveVerifiedAntigravityPids(expectedExePath);
  if (remaining.length > 0) throw new Error(`Antigravity 关联进程仍在运行，操作已取消：${remaining.map((p) => `${p.label} (${p.pid})`).join(', ')}`);
}

export async function inspectRunningAntigravityProcesses(dedicatedPort: number, forceFresh = false) {
  const procs = await listRunningProcesses(forceFresh), uiPids: number[] = [];
  let languageServerCount = 0;
  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (ANTIGRAVITY_UI_SET.has(lower)) uiPids.push(p.pid);
    else if (ANTIGRAVITY_LS_SET.has(lower)) languageServerCount++;
  }
  const uiProcessCount = uiPids.length, totalProcessCount = uiProcessCount + languageServerCount, running = totalProcessCount > 0;
  if (!running || uiProcessCount === 0) {
    markAntigravityLaunchedByGuard(null);
    return { running, uiProcessCount, languageServerCount, totalProcessCount, proxiedSession: false };
  }

  uiPids.sort((a, b) => a - b);
  const sig = uiPids.join(','), inGrace = agLaunchedPort === dedicatedPort && Date.now() - agLaunchedAt <= 6000;
  if (sig !== agCachedUiSig || agCachedPort !== dedicatedPort || (inGrace && !agCachedProxied)) {
    agCachedPort = dedicatedPort;
    const { records } = await queryWin32ProcessDetailsBatch(uiPids);
    const expA = `--proxy-server=http://127.0.0.1:${dedicatedPort}`, expB = `--proxy-server=127.0.0.1:${dedicatedPort}`;
    agCachedProxied = [...records.values()].some((r) => { const cmd = (r.commandLine || '').toLowerCase(); return cmd.includes(expA) || cmd.includes(expB); });
    if (agCachedProxied) { agCachedUiSig = sig; agLaunchedPort = dedicatedPort; }
    else if (inGrace) agCachedUiSig = '';
    else { agCachedUiSig = sig; agLaunchedPort = null; }
  }
  return { running: true, uiProcessCount, languageServerCount, totalProcessCount, proxiedSession: agCachedProxied };
}

export function spawnAntigravityWithDedicatedProxy(exePath: string, dedicatedPort: number): Promise<{ ok: boolean; error?: string }> {
  const hostPort = `127.0.0.1:${dedicatedPort}`;
  const args = [`--proxy-server=http://${hostPort}`, '--proxy-bypass-list=<-loopback>;localhost;127.0.0.1;::1', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'];
  return spawnDetachedWithProxyCheck(exePath, args, buildProxyProcessEnv(hostPort, true), path.dirname(exePath));
}
