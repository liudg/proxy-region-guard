import { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ClaudeRuntimeState } from '../../src/shared/types';
import {
  canonicalizeWinFsPathLower,
  decodeWinConsoleBuffer,
  getIsolatedTestProcessScopeRoot,
  isPidAlive,
  isProcessWithinTestScope,
  listRunningProcesses,
  type PidKillTarget,
  queryWin32ProcessDetailsBatch,
  spawnDetachedWithProxyCheck,
  terminateVerifiedPidsSync,
  type Win32ProcessIdentityDetail,
} from './processGuard';

export { isPidAlive, queryWin32ProcessDetailsBatch, type Win32ProcessIdentityDetail };

/**
 * 仅属于 Claude Desktop 桌面客户端的专有后台组件名（不含与 CLI 同名的 claude.exe）
 */
export const CLAUDE_DESKTOP_HELPER_PATTERNS = [
  'claude-desktop.exe',
  'claude-ssh-proxy.exe',
  'claude-ssh-broker.exe',
  'claude-ssh-askpass.exe',
  'claude-make-data-folder.exe',
  'cowork-svc.exe',
];

export const CLAUDE_DESKTOP_PROCESS_PATTERNS = [
  'claude.exe',
  ...CLAUDE_DESKTOP_HELPER_PATTERNS,
];

const CLAUDE_DESKTOP_HELPER_SET = new Set(
  CLAUDE_DESKTOP_HELPER_PATTERNS.map((n) => n.toLowerCase())
);

const NODE_RUNTIME_IMAGE_SET = new Set(['node.exe', 'bun.exe']);

const CLAUDE_CODE_ENTRY_SCRIPT_REGEX =
  /(?:^|[\\/])(?:@anthropic-ai[\\/]claude-code(?:[\\/]|$)|claude-code[\\/](?:cli\.[mc]?js|bin[\\/])|node_modules[\\/]\.bin[\\/]claude(?:-code)?(?:\.[A-Za-z0-9]+)?$)/i;

const NODE_FLAGS_WITH_SEPARATE_VALUE = new Set([
  '-r',
  '--require',
  '--import',
  '--loader',
  '--experimental-loader',
  '-c',
  '--conditions',
  '--title',
  '--redirect-warnings',
  '--diagnostic-dir',
  '--heapsnapshot-signal',
  '--openssl-config',
  '--icu-data-dir',
  '--env-file',
  '--env-file-if-exists',
  '--watch-path',
  '--cpu-prof-dir',
  '--cpu-prof-name',
  '--heap-prof-dir',
  '--heap-prof-name',
  '--config',
  '--cwd',
  '--dns-result-order',
  '--disable-warning',
  '--localstorage-file',
  '--inspect-port',
  '--debug-port',
  '--preload',
  '--smol',
]);

const NODE_INLINE_EVAL_FLAGS = new Set(['-e', '--eval', '-p', '--print']);

export function tokenizeWinCommandLine(commandLine: string): string[] {
  const tokens: string[] = [];
  const s = commandLine.trim();
  if (!s) return tokens;

  let i = 0;
  const n = s.length;
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i++;
    if (i >= n) break;

    let cur = '';
    let inQuotes = false;
    while (i < n) {
      const ch = s[i];
      if (ch === '\\') {
        let bs = 0;
        while (i < n && s[i] === '\\') {
          bs++;
          i++;
        }
        if (i < n && s[i] === '"') {
          cur += '\\'.repeat(Math.floor(bs / 2));
          if (bs % 2 === 0) {
            inQuotes = !inQuotes;
          } else {
            cur += '"';
          }
          i++;
          continue;
        }
        cur += '\\'.repeat(bs);
        continue;
      }
      if (ch === '"') {
        if (inQuotes && i + 1 < n && s[i + 1] === '"') {
          cur += '"';
          i += 2;
          continue;
        }
        inQuotes = !inQuotes;
        i++;
        continue;
      }
      if (!inQuotes && /\s/.test(ch)) {
        break;
      }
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
  const isBun = exeBase === 'bun.exe' || exeBase === 'bun';

  let idx = 1;
  if (isBun && tokens[idx] === 'run') {
    idx++;
  }

  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (!tok) {
      idx++;
      continue;
    }
    if (tok === '--') {
      return idx + 1 < tokens.length ? tokens[idx + 1] : null;
    }
    if (tok.startsWith('-')) {
      const lowerFlag = tok.toLowerCase();
      if (
        NODE_INLINE_EVAL_FLAGS.has(lowerFlag) ||
        lowerFlag.startsWith('--eval=') ||
        lowerFlag.startsWith('--print=')
      ) {
        return null;
      }
      if (NODE_FLAGS_WITH_SEPARATE_VALUE.has(lowerFlag)) {
        idx += 2;
        continue;
      }
      idx++;
      continue;
    }
    return tok;
  }
  return null;
}

export function isClaudeCodeRuntimeCommandLine(commandLine: string): boolean {
  const entry = extractNodeRuntimeEntryScript(commandLine);
  if (!entry) return false;
  const normalized = entry.replace(/\//g, '\\').trim();
  const base = path.basename(normalized).toLowerCase();
  if (
    base.startsWith('npm-cli.') ||
    base.startsWith('npx-cli.') ||
    base.startsWith('pnpm.') ||
    base.startsWith('yarn') ||
    base === 'tsserver.js'
  ) {
    return false;
  }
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

export function markClaudeLaunchedByGuard(port: number | null): void {
  launchedClaudePort = port;
}

export function getLaunchedClaudePort(): number | null {
  return launchedClaudePort;
}

export function fileOrReparseExists(filePath: string | null | undefined): boolean {
  if (!filePath) return false;
  try {
    // Windows MSIX AppExecutionAlias (如 claude-desktop.exe) 是 IO_REPARSE_TAG_APPEXECLINK 重解析点，
    // fs.existsSync (statSync) 会返回 false，必须使用 lstatSync 检测存在性
    return Boolean(fs.lstatSync(filePath, { throwIfNoEntry: false }));
  } catch {
    return false;
  }
}

function queryMsixInstallDirectExe(forceRefresh = false): Promise<string | null> {
  if (!forceRefresh && cachedMsixDirectExe && fileOrReparseExists(cachedMsixDirectExe)) {
    return Promise.resolve(cachedMsixDirectExe);
  }
  if (process.platform !== 'win32') {
    return Promise.resolve(null);
  }

  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        '(Get-AppxPackage -Name "*Claude*" | Select-Object -First 1).InstallLocation',
      ],
      { encoding: 'buffer', windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err || !stdout) {
          resolve(null);
          return;
        }
        const loc = decodeWinConsoleBuffer(stdout).trim().split(/\r?\n/)[0]?.trim();
        if (loc) {
          const directExe = path.join(loc, 'app', 'claude.exe');
          if (fileOrReparseExists(directExe)) {
            cachedMsixDirectExe = directExe;
            resolve(directExe);
            return;
          }
          const rootExe = path.join(loc, 'claude.exe');
          if (fileOrReparseExists(rootExe)) {
            cachedMsixDirectExe = rootExe;
            resolve(rootExe);
            return;
          }
        }
        resolve(null);
      }
    );
  });
}

export async function detectClaudeInstallation(
  customExePath?: string,
  forceRefresh = false
): Promise<{
  exePath: string | null;
  fallbackDirectPath: string | null;
  installType: ClaudeRuntimeState['installType'];
}> {
  if (forceRefresh) {
    cachedMsixDirectExe = null;
  }

  const trimmedCustom = (customExePath || '').trim();
  if (trimmedCustom && fileOrReparseExists(trimmedCustom)) {
    return {
      exePath: trimmedCustom,
      fallbackDirectPath: null,
      installType: 'custom',
    };
  }

  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');

  // 1. 经典 Squirrel / 独立安装包路径
  const squirrelCandidates = [
    path.join(localAppData, 'AnthropicClaude', 'claude.exe'),
    path.join(localAppData, 'AnthropicClaude', 'Claude.exe'),
    path.join(localAppData, 'Programs', 'claude', 'Claude.exe'),
    path.join(localAppData, 'Programs', 'AnthropicClaude', 'Claude.exe'),
  ];

  for (const p of squirrelCandidates) {
    if (fileOrReparseExists(p)) {
      return {
        exePath: p,
        fallbackDirectPath: null,
        installType: 'squirrel',
      };
    }
  }

  // 2. MSIX 官方执行别名 (AppExecutionAlias)
  const aliasCandidates = [
    path.join(localAppData, 'Microsoft', 'WindowsApps', 'claude-desktop.exe'),
    path.join(
      localAppData,
      'Microsoft',
      'WindowsApps',
      'Claude_pzs8sxrjxfjjc',
      'claude-desktop.exe'
    ),
  ];

  for (const alias of aliasCandidates) {
    if (fileOrReparseExists(alias)) {
      return {
        exePath: alias,
        fallbackDirectPath: cachedMsixDirectExe,
        installType: 'msix-alias',
      };
    }
  }

  // 3. 仅当上述快速路径均不存在时，才调用 PowerShell 查询 MSIX 包目录直连路径
  const msixDirect = await queryMsixInstallDirectExe(forceRefresh);
  if (msixDirect) {
    return {
      exePath: msixDirect,
      fallbackDirectPath: null,
      installType: 'msix-direct',
    };
  }

  return {
    exePath: null,
    fallbackDirectPath: null,
    installType: 'not-found',
  };
}

export function areAnyPidsAlive(pids: number[]): { aliveCount: number; alivePids: number[] } {
  const alivePids: number[] = [];
  for (const pid of pids) {
    if (isPidAlive(pid)) {
      alivePids.push(pid);
    }
  }
  return { aliveCount: alivePids.length, alivePids };
}

function isLikelyClaudeDesktopProcess(
  info: CachedProcessIdentity,
  customDesktopExeNorm: string,
  customDesktopBaseLower: string
): boolean {
  if (info.imageNameLower === 'claude-desktop.exe') return true;
  if (info.imageNameLower === 'claude-code.exe') return false;
  if (
    info.imageNameLower !== 'claude.exe' &&
    (!customDesktopBaseLower || info.imageNameLower !== customDesktopBaseLower)
  ) {
    return false;
  }

  const exeLower = canonicalizeWinFsPathLower(info.executablePath);
  const cmdLower = info.commandLine.toLowerCase();

  if (customDesktopExeNorm && exeLower === customDesktopExeNorm) {
    return true;
  }
  if (
    customDesktopBaseLower &&
    info.imageNameLower === customDesktopBaseLower &&
    info.imageNameLower !== 'claude.exe'
  ) {
    return !customDesktopExeNorm || !exeLower || exeLower === customDesktopExeNorm;
  }
  if (
    exeLower.includes('\\.local\\bin\\') ||
    exeLower.includes('\\claude-code\\') ||
    exeLower.includes('\\npm\\') ||
    exeLower.includes('\\pnpm\\') ||
    exeLower.includes('\\bun\\') ||
    exeLower.includes('\\scoop\\') ||
    exeLower.includes('\\.vscode\\extensions\\') ||
    exeLower.includes('\\.antigravity\\extensions\\') ||
    exeLower.includes('\\.cursor\\extensions\\')
  ) {
    return false;
  }
  if (
    exeLower.includes('\\anthropicclaude\\') ||
    exeLower.includes('\\windowsapps\\claude_') ||
    exeLower.includes('\\programs\\claude\\') ||
    cmdLower.includes('--type=') ||
    cmdLower.includes('--proxy-server=') ||
    cmdLower.includes('--squirrel-')
  ) {
    return true;
  }
  if (!exeLower && !cmdLower) {
    return true;
  }
  return false;
}

export interface ClaudeProcessInspection {
  desktopRunning: boolean;
  desktopUiPids: number[];
  desktopUiTargets: PidKillTarget[];
  desktopHelperPids: number[];
  unmanagedCliPids: Array<PidKillTarget & { label: string }>;
  lookupFailed?: boolean;
}

export interface InspectClaudeProcessesOptions {
  shimsDir?: string;
  authorizedCliPids?: ReadonlySet<number>;
  customDesktopExePath?: string;
  scanNodeUnmanagedCli?: boolean;
  forceFresh?: boolean;
}

export async function inspectClaudeProcesses(
  options: InspectClaudeProcessesOptions = {}
): Promise<ClaudeProcessInspection> {
  if (process.platform !== 'win32') {
    return {
      desktopRunning: false,
      desktopUiPids: [],
      desktopUiTargets: [],
      desktopHelperPids: [],
      unmanagedCliPids: [],
    };
  }

  const testScopeRoot = getIsolatedTestProcessScopeRoot();
  const procs = await listRunningProcesses(Boolean(options.forceFresh));
  const livePidSet = new Set(procs.map((p) => p.pid));
  for (const cachedPid of pidIdentityCache.keys()) {
    if (!livePidSet.has(cachedPid)) {
      pidIdentityCache.delete(cachedPid);
    }
  }
  for (const cachedPid of parentPidOnlyCache.keys()) {
    if (!livePidSet.has(cachedPid)) {
      parentPidOnlyCache.delete(cachedPid);
    }
  }

  const customDesktopNorm = (options.customDesktopExePath || '').trim()
    ? canonicalizeWinFsPathLower(options.customDesktopExePath!.trim())
    : '';
  const customDesktopBaseLower = customDesktopNorm ? path.basename(customDesktopNorm) : '';

  const authorizedSet = options.authorizedCliPids || new Set<number>();
  const rawHelperPids: number[] = [];
  const candidatesToClassify: Array<{ pid: number; imageLower: string }> = [];

  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (CLAUDE_DESKTOP_HELPER_SET.has(lower) && lower !== 'claude-desktop.exe') {
      rawHelperPids.push(p.pid);
      continue;
    }
    if (
      lower === 'claude.exe' ||
      lower === 'claude-desktop.exe' ||
      lower === 'claude-code.exe' ||
      (customDesktopBaseLower && lower === customDesktopBaseLower)
    ) {
      candidatesToClassify.push({ pid: p.pid, imageLower: lower });
      continue;
    }
    if ((options.scanNodeUnmanagedCli ?? true) && NODE_RUNTIME_IMAGE_SET.has(lower)) {
      candidatesToClassify.push({ pid: p.pid, imageLower: lower });
    }
  }

  const missingPids: number[] = [];
  for (const item of candidatesToClassify) {
    if (authorizedSet.has(item.pid)) continue;
    const cached = pidIdentityCache.get(item.pid);
    if (!cached || cached.imageNameLower !== item.imageLower) {
      missingPids.push(item.pid);
    }
  }
  if (testScopeRoot) {
    for (const hPid of rawHelperPids) {
      if (!pidIdentityCache.has(hPid)) {
        missingPids.push(hPid);
      }
    }
  }

  let lookupFailed = false;
  if (missingPids.length > 0) {
    const chunkSize = 45;
    for (let i = 0; i < missingPids.length; i += chunkSize) {
      const slice = missingPids.slice(i, i + chunkSize);
      const { records, queryFailed } = await queryWin32ProcessDetailsBatch(slice);
      if (queryFailed) {
        lookupFailed = true;
      }
      for (const pid of slice) {
        const detail = records.get(pid);
        // 严禁缓存查询失败的空记录，确保下次巡检必然重查而非永久漏检
        if (!detail) continue;
        const entry = procs.find((x) => x.pid === pid);
        const imageLower = entry ? entry.imageName.toLowerCase() : '';
        pidIdentityCache.set(pid, {
          pid,
          parentPid: detail.parentPid || 0,
          imageNameLower: imageLower,
          executablePath: detail.executablePath || '',
          commandLine: detail.commandLine || '',
          creationTimeMs: detail.creationTimeMs || 0,
        });
        parentPidOnlyCache.set(pid, detail.parentPid || 0);
      }
    }
  }

  const desktopHelperPids = testScopeRoot
    ? rawHelperPids.filter((hPid) => {
        const info = pidIdentityCache.get(hPid);
        return Boolean(info && isProcessWithinTestScope(info, testScopeRoot));
      })
    : rawHelperPids;

  // 当存在已授权的 CLI 会话时，按需补全候选进程向上至多 6 层的中间父进程（如 cmd.exe / powershell.exe / volta-shim.exe），防止祖先链断链误杀合法子进程
  if (authorizedSet.size > 0 && candidatesToClassify.length > 0) {
    for (let depth = 0; depth < 6; depth++) {
      const unknownParents = new Set<number>();
      for (const item of candidatesToClassify) {
        let cur = item.pid;
        for (let step = 0; step <= depth; step++) {
          if (authorizedSet.has(cur) || cur <= 4) break;
          const knownParent =
            pidIdentityCache.get(cur)?.parentPid ?? parentPidOnlyCache.get(cur);
          if (knownParent === undefined) {
            if (livePidSet.has(cur)) unknownParents.add(cur);
            break;
          }
          cur = knownParent;
        }
      }
      if (unknownParents.size === 0) break;
      const { records, queryFailed } = await queryWin32ProcessDetailsBatch([...unknownParents]);
      if (queryFailed) lookupFailed = true;
      for (const pid of unknownParents) {
        const detail = records.get(pid);
        if (detail) {
          parentPidOnlyCache.set(pid, detail.parentPid || 0);
        }
      }
      if (records.size === 0) break;
    }
  }

  const normShimsPrefix = options.shimsDir
    ? `${canonicalizeWinFsPathLower(options.shimsDir)}\\`
    : '';

  const isAuthorizedAncestor = (pid: number): boolean => {
    let cur = pid;
    const visited = new Set<number>();
    for (let depth = 0; depth < 7; depth++) {
      if (authorizedSet.has(cur)) return true;
      if (visited.has(cur)) break;
      visited.add(cur);
      const nextParent =
        pidIdentityCache.get(cur)?.parentPid ?? parentPidOnlyCache.get(cur);
      if (!nextParent || nextParent <= 4) break;
      cur = nextParent;
    }
    return false;
  };

  const desktopUiPids: number[] = [];
  const desktopUiTargets: PidKillTarget[] = [];
  const unmanagedCliPids: Array<PidKillTarget & { label: string }> = [];

  for (const item of candidatesToClassify) {
    if (isAuthorizedAncestor(item.pid)) {
      continue;
    }
    const info = pidIdentityCache.get(item.pid);
    if (!info) {
      if (isPidAlive(item.pid)) {
        lookupFailed = true;
      }
      continue;
    }

    if (testScopeRoot && !isProcessWithinTestScope(info, testScopeRoot)) {
      continue;
    }

    const exeLower = canonicalizeWinFsPathLower(info.executablePath);
    if (normShimsPrefix && exeLower && exeLower.startsWith(normShimsPrefix)) {
      continue;
    }

    if (
      item.imageLower === 'claude.exe' ||
      item.imageLower === 'claude-desktop.exe' ||
      item.imageLower === 'claude-code.exe' ||
      (customDesktopBaseLower && item.imageLower === customDesktopBaseLower)
    ) {
      if (isLikelyClaudeDesktopProcess(info, customDesktopNorm, customDesktopBaseLower)) {
        desktopUiPids.push(item.pid);
        desktopUiTargets.push({
          pid: item.pid,
          label: 'Claude.exe',
          expectedImageNames: [item.imageLower],
          ...(info.executablePath ? { expectedExecutablePath: info.executablePath } : {}),
          ...(info.creationTimeMs > 0 ? { maxCreationTimeMs: info.creationTimeMs } : {}),
        });
      } else {
        unmanagedCliPids.push({
          pid: item.pid,
          label: `${item.imageLower} (未受管 CLI)`,
          expectedImageNames: [item.imageLower],
          ...(info.executablePath ? { expectedExecutablePath: info.executablePath } : {}),
          ...(info.creationTimeMs > 0 ? { maxCreationTimeMs: info.creationTimeMs } : {}),
        });
      }
      continue;
    }

    if (
      NODE_RUNTIME_IMAGE_SET.has(item.imageLower) &&
      info.commandLine &&
      isClaudeCodeRuntimeCommandLine(info.commandLine)
    ) {
      unmanagedCliPids.push({
        pid: item.pid,
        label: `${item.imageLower} (未受管 claude-code)`,
        expectedImageNames: [item.imageLower],
        ...(info.executablePath ? { expectedExecutablePath: info.executablePath } : {}),
        ...(info.creationTimeMs > 0 ? { maxCreationTimeMs: info.creationTimeMs } : {}),
      });
    }
  }

  return {
    desktopRunning: desktopUiPids.length > 0,
    desktopUiPids,
    desktopUiTargets,
    desktopHelperPids,
    unmanagedCliPids,
    lookupFailed,
  };
}

export async function countRunningClaudeProcesses(
  forceFresh = false,
  customDesktopExePath?: string
): Promise<{
  running: boolean;
  count: number;
  pids: number[];
  unmanagedCliPids: Array<{ pid: number; label: string }>;
}> {
  const res = await inspectClaudeProcesses({
    forceFresh,
    customDesktopExePath,
    scanNodeUnmanagedCli: true,
  });
  return {
    running: res.desktopRunning,
    count: res.desktopUiPids.length,
    pids: res.desktopUiPids,
    unmanagedCliPids: res.unmanagedCliPids,
  };
}

/**
 * 卫士退出时同步终止已记录的 Claude 桌面进程 PID、未受管 CLI PID 与专有后台辅助组件，绝不按裸名盲杀宿主机进程
 */
export function terminateClaudeDesktopProcessesSync(
  knownDesktopPids: readonly number[] = [],
  knownUnmanagedCliPids: readonly number[] = []
): void {
  if (process.platform !== 'win32') return;
  const allowedExitImages = new Set<string>([
    'claude.exe',
    'claude-desktop.exe',
    'claude-code.exe',
    'node.exe',
    'bun.exe',
    ...CLAUDE_DESKTOP_HELPER_PATTERNS.map((p) => p.toLowerCase()),
  ]);
  terminateVerifiedPidsSync([...knownDesktopPids, ...knownUnmanagedCliPids], {
    forbidAntigravity: true,
    allowedImageNames: allowedExitImages,
  });
  if (getIsolatedTestProcessScopeRoot()) {
    // 隔离测试环境下严禁按裸映像名执行全局 taskkill /IM，保护宿主机 Claude 实例
    return;
  }
  try {
    const helperArgs = ['/F', '/T'];
    for (const procName of CLAUDE_DESKTOP_HELPER_PATTERNS) {
      helperArgs.push('/IM', procName);
    }
    execFileSync('taskkill.exe', helperArgs, {
      windowsHide: true,
      stdio: 'ignore',
      timeout: 3000,
    });
  } catch {
    // 若当前没有运行中的辅助进程，taskkill 返回非 0 退出码，安全忽略
  }
}

/**
 * 通过指定专属本地代理端口拉起 Claude Desktop，强制其主进程及全部衍生子进程 100% 走指定节点
 */
export async function spawnClaudeWithDedicatedProxy(
  exePath: string,
  fallbackDirectPath: string | null,
  proxyUrl: string
): Promise<{ ok: boolean; error?: string }> {
  const cleanProxy = proxyUrl.trim();
  const hostPort = cleanProxy.replace(/^[a-z0-9+.-]+:\/\//i, '');
  const httpProxy = `http://${hostPort}`;
  const socksProxy = `socks5h://${hostPort}`;

  const args = [
    `--proxy-server=${httpProxy}`,
    '--proxy-bypass-list=<-loopback>',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  ];

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HTTP_PROXY: httpProxy,
    HTTPS_PROXY: httpProxy,
    ALL_PROXY: socksProxy,
    http_proxy: httpProxy,
    https_proxy: httpProxy,
    all_proxy: socksProxy,
    NO_PROXY: 'localhost,127.0.0.1,::1',
    no_proxy: 'localhost,127.0.0.1,::1',
  };

  const primaryRes = await spawnDetachedWithProxyCheck(exePath, args, env);
  if (primaryRes.ok) {
    return primaryRes;
  }

  const resolvedFallback =
    fallbackDirectPath ||
    (exePath.toLowerCase().includes('windowsapps')
      ? await queryMsixInstallDirectExe(true)
      : null);

  if (resolvedFallback && resolvedFallback !== exePath) {
    return spawnDetachedWithProxyCheck(resolvedFallback, args, env);
  }

  return primaryRes;
}
