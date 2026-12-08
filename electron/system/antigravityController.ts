import { execFile } from 'node:child_process';
import * as os from 'node:os';
import * as path from 'node:path';
import { AntigravityRuntimeState } from '../../src/shared/types';
import { fileOrReparseExists } from './claudeController';
import {
  canonicalizeWinFsPathLower,
  decodeWinConsoleBuffer,
  getIsolatedTestProcessScopeRoot,
  isProcessWithinTestScope,
  listRunningProcesses,
  type PidKillTarget,
  ProcessKillReport,
  queryWin32ProcessDetailsBatch,
  spawnDetachedWithProxyCheck,
  terminateProcessesByPids,
} from './processGuard';
import { resolveWindowsPowerShellExe } from './winShell';

export const ANTIGRAVITY_PROCESS_PATTERNS = [
  'Antigravity.exe',
  'language_server.exe',
  'language_server_windows_x64.exe',
];

const ANTIGRAVITY_UI_PROCESS_NAMES = new Set(['antigravity.exe']);
const ANTIGRAVITY_LS_PROCESS_NAMES = new Set([
  'language_server.exe',
  'language_server_windows_x64.exe',
]);

let launchedByGuardPort: number | null = null;
let launchedByGuardAt = 0;
let cachedUiPidsSignature = '';
let cachedCheckedPort = 0;
let cachedCmdlineProxied = false;

export function markAntigravityLaunchedByGuard(port: number | null): void {
  launchedByGuardPort = port;
  launchedByGuardAt = port !== null ? Date.now() : 0;
  if (port === null) {
    cachedUiPidsSignature = '';
    cachedCheckedPort = 0;
    cachedCmdlineProxied = false;
  }
}

export async function detectAntigravityInstallation(
  customExePath?: string
): Promise<{
  exePath: string | null;
  installType: AntigravityRuntimeState['installType'];
}> {
  const trimmedCustom = (customExePath || '').trim();
  if (trimmedCustom && fileOrReparseExists(trimmedCustom)) {
    return {
      exePath: trimmedCustom,
      installType: 'custom',
    };
  }

  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const programFiles = process.env['ProgramFiles'] || 'C:\\Program Files';
  const programFilesX86 =
    process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';

  const candidates = [
    path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'antigravity', 'Antigravity.exe'),
    path.join(programFiles, 'Antigravity', 'Antigravity.exe'),
    path.join(programFilesX86, 'Antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Microsoft', 'WindowsApps', 'Antigravity.exe'),
  ];

  for (const candidate of candidates) {
    if (fileOrReparseExists(candidate)) {
      return {
        exePath: candidate,
        installType: 'standard',
      };
    }
  }

  return {
    exePath: null,
    installType: 'not-found',
  };
}

function checkAntigravityCommandLineProxy(dedicatedPort: number): Promise<boolean> {
  if (process.platform !== 'win32') {
    return Promise.resolve(false);
  }

  const cleanEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')
  );

  return new Promise((resolve) => {
    execFile(
      resolveWindowsPowerShellExe(),
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        "Get-CimInstance Win32_Process -Filter \"Name = 'Antigravity.exe'\" | Select-Object -ExpandProperty CommandLine",
      ],
      { encoding: 'buffer', windowsHide: true, timeout: 3500, env: cleanEnv },
      (err, stdout) => {
        if (err || !stdout) {
          resolve(false);
          return;
        }
        const text = decodeWinConsoleBuffer(stdout).toLowerCase();
        const expectedA = `--proxy-server=http://127.0.0.1:${dedicatedPort}`;
        const expectedB = `--proxy-server=127.0.0.1:${dedicatedPort}`;
        resolve(text.includes(expectedA) || text.includes(expectedB));
      }
    );
  });
}

async function resolveVerifiedAntigravityPids(
  expectedAntigravityExePath?: string | null
): Promise<PidKillTarget[]> {
  const procs = await listRunningProcesses(true);
  const uiPids: number[] = [];
  const lsCandidates: Array<{ pid: number; imageName: string }> = [];

  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (ANTIGRAVITY_UI_PROCESS_NAMES.has(lower)) {
      uiPids.push(p.pid);
    } else if (ANTIGRAVITY_LS_PROCESS_NAMES.has(lower)) {
      lsCandidates.push({ pid: p.pid, imageName: p.imageName });
    }
  }

  if (uiPids.length === 0 && lsCandidates.length === 0) {
    return [];
  }

  let resolvedTargetExe = (expectedAntigravityExePath || '').trim();
  if (!resolvedTargetExe) {
    const detected = await detectAntigravityInstallation();
    resolvedTargetExe = detected.exePath || '';
  }
  const expectedExeNorm = resolvedTargetExe ? canonicalizeWinFsPathLower(resolvedTargetExe) : '';
  const expectedDirPrefix = expectedExeNorm ? `${path.dirname(expectedExeNorm)}\\` : '';
  const isWindowsAppsAlias = expectedExeNorm.includes('\\microsoft\\windowsapps\\');

  const { records, queryFailed } = await queryWin32ProcessDetailsBatch([
    ...uiPids,
    ...lsCandidates.map((c) => c.pid),
  ]);
  if (queryFailed) {
    throw new Error('无法核验 Antigravity 进程路径与命令行身份，为防误杀其他实例已取消操作');
  }

  const testScopeRoot = getIsolatedTestProcessScopeRoot();
  const targets: PidKillTarget[] = [];
  const verifiedUiPidSet = new Set<number>();

  for (const uiPid of uiPids) {
    const detail = records.get(uiPid);
    if (!detail || !detail.executablePath) {
      throw new Error(`无法读取 Antigravity 进程 (PID=${uiPid}) 的完整可执行路径，已取消操作`);
    }
    if (testScopeRoot && !isProcessWithinTestScope(detail, testScopeRoot)) {
      continue;
    }
    const actualExeNorm = canonicalizeWinFsPathLower(detail.executablePath);
    const matchesSelectedInstance = expectedExeNorm
      ? actualExeNorm === expectedExeNorm ||
        (expectedDirPrefix.length > 0 && actualExeNorm.startsWith(expectedDirPrefix)) ||
        (isWindowsAppsAlias && actualExeNorm.includes('\\windowsapps\\'))
      : actualExeNorm.includes('\\antigravity\\');
    if (!matchesSelectedInstance) {
      continue;
    }
    verifiedUiPidSet.add(uiPid);
    targets.push({
      pid: uiPid,
      label: 'Antigravity.exe',
      expectedImageNames: ['antigravity.exe'],
      expectedExecutablePath: detail.executablePath,
      ...(detail.creationTimeMs > 0 ? { maxCreationTimeMs: detail.creationTimeMs } : {}),
    });
  }

  for (const cand of lsCandidates) {
    const detail = records.get(cand.pid);
    if (!detail) continue;
    if (testScopeRoot && !isProcessWithinTestScope(detail, testScopeRoot)) {
      continue;
    }
    const exeNorm = canonicalizeWinFsPathLower(detail.executablePath || '');
    const cmdNorm = (detail.commandLine || '').replace(/\//g, '\\').toLowerCase();
    const belongsToSelectedInstance =
      (detail.parentPid > 4 && verifiedUiPidSet.has(detail.parentPid)) ||
      (expectedDirPrefix.length > 0 &&
        (exeNorm.startsWith(expectedDirPrefix) || cmdNorm.includes(expectedDirPrefix))) ||
      (!expectedExeNorm &&
        (exeNorm.includes('\\antigravity\\') ||
          exeNorm.includes('\\.antigravity\\') ||
          cmdNorm.includes('\\antigravity\\') ||
          cmdNorm.includes('\\.antigravity\\')));
    if (belongsToSelectedInstance) {
      targets.push({
        pid: cand.pid,
        label: cand.imageName,
        expectedImageNames: [cand.imageName.toLowerCase()],
        ...(detail.executablePath ? { expectedExecutablePath: detail.executablePath } : {}),
        ...(detail.creationTimeMs > 0 ? { maxCreationTimeMs: detail.creationTimeMs } : {}),
      });
    }
  }

  return targets;
}

export async function terminateAntigravityProcessesVerified(
  expectedAntigravityExePath?: string | null
): Promise<ProcessKillReport> {
  const verifiedTargets = await resolveVerifiedAntigravityPids(expectedAntigravityExePath);
  return terminateProcessesByPids(verifiedTargets, { forbidAntigravity: false });
}

export async function assertAntigravityProcessesStopped(
  expectedAntigravityExePath: string | null | undefined,
  report: ProcessKillReport
): Promise<void> {
  if (report.failedPids.length > 0) {
    throw new Error(report.errorDetail || 'Antigravity 关联进程未能终止，操作已取消');
  }
  const remaining = await resolveVerifiedAntigravityPids(expectedAntigravityExePath);
  if (remaining.length > 0) {
    throw new Error(
      `Antigravity 关联进程仍在运行，操作已取消：${remaining.map((p) => `${p.label} (${p.pid})`).join(', ')}`
    );
  }
}

export async function inspectRunningAntigravityProcesses(
  dedicatedPort: number,
  forceFresh = false
): Promise<{
  running: boolean;
  uiProcessCount: number;
  languageServerCount: number;
  totalProcessCount: number;
  proxiedSession: boolean;
}> {
  const procs = await listRunningProcesses(forceFresh);
  const uiPids: number[] = [];
  const lsPids: number[] = [];

  for (const p of procs) {
    const lower = p.imageName.toLowerCase();
    if (ANTIGRAVITY_UI_PROCESS_NAMES.has(lower)) {
      uiPids.push(p.pid);
    } else if (ANTIGRAVITY_LS_PROCESS_NAMES.has(lower)) {
      lsPids.push(p.pid);
    }
  }

  const uiProcessCount = uiPids.length;
  const languageServerCount = lsPids.length;
  const totalProcessCount = uiProcessCount + languageServerCount;
  const running = totalProcessCount > 0;

  if (!running || uiProcessCount === 0) {
    launchedByGuardPort = null;
    launchedByGuardAt = 0;
    cachedUiPidsSignature = '';
    cachedCheckedPort = 0;
    cachedCmdlineProxied = false;
    return {
      running,
      uiProcessCount,
      languageServerCount,
      totalProcessCount,
      proxiedSession: false,
    };
  }

  uiPids.sort((a, b) => a - b);
  const sig = uiPids.join(',');
  const inLaunchGrace =
    launchedByGuardPort === dedicatedPort && Date.now() - launchedByGuardAt <= 6000;

  if (
    sig !== cachedUiPidsSignature ||
    cachedCheckedPort !== dedicatedPort ||
    (inLaunchGrace && !cachedCmdlineProxied)
  ) {
    cachedCheckedPort = dedicatedPort;
    cachedCmdlineProxied = await checkAntigravityCommandLineProxy(dedicatedPort);
    if (cachedCmdlineProxied) {
      cachedUiPidsSignature = sig;
      launchedByGuardPort = dedicatedPort;
    } else if (inLaunchGrace) {
      // 启动宽限期内若 WMI/CIM 查询因启动负载暂未检出命令行参数，不锁死签名缓存，确保宽限期结束后仍会复核一次
      cachedUiPidsSignature = '';
    } else {
      cachedUiPidsSignature = sig;
      launchedByGuardPort = null;
    }
  }

  return {
    running: true,
    uiProcessCount,
    languageServerCount,
    totalProcessCount,
    proxiedSession: cachedCmdlineProxied,
  };
}

/**
 * 通过指定专属本地代理端口拉起 Antigravity.exe：
 * 1. 向 Antigravity.exe (Electron/Chromium) 注入 --proxy-server 与 WebRTC 防泄漏参数
 * 2. 向进程环境块注入 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / GRPC_PROXY，使子进程 language_server.exe 及衍生工具进程全部自动继承代理
 * 3. 强制注入 NO_PROXY=localhost,127.0.0.1,::1，保护 Antigravity.exe 与 language_server.exe 之间的本地回环 RPC 通信不被代理截断
 */
export async function spawnAntigravityWithDedicatedProxy(
  exePath: string,
  dedicatedPort: number
): Promise<{ ok: boolean; error?: string }> {
  const httpProxy = `http://127.0.0.1:${dedicatedPort}`;
  const socksProxy = `socks5h://127.0.0.1:${dedicatedPort}`;
  const noProxy = 'localhost,127.0.0.1,::1';

  const args = [
    `--proxy-server=${httpProxy}`,
    '--proxy-bypass-list=<-loopback>;localhost;127.0.0.1;::1',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  ];

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HTTP_PROXY: httpProxy,
    HTTPS_PROXY: httpProxy,
    ALL_PROXY: socksProxy,
    WS_PROXY: httpProxy,
    WSS_PROXY: httpProxy,
    GRPC_PROXY: httpProxy,
    http_proxy: httpProxy,
    https_proxy: httpProxy,
    all_proxy: socksProxy,
    ws_proxy: httpProxy,
    wss_proxy: httpProxy,
    grpc_proxy: httpProxy,
    NO_PROXY: noProxy,
    no_proxy: noProxy,
  };

  return spawnDetachedWithProxyCheck(exePath, args, env, path.dirname(exePath));
}
