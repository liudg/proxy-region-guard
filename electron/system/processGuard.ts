import { execFile, execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  compileValidPatterns,
  CRITICAL_SYSTEM_PROCESSES,
} from '../../src/shared/processPattern';
import { resolveWindowsPowerShellExe } from './winShell';

export interface ProcessKillReport {
  killedSummary: string[];   // 实际已被成功终止的进程汇总，如 ["Claude.exe (×8)"]
  killedCount: number;       // 实际终止的 PID 数量
  failedSummary: string[];   // 因权限不足等原因仍存活的进程汇总
  failedPids: number[];      // 未能终止的存活 PID 列表（已排序，用于去重抑制）
  accessDenied: boolean;
  errorDetail?: string;
}

export interface RunningProcEntry {
  imageName: string;
  pid: number;
}

export interface Win32ProcessIdentityDetail {
  parentPid: number;
  executablePath: string;
  commandLine: string;
  creationTimeMs: number;
}

export interface PidKillTarget {
  pid: number;
  label?: string;
  expectedImageNames?: readonly string[];
  expectedExecutablePath?: string;
  expectedParentPid?: number;
  maxCreationTimeMs?: number;
  allowManagedShellWrapper?: boolean;
}

export function canonicalizeWinFsPathLower(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) return '';
  try {
    const resolved = fs.existsSync(trimmed)
      ? fs.realpathSync.native(trimmed)
      : path.resolve(trimmed);
    return resolved.replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
  } catch {
    return path.resolve(trimmed).replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
  }
}

/**
 * 隔离回归测试进程作用域：当运行于 GUARD_TEST_DATA 且未显式传入 --allow-kill-claude 时，
 * 进程枚举与终止严格限定于该测试数据目录关联的测试子进程，绝不触碰宿主机正在运行的 Claude / Antigravity
 */
export function getIsolatedTestProcessScopeRoot(): string | null {
  const testData = (process.env.GUARD_TEST_DATA || '').trim();
  if (!testData || process.argv.includes('--allow-kill-claude')) {
    return null;
  }
  return canonicalizeWinFsPathLower(testData);
}

export function isProcessWithinTestScope(
  detail: Pick<Win32ProcessIdentityDetail, 'executablePath' | 'commandLine'>,
  scopeRootLower: string
): boolean {
  if (!scopeRootLower) return true;
  const exeLower = canonicalizeWinFsPathLower(detail.executablePath || '');
  if (exeLower && (exeLower === scopeRootLower || exeLower.startsWith(`${scopeRootLower}\\`))) {
    return true;
  }
  const rawExeLower = (detail.executablePath || '').replace(/\//g, '\\').toLowerCase();
  if (rawExeLower.includes(scopeRootLower)) {
    return true;
  }
  const cmdLower = (detail.commandLine || '').replace(/\//g, '\\').toLowerCase();
  return cmdLower.includes(scopeRootLower);
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 4) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

export function queryWin32ProcessDetailsBatch(
  pids: readonly number[]
): Promise<{
  records: Map<number, Win32ProcessIdentityDetail>;
  queryFailed: boolean;
}> {
  const records = new Map<number, Win32ProcessIdentityDetail>();
  const uniquePids = [...new Set(pids.filter((pid) => Number.isInteger(pid) && pid > 4))];
  if (process.platform !== 'win32' || uniquePids.length === 0) {
    return Promise.resolve({ records, queryFailed: false });
  }

  const filterClause = uniquePids.map((pid) => `ProcessId=${pid}`).join(' OR ');
  const psCmd = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$ErrorActionPreference = "Stop"',
    '$epoch = [datetime]"1970-01-01T00:00:00Z"',
    `@(Get-CimInstance Win32_Process -Filter "${filterClause}" | ForEach-Object { $cm = 0; if ($_.CreationDate) { try { if ($_.CreationDate -is [datetime]) { $cm = [int64]($_.CreationDate.ToUniversalTime() - $epoch).TotalMilliseconds } else { $cm = [int64]([System.Management.ManagementDateTimeConverter]::ToDateTime([string]$_.CreationDate).ToUniversalTime() - $epoch).TotalMilliseconds } } catch { $cm = 0 } }; [pscustomobject]@{ ProcessId = $_.ProcessId; ParentProcessId = $_.ParentProcessId; ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; CreatedMs = $cm } }) | ConvertTo-Json -Compress`,
  ].join('; ');

  const cleanEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')
  );

  return new Promise((resolve) => {
    execFile(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psCmd],
      {
        encoding: 'buffer',
        windowsHide: true,
        timeout: 4500,
        maxBuffer: 1024 * 1024,
        env: cleanEnv,
      },
      (err, stdout) => {
        if (err) {
          resolve({ records, queryFailed: true });
          return;
        }
        if (!stdout) {
          resolve({ records, queryFailed: false });
          return;
        }
        try {
          const text = decodeWinConsoleBuffer(stdout).trim();
          if (!text) {
            resolve({ records, queryFailed: false });
            return;
          }
          const parsed = JSON.parse(text);
          const rows = Array.isArray(parsed) ? parsed : [parsed];
          for (const row of rows) {
            if (!row || typeof row !== 'object') continue;
            const rec = row as Record<string, unknown>;
            const pid = Number(rec.ProcessId);
            if (!Number.isInteger(pid) || pid <= 0) continue;
            records.set(pid, {
              parentPid: Number(rec.ParentProcessId) || 0,
              executablePath: String(rec.ExecutablePath || ''),
              commandLine: String(rec.CommandLine || ''),
              creationTimeMs: Number(rec.CreatedMs) || 0,
            });
          }
          resolve({ records, queryFailed: false });
        } catch {
          resolve({ records, queryFailed: true });
        }
      }
    );
  });
}

const CRITICAL_SYSTEM_SET = new Set<string>(CRITICAL_SYSTEM_PROCESSES);

// 保护常见代理客户端与内核进程不被误配规则强杀（否则会导致网络彻底断联死循环）
const PROTECTED_PROXY_INFRA_SET = new Set<string>([
  'guard-mihomo.exe',
  'verge-mihomo.exe',
  'verge-mihomo-alpha.exe',
  'clash-verge-service.exe',
  'mihomo.exe',
  'mihomo-party.exe',
  'clash.exe',
  'clash-verge.exe',
  'clash-nyanpasu.exe',
  'flclash.exe',
  'clash for windows.exe',
  'v2ray.exe',
  'v2rayn.exe',
  'xray.exe',
  'sing-box.exe',
  'nekoray.exe',
  'nekobox.exe',
]);

const ANTIGRAVITY_PROTECTED_SET = new Set<string>([
  'antigravity.exe',
  'language_server.exe',
  'language_server_windows_x64.exe',
]);

export function isProtectedSystemOrInfraImage(
  imageNameLower: string,
  forbidAntigravity = true
): boolean {
  const selfExeLower = path.basename(process.execPath).toLowerCase();
  if (
    imageNameLower === selfExeLower ||
    imageNameLower === '代理地区卫士.exe' ||
    imageNameLower === 'proxy-region-guard.exe' ||
    CRITICAL_SYSTEM_SET.has(imageNameLower) ||
    PROTECTED_PROXY_INFRA_SET.has(imageNameLower)
  ) {
    return true;
  }
  if (forbidAntigravity && ANTIGRAVITY_PROTECTED_SET.has(imageNameLower)) {
    return true;
  }
  return false;
}

export function decodeWinConsoleBuffer(buf: Buffer | string | null | undefined): string {
  if (!buf) return '';
  if (typeof buf === 'string') return buf;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    try {
      return new TextDecoder('gbk').decode(buf);
    } catch {
      return buf.toString('utf-8');
    }
  }
}

const PROCESS_LIST_CACHE_TTL_MS = 800;
let cachedProcList: { entries: RunningProcEntry[]; readAt: number } | null = null;
let inflightProcListPromise: Promise<RunningProcEntry[]> | null = null;

export interface CachedProcessSnapshot {
  entries: RunningProcEntry[];
  readAt: number;
}

export function getCachedRunningProcessesSnapshot(): CachedProcessSnapshot | null {
  return cachedProcList
    ? { entries: cachedProcList.entries, readAt: cachedProcList.readAt }
    : null;
}

export function parseTasklistCsvOutput(
  stdout: Buffer | string | null | undefined
): RunningProcEntry[] {
  if (!stdout || (Buffer.isBuffer(stdout) && stdout.length === 0)) {
    return [];
  }
  const text = decodeWinConsoleBuffer(stdout);
  const list: RunningProcEntry[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('"')) continue;
    // 格式: "Image Name","PID","Session Name","Session#","Mem Usage"
    const match = line.match(/^"([^"]+)","(\d+)"/);
    if (!match) continue;
    const imageName = match[1].trim();
    const pid = Number(match[2]);
    if (imageName && Number.isInteger(pid) && pid > 4) {
      list.push({ imageName, pid });
    }
  }

  return list;
}

export function listRunningProcesses(forceFresh = false): Promise<RunningProcEntry[]> {
  if (process.platform !== 'win32') {
    return Promise.resolve([]);
  }

  const now = Date.now();
  if (!forceFresh && cachedProcList && now - cachedProcList.readAt < PROCESS_LIST_CACHE_TTL_MS) {
    return Promise.resolve(cachedProcList.entries);
  }

  if (!forceFresh && inflightProcListPromise) {
    return inflightProcListPromise;
  }

  const promise = new Promise<RunningProcEntry[]>((resolve, reject) => {
    execFile(
      'tasklist.exe',
      ['/FO', 'CSV', '/NH'],
      { encoding: 'buffer', windowsHide: true, timeout: 3500, maxBuffer: 512 * 1024 },
      (err, stdout) => {
        if (err) {
          reject(new Error(`无法枚举运行进程：${err.message}`));
          return;
        }
        const list = parseTasklistCsvOutput(stdout);
        if (!list.some((entry) => entry.pid === process.pid)) {
          reject(new Error('进程枚举结果不完整，无法确认关联进程已退出'));
          return;
        }
        cachedProcList = { entries: list, readAt: Date.now() };
        resolve(list);
      }
    );
  }).finally(() => {
    if (inflightProcListPromise === promise) {
      inflightProcListPromise = null;
    }
  });

  inflightProcListPromise = promise;
  return promise;
}

function runTaskkillTreeBatch(
  pids: number[]
): Promise<{ hadError: boolean; accessDenied: boolean }> {
  return new Promise((resolve) => {
    if (pids.length === 0) {
      resolve({ hadError: false, accessDenied: false });
      return;
    }

    const args = ['/F', '/T'];
    for (const pid of pids) {
      args.push('/PID', String(pid));
    }

    execFile(
      'taskkill.exe',
      args,
      { encoding: 'buffer', windowsHide: true, timeout: 5000, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ hadError: false, accessDenied: false });
          return;
        }
        const combined = `${decodeWinConsoleBuffer(stdout)}\n${decodeWinConsoleBuffer(stderr)}`;
        const denied = /拒绝访问|Access is denied/i.test(combined);
        resolve({
          hadError: true,
          accessDenied: denied,
        });
      }
    );
  });
}

function formatCountMap(countByName: Map<string, number>): string[] {
  return Array.from(countByName.entries()).map(([name, cnt]) =>
    cnt > 1 ? `${name} (×${cnt})` : name
  );
}

/**
 * 扫描当前所有运行进程，使用通配符/正则规则匹配，按进程树 (/F /T) 强杀并二次核验实际终止结果
 */
export async function terminateProtectedProcesses(patterns: string[]): Promise<ProcessKillReport> {
  const emptyReport: ProcessKillReport = {
    killedSummary: [],
    killedCount: 0,
    failedSummary: [],
    failedPids: [],
    accessDenied: false,
  };

  if (process.platform !== 'win32' || !patterns || patterns.length === 0) {
    return emptyReport;
  }

  const compiled = compileValidPatterns(patterns);
  if (compiled.length === 0) {
    return emptyReport;
  }

  const running = await listRunningProcesses(true);
  if (running.length === 0) {
    return emptyReport;
  }

  const selfExeLower = path.basename(process.execPath).toLowerCase();
  const selfPid = process.pid;
  const selfPpid = process.ppid;

  const matchedEntries: RunningProcEntry[] = [];

  for (const proc of running) {
    if (proc.pid === selfPid || proc.pid === selfPpid) continue;

    const lowerName = proc.imageName.toLowerCase();
    // 保护卫士自身（含重命名后的 exe）、系统关键进程与代理内核进程不被误杀
    if (
      lowerName === selfExeLower ||
      lowerName === '代理地区卫士.exe' ||
      lowerName === 'proxy-region-guard.exe' ||
      CRITICAL_SYSTEM_SET.has(lowerName) ||
      PROTECTED_PROXY_INFRA_SET.has(lowerName)
    ) {
      continue;
    }

    const hit = compiled.some((item) => item.regex.test(proc.imageName));
    if (hit) {
      matchedEntries.push(proc);
    }
  }

  if (matchedEntries.length === 0) {
    return emptyReport;
  }

  const testScopeRoot = getIsolatedTestProcessScopeRoot();
  let scopedEntries = matchedEntries;
  if (testScopeRoot) {
    const { records, queryFailed } = await queryWin32ProcessDetailsBatch(
      matchedEntries.map((p) => p.pid)
    );
    if (queryFailed) {
      return emptyReport;
    }
    scopedEntries = matchedEntries.filter((entry) => {
      const detail = records.get(entry.pid);
      return Boolean(detail && isProcessWithinTestScope(detail, testScopeRoot));
    });
    if (scopedEntries.length === 0) {
      return emptyReport;
    }
  }

  const targetPids = scopedEntries.map((p) => p.pid);
  let anyAccessDenied = false;
  const chunkSize = 40;

  for (let i = 0; i < targetPids.length; i += chunkSize) {
    const batch = targetPids.slice(i, i + chunkSize);
    const res = await runTaskkillTreeBatch(batch);
    if (res.accessDenied) anyAccessDenied = true;
  }

  // 每次终止后重新枚举，确认实际退出结果。
  await sleep(60);
  const afterRunning = await listRunningProcesses(true);
  const survivingPidSet = new Set(afterRunning.map((p) => p.pid));

  const killedByName = new Map<string, number>();
  const failedByName = new Map<string, number>();
  const failedPids: number[] = [];

  for (const entry of scopedEntries) {
    if (survivingPidSet.has(entry.pid)) {
      failedPids.push(entry.pid);
      failedByName.set(entry.imageName, (failedByName.get(entry.imageName) || 0) + 1);
    } else {
      killedByName.set(entry.imageName, (killedByName.get(entry.imageName) || 0) + 1);
    }
  }

  failedPids.sort((a, b) => a - b);
  const killedSummary = formatCountMap(killedByName);
  const failedSummary = formatCountMap(failedByName);
  const stillAlive = failedPids.length > 0;

  let errorDetail: string | undefined;
  if (stillAlive) {
    errorDetail = anyAccessDenied
      ? `无法终止高权限进程 [${failedSummary.join(', ')}]，请以管理员身份运行本卫士`
      : `部分目标进程未能成功终止：[${failedSummary.join(', ')}]`;
  }

  return {
    killedSummary,
    killedCount: scopedEntries.length - failedPids.length,
    failedSummary,
    failedPids,
    accessDenied: anyAccessDenied && stillAlive,
    errorDetail,
  };
}

export async function assertProcessesStopped(
  patterns: string[],
  report: ProcessKillReport
): Promise<void> {
  if (report.failedPids.length > 0) {
    throw new Error(report.errorDetail || '关联进程未能终止，操作已取消');
  }
  const compiled = compileValidPatterns(patterns);
  const remaining = (await listRunningProcesses(true)).filter((entry) =>
    compiled.some((pattern) => pattern.regex.test(entry.imageName))
  );
  if (remaining.length > 0) {
    throw new Error(`关联进程仍在运行，操作已取消：${remaining.map((p) => `${p.imageName} (${p.pid})`).join(', ')}`);
  }
}

/**
 * 按已核验身份的精确 PID 列表终止进程树 (/F /T /PID)，终止前实时复核路径、父进程与创建时间以防止 PID 复用误杀
 */
export async function terminateProcessesByPids(
  targets: ReadonlyArray<PidKillTarget>,
  options?: { forbidAntigravity?: boolean }
): Promise<ProcessKillReport> {
  const forbidAntigravity = options?.forbidAntigravity ?? true;
  const emptyReport: ProcessKillReport = {
    killedSummary: [],
    killedCount: 0,
    failedSummary: [],
    failedPids: [],
    accessDenied: false,
  };
  if (process.platform !== 'win32' || targets.length === 0) {
    return emptyReport;
  }

  const running = await listRunningProcesses(true);
  const runningByPid = new Map(running.map((p) => [p.pid, p.imageName]));
  const selfPid = process.pid;
  const selfPpid = process.ppid;

  const candidateTargets: Array<{
    pid: number;
    liveImageLower: string;
    name: string;
    spec: PidKillTarget;
  }> = [];
  const seen = new Set<number>();
  for (const item of targets) {
    if (!Number.isInteger(item.pid) || item.pid <= 4) continue;
    if (item.pid === selfPid || item.pid === selfPpid || seen.has(item.pid)) continue;
    const liveName = runningByPid.get(item.pid);
    if (!liveName) continue;
    const lower = liveName.toLowerCase();
    const isAllowedManagedWrapper =
      Boolean(item.allowManagedShellWrapper) &&
      typeof item.expectedParentPid === 'number' &&
      item.expectedParentPid > 4 &&
      (lower === 'cmd.exe' || lower === 'powershell.exe');
    if (!isAllowedManagedWrapper && isProtectedSystemOrInfraImage(lower, forbidAntigravity)) {
      continue;
    }
    if (item.expectedImageNames && item.expectedImageNames.length > 0) {
      const allowedLower = new Set(item.expectedImageNames.map((n) => n.toLowerCase()));
      if (!allowedLower.has(lower)) {
        // PID 已退出并被操作系统复用为其他映像，安全跳过
        continue;
      }
    }
    seen.add(item.pid);
    candidateTargets.push({
      pid: item.pid,
      liveImageLower: lower,
      name: item.label || liveName,
      spec: item,
    });
  }

  if (candidateTargets.length === 0) {
    return emptyReport;
  }

  const { records, queryFailed } = await queryWin32ProcessDetailsBatch(
    candidateTargets.map((t) => t.pid)
  );
  if (queryFailed) {
    const failedByName = new Map<string, number>();
    const failedPids: number[] = [];
    for (const c of candidateTargets) {
      if (isPidAlive(c.pid)) {
        failedPids.push(c.pid);
        failedByName.set(c.name, (failedByName.get(c.name) || 0) + 1);
      }
    }
    if (failedPids.length === 0) {
      return emptyReport;
    }
    failedPids.sort((a, b) => a - b);
    const failedSummary = formatCountMap(failedByName);
    return {
      killedSummary: [],
      killedCount: 0,
      failedSummary,
      failedPids,
      accessDenied: false,
      errorDetail: `无法复核目标进程身份 [${failedSummary.join(', ')}]，已阻断盲杀以防误伤宿主进程`,
    };
  }

  const testScopeRoot = getIsolatedTestProcessScopeRoot();
  const liveTargets: Array<{ pid: number; name: string }> = [];
  const unverifiableTargets: Array<{ pid: number; name: string }> = [];

  for (const cand of candidateTargets) {
    const detail = records.get(cand.pid);
    if (!detail) {
      if (isPidAlive(cand.pid)) {
        unverifiableTargets.push({ pid: cand.pid, name: cand.name });
      }
      continue;
    }
    if (testScopeRoot && !isProcessWithinTestScope(detail, testScopeRoot)) {
      continue;
    }
    if (
      cand.spec.maxCreationTimeMs &&
      cand.spec.maxCreationTimeMs > 0 &&
      detail.creationTimeMs > 0 &&
      detail.creationTimeMs > cand.spec.maxCreationTimeMs + 5000
    ) {
      // 目标进程已退出且其 PID 被更晚启动的新进程复用，安全跳过
      continue;
    }
    if (cand.spec.expectedParentPid && cand.spec.expectedParentPid > 4) {
      if (detail.parentPid !== cand.spec.expectedParentPid) {
        continue;
      }
    }
    if (cand.spec.expectedExecutablePath && cand.spec.expectedExecutablePath.trim()) {
      if (!detail.executablePath) {
        unverifiableTargets.push({ pid: cand.pid, name: cand.name });
        continue;
      }
      const actualExe = canonicalizeWinFsPathLower(detail.executablePath);
      const expectedExe = canonicalizeWinFsPathLower(cand.spec.expectedExecutablePath);
      if (actualExe !== expectedExe) {
        continue;
      }
    }
    liveTargets.push({ pid: cand.pid, name: cand.name });
  }

  if (liveTargets.length === 0 && unverifiableTargets.length === 0) {
    return emptyReport;
  }

  let anyAccessDenied = false;
  const chunkSize = 40;
  const pidList = liveTargets.map((t) => t.pid);
  for (let i = 0; i < pidList.length; i += chunkSize) {
    const res = await runTaskkillTreeBatch(pidList.slice(i, i + chunkSize));
    if (res.accessDenied) anyAccessDenied = true;
  }

  if (pidList.length > 0) {
    await sleep(60);
  }
  const afterRunning = await listRunningProcesses(true);
  const survivingSet = new Set(afterRunning.map((p) => p.pid));

  const killedByName = new Map<string, number>();
  const failedByName = new Map<string, number>();
  const failedPids: number[] = [];

  for (const entry of liveTargets) {
    if (survivingSet.has(entry.pid)) {
      failedPids.push(entry.pid);
      failedByName.set(entry.name, (failedByName.get(entry.name) || 0) + 1);
    } else {
      killedByName.set(entry.name, (killedByName.get(entry.name) || 0) + 1);
    }
  }
  for (const unv of unverifiableTargets) {
    if (survivingSet.has(unv.pid)) {
      failedPids.push(unv.pid);
      failedByName.set(unv.name, (failedByName.get(unv.name) || 0) + 1);
    }
  }

  failedPids.sort((a, b) => a - b);
  const killedSummary = formatCountMap(killedByName);
  const failedSummary = formatCountMap(failedByName);
  const stillAlive = failedPids.length > 0;
  let errorDetail: string | undefined;
  if (stillAlive) {
    errorDetail = anyAccessDenied
      ? `无法终止高权限进程 [${failedSummary.join(', ')}]，请以管理员身份运行本卫士`
      : `部分目标进程未能成功终止或无法核验身份：[${failedSummary.join(', ')}]`;
  }

  return {
    killedSummary,
    killedCount: liveTargets.length - liveTargets.filter((e) => survivingSet.has(e.pid)).length,
    failedSummary,
    failedPids,
    accessDenied: anyAccessDenied && stillAlive,
    errorDetail,
  };
}

/**
 * 退出阶段同步按 PID 终止已核验进程树：先经 tasklist 核验实时映像名与每个 PID 记录的预期映像一致，严禁误杀复用 PID 的无关宿主进程
 */
export function terminateVerifiedPidsSync(
  pids: readonly number[],
  options?: {
    forbidAntigravity?: boolean;
    expectedImageByPid?: ReadonlyMap<number, ReadonlySet<string>>;
    allowedImageNames?: ReadonlySet<string>;
  }
): void {
  if (process.platform !== 'win32' || pids.length === 0) return;
  const forbidAntigravity = options?.forbidAntigravity ?? true;
  const selfPid = process.pid;
  const selfPpid = process.ppid;
  const candidates = [
    ...new Set(
      pids.filter(
        (pid) => Number.isInteger(pid) && pid > 4 && pid !== selfPid && pid !== selfPpid
      )
    ),
  ];
  if (candidates.length === 0) return;

  try {
    const stdout = execFileSync('tasklist.exe', ['/FO', 'CSV', '/NH'], {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    });
    const liveMap = new Map(parseTasklistCsvOutput(stdout).map((e) => [e.pid, e.imageName]));
    const safePids = candidates.filter((pid) => {
      const name = liveMap.get(pid);
      if (!name) return false;
      const lower = name.toLowerCase();
      const perPidAllowed = options?.expectedImageByPid?.get(pid);
      if (perPidAllowed && !perPidAllowed.has(lower)) {
        return false;
      }
      if (!perPidAllowed && options?.allowedImageNames && !options.allowedImageNames.has(lower)) {
        return false;
      }
      const allowManagedShell =
        Boolean(perPidAllowed?.has(lower)) && (lower === 'cmd.exe' || lower === 'powershell.exe');
      if (!allowManagedShell && isProtectedSystemOrInfraImage(lower, forbidAntigravity)) {
        return false;
      }
      return true;
    });
    if (safePids.length === 0) return;

    const args = ['/F', '/T'];
    for (const pid of safePids) {
      args.push('/PID', String(pid));
    }
    execFileSync('taskkill.exe', args, {
      windowsHide: true,
      stdio: 'ignore',
      timeout: 3000,
    });
  } catch {
    // ignore already exited
  }
}

export function mergeKillReports(...reports: ProcessKillReport[]): ProcessKillReport {
  const killedSummary: string[] = [];
  const failedSummary: string[] = [];
  const failedPidSet = new Set<number>();
  let killedCount = 0;
  let accessDenied = false;
  const errors: string[] = [];

  for (const r of reports) {
    killedCount += r.killedCount;
    for (const s of r.killedSummary) {
      if (!killedSummary.includes(s)) killedSummary.push(s);
    }
    for (const s of r.failedSummary) {
      if (!failedSummary.includes(s)) failedSummary.push(s);
    }
    for (const pid of r.failedPids) failedPidSet.add(pid);
    if (r.accessDenied) accessDenied = true;
    if (r.errorDetail && !errors.includes(r.errorDetail)) errors.push(r.errorDetail);
  }

  return {
    killedSummary,
    killedCount,
    failedSummary,
    failedPids: [...failedPidSet].sort((a, b) => a - b),
    accessDenied,
    errorDetail: errors.length > 0 ? errors.join('；') : undefined,
  };
}

/**
 * 统一分离式启动目标可执行文件并等待 450ms 确认未立即报错退出
 */
export function spawnDetachedWithProxyCheck(
  exePath: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  cwd?: string
): Promise<{ ok: boolean; error?: string }> {
  return new Promise((resolve) => {
    try {
      const child = spawn(exePath, args, {
        ...(cwd ? { cwd } : {}),
        detached: true,
        stdio: 'ignore',
        windowsHide: false,
        env,
      });

      let settled = false;
      const finish = (res: { ok: boolean; error?: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(res);
      };

      child.once('error', (err) => {
        finish({ ok: false, error: err.message });
      });

      child.once('exit', (code) => {
        if (code !== null && code !== 0) {
          finish({ ok: false, error: `进程异常退出 (代码 ${code})` });
        }
      });

      const timer = setTimeout(() => {
        try {
          child.unref();
        } catch {
          // ignore
        }
        finish({ ok: true });
      }, 450);
    } catch (err) {
      resolve({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}
