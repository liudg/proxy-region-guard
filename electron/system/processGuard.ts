import { execFile, execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { compileValidPatterns, CRITICAL_SYSTEM_PROCESSES } from '../../src/shared/processPattern';
import { callWin32Helper, decodeWinConsoleBuffer, resolveWindowsPowerShellExe } from './winShell';

export { decodeWinConsoleBuffer };

export interface ProcessKillReport {
  killedSummary: string[];
  killedCount: number;
  failedSummary: string[];
  failedPids: number[];
  accessDenied: boolean;
  errorDetail?: string;
}

export interface RunningProcEntry { imageName: string; pid: number; parentPid?: number; }
export interface Win32ProcessIdentityDetail { parentPid: number; executablePath: string; commandLine: string; creationTimeMs: number; }

export interface PidKillTarget {
  pid: number;
  label?: string;
  expectedImageNames?: readonly string[];
  expectedExecutablePath?: string;
  expectedParentPid?: number;
  maxCreationTimeMs?: number;
  allowManagedShellWrapper?: boolean;
}

export interface CachedProcessSnapshot { entries: RunningProcEntry[]; readAt: number; }

const canonPathCache = new Map<string, { val: string; exp: number }>();

export function canonicalizeWinFsPathLower(rawPath: string): string {
  const trimmed = rawPath.trim().replace(/^"+|"+$/g, '').trim();
  if (!trimmed) return '';
  const now = Date.now(), hit = canonPathCache.get(trimmed);
  if (hit && hit.exp > now) return hit.val;
  const resolved = path.resolve(trimmed);
  let canonical = resolved, exists = false;
  try {
    if (fs.existsSync(resolved)) {
      canonical = fs.realpathSync.native(resolved);
      exists = true;
    } else {
      const tail: string[] = [];
      let cur = resolved;
      while (true) {
        const parent = path.dirname(cur);
        if (parent === cur) break;
        tail.unshift(path.basename(cur));
        cur = parent;
        if (fs.existsSync(cur)) {
          canonical = path.join(fs.realpathSync.native(cur), ...tail);
          break;
        }
      }
    }
  } catch { canonical = resolved; }
  const val = canonical.replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
  if (exists) {
    if (canonPathCache.size >= 512) {
      const oldest = canonPathCache.keys().next().value;
      if (oldest !== undefined) canonPathCache.delete(oldest);
    }
    canonPathCache.set(trimmed, { val, exp: now + 30_000 });
  }
  return val;
}

export function getIsolatedTestProcessScopeRoot(): string | null {
  const testData = (process.env.GUARD_TEST_DATA || '').trim();
  return !testData || process.argv.includes('--allow-kill-claude') ? null : canonicalizeWinFsPathLower(testData);
}

export function isProcessWithinTestScope(detail: Pick<Win32ProcessIdentityDetail, 'executablePath' | 'commandLine'>, scopeRootLower: string): boolean {
  if (!scopeRootLower) return true;
  const exeLower = canonicalizeWinFsPathLower(detail.executablePath || '');
  if (exeLower && (exeLower === scopeRootLower || exeLower.startsWith(`${scopeRootLower}\\`))) return true;
  if ((detail.executablePath || '').replace(/\//g, '\\').toLowerCase().includes(scopeRootLower)) return true;
  return (detail.commandLine || '').replace(/\//g, '\\').toLowerCase().includes(scopeRootLower);
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 4) return false;
  try { process.kill(pid, 0); return true; } catch (err) { return (err as NodeJS.ErrnoException)?.code === 'EPERM'; }
}

export async function queryWin32ProcessDetailsBatch(pids: readonly number[]): Promise<{ records: Map<number, Win32ProcessIdentityDetail>; queryFailed: boolean }> {
  const records = new Map<number, Win32ProcessIdentityDetail>();
  const uniquePids = [...new Set(pids.filter((pid) => Number.isInteger(pid) && pid > 4))];
  if (process.platform !== 'win32' || uniquePids.length === 0) return { records, queryFailed: false };
  try {
    const res = await callWin32Helper('procDetails', { pids: uniquePids }, { timeoutMs: 4000 });
    for (const d of res.details || []) {
      if (d && Number.isInteger(d.pid) && d.pid > 0) {
        records.set(d.pid, { parentPid: Number(d.ppid) || 0, executablePath: String(d.exe || ''), commandLine: String(d.cmd || ''), creationTimeMs: Number(d.createdMs) || 0 });
      }
    }
    return { records, queryFailed: false };
  } catch {
    const filterClause = uniquePids.map((pid) => `ProcessId=${pid}`).join(' OR ');
    const psCmd = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference="Stop"; $ep=[datetime]"1970-01-01T00:00:00Z"; @(Get-CimInstance Win32_Process -Filter "${filterClause}" | ForEach-Object { $cm=0; if ($_.CreationDate) { try { $dt = if ($_.CreationDate -is [datetime]) { $_.CreationDate } else { [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$_.CreationDate) }; $cm=[int64]($dt.ToUniversalTime()-$ep).TotalMilliseconds } catch {} }; [pscustomobject]@{ ProcessId=$_.ProcessId; ParentProcessId=$_.ParentProcessId; ExecutablePath=$_.ExecutablePath; CommandLine=$_.CommandLine; CreatedMs=$cm } }) | ConvertTo-Json -Compress`;
    const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
    return new Promise((resolve) => {
      execFile(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psCmd],
        { encoding: 'buffer', windowsHide: true, timeout: 4500, maxBuffer: 1024 * 1024, env: cleanEnv },
        (err, stdout) => {
          if (err) return resolve({ records, queryFailed: true });
          const text = decodeWinConsoleBuffer(stdout).trim();
          if (!text) return resolve({ records, queryFailed: false });
          try {
            const parsed = JSON.parse(text);
            for (const row of Array.isArray(parsed) ? parsed : [parsed]) {
              const pid = Number(row?.ProcessId);
              if (Number.isInteger(pid) && pid > 0) {
                records.set(pid, { parentPid: Number(row.ParentProcessId) || 0, executablePath: String(row.ExecutablePath || ''), commandLine: String(row.CommandLine || ''), creationTimeMs: Number(row.CreatedMs) || 0 });
              }
            }
            resolve({ records, queryFailed: false });
          } catch { resolve({ records, queryFailed: true }); }
        });
    });
  }
}

const CRITICAL_SYSTEM_SET = new Set<string>(CRITICAL_SYSTEM_PROCESSES);
const PROTECTED_PROXY_INFRA_SET = new Set<string>([
  'guard-mihomo.exe', 'verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'clash-verge-service.exe',
  'mihomo.exe', 'mihomo-party.exe', 'clash.exe', 'clash-verge.exe', 'clash-nyanpasu.exe',
  'flclash.exe', 'clash for windows.exe', 'v2ray.exe', 'v2rayn.exe', 'xray.exe', 'sing-box.exe', 'nekoray.exe', 'nekobox.exe',
]);
const ANTIGRAVITY_PROTECTED_SET = new Set<string>(['antigravity.exe', 'language_server.exe', 'language_server_windows_x64.exe']);

export function isProtectedSystemOrInfraImage(imageNameLower: string, forbidAntigravity = true): boolean {
  const selfExeLower = path.basename(process.execPath).toLowerCase();
  if (imageNameLower === selfExeLower || imageNameLower === 'ai 专线.exe' || imageNameLower === '代理地区卫士.exe' || imageNameLower === 'proxy-region-guard.exe' || CRITICAL_SYSTEM_SET.has(imageNameLower) || PROTECTED_PROXY_INFRA_SET.has(imageNameLower)) {
    return true;
  }
  return forbidAntigravity && ANTIGRAVITY_PROTECTED_SET.has(imageNameLower);
}

const PROCESS_LIST_CACHE_TTL_MS = 800;
let cachedProcList: CachedProcessSnapshot | null = null;
let inflightProcListPromise: Promise<RunningProcEntry[]> | null = null;

export function getCachedRunningProcessesSnapshot(): CachedProcessSnapshot | null {
  return cachedProcList ? { entries: cachedProcList.entries, readAt: cachedProcList.readAt } : null;
}

export function parseTasklistCsvOutput(stdout: Buffer | string | null | undefined): RunningProcEntry[] {
  if (!stdout || (Buffer.isBuffer(stdout) && stdout.length === 0)) return [];
  const list: RunningProcEntry[] = [];
  for (const rawLine of decodeWinConsoleBuffer(stdout).split(/\r?\n/)) {
    const m = rawLine.trim().match(/^"([^"]+)","(\d+)"/);
    if (!m) continue;
    const imageName = m[1].trim(), pid = Number(m[2]);
    if (imageName && Number.isInteger(pid) && pid > 4) list.push({ imageName, pid });
  }
  return list;
}

export function listRunningProcesses(forceFresh = false): Promise<RunningProcEntry[]> {
  if (process.platform !== 'win32') return Promise.resolve([]);
  if (!forceFresh && cachedProcList && Date.now() - cachedProcList.readAt < PROCESS_LIST_CACHE_TTL_MS) return Promise.resolve(cachedProcList.entries);
  if (!forceFresh && inflightProcListPromise) return inflightProcListPromise;

  const promise = (async (): Promise<RunningProcEntry[]> => {
    try {
      const res = await callWin32Helper('procs', {}, { timeoutMs: 3000 });
      const list: RunningProcEntry[] = (res.procs || []).filter((p) => p && p.name && Number.isInteger(p.pid) && p.pid > 4).map((p) => ({ imageName: p.name, pid: p.pid, parentPid: p.ppid }));
      if (!list.some((entry) => entry.pid === process.pid)) throw new Error('进程枚举结果不完整');
      cachedProcList = { entries: list, readAt: Date.now() };
      return list;
    } catch {
      return await new Promise<RunningProcEntry[]>((resolve, reject) => {
        execFile('tasklist.exe', ['/FO', 'CSV', '/NH'], { encoding: 'buffer', windowsHide: true, timeout: 3500, maxBuffer: 512 * 1024 }, (err, stdout) => {
          if (err) return reject(new Error(`无法枚举运行进程：${err.message}`));
          const list = parseTasklistCsvOutput(stdout);
          if (!list.some((entry) => entry.pid === process.pid)) return reject(new Error('进程枚举结果不完整，无法确认关联进程已退出'));
          cachedProcList = { entries: list, readAt: Date.now() };
          resolve(list);
        });
      });
    }
  })().finally(() => { if (inflightProcListPromise === promise) inflightProcListPromise = null; });

  inflightProcListPromise = promise;
  return promise;
}

function runTaskkillTreeBatch(pids: number[]): Promise<{ hadError: boolean; accessDenied: boolean }> {
  if (pids.length === 0) return Promise.resolve({ hadError: false, accessDenied: false });
  const args = ['/F', '/T'];
  for (const pid of pids) args.push('/PID', String(pid));
  return new Promise((resolve) => {
    execFile('taskkill.exe', args, { encoding: 'buffer', windowsHide: true, timeout: 5000, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (!err) return resolve({ hadError: false, accessDenied: false });
      resolve({ hadError: true, accessDenied: /拒绝访问|Access is denied/i.test(`${decodeWinConsoleBuffer(stdout)}\n${decodeWinConsoleBuffer(stderr)}`) });
    });
  });
}

const EMPTY_REPORT = (): ProcessKillReport => ({ killedSummary: [], killedCount: 0, failedSummary: [], failedPids: [], accessDenied: false });
const formatCountMap = (m: Map<string, number>): string[] => Array.from(m, ([name, cnt]) => (cnt > 1 ? `${name} (×${cnt})` : name));

export async function terminateProcessesByPids(
  targets: ReadonlyArray<PidKillTarget>,
  options?: { forbidAntigravity?: boolean; preloadedRunning?: RunningProcEntry[] }
): Promise<ProcessKillReport> {
  if (process.platform !== 'win32' || targets.length === 0) return EMPTY_REPORT();
  const forbidAntigravity = options?.forbidAntigravity ?? true;
  const running = options?.preloadedRunning ?? (await listRunningProcesses(true));
  const runningByPid = new Map(running.map((p) => [p.pid, p.imageName]));
  const selfPid = process.pid, selfPpid = process.ppid;

  const candidates: Array<{ pid: number; name: string; spec: PidKillTarget }> = [], seen = new Set<number>();
  for (const item of targets) {
    if (!Number.isInteger(item.pid) || item.pid <= 4 || item.pid === selfPid || item.pid === selfPpid || seen.has(item.pid)) continue;
    const liveName = runningByPid.get(item.pid);
    if (!liveName) continue;
    const lower = liveName.toLowerCase();
    const allowShell = Boolean(item.allowManagedShellWrapper) && typeof item.expectedParentPid === 'number' && item.expectedParentPid > 4 && (lower === 'cmd.exe' || lower === 'powershell.exe');
    if (!allowShell && isProtectedSystemOrInfraImage(lower, forbidAntigravity)) continue;
    if (item.expectedImageNames?.length && !item.expectedImageNames.some((n) => n.toLowerCase() === lower)) continue;
    seen.add(item.pid);
    candidates.push({ pid: item.pid, name: item.label || liveName, spec: item });
  }
  if (candidates.length === 0) return EMPTY_REPORT();

  const testScopeRoot = getIsolatedTestProcessScopeRoot();
  const needsDetailCheck = Boolean(testScopeRoot || candidates.some((c) => c.spec.expectedExecutablePath || c.spec.expectedParentPid || c.spec.maxCreationTimeMs));
  const liveTargets: Array<{ pid: number; name: string }> = [], unverifiableTargets: Array<{ pid: number; name: string }> = [];

  if (!needsDetailCheck) {
    for (const c of candidates) liveTargets.push({ pid: c.pid, name: c.name });
  } else {
    const { records, queryFailed } = await queryWin32ProcessDetailsBatch(candidates.map((t) => t.pid));
    if (queryFailed) {
      const failedByName = new Map<string, number>(), failedPids: number[] = [];
      for (const c of candidates) if (isPidAlive(c.pid)) { failedPids.push(c.pid); failedByName.set(c.name, (failedByName.get(c.name) || 0) + 1); }
      if (failedPids.length === 0) return EMPTY_REPORT();
      failedPids.sort((a, b) => a - b);
      const failedSummary = formatCountMap(failedByName);
      return {
        killedSummary: [], killedCount: 0, failedSummary, failedPids, accessDenied: false,
        errorDetail: `无法复核目标进程身份 [${failedSummary.join(', ')}]，已阻断盲杀以防误伤宿主进程`,
      };
    }
    for (const cand of candidates) {
      const detail = records.get(cand.pid);
      if (!detail) { if (isPidAlive(cand.pid)) unverifiableTargets.push({ pid: cand.pid, name: cand.name }); continue; }
      if (testScopeRoot && !isProcessWithinTestScope(detail, testScopeRoot)) continue;
      if (cand.spec.maxCreationTimeMs && cand.spec.maxCreationTimeMs > 0 && detail.creationTimeMs > cand.spec.maxCreationTimeMs + 5000) continue;
      if (cand.spec.expectedParentPid && cand.spec.expectedParentPid > 4 && detail.parentPid !== cand.spec.expectedParentPid) continue;
      if (cand.spec.expectedExecutablePath?.trim()) {
        if (!detail.executablePath) { unverifiableTargets.push({ pid: cand.pid, name: cand.name }); continue; }
        if (canonicalizeWinFsPathLower(detail.executablePath) !== canonicalizeWinFsPathLower(cand.spec.expectedExecutablePath)) continue;
      }
      liveTargets.push({ pid: cand.pid, name: cand.name });
    }
  }

  if (liveTargets.length === 0 && unverifiableTargets.length === 0) return EMPTY_REPORT();

  let anyAccessDenied = false;
  const pidList = liveTargets.map((t) => t.pid);
  for (let i = 0; i < pidList.length; i += 40) {
    if ((await runTaskkillTreeBatch(pidList.slice(i, i + 40))).accessDenied) anyAccessDenied = true;
  }
  if (pidList.length > 0) await sleep(60);

  const survivingSet = new Set((await listRunningProcesses(true)).map((p) => p.pid));
  const killedByName = new Map<string, number>(), failedByName = new Map<string, number>(), failedPids: number[] = [];
  let killedCount = 0;
  for (const entry of liveTargets) {
    if (survivingSet.has(entry.pid)) { failedPids.push(entry.pid); failedByName.set(entry.name, (failedByName.get(entry.name) || 0) + 1); }
    else { killedCount++; killedByName.set(entry.name, (killedByName.get(entry.name) || 0) + 1); }
  }
  for (const unv of unverifiableTargets) {
    if (survivingSet.has(unv.pid)) { failedPids.push(unv.pid); failedByName.set(unv.name, (failedByName.get(unv.name) || 0) + 1); }
  }

  failedPids.sort((a, b) => a - b);
  const failedSummary = formatCountMap(failedByName), stillAlive = failedPids.length > 0;
  return {
    killedSummary: formatCountMap(killedByName), killedCount, failedSummary, failedPids,
    accessDenied: anyAccessDenied && stillAlive,
    errorDetail: stillAlive
      ? anyAccessDenied ? `无法终止高权限进程 [${failedSummary.join(', ')}]，请以管理员身份运行本卫士` : `部分目标进程未能成功终止或无法核验身份：[${failedSummary.join(', ')}]`
      : undefined,
  };
}

export async function terminateProtectedProcesses(patterns: string[]): Promise<ProcessKillReport> {
  if (process.platform !== 'win32' || !patterns?.length) return EMPTY_REPORT();
  const compiled = compileValidPatterns(patterns);
  if (compiled.length === 0) return EMPTY_REPORT();
  const running = await listRunningProcesses(true), targets: PidKillTarget[] = [];
  for (const proc of running) {
    if (!isProtectedSystemOrInfraImage(proc.imageName.toLowerCase(), false) && compiled.some((c) => c.regex.test(proc.imageName))) {
      targets.push({ pid: proc.pid, label: proc.imageName, expectedImageNames: [proc.imageName.toLowerCase()] });
    }
  }
  if (targets.length === 0) return EMPTY_REPORT();
  const res = await terminateProcessesByPids(targets, { forbidAntigravity: false, preloadedRunning: running });
  return res.failedPids.length === 0 && getIsolatedTestProcessScopeRoot() && res.killedCount === 0 ? EMPTY_REPORT() : res;
}

export function terminateVerifiedPidsSync(
  pids: readonly number[],
  options?: { forbidAntigravity?: boolean; expectedImageByPid?: ReadonlyMap<number, ReadonlySet<string>>; allowedImageNames?: ReadonlySet<string> }
): void {
  if (process.platform !== 'win32' || pids.length === 0) return;
  const forbidAntigravity = options?.forbidAntigravity ?? true;
  const candidates = [...new Set(pids.filter((pid) => Number.isInteger(pid) && pid > 4 && pid !== process.pid && pid !== process.ppid))];
  if (candidates.length === 0) return;
  try {
    const stdout = execFileSync('tasklist.exe', ['/FO', 'CSV', '/NH'], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 });
    const liveMap = new Map(parseTasklistCsvOutput(stdout).map((e) => [e.pid, e.imageName]));
    const safePids = candidates.filter((pid) => {
      const name = liveMap.get(pid);
      if (!name) return false;
      const lower = name.toLowerCase(), perPidAllowed = options?.expectedImageByPid?.get(pid);
      if (perPidAllowed && !perPidAllowed.has(lower)) return false;
      if (!perPidAllowed && options?.allowedImageNames && !options.allowedImageNames.has(lower)) return false;
      const allowShell = Boolean(perPidAllowed?.has(lower)) && (lower === 'cmd.exe' || lower === 'powershell.exe');
      return allowShell || !isProtectedSystemOrInfraImage(lower, forbidAntigravity);
    });
    if (safePids.length === 0) return;
    const args = ['/F', '/T'];
    for (const pid of safePids) args.push('/PID', String(pid));
    execFileSync('taskkill.exe', args, { windowsHide: true, stdio: 'ignore', timeout: 3000 });
  } catch { /* ignore already exited */ }
}

export function mergeKillReports(...reports: ProcessKillReport[]): ProcessKillReport {
  const killedSummary: string[] = [], failedSummary: string[] = [], failedPidSet = new Set<number>(), errors: string[] = [];
  let killedCount = 0, accessDenied = false;
  for (const r of reports) {
    killedCount += r.killedCount;
    for (const s of r.killedSummary) if (!killedSummary.includes(s)) killedSummary.push(s);
    for (const s of r.failedSummary) if (!failedSummary.includes(s)) failedSummary.push(s);
    for (const pid of r.failedPids) failedPidSet.add(pid);
    if (r.accessDenied) accessDenied = true;
    if (r.errorDetail && !errors.includes(r.errorDetail)) errors.push(r.errorDetail);
  }
  return {
    killedSummary, killedCount, failedSummary, failedPids: [...failedPidSet].sort((a, b) => a - b),
    accessDenied, errorDetail: errors.length > 0 ? errors.join('；') : undefined,
  };
}

export function spawnDetachedWithProxyCheck(exePath: string, args: string[], env: NodeJS.ProcessEnv, cwd?: string): Promise<{ ok: boolean; error?: string }> {
  return new Promise((resolve) => {
    try {
      const child = spawn(exePath, args, { ...(cwd ? { cwd } : {}), detached: true, stdio: 'ignore', windowsHide: false, env });
      let settled = false;
      const finish = (res: { ok: boolean; error?: string }) => { if (!settled) { settled = true; clearTimeout(timer); resolve(res); } };
      child.once('error', (err) => finish({ ok: false, error: err.message }));
      child.once('exit', (code) => { if (code !== null && code !== 0) finish({ ok: false, error: `进程异常退出 (代码 ${code})` }); });
      const timer = setTimeout(() => { try { child.unref(); } catch { /* ignore */ } finish({ ok: true }); }, 280);
    } catch (err) { resolve({ ok: false, error: err instanceof Error ? err.message : String(err) }); }
  });
}
