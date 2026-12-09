import { app } from 'electron';
import { ChildProcess, execFile, execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as readline from 'node:readline';
import { getRawFs } from '../utils/rawFs';

export const ELEVATED_RELAUNCH_FLAG = '--elevated-relaunch';
export interface SystemProxyState { enabled: boolean; proxyUrl: string | null; }

export function makeAbortError(signal?: AbortSignal, fallbackMessage = '操作已取消'): Error {
  const reason = signal?.reason;
  return reason instanceof Error ? reason : Object.assign(new Error(fallbackMessage), { name: 'AbortError' });
}

export function decodeWinConsoleBuffer(buf: Buffer | string | null | undefined): string {
  if (!buf) return '';
  if (typeof buf === 'string') return buf;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); }
  catch { try { return new TextDecoder('gbk').decode(buf); } catch { return buf.toString('utf-8'); } }
}

export function resolveWindowsSystemExe(relPathFromSystem32: string, fallbackName?: string): string {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  if (sysRoot) {
    const candidate = path.join(sysRoot, 'System32', relPathFromSystem32);
    if (getRawFs().existsSync(candidate)) return candidate;
  }
  return fallbackName ?? path.basename(relPathFromSystem32);
}

export function resolveWindowsPowerShellExe(): string {
  return resolveWindowsSystemExe(path.join('WindowsPowerShell', 'v1.0', 'powershell.exe'), 'powershell.exe');
}

export function quoteWindowsArg(value: string): string {
  if (value.length === 0) return '""';
  if (!/[\s"]/.test(value)) return value;
  return `"${value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/g, '$1$1')}"`;
}

export function quoteWindowsCommandLine(args: readonly string[]): string { return args.map(quoteWindowsArg).join(' '); }

export function atomicWriteJsonSync(file: string, value: unknown, pretty = false): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tmp, pretty ? JSON.stringify(value, null, 2) : JSON.stringify(value), { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmp, file);
  } finally { if (fs.existsSync(tmp)) fs.rmSync(tmp, { force: true }); }
}

const fileDigestMemo = new Map<string, { size: number; mtimeMs: number; sha256: string }>();
let sharedHashBuf: Buffer | null = null;

export function sha256FileChunkedSync(filePath: string, useRawFs = false): string {
  const targetFs = useRawFs ? getRawFs() : fs, resolved = path.resolve(filePath), st = targetFs.statSync(resolved);
  const cached = fileDigestMemo.get(resolved);
  if (cached && cached.size === st.size && cached.mtimeMs === st.mtimeMs && Math.abs(Date.now() - st.mtimeMs) > 250) return cached.sha256;
  const hash = createHash('sha256'), buf = (sharedHashBuf ??= Buffer.allocUnsafe(1024 * 1024)), fd = targetFs.openSync(resolved, 'r');
  try {
    let bytesRead = 0;
    while ((bytesRead = targetFs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
    }
  } finally { targetFs.closeSync(fd); }
  const sha256 = hash.digest('hex').toLowerCase();
  fileDigestMemo.set(resolved, { size: st.size, mtimeMs: st.mtimeMs, sha256 });
  return sha256;
}

export function configureAppUserData(): void {
  const defaultDirectory = path.join(app.getPath('appData'), app.getName());
  if (path.resolve(app.getPath('userData')) === path.resolve(defaultDirectory)) {
    app.setPath('userData', path.join(app.getPath('appData'), '代理地区卫士'));
  }
}

export function isRunningAsWindowsAdmin(): boolean {
  if (process.platform !== 'win32') return true;
  try { execFileSync('fltmc.exe', [], { stdio: 'ignore', windowsHide: true, timeout: 1500 }); return true; }
  catch { try { execFileSync('net.exe', ['session'], { stdio: 'ignore', windowsHide: true, timeout: 1500 }); return true; } catch { return false; } }
}

export function tryRelaunchAsWindowsAdmin(): boolean {
  if (process.platform !== 'win32' || process.argv.includes(ELEVATED_RELAUNCH_FLAG) || isRunningAsWindowsAdmin()) return false;
  try {
    const appDir = path.resolve(app.getAppPath());
    const userArgs = (app.isPackaged ? process.argv.slice(1) : [appDir, ...process.argv.slice(2)]).filter((a) => a !== ELEVATED_RELAUNCH_FLAG);
    userArgs.push(ELEVATED_RELAUNCH_FLAG);
    const psScript = [
      '$ProgressPreference = "SilentlyContinue"; $ErrorActionPreference = "Stop"',
      '$psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.FileName = $env:GUARD_ELEVATE_EXE',
      'if ($env:GUARD_ELEVATE_CWD) { $psi.WorkingDirectory = $env:GUARD_ELEVATE_CWD }',
      '$psi.UseShellExecute = $true; $psi.Verb = "runas"',
      'if ($env:GUARD_ELEVATE_ARG_LINE) { $psi.Arguments = $env:GUARD_ELEVATE_ARG_LINE }',
      '[System.Diagnostics.Process]::Start($psi) | Out-Null',
    ].join('\r\n');
    execFileSync(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', Buffer.from(psScript, 'utf16le').toString('base64')],
      {
        stdio: 'ignore', windowsHide: true, timeout: 15000,
        env: { ...process.env, GUARD_ELEVATE_EXE: process.execPath, GUARD_ELEVATE_CWD: process.cwd(), GUARD_ELEVATE_ARG_LINE: quoteWindowsCommandLine(userArgs) },
      }
    );
    return true;
  } catch { return false; }
}

export function resolveBundledShimTemplatePath(): string {
  const isPackaged = Boolean(app?.isPackaged);
  const candidates = [
    path.join(__dirname, 'guard-cli-shim.exe'),
    ...(app?.getAppPath ? [path.join(app.getAppPath(), 'dist-electron', 'guard-cli-shim.exe')] : []),
    ...(!isPackaged ? [
      path.resolve(__dirname, '..', 'dist-electron', 'guard-cli-shim.exe'),
      path.resolve(__dirname, '..', '..', 'dist-electron', 'guard-cli-shim.exe'),
      path.resolve('dist-electron', 'guard-cli-shim.exe'),
    ] : []),
  ];
  for (const candidate of candidates) { try { if (fs.existsSync(candidate)) return candidate; } catch { /* try next */ } }
  throw new Error('未找到内置 CLI 命令垫片模板 (guard-cli-shim.exe)，请重新执行构建');
}

export interface Win32HelperResponse {
  id: number;
  ok: boolean;
  error?: string;
  procs?: Array<{ pid: number; ppid: number; name: string }>;
  details?: Array<{ pid: number; ppid: number; exe: string; cmd: string; createdMs: number }>;
  pids?: number[];
  verified?: boolean;
  exe?: string;
  createdMs?: number;
  regResults?: Array<{ found: boolean; value?: string; values?: Array<{ k: string; v: string }>; error?: string }>;
  userRegistered?: boolean;
  mergedExpandedPath?: string;
  trayResult?: string;
}

let helperProc: ChildProcess | null = null, helperExeResolvedPath: string | null = null, helperNextId = 1;
const helperPending = new Map<number, { resolve: (res: Win32HelperResponse) => void; reject: (err: Error) => void; cleanup: () => void }>();

function resolveExecutableForWin32Helper(): string {
  if (helperExeResolvedPath && getRawFs().existsSync(helperExeResolvedPath)) return helperExeResolvedPath;
  const tpl = resolveBundledShimTemplatePath();
  if (!tpl.toLowerCase().includes('.asar')) { helperExeResolvedPath = tpl; return tpl; }
  const rawFs = getRawFs(), buf = fs.readFileSync(tpl), hash = createHash('sha256').update(buf).digest('hex');
  const destDir = path.join(app.getPath('userData'), 'bin'), destExe = path.join(destDir, '.guard-win32-helper.exe');
  rawFs.mkdirSync(destDir, { recursive: true });
  let synced = false;
  if (rawFs.existsSync(destExe)) { try { synced = createHash('sha256').update(rawFs.readFileSync(destExe)).digest('hex') === hash; } catch { synced = false; } }
  if (!synced) {
    const tmp = `${destExe}.${randomUUID()}.tmp`;
    rawFs.writeFileSync(tmp, buf, { mode: 0o700 });
    try {
      if (rawFs.existsSync(destExe)) rawFs.rmSync(destExe, { force: true });
      rawFs.renameSync(tmp, destExe);
    } catch {
      const fallbackExe = path.join(destDir, `.guard-win32-helper-${hash.slice(0, 10)}.exe`);
      if (!rawFs.existsSync(fallbackExe)) rawFs.renameSync(tmp, fallbackExe);
      else rawFs.rmSync(tmp, { force: true });
      helperExeResolvedPath = fallbackExe;
      return fallbackExe;
    }
  }
  helperExeResolvedPath = destExe;
  return destExe;
}

function ensureWin32HelperProcess(): ChildProcess {
  if (helperProc && helperProc.exitCode === null && !helperProc.killed && helperProc.stdin?.writable) return helperProc;
  const child = spawn(resolveExecutableForWin32Helper(), ['--guard-win32-helper-daemon'], {
    env: { ...process.env, GUARD_WIN32_HELPER_MODE: '1' }, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
  });
  child.unref();
  (child.stdin as unknown as { unref?: () => void })?.unref?.();
  (child.stdout as unknown as { unref?: () => void })?.unref?.();

  const rl = readline.createInterface({ input: child.stdout!, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (!line) return;
    try {
      const msg = JSON.parse(line) as Win32HelperResponse, entry = helperPending.get(msg.id);
      if (entry) { helperPending.delete(msg.id); entry.cleanup(); entry.resolve(msg); }
    } catch { /* ignore malformed */ }
  });
  const failAll = (reason: string) => {
    if (helperProc === child) helperProc = null;
    rl.close();
    for (const [id, entry] of helperPending) { helperPending.delete(id); entry.cleanup(); entry.reject(new Error(reason)); }
  };
  child.once('error', (err) => failAll(`Win32 辅助进程异常：${err.message}`));
  child.once('exit', (code) => failAll(`Win32 辅助进程已退出 (${code ?? 'signal'})`));
  helperProc = child;
  return child;
}

export function callWin32Helper(op: string, payload: Record<string, unknown> = {}, options?: { signal?: AbortSignal; timeoutMs?: number }): Promise<Win32HelperResponse> {
  if (process.platform !== 'win32') return Promise.reject(new Error('当前非 Windows 平台'));
  const signal = options?.signal;
  if (signal?.aborted) return Promise.reject(makeAbortError(signal));
  return new Promise<Win32HelperResponse>((resolve, reject) => {
    let child: ChildProcess;
    try { child = ensureWin32HelperProcess(); } catch (err) { return reject(err instanceof Error ? err : new Error(String(err))); }
    const id = helperNextId++, timeoutMs = options?.timeoutMs ?? 5000;
    const drop = (err: Error) => {
      const entry = helperPending.get(id);
      if (entry) { helperPending.delete(id); entry.cleanup(); reject(err); }
    };
    const onAbort = () => drop(makeAbortError(signal));
    const timer = setTimeout(() => drop(new Error(`Win32 辅助调用 (${op}) 超时`)), timeoutMs);
    const cleanup = () => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); };
    signal?.addEventListener('abort', onAbort, { once: true });
    helperPending.set(id, {
      cleanup,
      resolve: (res) => (!res.ok ? reject(new Error(res.error || `Win32 辅助调用 (${op}) 失败`)) : resolve(res)),
      reject,
    });
    try { child.stdin!.write(`${JSON.stringify({ id, op, ...payload })}\n`); }
    catch (err) { helperPending.delete(id); cleanup(); reject(err instanceof Error ? err : new Error(String(err))); }
  });
}

export function splitWinRegKeyPath(fullKeyPath: string): { hive: 'HKLM' | 'HKCU'; subKey: string } | null {
  const trimmed = fullKeyPath.trim().replace(/\//g, '\\'), idx = trimmed.indexOf('\\');
  if (idx <= 0) return null;
  const root = trimmed.slice(0, idx).toUpperCase(), subKey = trimmed.slice(idx + 1).replace(/^\\+/, '');
  if (!subKey) return null;
  if (root === 'HKLM' || root === 'HKEY_LOCAL_MACHINE') return { hive: 'HKLM', subKey };
  return root === 'HKCU' || root === 'HKEY_CURRENT_USER' ? { hive: 'HKCU', subKey } : null;
}

export function execRegQueryFallback(
  keyPath: string, valueName?: string, options?: { timeoutMs?: number; signal?: AbortSignal }
): Promise<{ ok: true; stdout: string } | { ok: false; error: string }> {
  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') return resolve({ ok: false, error: '当前非 Windows 平台' });
    if (options?.signal?.aborted) return reject(makeAbortError(options.signal, '注册表读取已取消'));
    const args = valueName ? ['query', keyPath, '/v', valueName] : ['query', keyPath];
    execFile(
      resolveWindowsSystemExe('reg.exe'), args,
      { encoding: 'buffer', windowsHide: true, timeout: options?.timeoutMs ?? 6000, signal: options?.signal },
      (err, stdout, stderr) => {
        if (options?.signal?.aborted || err?.name === 'AbortError') return reject(makeAbortError(options?.signal, '注册表读取已取消'));
        if (err) return resolve({ ok: false, error: `${decodeWinConsoleBuffer(stderr)} ${decodeWinConsoleBuffer(stdout)}`.trim() || err.message });
        resolve({ ok: true, stdout: decodeWinConsoleBuffer(stdout) });
      }
    );
  });
}

function normalizeProxyServerString(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  const withScheme = (addr: string, def: 'http' | 'socks5h') =>
    /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(addr) ? addr.replace(/^socks5?:\/\//i, 'socks5h://') : `${def}://${addr}`;
  if (!s.includes('=')) return withScheme(s, 'http');
  const map: Record<string, string> = {};
  for (const part of s.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) map[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
  }
  const target = map.https || map.http || map.socks || Object.values(map)[0];
  return target ? withScheme(target, map.socks && target === map.socks && !map.https && !map.http ? 'socks5h' : 'http') : null;
}

export async function readWindowsSystemProxy(): Promise<SystemProxyState> {
  if (process.platform !== 'win32') return { enabled: false, proxyUrl: null };
  const subKey = 'Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
  try {
    const res = await callWin32Helper('regRead', { regQueries: [{ hive: 'HKCU', subKey, valueName: 'ProxyEnable' }, { hive: 'HKCU', subKey, valueName: 'ProxyServer' }] }, { timeoutMs: 2500 });
    const [enItem, srvItem] = res.regResults || [];
    const enabled = Boolean(enItem?.found && (enItem.value === '1' || enItem.value === '0x1'));
    const rawServer = srvItem?.found ? (srvItem.value || '').trim() : '';
    if (!enabled || !rawServer) return { enabled: false, proxyUrl: null };
    const proxyUrl = normalizeProxyServerString(rawServer);
    return { enabled: Boolean(proxyUrl), proxyUrl };
  } catch {
    const fb = await execRegQueryFallback(`HKCU\\${subKey}`);
    if (!fb.ok) return { enabled: false, proxyUrl: null };
    const enabled = /^\s*ProxyEnable\s+REG_\w+\s+(?:0x1|1)\s*$/im.test(fb.stdout);
    const m = /^\s*ProxyServer\s+REG_SZ\s+([^\r\n]+)$/im.exec(fb.stdout);
    if (!enabled || !m?.[1]?.trim()) return { enabled: false, proxyUrl: null };
    const proxyUrl = normalizeProxyServerString(m[1]);
    return { enabled: Boolean(proxyUrl), proxyUrl };
  }
}
