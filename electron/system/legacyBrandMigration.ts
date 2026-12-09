import { app, shell } from 'electron';
import { execFile, spawn } from 'node:child_process';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { getRawFs } from '../utils/rawFs';
import { canonicalizeWinFsPathLower } from './processGuard';
import { resolveWindowsPowerShellExe } from './winShell';

const execFileAsync = promisify(execFile);

export const LEGACY_APP_EXE_NAME = '代理地区卫士.exe';
export const CURRENT_APP_EXE_NAME = 'AI 专线.exe';
export const MIGRATED_FROM_LEGACY_ARG = '--migrated-from-legacy-exe';
export const SKIP_LEGACY_HANDOFF_ARG = '--skip-legacy-exe-handoff';

const LEGACY_SHORTCUT_BASE_PATTERN = /^代理地区卫士(?:\s*-\s*(?:快捷方式|Shortcut))?$/i;

export interface LegacyBrandMigrationOptions {
  appDir: string;
  currentExePath: string;
  shortcutDirs?: readonly string[];
  waitForLegacyExit?: boolean;
  notifyShell?: boolean;
}

export interface LegacyBrandMigrationResult {
  migratedShortcuts: string[];
  removedLegacyExe: boolean;
  shellNotified: boolean;
}

const SHELL_NOTIFY_ONLY_ENC = Buffer.from([
  '$ProgressPreference = "SilentlyContinue"',
  '$ErrorActionPreference = "SilentlyContinue"',
  'Add-Type -Namespace "GuardShellNotify" -Name "Native" -MemberDefinition \'[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, System.IntPtr dwItem1, System.IntPtr dwItem2);\' | Out-Null',
  '[GuardShellNotify.Native]::SHChangeNotify(0x08000000, 0, [System.IntPtr]::Zero, [System.IntPtr]::Zero)',
].join('\r\n'), 'utf16le').toString('base64');

function buildCleanPsEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === 'psmodulepath') delete env[key];
  }
  return env;
}

function collectDefaultShortcutScanSpecs(): Array<{ dir: string; maxDepth: number }> {
  const specs: Array<{ dir: string; maxDepth: number }> = [];
  const push = (dir: string | undefined, maxDepth: number) => {
    if (dir && dir.trim()) specs.push({ dir: dir.trim(), maxDepth });
  };
  try { push(app.getPath('desktop'), 0); } catch { /* ignore */ }
  if (process.env.PUBLIC) push(path.join(process.env.PUBLIC, 'Desktop'), 0);
  if (process.env.APPDATA) {
    push(path.join(process.env.APPDATA, 'Microsoft', 'Windows', 'Start Menu', 'Programs'), 3);
    push(path.join(process.env.APPDATA, 'Microsoft', 'Internet Explorer', 'Quick Launch', 'User Pinned', 'TaskBar'), 0);
  }
  if (process.env.ProgramData) {
    push(path.join(process.env.ProgramData, 'Microsoft', 'Windows', 'Start Menu', 'Programs'), 3);
  }
  return specs;
}

function collectLnkFiles(dir: string, maxDepth: number, out: string[], seen: Set<string>, depth = 0): void {
  const rawFs = getRawFs();
  let entries;
  try { entries = rawFs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (depth < maxDepth) collectLnkFiles(fullPath, maxDepth, out, seen, depth + 1);
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.lnk')) {
      const key = fullPath.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        out.push(fullPath);
      }
    }
  }
}

export async function migrateLegacyInstallShortcutsAndExe(options: LegacyBrandMigrationOptions): Promise<LegacyBrandMigrationResult> {
  const empty: LegacyBrandMigrationResult = { migratedShortcuts: [], removedLegacyExe: false, shellNotified: false };
  if (process.platform !== 'win32') return empty;

  const rawFs = getRawFs();
  const appDir = path.resolve(options.appDir);
  const newExe = path.join(appDir, CURRENT_APP_EXE_NAME);
  const legacyExe = path.join(appDir, LEGACY_APP_EXE_NAME);
  if (!rawFs.existsSync(newExe)) return empty;

  const oldNorm = canonicalizeWinFsPathLower(legacyExe);
  const newNorm = canonicalizeWinFsPathLower(newExe);
  const scanSpecs = options.shortcutDirs
    ? options.shortcutDirs.map((dir) => ({ dir, maxDepth: 0 }))
    : collectDefaultShortcutScanSpecs();

  const lnkFiles: string[] = [];
  const seen = new Set<string>();
  for (const spec of scanSpecs) {
    if (spec.dir && rawFs.existsSync(spec.dir)) collectLnkFiles(spec.dir, spec.maxDepth, lnkFiles, seen);
  }

  const migratedShortcuts: string[] = [];
  for (const lnkPath of lnkFiles) {
    try {
      const details = shell.readShortcutLink(lnkPath);
      const targetNorm = details.target ? canonicalizeWinFsPathLower(details.target) : '';
      const baseName = path.basename(lnkPath, path.extname(lnkPath));
      const isLegacyName = LEGACY_SHORTCUT_BASE_PATTERN.test(baseName);
      const pointsToOld = Boolean(oldNorm && targetNorm === oldNorm);
      const pointsToNewWithLegacy = Boolean(
        newNorm && targetNorm === newNorm && (isLegacyName || (details.icon || '').toLowerCase().includes(LEGACY_APP_EXE_NAME.toLowerCase())),
      );
      if (!pointsToOld && !pointsToNewWithLegacy) continue;

      const updated = shell.writeShortcutLink(lnkPath, 'update', {
        target: newExe,
        cwd: appDir,
        icon: newExe,
        iconIndex: 0,
        description: 'AI 专线',
      });
      if (!updated) continue;

      let finalPath = lnkPath;
      if (isLegacyName) {
        const renamedPath = path.join(path.dirname(lnkPath), 'AI 专线.lnk');
        if (!rawFs.existsSync(renamedPath)) {
          try {
            rawFs.renameSync(lnkPath, renamedPath);
            finalPath = renamedPath;
          } catch { /* 无权限重命名时仍保留已更新目标的快捷方式 */ }
        }
      }
      migratedShortcuts.push(finalPath);
    } catch {
      // 损坏或无权读取的第三方快捷方式跳过
    }
  }

  let removedLegacyExe = false;
  const runningNewExe = canonicalizeWinFsPathLower(options.currentExePath) === newNorm;
  if (runningNewExe && rawFs.existsSync(legacyExe)) {
    const maxAttempts = options.waitForLegacyExit ? 12 : 2;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        rawFs.rmSync(legacyExe, { force: true });
        if (!rawFs.existsSync(legacyExe)) {
          removedLegacyExe = true;
          break;
        }
      } catch {
        // 旧进程尚未完全释放文件句柄，短暂等待重试（禁止强杀进程）
      }
      if (attempt < maxAttempts) await delay(250);
    }
  }

  let shellNotified = false;
  if ((migratedShortcuts.length > 0 || removedLegacyExe) && options.notifyShell !== false) {
    try {
      await execFileAsync(
        resolveWindowsPowerShellExe(),
        ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', SHELL_NOTIFY_ONLY_ENC],
        { windowsHide: true, timeout: 8000, env: buildCleanPsEnv() },
      );
      shellNotified = true;
    } catch { /* ignore */ }
  }

  return { migratedShortcuts, removedLegacyExe, shellNotified };
}

export async function handoffFromLegacyExeIfNeeded(
  argv: readonly string[],
  onBeforeSpawn: () => void,
  currentExePath: string = process.execPath,
): Promise<boolean> {
  if (process.platform !== 'win32' || argv.includes(SKIP_LEGACY_HANDOFF_ARG)) return false;
  if (path.basename(currentExePath).toLowerCase() !== LEGACY_APP_EXE_NAME.toLowerCase()) return false;

  const rawFs = getRawFs();
  const appDir = path.dirname(currentExePath);
  const newExe = path.join(appDir, CURRENT_APP_EXE_NAME);
  if (!rawFs.existsSync(newExe)) return false;

  // 若旧版更新器刚通过 --update-ready-file 拉起旧壳，先短暂等待旧更新器确认就绪并退出，避免误判回滚
  if (argv.some((arg) => arg.startsWith('--update-ready-file='))) await delay(1200);

  const forwardArgs: string[] = [MIGRATED_FROM_LEGACY_ARG];
  for (const arg of argv.slice(1)) {
    if (arg === '--silent-tray' || arg === '--autostart' || arg.startsWith('--updated-from=')) {
      forwardArgs.push(arg);
    }
  }

  onBeforeSpawn();
  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  delete childEnv.ELECTRON_RUN_AS_NODE;
  const child = spawn(newExe, forwardArgs, { cwd: appDir, detached: true, stdio: 'ignore', env: childEnv });
  child.unref();
  return true;
}
