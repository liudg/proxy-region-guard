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

const SHORTCUT_MIGRATION_SCRIPT_ENC = Buffer.from([
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$ProgressPreference = "SilentlyContinue"',
  '$ErrorActionPreference = "Stop"',
  '$oldExe = $env:GUARD_MIGRATE_OLD_EXE',
  '$newExe = $env:GUARD_MIGRATE_NEW_EXE',
  '$appDir = $env:GUARD_MIGRATE_APP_DIR',
  '$notifyMode = $env:GUARD_MIGRATE_NOTIFY_SHELL',
  'function Norm-WinPath([string]$p) {',
  '  if ([string]::IsNullOrWhiteSpace($p)) { return "" }',
  '  try { $full = if (Test-Path -LiteralPath $p) { (Get-Item -LiteralPath $p -Force).FullName } else { [System.IO.Path]::GetFullPath($p) }; return $full.TrimEnd("\\").ToLowerInvariant() } catch { return $p.Trim().TrimEnd("\\").ToLowerInvariant() }',
  '}',
  '$oldNorm = Norm-WinPath $oldExe',
  '$newNorm = Norm-WinPath $newExe',
  '$scanSpecs = New-Object "System.Collections.Generic.List[object]"',
  'if ($env:GUARD_MIGRATE_CUSTOM_DIRS) {',
  '  foreach ($d in ($env:GUARD_MIGRATE_CUSTOM_DIRS -split "`r?`n")) {',
  '    $trimmedDir = $d.Trim()',
  '    if ($trimmedDir -and (Test-Path -LiteralPath $trimmedDir -PathType Container)) { $scanSpecs.Add(@{ dir = $trimmedDir; recurse = $false }) }',
  '  }',
  '} else {',
  '  $desktop = [Environment]::GetFolderPath("Desktop")',
  '  $publicDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")',
  '  $programs = [Environment]::GetFolderPath("Programs")',
  '  $taskbar = if ($env:APPDATA) { Join-Path $env:APPDATA "Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar" } else { "" }',
  '  foreach ($spec in @(@{ dir = $desktop; recurse = $false }, @{ dir = $publicDesktop; recurse = $false }, @{ dir = $programs; recurse = $true }, @{ dir = $taskbar; recurse = $false })) {',
  '    if ($spec.dir -and (Test-Path -LiteralPath $spec.dir -PathType Container)) { $scanSpecs.Add($spec) }',
  '  }',
  '}',
  '$shell = New-Object -ComObject WScript.Shell',
  '$migrated = New-Object "System.Collections.Generic.List[string]"',
  '$seen = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)',
  '$legacyBasePattern = "^代理地区卫士(?:\\s*-\\s*(?:快捷方式|Shortcut))?$"',
  'foreach ($spec in $scanSpecs) {',
  '  $files = @()',
  '  try {',
  '    if ($spec.recurse) { $files = @(Get-ChildItem -LiteralPath $spec.dir -Filter "*.lnk" -File -Recurse -ErrorAction SilentlyContinue) }',
  '    else { $files = @(Get-ChildItem -LiteralPath $spec.dir -Filter "*.lnk" -File -ErrorAction SilentlyContinue) }',
  '  } catch { continue }',
  '  foreach ($lnk in $files) {',
  '    if (-not $seen.Add($lnk.FullName)) { continue }',
  '    try {',
  '      $sc = $shell.CreateShortcut($lnk.FullName)',
  '      $targetNorm = Norm-WinPath $sc.TargetPath',
  '      $iconLoc = if ($sc.IconLocation) { [string]$sc.IconLocation } else { "" }',
  '      $isLegacyName = $lnk.BaseName -match $legacyBasePattern',
  '      $pointsToOld = $oldNorm -and ($targetNorm -eq $oldNorm)',
  '      $pointsToNewWithLegacy = $newNorm -and ($targetNorm -eq $newNorm) -and ($isLegacyName -or ($iconLoc.ToLowerInvariant().Contains("代理地区卫士.exe")))',
  '      if (-not ($pointsToOld -or $pointsToNewWithLegacy)) { continue }',
  '      $sc.TargetPath = $newExe',
  '      $sc.WorkingDirectory = $appDir',
  '      $sc.IconLocation = "$newExe,0"',
  '      $sc.Description = "AI 专线"',
  '      $sc.Save()',
  '      $finalPath = $lnk.FullName',
  '      if ($isLegacyName) {',
  '        $renamedPath = Join-Path $lnk.DirectoryName "AI 专线.lnk"',
  '        if (-not (Test-Path -LiteralPath $renamedPath)) {',
  '          try { Rename-Item -LiteralPath $lnk.FullName -NewName "AI 专线.lnk" -ErrorAction Stop; $finalPath = $renamedPath } catch { }',
  '        }',
  '      }',
  '      $migrated.Add($finalPath)',
  '    } catch { }',
  '  }',
  '}',
  '$notified = $false',
  'if (($migrated.Count -gt 0 -and $notifyMode -ne "never") -or ($notifyMode -eq "force")) {',
  '  try {',
  '    Add-Type -Namespace "GuardShellNotify" -Name "Native" -MemberDefinition \'[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, System.IntPtr dwItem1, System.IntPtr dwItem2);\' -ErrorAction SilentlyContinue | Out-Null',
  '    [GuardShellNotify.Native]::SHChangeNotify(0x08000000, 0, [System.IntPtr]::Zero, [System.IntPtr]::Zero)',
  '    $notified = $true',
  '  } catch { }',
  '}',
  '@{ migrated = @($migrated.ToArray()); notified = $notified } | ConvertTo-Json -Compress',
].join('\r\n'), 'utf16le').toString('base64');

const SHELL_NOTIFY_ONLY_ENC = Buffer.from([
  '$ErrorActionPreference = "SilentlyContinue"',
  'Add-Type -Namespace "GuardShellNotify" -Name "Native" -MemberDefinition \'[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, System.IntPtr dwItem1, System.IntPtr dwItem2);\' | Out-Null',
  '[GuardShellNotify.Native]::SHChangeNotify(0x08000000, 0, [System.IntPtr]::Zero, [System.IntPtr]::Zero)',
].join('\r\n'), 'utf16le').toString('base64');

function buildCleanPsEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === 'psmodulepath') delete env[key];
  }
  return env;
}

export async function migrateLegacyInstallShortcutsAndExe(options: LegacyBrandMigrationOptions): Promise<LegacyBrandMigrationResult> {
  const empty: LegacyBrandMigrationResult = { migratedShortcuts: [], removedLegacyExe: false, shellNotified: false };
  if (process.platform !== 'win32') return empty;

  const rawFs = getRawFs();
  const appDir = path.resolve(options.appDir);
  const newExe = path.join(appDir, CURRENT_APP_EXE_NAME);
  const legacyExe = path.join(appDir, LEGACY_APP_EXE_NAME);
  if (!rawFs.existsSync(newExe)) return empty;

  let migratedShortcuts: string[] = [];
  let shellNotified = false;
  try {
    const extraEnv: Record<string, string> = {
      GUARD_MIGRATE_OLD_EXE: legacyExe,
      GUARD_MIGRATE_NEW_EXE: newExe,
      GUARD_MIGRATE_APP_DIR: appDir,
      GUARD_MIGRATE_NOTIFY_SHELL: options.notifyShell === false ? 'never' : 'auto',
    };
    if (options.shortcutDirs) extraEnv.GUARD_MIGRATE_CUSTOM_DIRS = [...options.shortcutDirs].join('\n');
    const { stdout } = await execFileAsync(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', SHORTCUT_MIGRATION_SCRIPT_ENC],
      { windowsHide: true, timeout: 15000, env: buildCleanPsEnv(extraEnv) },
    );
    const trimmed = String(stdout || '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed) as { migrated?: string[] | string; notified?: boolean };
      if (Array.isArray(parsed.migrated)) migratedShortcuts = parsed.migrated.filter((s): s is string => typeof s === 'string');
      else if (typeof parsed.migrated === 'string' && parsed.migrated) migratedShortcuts = [parsed.migrated];
      shellNotified = Boolean(parsed.notified);
    }
  } catch (err) {
    console.warn('[LegacyBrandMigration] 迁移快捷方式失败:', err);
  }

  let removedLegacyExe = false;
  const runningNewExe = canonicalizeWinFsPathLower(options.currentExePath) === canonicalizeWinFsPathLower(newExe);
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

  if (removedLegacyExe && !shellNotified && options.notifyShell !== false) {
    try {
      await execFileAsync(
        resolveWindowsPowerShellExe(),
        ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', SHELL_NOTIFY_ONLY_ENC],
        { windowsHide: true, timeout: 8000, env: buildCleanPsEnv({}) },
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
