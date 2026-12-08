import { app } from 'electron';
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { promisify } from 'node:util';
import {
  normalizeCliCommandName,
  sanitizeDedicatedCliCommandList,
} from '../../src/shared/cliCommands';
import { CliCommandStatusItem, PrivateChannelId } from '../../src/shared/types';

const execFileAsync = promisify(execFile);

export interface ShimPolicyMetadata {
  schema: 1;
  command: string;
  channel: PrivateChannelId;
  strict: boolean;
  dedicatedPort: number;
  customDesktopExePath?: string;
}

export interface SyncCliShimsOptions {
  userDataDir?: string;
  shimTemplateExePath?: string;
  claudeCliEnabled: boolean;
  claudeDedicatedPort: number;
  customClaudeDesktopExePath?: string;
  dedicatedCliCommands: string[];
  antigravityDedicatedPort: number;
  /**
   * 仅测试使用：传入隔离的 HKCU 子键路径（如 Software\ProxyRegionGuardTest-xxx\Env）验证 PATH 写入与清理。
   * 默认情况下，只要存在 GUARD_TEST_DATA 且未显式指定此项，绝不修改宿主机 HKCU/HKLM Environment。
   */
  registrySubKeyOverride?: string;
  /**
   * 仅测试使用：模拟系统级 HKLM PATH 以验证遮蔽检测逻辑，不触碰真实 HKLM。
   */
  simulatedSystemPath?: string;
  skipBroadcastSettingChange?: boolean;
}

export interface SyncCliShimsResult {
  shimsDir: string;
  userPathRegistered: boolean;
  activeCommands: string[];
  pathSyncError: string | null;
}

function resolveWindowsPowerShellExe(): string {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  if (sysRoot) {
    const candidate = path.join(
      sysRoot,
      'System32',
      'WindowsPowerShell',
      'v1.0',
      'powershell.exe'
    );
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return 'powershell.exe';
}

function expandWindowsEnvVars(input: string): string {
  if (!input.includes('%')) return input;
  const envLookup = new Map<string, string>();
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v === 'string') {
      envLookup.set(k.toLowerCase(), v);
    }
  }
  return input.replace(/%([^%]+)%/g, (full, varName: string) => {
    const hit = envLookup.get(varName.toLowerCase());
    return hit !== undefined ? hit : full;
  });
}

function isStrictWinAbsolutePath(p: string): boolean {
  if (!p) return false;
  if (p.startsWith('\\\\')) return p.length > 3;
  return /^[A-Za-z]:[\\/]/.test(p);
}

export function normalizeCanonicalWinDir(rawDir: string): string {
  const trimmed = rawDir.trim().replace(/^"+|"+$/g, '').trim();
  if (!trimmed) return '';
  const expanded = expandWindowsEnvVars(trimmed);
  if (expanded.includes('%')) return '';
  if (process.platform === 'win32') {
    if (!isStrictWinAbsolutePath(expanded)) return '';
  } else if (!path.isAbsolute(expanded)) {
    return '';
  }
  try {
    const resolved = path.resolve(expanded).replace(/[\\/]+$/, '');
    try {
      if (fs.existsSync(resolved)) {
        return fs.realpathSync.native(resolved).replace(/[\\/]+$/, '');
      }
    } catch {
      // fall back to lexical resolved path if realpath fails
    }
    return resolved;
  } catch {
    return '';
  }
}

function isClaudeDesktopGuiCandidate(
  candidatePath: string,
  customDesktopExePath?: string
): boolean {
  if (customDesktopExePath && customDesktopExePath.trim()) {
    try {
      const customResolved = fs.existsSync(customDesktopExePath.trim())
        ? fs.realpathSync.native(customDesktopExePath.trim())
        : path.resolve(customDesktopExePath.trim());
      const candResolved = fs.existsSync(candidatePath)
        ? fs.realpathSync.native(candidatePath)
        : path.resolve(candidatePath);
      if (customResolved.toLowerCase() === candResolved.toLowerCase()) {
        return true;
      }
    } catch {
      // fall through
    }
  }
  const lower = candidatePath.replace(/\//g, '\\').toLowerCase();
  const base = path.basename(lower);
  if (base === 'claude-desktop.exe') return true;
  if (lower.includes('\\anthropicclaude\\')) return true;
  if (lower.includes('\\windowsapps\\claude_')) return true;
  if (lower.includes('\\programs\\claude\\') && !lower.includes('claude-code')) return true;
  return false;
}

export function resolveRealCliExecutableOnHost(
  commandRaw: string,
  shimsDir: string,
  isClaudeStrict: boolean,
  pathEnvOverride?: string,
  customDesktopExePath?: string
): string | null {
  const cmd = normalizeCliCommandName(commandRaw);
  if (!cmd) return null;

  const normShims = normalizeCanonicalWinDir(shimsDir).toLowerCase();
  const pathEnv = pathEnvOverride ?? process.env.PATH ?? process.env.Path ?? '';
  const dirs = pathEnv.split(';');
  const exts = ['.exe', '.com', '.cmd', '.bat', '.ps1'];

  for (const rawDir of dirs) {
    const normDir = normalizeCanonicalWinDir(rawDir);
    if (!normDir) continue;
    if (normShims && normDir.toLowerCase() === normShims) continue;

    for (const ext of exts) {
      const candidate = path.join(normDir, `${cmd}${ext}`);
      try {
        const stat = fs.lstatSync(candidate, { throwIfNoEntry: false });
        if (!stat || stat.isDirectory()) continue;
        let canonicalCandidate = candidate;
        try {
          canonicalCandidate = fs.realpathSync.native(candidate);
        } catch {
          canonicalCandidate = path.resolve(candidate);
        }
        if (
          normShims &&
          canonicalCandidate.replace(/\//g, '\\').toLowerCase().startsWith(`${normShims}\\`)
        ) {
          continue;
        }
        if (isClaudeStrict && isClaudeDesktopGuiCandidate(canonicalCandidate, customDesktopExePath)) {
          continue;
        }
        return canonicalCandidate;
      } catch {
        // ignore inaccessible directory entry
      }
    }
  }
  return null;
}

/**
 * 检查合并后的系统 + 用户 PATH 中，首个命中的命令可执行文件是否被排在 shimsDir 之前的其他目录遮蔽。
 * 若返回非 null，表示该路径优先于卫士垫片被命中（垫片未生效）。
 */
export function findShadowingExecutableInMergedPath(
  commandRaw: string,
  shimsDir: string,
  mergedPathEnv: string
): string | null {
  const cmd = normalizeCliCommandName(commandRaw);
  if (!cmd || !mergedPathEnv.trim()) return null;

  const normShims = normalizeCanonicalWinDir(shimsDir).toLowerCase();
  if (!normShims) return null;

  const dirs = mergedPathEnv.split(';');
  const exts = ['.exe', '.com', '.cmd', '.bat', '.ps1'];

  for (const rawDir of dirs) {
    const normDir = normalizeCanonicalWinDir(rawDir);
    if (!normDir) continue;
    if (normDir.toLowerCase() === normShims) {
      // shimsDir 排在更前面：若垫片文件已部署，则不会被后续目录遮蔽
      if (fs.existsSync(path.join(shimsDir, `${cmd}.exe`))) {
        return null;
      }
      continue;
    }

    for (const ext of exts) {
      const candidate = path.join(normDir, `${cmd}${ext}`);
      try {
        const stat = fs.lstatSync(candidate, { throwIfNoEntry: false });
        if (!stat || stat.isDirectory()) continue;
        // 注意：Windows 终端按 PATH 顺序命中文件时不会跳过同名 GUI 程序（如 Claude Desktop 的 claude.exe），此处必须原样报告遮蔽
        return candidate;
      } catch {
        // ignore
      }
    }
  }
  return null;
}

export function resolveBundledShimTemplatePath(): string {
  // 注意：guard-cli-shim.exe 打包在 resources/app.asar/dist-electron/guard-cli-shim.exe 内部，
  // 必须使用 Electron 标准 node:fs（支持虚拟 ASAR 读取），严禁使用 original-fs 或基于 process.cwd() 的相对路径
  const isPackaged = Boolean(app?.isPackaged);
  const candidates = [
    path.join(__dirname, 'guard-cli-shim.exe'),
    ...(app?.getAppPath
      ? [path.join(app.getAppPath(), 'dist-electron', 'guard-cli-shim.exe')]
      : []),
    ...(!isPackaged
      ? [
          path.resolve(__dirname, '..', 'dist-electron', 'guard-cli-shim.exe'),
          path.resolve(__dirname, '..', '..', 'dist-electron', 'guard-cli-shim.exe'),
          path.resolve('dist-electron', 'guard-cli-shim.exe'),
        ]
      : []),
  ];
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    } catch {
      // try next
    }
  }
  throw new Error('未找到内置 CLI 命令垫片模板 (guard-cli-shim.exe)，请重新执行构建');
}

function atomicWriteTextFileSync(filePath: string, content: string, mode = 0o600): void {
  const tmp = `${filePath}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tmp, content, {
      encoding: 'utf-8',
      mode,
    });
    fs.renameSync(tmp, filePath);
  } finally {
    if (fs.existsSync(tmp)) {
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        // ignore
      }
    }
  }
}

function atomicWritePolicyFileSync(filePath: string, data: ShimPolicyMetadata): void {
  atomicWriteTextFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 0o600);
}

function writeCompanionWrapperScriptsSync(shimsDir: string, cmd: string): void {
  // 仅生成 .cmd 伴生转发垫片（覆盖 Windows 下第三方工具显式调用 <cmd>.cmd 的场景）；
  // 故意不生成同目录 .ps1，避免 Windows 默认 Restricted/AllSigned 执行策略拦截 PowerShell 裸命令（同目录无 .ps1 时 PowerShell 直接命中排在 PATH 首位的 <cmd>.exe）
  const cmdWrapperPath = path.join(shimsDir, `${cmd}.cmd`);
  const cmdContent = `@echo off\r\n"%~dp0${cmd}.exe" %*\r\nexit /b %ERRORLEVEL%\r\n`;
  atomicWriteTextFileSync(cmdWrapperPath, cmdContent, 0o700);
}

function sweepStaleShimArtifacts(shimsDir: string): void {
  try {
    for (const entry of fs.readdirSync(shimsDir)) {
      const lower = entry.toLowerCase();
      if (lower.endsWith('.old') || lower.endsWith('.tmp')) {
        try {
          fs.rmSync(path.join(shimsDir, entry), { force: true });
        } catch {
          // 仍被运行中的旧终端进程占用的 .old 镜像句柄将在该终端退出后下次同步时自动清理
        }
      }
    }
  } catch {
    // ignore
  }
}

function ensureShimBinarySynced(
  destExePath: string,
  templateBuffer: Buffer,
  templateSha256: string
): void {
  if (fs.existsSync(destExePath)) {
    try {
      const existingHash = createHash('sha256')
        .update(fs.readFileSync(destExePath))
        .digest('hex');
      if (existingHash === templateSha256) {
        return;
      }
    } catch {
      // fall through to update
    }
  }

  const tmpExe = `${destExePath}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tmpExe, templateBuffer, { mode: 0o700 });
    if (!fs.existsSync(destExePath)) {
      fs.renameSync(tmpExe, destExePath);
      return;
    }

    // 优先尝试直接移除旧文件并原子移入
    try {
      fs.rmSync(destExePath, { force: true });
      fs.renameSync(tmpExe, destExePath);
      return;
    } catch {
      // Windows 下运行中的 .exe 无法 DeleteFile，但允许同卷 MoveFile 重命名为 .old，从而无损完成热更替换
    }

    if (fs.existsSync(destExePath)) {
      const retiredExe = `${destExePath}.${randomUUID()}.old`;
      fs.renameSync(destExePath, retiredExe);
      try {
        fs.renameSync(tmpExe, destExePath);
      } catch (swapErr) {
        try {
          if (!fs.existsSync(destExePath) && fs.existsSync(retiredExe)) {
            fs.renameSync(retiredExe, destExePath);
          }
        } catch {
          // ignore rollback failure
        }
        throw swapErr;
      }
      try {
        fs.rmSync(retiredExe, { force: true });
      } catch {
        // 进程仍存活时保留 .old 待退出后清理
      }
      return;
    }

    fs.renameSync(tmpExe, destExePath);
  } finally {
    if (fs.existsSync(tmpExe)) {
      try {
        fs.rmSync(tmpExe, { force: true });
      } catch {
        // ignore
      }
    }
  }
}

interface SyncRegistryPathsOutput {
  userRegistered: boolean;
  mergedExpandedPath: string;
}

async function syncWindowsPathRegistries(options: {
  shimsDir: string;
  shouldIncludeUser: boolean;
  registrySubKey: string;
  cleanupLegacySystemEntry: boolean;
  skipBroadcast: boolean;
}): Promise<SyncRegistryPathsOutput> {
  if (process.platform !== 'win32') {
    return {
      userRegistered: false,
      mergedExpandedPath: process.env.PATH || '',
    };
  }

  // 安全边界：绝不将用户可写目录 (%APPDATA%\...\shims) 写入系统级 HKLM PATH（防止跨用户/提权服务加载用户目录可执行文件）；
  // 对 HKLM 仅做只读查询以检测系统级遮蔽（若历史版本曾残留 shimsDir 条目则仅做单向移除清理）
  const psScript = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$ErrorActionPreference = "Stop"',
    '$subKey = $env:GUARD_REG_SUBKEY',
    '$shimsDir = [System.IO.Path]::GetFullPath($env:GUARD_SHIMS_DIR).TrimEnd("\\")',
    '$wantUser = ($env:GUARD_USER_PATH_ENABLE -eq "1")',
    '$cleanupSys = ($env:GUARD_CLEANUP_SYS -eq "1")',
    '$anyChanged = $false',
    '$userRegOk = $false',
    'function Update-PathKey($hive, $keyPath, $wantInclude, [ref]$didChange) {',
    '  $k = $hive.CreateSubKey($keyPath)',
    '  try {',
    '    $raw = $k.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)',
    '    if ($null -eq $raw) { $raw = "" } else { $raw = [string]$raw }',
    '    $parts = @($raw -split ";" | Where-Object { $_.Trim().Length -gt 0 })',
    '    $filtered = New-Object System.Collections.Generic.List[string]',
    '    foreach ($p in $parts) {',
    '      $trimmed = $p.Trim().Trim(\'"\').TrimEnd("\\")',
    '      if (-not [string]::Equals($trimmed, $shimsDir, [System.StringComparison]::OrdinalIgnoreCase)) {',
    '        $filtered.Add($p)',
    '      }',
    '    }',
    '    if ($wantInclude) { $filtered.Insert(0, $shimsDir) }',
    '    $nextRaw = [string]::Join(";", $filtered)',
    '    if (-not [string]::Equals($raw, $nextRaw, [System.StringComparison]::Ordinal)) {',
    '      $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString',
    '      try { $ek = $k.GetValueKind("Path"); if ($ek -eq [Microsoft.Win32.RegistryValueKind]::String -and (-not $nextRaw.Contains("%"))) { $kind = [Microsoft.Win32.RegistryValueKind]::String } } catch {}',
    '      $k.SetValue("Path", $nextRaw, $kind)',
    '      $didChange.Value = $true',
    '    }',
    '  } finally { $k.Close() }',
    '}',
    '$userChanged = $false',
    'Update-PathKey ([Microsoft.Win32.Registry]::CurrentUser) $subKey $wantUser ([ref]$userChanged)',
    'if ($userChanged) { $anyChanged = $true }',
    '$userRegOk = $wantUser',
    '$sysKeyPath = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"',
    'if ($cleanupSys) {',
    '  try {',
    '    $skCheck = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sysKeyPath, $false)',
    '    $hasLegacySys = $false',
    '    if ($null -ne $skCheck) {',
    '      try {',
    '        $rawSys = [string]$skCheck.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)',
    '        foreach ($sp in @($rawSys -split ";")) {',
    '          if ([string]::Equals($sp.Trim().Trim(\'"\').TrimEnd("\\"), $shimsDir, [System.StringComparison]::OrdinalIgnoreCase)) { $hasLegacySys = $true; break }',
    '        }',
    '      } finally { $skCheck.Close() }',
    '    }',
    '    if ($hasLegacySys) {',
    '      $sysChanged = $false',
    '      Update-PathKey ([Microsoft.Win32.Registry]::LocalMachine) $sysKeyPath $false ([ref]$sysChanged)',
    '      if ($sysChanged) { $anyChanged = $true }',
    '    }',
    '  } catch {}',
    '}',
    'if ($anyChanged -and ($env:GUARD_SKIP_BROADCAST -ne "1")) {',
    '  $sig = \'[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);\'',
    '  $win32 = Add-Type -MemberDefinition $sig -Name "GuardEnvBroadcast" -Namespace "ProxyRegionGuard" -PassThru',
    '  $res = [UIntPtr]::Zero',
    '  [void]$win32::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 0x0002, 1500, [ref]$res)',
    '}',
    '$sysExpanded = ""',
    'try { $sk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sysKeyPath, $false); if ($null -ne $sk) { try { $sysExpanded = [string]$sk.GetValue("Path", "") } finally { $sk.Close() } } } catch {}',
    '$usrExpanded = ""',
    'try { $uk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, $false); if ($null -ne $uk) { try { $usrExpanded = [string]$uk.GetValue("Path", "") } finally { $uk.Close() } } } catch {}',
    '@{ userRegistered = $userRegOk; sysPath = $sysExpanded; userPath = $usrExpanded } | ConvertTo-Json -Compress',
  ].join('; ');

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')
  );
  const { stdout } = await execFileAsync(
    resolveWindowsPowerShellExe(),
    ['-NoProfile', '-NonInteractive', '-Command', psScript],
    {
      windowsHide: true,
      timeout: 8000,
      env: {
        ...env,
        GUARD_REG_SUBKEY: options.registrySubKey,
        GUARD_SHIMS_DIR: options.shimsDir,
        GUARD_USER_PATH_ENABLE: options.shouldIncludeUser ? '1' : '0',
        GUARD_CLEANUP_SYS: options.cleanupLegacySystemEntry ? '1' : '0',
        GUARD_SKIP_BROADCAST: options.skipBroadcast ? '1' : '0',
      },
    }
  );
  const parsed = JSON.parse(stdout.trim()) as {
    userRegistered?: boolean;
    sysPath?: string;
    userPath?: string;
  };
  const merged = [parsed.sysPath || '', parsed.userPath || '']
    .filter((s) => s.trim().length > 0)
    .join(';');
  return {
    userRegistered: Boolean(parsed.userRegistered),
    mergedExpandedPath: merged,
  };
}

export async function readIsShimsInUserPath(
  shimsDir: string,
  registrySubKey = 'Environment'
): Promise<boolean> {
  if (process.platform !== 'win32') return false;
  const psScript = [
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$ErrorActionPreference = "Stop"',
    '$shimsDir = [System.IO.Path]::GetFullPath($env:GUARD_SHIMS_DIR).TrimEnd("\\")',
    '$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($env:GUARD_REG_SUBKEY, $false)',
    'if ($null -eq $key) { Write-Output "0"; exit 0 }',
    'try {',
    '  $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)',
    '  $parts = @($raw -split ";" | Where-Object { $_.Trim().Length -gt 0 })',
    '  $hit = $false',
    '  foreach ($p in $parts) {',
    '    if ([string]::Equals($p.Trim().Trim(\'"\').TrimEnd("\\"), $shimsDir, [System.StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break }',
    '  }',
    '  Write-Output $(if ($hit) { "1" } else { "0" })',
    '} finally { $key.Close() }',
  ].join('; ');

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')
  );
  try {
    const { stdout } = await execFileAsync(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      {
        windowsHide: true,
        timeout: 5000,
        env: {
          ...env,
          GUARD_REG_SUBKEY: registrySubKey,
          GUARD_SHIMS_DIR: shimsDir,
        },
      }
    );
    return stdout.trim() === '1';
  } catch {
    return false;
  }
}

export class CliShimManager {
  private userPathRegistered = false;
  private pathSyncError: string | null = null;
  private lastMergedRegistryPath: string | null = null;
  private syncQueue: Promise<SyncCliShimsResult> = Promise.resolve({
    shimsDir: '',
    userPathRegistered: false,
    activeCommands: [],
    pathSyncError: null,
  });

  public getShimsDir(userDataDir = app.getPath('userData')): string {
    return path.join(userDataDir, 'shims');
  }

  public isUserPathRegistered(): boolean {
    return this.userPathRegistered;
  }

  public getPathSyncError(): string | null {
    return this.pathSyncError;
  }

  public recordSyncFailure(message: string): void {
    this.pathSyncError = message;
  }

  public inspectCommandsStatus(options: {
    userDataDir?: string;
    claudeCliEnabled: boolean;
    customClaudeDesktopExePath?: string;
    dedicatedCliCommands: string[];
    activeClaudeCommands: Map<string, number>;
    activeDedicatedCommands: Map<string, number>;
    pathEnvOverride?: string;
  }): {
    claudeCli: CliCommandStatusItem;
    dedicatedClis: CliCommandStatusItem[];
  } {
    const shimsDir = this.getShimsDir(options.userDataDir);
    const effectiveLookupPath =
      options.pathEnvOverride ??
      this.lastMergedRegistryPath ??
      process.env.PATH ??
      process.env.Path ??
      '';

    const claudeTarget = resolveRealCliExecutableOnHost(
      'claude',
      shimsDir,
      true,
      effectiveLookupPath,
      options.customClaudeDesktopExePath
    );
    const claudeShimExists =
      fs.existsSync(path.join(shimsDir, 'claude.exe')) &&
      fs.existsSync(path.join(shimsDir, 'claude-code.exe'));
    const shadowLookupPath = options.pathEnvOverride ?? this.lastMergedRegistryPath;
    const claudeShadowedBy =
      options.claudeCliEnabled && claudeShimExists && shadowLookupPath !== null
        ? findShadowingExecutableInMergedPath('claude', shimsDir, shadowLookupPath) ??
          findShadowingExecutableInMergedPath('claude-code', shimsDir, shadowLookupPath)
        : null;

    const claudeActiveCount =
      (options.activeClaudeCommands.get('claude') || 0) +
      (options.activeClaudeCommands.get('claude-code') || 0);

    const claudeCli: CliCommandStatusItem = {
      command: 'claude',
      channel: 'claude',
      enabled: options.claudeCliEnabled,
      shimReady:
        options.claudeCliEnabled &&
        claudeShimExists &&
        this.userPathRegistered &&
        !this.pathSyncError &&
        claudeShadowedBy === null,
      detectedTargetPath: claudeTarget,
      shadowedByPath: claudeShadowedBy,
      activeSessions: claudeActiveCount,
    };

    const dedCmds = sanitizeDedicatedCliCommandList(options.dedicatedCliCommands);
    const dedicatedClis: CliCommandStatusItem[] = dedCmds.map((cmd) => {
      const target = resolveRealCliExecutableOnHost(
        cmd,
        shimsDir,
        false,
        effectiveLookupPath
      );
      const shimExists = fs.existsSync(path.join(shimsDir, `${cmd}.exe`));
      const shadowedBy =
        shimExists && shadowLookupPath !== null
          ? findShadowingExecutableInMergedPath(cmd, shimsDir, shadowLookupPath)
          : null;
      return {
        command: cmd,
        channel: 'antigravity',
        enabled: true,
        shimReady:
          shimExists &&
          this.userPathRegistered &&
          !this.pathSyncError &&
          shadowedBy === null,
        detectedTargetPath: target,
        shadowedByPath: shadowedBy,
        activeSessions: options.activeDedicatedCommands.get(cmd) || 0,
      };
    });

    return { claudeCli, dedicatedClis };
  }

  public sync(options: SyncCliShimsOptions): Promise<SyncCliShimsResult> {
    const next = this.syncQueue.then(
      () => this.syncInternal(options),
      () => this.syncInternal(options)
    );
    this.syncQueue = next;
    return next;
  }

  private async syncInternal(options: SyncCliShimsOptions): Promise<SyncCliShimsResult> {
    const userDataDir = options.userDataDir || app.getPath('userData');
    const shimsDir = this.getShimsDir(userDataDir);
    fs.mkdirSync(shimsDir, { recursive: true });
    sweepStaleShimArtifacts(shimsDir);

    const templatePath = options.shimTemplateExePath || resolveBundledShimTemplatePath();
    const templateBuffer = fs.readFileSync(templatePath);
    const templateSha256 = createHash('sha256').update(templateBuffer).digest('hex');

    const desiredPolicies = new Map<string, ShimPolicyMetadata>();
    if (options.claudeCliEnabled) {
      for (const claudeCmd of ['claude', 'claude-code']) {
        desiredPolicies.set(claudeCmd, {
          schema: 1,
          command: claudeCmd,
          channel: 'claude',
          strict: true,
          dedicatedPort: options.claudeDedicatedPort,
          ...(options.customClaudeDesktopExePath?.trim()
            ? { customDesktopExePath: options.customClaudeDesktopExePath.trim() }
            : {}),
        });
      }
    }

    for (const cmd of sanitizeDedicatedCliCommandList(options.dedicatedCliCommands)) {
      desiredPolicies.set(cmd, {
        schema: 1,
        command: cmd,
        channel: 'antigravity',
        strict: false,
        dedicatedPort: options.antigravityDedicatedPort,
      });
    }

    // 1. 移除已停用的旧命令垫片（.exe / .cmd / .ps1）与策略文件（先删 policy 再删入口，保证占用时也立即 Fail-Closed）
    const managedSuffixes = ['.policy.json', '.cmd', '.ps1', '.exe'] as const;
    for (const suffix of managedSuffixes) {
      for (const entry of fs.readdirSync(shimsDir)) {
        const lower = entry.toLowerCase();
        if (!lower.endsWith(suffix)) continue;
        const cmd = lower.slice(0, -suffix.length);
        if (!desiredPolicies.has(cmd)) {
          const full = path.join(shimsDir, entry);
          try {
            fs.rmSync(full, { force: true });
          } catch {
            // 若旧 .exe 仍被运行中的非 Claude 终端占用，尝试改名为 .old 移出命令查找路径
            if (suffix === '.exe') {
              try {
                fs.renameSync(full, `${full}.${randomUUID()}.old`);
              } catch {
                // ignore
              }
            }
          }
        }
      }
    }

    // 2. 写入启用中的命令垫片（.exe + .cmd + .ps1）与策略元数据
    const syncErrors: string[] = [];
    for (const [cmd, policy] of desiredPolicies.entries()) {
      const exePath = path.join(shimsDir, `${cmd}.exe`);
      const policyPath = path.join(shimsDir, `${cmd}.policy.json`);
      try {
        ensureShimBinarySynced(exePath, templateBuffer, templateSha256);
        atomicWritePolicyFileSync(policyPath, policy);
        writeCompanionWrapperScriptsSync(shimsDir, cmd);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        syncErrors.push(`${cmd}: ${detail}`);
      }
    }

    const activeCommands = Array.from(desiredPolicies.keys());
    const wantInPath = activeCommands.length > 0;

    // 3. 测试环境隔离保护：除非显式指定隔离测试注册表键，否则绝不触碰宿主机 HKCU/HKLM Environment
    const isIsolatedTestRun =
      Boolean(process.env.GUARD_TEST_DATA) && !options.registrySubKeyOverride;
    if (isIsolatedTestRun) {
      this.userPathRegistered = wantInPath;
      const unresolvedTestShadows: string[] = [];
      if (options.simulatedSystemPath !== undefined) {
        const merged = [
          options.simulatedSystemPath,
          wantInPath ? shimsDir : '',
          process.env.PATH || '',
        ]
          .filter((s) => s.trim().length > 0)
          .join(';');
        this.lastMergedRegistryPath = merged;
        if (wantInPath) {
          for (const cmd of activeCommands) {
            const shadow = findShadowingExecutableInMergedPath(cmd, shimsDir, merged);
            if (shadow) {
              unresolvedTestShadows.push(`${cmd} 被系统 PATH 中的 "${shadow}" 优先遮蔽`);
            }
          }
        }
      } else {
        this.lastMergedRegistryPath = null;
      }
      this.pathSyncError =
        syncErrors.length > 0
          ? `同步命令垫片文件失败：${syncErrors.join('；')}`
          : unresolvedTestShadows.length > 0
            ? `${unresolvedTestShadows.join('；')}（请将该路径从系统 PATH 移至当前用户 PATH 以使卫士接管生效）`
            : null;
      return {
        shimsDir,
        userPathRegistered: this.userPathRegistered,
        activeCommands,
        pathSyncError: this.pathSyncError,
      };
    }

    try {
      const regKey = options.registrySubKeyOverride || 'Environment';
      const cleanupLegacySystemEntry =
        !options.registrySubKeyOverride && !process.env.GUARD_TEST_DATA;
      const skipBroadcast =
        options.skipBroadcastSettingChange ?? Boolean(options.registrySubKeyOverride);

      const regRes = await syncWindowsPathRegistries({
        shimsDir,
        shouldIncludeUser: wantInPath,
        registrySubKey: regKey,
        cleanupLegacySystemEntry,
        skipBroadcast,
      });

      this.userPathRegistered = regRes.userRegistered;
      this.lastMergedRegistryPath =
        options.simulatedSystemPath !== undefined
          ? [options.simulatedSystemPath, regRes.mergedExpandedPath]
              .filter((s) => s.trim().length > 0)
              .join(';')
          : regRes.mergedExpandedPath;

      const unresolvedShadows: string[] = [];
      if (wantInPath && this.lastMergedRegistryPath) {
        for (const cmd of activeCommands) {
          const shadow = findShadowingExecutableInMergedPath(
            cmd,
            shimsDir,
            this.lastMergedRegistryPath
          );
          if (shadow) {
            unresolvedShadows.push(`${cmd} 被系统 PATH 中的 "${shadow}" 优先遮蔽`);
          }
        }
      }

      if (syncErrors.length > 0) {
        this.pathSyncError = `同步命令垫片文件失败：${syncErrors.join('；')}`;
      } else if (unresolvedShadows.length > 0) {
        this.pathSyncError = `${unresolvedShadows.join('；')}（请将该命令目录从系统 PATH 移至当前用户 PATH 以确保卫士接管生效）`;
      } else {
        this.pathSyncError = null;
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.pathSyncError = `同步 PATH 环境变量失败：${detail}`;
    }

    return {
      shimsDir,
      userPathRegistered: this.userPathRegistered,
      activeCommands,
      pathSyncError: this.pathSyncError,
    };
  }
}
