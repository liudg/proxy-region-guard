#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [Console]::OutputEncoding = $utf8NoBom
} catch {}

function Resolve-CanonicalPath([string]$RawPath) {
  if ([string]::IsNullOrWhiteSpace($RawPath)) { return '' }
  $trimmed = $RawPath.Trim().Trim('"').Trim()
  if (-not $trimmed) { return '' }
  try {
    if (Test-Path -LiteralPath $trimmed) {
      return (Get-Item -LiteralPath $trimmed -Force).FullName.TrimEnd('\')
    }
  } catch {}
  try {
    return [System.IO.Path]::GetFullPath($trimmed).TrimEnd('\')
  } catch {
    return $trimmed.TrimEnd('\')
  }
}

function Test-PathInsideDir([string]$FilePath, [string]$DirPath) {
  $normFile = Resolve-CanonicalPath $FilePath
  $normDir = Resolve-CanonicalPath $DirPath
  if (-not $normFile -or -not $normDir) { return $false }
  $prefix = $normDir + '\'
  return $normFile.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Find-OwnedProcesses([string]$AppDir, [string]$UserDataDir) {
  $matched = New-Object 'System.Collections.Generic.List[object]'
  $binDir = if ($UserDataDir) { Join-Path (Resolve-CanonicalPath $UserDataDir) 'bin' } else { '' }
  foreach ($proc in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $procId = [int]$proc.ProcessId
    if ($procId -le 4 -or $procId -eq $PID) { continue }
    $exePath = [string]$proc.ExecutablePath
    if ([string]::IsNullOrWhiteSpace($exePath)) { continue }
    $isOwnedApp = $AppDir -and (Test-PathInsideDir $exePath $AppDir)
    $isOwnedHelper = $false
    if ($binDir -and (Test-PathInsideDir $exePath $binDir)) {
      $leaf = [System.IO.Path]::GetFileName($exePath)
      if ($leaf.StartsWith('.guard-win32-helper', [System.StringComparison]::OrdinalIgnoreCase) -and $leaf.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
        $isOwnedHelper = $true
      }
    }
    if ($isOwnedApp -or $isOwnedHelper) {
      $matched.Add([pscustomobject]@{
        Pid = $procId
        Exe = (Resolve-CanonicalPath $exePath)
        Name = [string]$proc.Name
        IsMainUi = [string]::Equals([System.IO.Path]::GetFileName($exePath), 'AI 专线.exe', [System.StringComparison]::OrdinalIgnoreCase)
      })
    }
  }
  return ,$matched
}

function Stop-OwnedProcesses([string]$AppDir, [string]$UserDataDir) {
  if ([string]::IsNullOrWhiteSpace($AppDir) -and [string]::IsNullOrWhiteSpace($UserDataDir)) {
    throw '缺少安装目录或数据目录参数，已拒绝执行进程停机'
  }
  $initial = Find-OwnedProcesses $AppDir $UserDataDir
  if ($initial.Count -eq 0) { return }

  # 先尝试优雅关闭主窗口进程，绝不使用 taskkill /T 以防误伤外部子进程
  foreach ($item in $initial) {
    if (-not $item.IsMainUi) { continue }
    try {
      $p = Get-Process -Id $item.Pid -ErrorAction SilentlyContinue
      if ($p) {
        try {
          if (-not $p.HasExited -and $p.MainWindowHandle -ne [IntPtr]::Zero) {
            [void]$p.CloseMainWindow()
          }
        } finally { $p.Dispose() }
      }
    } catch {}
  }

  $graceDeadline = [DateTime]::UtcNow.AddMilliseconds(1500)
  while ([DateTime]::UtcNow -lt $graceDeadline) {
    if ((Find-OwnedProcesses $AppDir $UserDataDir).Count -eq 0) { return }
    Start-Sleep -Milliseconds 120
  }

  # 二次核验每条进程完整路径后逐一精确终止
  $remaining = Find-OwnedProcesses $AppDir $UserDataDir
  foreach ($item in $remaining) {
    $p = Get-Process -Id $item.Pid -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    try {
      if ($p.HasExited) { continue }
      $actualExe = $null
      try { $actualExe = Resolve-CanonicalPath $p.MainModule.FileName } catch { $actualExe = $null }
      if (-not $actualExe -or (-not [string]::Equals($actualExe, $item.Exe, [System.StringComparison]::OrdinalIgnoreCase))) {
        continue
      }
      $p.Kill()
      [void]$p.WaitForExit(4000)
    } finally {
      $p.Dispose()
    }
  }

  Start-Sleep -Milliseconds 250
  $survivors = Find-OwnedProcesses $AppDir $UserDataDir
  if ($survivors.Count -gt 0) {
    $summary = ($survivors | ForEach-Object { "$($_.Name)(PID=$($_.Pid))" }) -join ', '
    throw "以下应用进程未能完全退出，请先手动关闭后重试：$summary"
  }
}

function Remove-DirFromUserPath([string]$ShimsDir, [string]$RegSubKey, [bool]$SkipBroadcast) {
  $normShims = Resolve-CanonicalPath $ShimsDir
  if (-not $normShims) { return }
  if ([string]::IsNullOrWhiteSpace($RegSubKey)) { $RegSubKey = 'Environment' }

  $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegSubKey, $true)
  if ($null -eq $regKey) { return }
  try {
    $rawObj = $regKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $rawObj) { return }
    $rawPath = [string]$rawObj
    if ([string]::IsNullOrWhiteSpace($rawPath)) { return }

    $parts = $rawPath.Split(';', [System.StringSplitOptions]::RemoveEmptyEntries)
    $kept = New-Object 'System.Collections.Generic.List[string]'
    $changed = $false
    foreach ($part in $parts) {
      $trimmed = $part.Trim()
      if (-not $trimmed) { continue }
      $cmp = $trimmed.Trim('"').TrimEnd('\')
      $expandedCmp = [Environment]::ExpandEnvironmentVariables($cmp).TrimEnd('\')
      if ($cmp.Equals($normShims, [System.StringComparison]::OrdinalIgnoreCase) -or $expandedCmp.Equals($normShims, [System.StringComparison]::OrdinalIgnoreCase)) {
        $changed = $true
      } else {
        $kept.Add($part)
      }
    }
    if (-not $changed) { return }

    $nextPath = [string]::Join(';', $kept.ToArray())
    $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    try {
      if ($regKey.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::String -and $nextPath.IndexOf('%') -lt 0) {
        $kind = [Microsoft.Win32.RegistryValueKind]::String
      }
    } catch {}
    $regKey.SetValue('Path', $nextPath, $kind)

    if (-not $SkipBroadcast) {
      try {
        if (-not ('GuardInstEnvNotify.Native' -as [type])) {
          Add-Type -Namespace 'GuardInstEnvNotify' -Name 'Native' -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern System.IntPtr SendMessageTimeoutW(System.IntPtr hWnd, uint Msg, System.IntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.IntPtr lpdwResult);'
        }
        $outRes = [System.IntPtr]::Zero
        [GuardInstEnvNotify.Native]::SendMessageTimeoutW([System.IntPtr]0xffff, 0x001A, [System.IntPtr]::Zero, 'Environment', 0x0002, 1500, [ref]$outRes) | Out-Null
      } catch {}
    }
  } finally {
    $regKey.Dispose()
  }
}

function Remove-AutoLaunchEntries([string]$TaskName, [string]$RunRegSubKey, [string]$RunValueName, [bool]$SkipTaskDelete) {
  if (-not $SkipTaskDelete -and -not [string]::IsNullOrWhiteSpace($TaskName)) {
    try {
      $schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
      if (-not (Test-Path -LiteralPath $schtasks)) { $schtasks = 'schtasks.exe' }
      & $schtasks /Delete /TN $TaskName /F *> $null
    } catch {}
  }

  if ([string]::IsNullOrWhiteSpace($RunRegSubKey)) { $RunRegSubKey = 'Software\Microsoft\Windows\CurrentVersion\Run' }
  if ([string]::IsNullOrWhiteSpace($RunValueName)) { $RunValueName = 'ProxyRegionGuard' }
  try {
    $rk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RunRegSubKey, $true)
    if ($rk) {
      try {
        if ($null -ne $rk.GetValue($RunValueName, $null)) {
          $rk.DeleteValue($RunValueName, $false)
        }
      } finally { $rk.Dispose() }
    }
  } catch {}
}

function Remove-UserDataEntries([string]$UserDataDir, [bool]$PurgeAll) {
  $normUserData = Resolve-CanonicalPath $UserDataDir
  if (-not $normUserData -or -not (Test-Path -LiteralPath $normUserData)) { return }

  if ($PurgeAll) {
    Remove-Item -LiteralPath $normUserData -Recurse -Force
    if (Test-Path -LiteralPath $normUserData) {
      throw "未能彻底删除用户数据目录：$normUserData"
    }
    return
  }

  # 保留个人配置时，仍必须清除运行态垫片、helper 与缓存，防止留下失效终端拦截与锁文件
  foreach ($rel in @('shims', 'bin', 'updates', 'cli-session-endpoint.json', 'lockfile')) {
    $target = Join-Path $normUserData $rel
    if (Test-Path -LiteralPath $target) {
      Remove-Item -LiteralPath $target -Recurse -Force
    }
  }
}

$action = [string]$env:GUARD_INST_ACTION
$appDir = [string]$env:GUARD_INST_APP_DIR
$userDataDir = [string]$env:GUARD_INST_USER_DATA_DIR
$purgeData = ($env:GUARD_INST_PURGE_DATA -eq '1')
$envRegSubKey = if ($env:GUARD_INST_ENV_REG_SUBKEY) { [string]$env:GUARD_INST_ENV_REG_SUBKEY } else { 'Environment' }
$runRegSubKey = if ($env:GUARD_INST_RUN_REG_SUBKEY) { [string]$env:GUARD_INST_RUN_REG_SUBKEY } else { 'Software\Microsoft\Windows\CurrentVersion\Run' }
$taskName = if ($env:GUARD_INST_TASK_NAME) { [string]$env:GUARD_INST_TASK_NAME } else { 'ProxyRegionGuard' }
$runValueName = if ($env:GUARD_INST_RUN_VALUE_NAME) { [string]$env:GUARD_INST_RUN_VALUE_NAME } else { 'ProxyRegionGuard' }
$skipBroadcast = ($env:GUARD_INST_SKIP_BROADCAST -eq '1')
$skipTaskDelete = ($env:GUARD_INST_SKIP_TASK_DELETE -eq '1')

switch ($action) {
  'stop-processes' {
    Stop-OwnedProcesses $appDir $userDataDir
  }
  'cleanup-uninstall' {
    Stop-OwnedProcesses $appDir $userDataDir
    Remove-AutoLaunchEntries $taskName $runRegSubKey $runValueName $skipTaskDelete
    if ($userDataDir) {
      Remove-DirFromUserPath (Join-Path (Resolve-CanonicalPath $userDataDir) 'shims') $envRegSubKey $skipBroadcast
      Remove-UserDataEntries $userDataDir $purgeData
    }
  }
  default {
    throw "未知的安装器操作动作: $action"
  }
}
