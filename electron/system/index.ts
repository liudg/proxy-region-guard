export {
  resolveWindowsPowerShellExe,
  quoteWindowsArg,
  quoteWindowsCommandLine,
} from './winShell';

export { configureAppUserData } from './appIdentity';

export {
  ELEVATED_RELAUNCH_FLAG,
  isRunningAsWindowsAdmin,
  tryRelaunchAsWindowsAdmin,
} from './adminElevation';

export {
  AUTOSTART_ARG,
  SILENT_TRAY_ARG,
  AUTOSTART_LOGON_DELAY,
  type LaunchTarget,
  isLaunchedFromAutoStart,
  shouldStartSilentlyInTray,
  buildScheduledTaskXml,
  applyAutoLaunchSetting,
  readSystemAutoLaunchEnabled,
  reconcileAutoLaunchOnStartup,
} from './autoLaunch';

export { DEFAULT_CONFIG, ConfigStore } from './configStore';
export { GeoIpService } from './geoipService';

export {
  type ProcessKillReport,
  type RunningProcEntry,
  type CachedProcessSnapshot,
  type PidKillTarget,
  type Win32ProcessIdentityDetail,
  canonicalizeWinFsPathLower,
  getIsolatedTestProcessScopeRoot,
  isProcessWithinTestScope,
  isPidAlive,
  queryWin32ProcessDetailsBatch,
  decodeWinConsoleBuffer,
  getCachedRunningProcessesSnapshot,
  parseTasklistCsvOutput,
  listRunningProcesses,
  isProtectedSystemOrInfraImage,
  terminateProtectedProcesses,
  terminateProcessesByPids,
  terminateVerifiedPidsSync,
  mergeKillReports,
  assertProcessesStopped,
  spawnDetachedWithProxyCheck,
} from './processGuard';

export {
  type SystemProxyState,
  readWindowsSystemProxy,
  getNetworkInterfaceFingerprint,
} from './systemProxy';

export {
  type WindowsLocaleReadOptions,
  parseRegSzValue,
  parseWindowsGeoRegionCode,
  createUnreadableWindowsLocaleState,
  readWindowsLocaleState,
  applyWindowsTimeZoneAndRegion,
  queryExactExitIanaTimeZone,
} from './winSystemLocale';

export {
  type ClaudeProcessInspection,
  type InspectClaudeProcessesOptions,
  CLAUDE_DESKTOP_HELPER_PATTERNS,
  CLAUDE_DESKTOP_PROCESS_PATTERNS,
  tokenizeWinCommandLine,
  extractNodeRuntimeEntryScript,
  isClaudeCodeRuntimeCommandLine,
  markClaudeLaunchedByGuard,
  getLaunchedClaudePort,
  fileOrReparseExists,
  detectClaudeInstallation,
  areAnyPidsAlive,
  inspectClaudeProcesses,
  countRunningClaudeProcesses,
  terminateClaudeDesktopProcessesSync,
  spawnClaudeWithDedicatedProxy,
} from './claudeController';

export {
  ANTIGRAVITY_PROCESS_PATTERNS,
  markAntigravityLaunchedByGuard,
  detectAntigravityInstallation,
  inspectRunningAntigravityProcesses,
  terminateAntigravityProcessesVerified,
  assertAntigravityProcessesStopped,
  spawnAntigravityWithDedicatedProxy,
} from './antigravityController';
