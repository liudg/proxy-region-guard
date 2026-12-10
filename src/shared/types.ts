export type GuardStatus = 'checking' | 'unset' | 'ok' | 'mismatch' | 'error';
export type PrivateChannelId = 'claude' | 'antigravity';
export type ThemeMode = 'system' | 'light' | 'dark';
export type UpdateStatus = 'idle' | 'checking' | 'up-to-date' | 'available' | 'downloading' | 'downloaded' | 'applying' | 'error';
export type UpdateDeliveryMode = 'asar' | 'full-zip';
export type NodeQualityLevel = 'sampling' | 'stable' | 'changed' | 'hopping';

export interface NodeQualitySample {
  ip: string;
  checkedAt: number;
  latencyMs: number;
  splitExitIp?: string;
}

export interface NodeQualityIpStat {
  ip: string;
  count: number;
  lastSeenAt: number;
}

export interface NodeQualitySummary {
  level: NodeQualityLevel;
  sampleCount: number;
  distinctIpCount: number;
  ipChangeCount: number;
  avgLatencyMs: number | null;
  lastCheckedAt: number | null;
  hasSplitExit: boolean;
  samples: NodeQualitySample[];
  ipStats: NodeQualityIpStat[];
}

export interface NodePickerQualityBadge {
  level: NodeQualityLevel;
  sampleCount: number;
  distinctIpCount: number;
  ipChangeCount: number;
  lastCheckedAt: number;
}

export interface AppConfig {
  themeMode: ThemeMode;
  heartbeatIntervalSec: number;
  alertSoundEnabled: boolean;
  closeToTray: boolean;
  autoLaunch: boolean;
  selectedClashNode: string | null;
  selectedClashProfileUid: string | null;
  selectedClashProfileName: string | null;
  dedicatedProxyPort: number;
  claudeExePath: string;
  claudeCliEnabled: boolean;
  claudeExclusiveGuard: boolean;
  claudeLockExitIp: boolean;
  claudeForceIpv4: boolean;
  antigravityClashNode: string | null;
  antigravityClashProfileUid: string | null;
  antigravityClashProfileName: string | null;
  antigravityDedicatedPort: number;
  antigravityExePath: string;
  antigravityCliEnabled: boolean;
  autoCheckUpdates: boolean;
  useUpdateMirrorFallback: boolean;
}

export interface WindowsLocaleState {
  timeZoneId: string;
  timeZoneDisplayName: string;
  regionCode: string;
  regionName: string;
  readError?: string | null;
}

export interface ClashProxyNodeOption {
  name: string; type: string; isGroup: boolean; server?: string; port?: number;
  profileUid?: string; profileName?: string; now?: string; delay?: number; alive?: boolean;
}

export interface ClashProfileGroupOption {
  uid: string; name: string; type: string; isActive: boolean; nodeCount: number; updatedAt?: number; nodes: ClashProxyNodeOption[];
}

export interface ClashRuntimeInfo {
  connected: boolean; error: string | null; tunEnabled: boolean | null; catalogErrors: string[];
  source: string; mode: string; mixedPort: number | null; activeNode: string | null;
  activeProfileUid: string | null; activeProfileName: string | null; nodeChain: string[];
  availableNodes: ClashProxyNodeOption[]; profileGroups: ClashProfileGroupOption[];
}

export interface PrivateChannelState {
  phase: 'idle' | 'starting' | 'ready' | 'recovering' | 'error';
  pid: number | null; port: number | null; nodeName: string | null; profileUid: string | null; profileName: string | null;
  generation: number; error: string | null; verificationError: string | null;
  sourceStatus: 'current' | 'changed' | 'missing' | 'unknown'; sourceError: string | null;
  restartAttempts: number; nextRetryAt: number | null;
}

export interface ProbeResult {
  ip: string; countryCode: string; countryName: string; edgeLoc?: string; viaChannel: string; latencyMs: number; checkedAt: number;
  googleCountryCode?: string; googleCountryName?: string; googleAiSupported?: boolean;
  claudeTraceLoc?: string; claudeTraceIp?: string; claudeTraceCountryCode?: string; claudeTraceError?: string; claudeTraceCheckedAt?: number;
  regionMismatchDetail?: string | null;
}

export interface ClaudeVerificationFailure { startedAt: number; reason: string; }

export interface ClaudeRuntimeState {
  detectedExePath: string | null;
  installType: 'msix-alias' | 'msix-direct' | 'squirrel' | 'custom' | 'not-found';
  running: boolean; processCount: number; desktopRunning: boolean; desktopProcessCount: number; cliSessionCount: number;
  authorizedSession: boolean; envReady: boolean; guardBlockReason: string | null; canLaunch: boolean; launchBlockReason: string | null;
  threeWayMatched: boolean; proxyCountryCode: string | null; proxyCountryName: string | null;
  winRegionMatched: boolean; winTimeZoneMatched: boolean; isProbingNode: boolean; nodeProbe: ProbeResult | null; nodeProbeError: string | null;
  verificationFailure: ClaudeVerificationFailure | null; lastVerificationSuccessAt: number | null; lockedSessionIp: string | null;
  nodeQuality?: NodeQualitySummary | null;
}

export interface AntigravityRuntimeState {
  detectedExePath: string | null; installType: 'standard' | 'custom' | 'not-found';
  running: boolean; uiProcessCount: number; languageServerCount: number; totalProcessCount: number; cliSessionCount: number;
  proxiedSession: boolean; canLaunch: boolean; launchHint: string | null;
  isProbingNode: boolean; nodeProbe: ProbeResult | null; nodeProbeError: string | null;
  nodeQuality?: NodeQualitySummary | null;
}

export interface CliCommandStatusItem {
  command: string; channel: PrivateChannelId; enabled: boolean; shimReady: boolean;
  detectedTargetPath: string | null; shadowedByPath?: string | null; activeSessions: number;
}

export interface CliProtectionState {
  shimsDir: string; userPathRegistered: boolean; pathSyncError: string | null;
  claudeCli: CliCommandStatusItem; antigravityCli: CliCommandStatusItem;
}

export interface GuardEventLog { id: string; timestamp: number; level: 'info' | 'success' | 'warn' | 'danger'; message: string; }

export interface AlertPayload {
  source?: 'claude' | 'system';
  alertType: 'mismatch' | 'ip-change' | 'disconnect' | 'locale-mismatch' | 'unauthorized-launch' | 'verification-unavailable' | 'tun-enabled' | 'kernel-error' | 'recovered';
  expectedCode: string | null; expectedName: string | null; expectedIp?: string | null;
  actualCode: string | null; actualName: string | null; actualIp: string | null;
  edgeLoc?: string; viaChannel?: string; activeNode?: string | null;
  triggerReason: string; errorDetail?: string; killedProcesses?: string[]; killError?: string;
  sysRegionCode?: string; sysRegionName?: string; sysTimeZoneDisplay?: string;
  soundEnabled: boolean; timestamp: number;
}

export interface UpdateStateSnapshot {
  currentVersion: string; electronVersion: string; isPackaged: boolean; status: UpdateStatus; hasUpdate: boolean;
  latestVersion: string | null; publishedAt: string | null; releaseNotes: string | null;
  deliveryMode: UpdateDeliveryMode | null; includeMmdbUpdate: boolean;
  downloadTotalBytes: number | null; downloadedBytes: number; progressPercent: number | null;
  signatureVerified: boolean; lastCheckedAt: number | null; lastSuccessfulCheckAt: number | null;
  viaChannel: string | null; error: string | null; releasePageUrl: string;
}

export interface AppStateSnapshot {
  status: GuardStatus; isSyncingLocale: boolean; config: AppConfig; winLocale: WindowsLocaleState; clashInfo: ClashRuntimeInfo;
  privateChannels: Record<PrivateChannelId, PrivateChannelState>; claudeState: ClaudeRuntimeState; antigravityState: AntigravityRuntimeState;
  cliState: CliProtectionState; updateState: UpdateStateSnapshot; geoDbSource: string; logs: GuardEventLog[];
  nodeQualityIndex?: Record<string, NodePickerQualityBadge>;
}

export interface ActionStateResult { ok: boolean; message: string; state: AppStateSnapshot; }
export type UpdateActionResult = ActionStateResult;
export type ClaudeLaunchResult = ActionStateResult;
export type AntigravityLaunchResult = ActionStateResult;
export interface LocaleSyncResult extends ActionStateResult { killedProcesses: string[]; }
export interface UpdateConfigOptions { confirmTerminateClaude?: boolean; }

export interface GuardBridgeAPI {
  getState: () => Promise<AppStateSnapshot>;
  updateConfig: (partial: Partial<AppConfig>, options?: UpdateConfigOptions) => Promise<AppStateSnapshot>;
  clearLogs: () => Promise<AppStateSnapshot>;
  syncSystemLocaleToClaude: () => Promise<LocaleSyncResult>;
  restoreDefaultChinaLocale: () => Promise<LocaleSyncResult>;
  refreshCliState: () => Promise<AppStateSnapshot>;
  selectClashNode: (nodeName: string | null, profileUid?: string | null) => Promise<AppStateSnapshot>;
  probeClaudeNode: (reason?: string) => Promise<AppStateSnapshot>;
  launchClaude: () => Promise<ClaudeLaunchResult>;
  terminateClaudeNow: () => Promise<ClaudeLaunchResult>;
  browseClaudeExe: () => Promise<AppStateSnapshot>;
  selectAntigravityClashNode: (nodeName: string | null, profileUid?: string | null) => Promise<AppStateSnapshot>;
  probeAntigravityNode: () => Promise<AppStateSnapshot>;
  launchAntigravity: () => Promise<AntigravityLaunchResult>;
  terminateAntigravityNow: () => Promise<AntigravityLaunchResult>;
  browseAntigravityExe: () => Promise<AppStateSnapshot>;
  applyNodeUpdate: (channel: PrivateChannelId) => Promise<AppStateSnapshot>;
  restartPrivateKernel: (channel: PrivateChannelId) => Promise<AppStateSnapshot>;
  checkForUpdates: () => Promise<UpdateActionResult>;
  downloadUpdate: () => Promise<UpdateActionResult>;
  applyUpdateNow: (allowTerminateClaude?: boolean) => Promise<UpdateActionResult>;
  openReleasePage: () => Promise<void>;
  minimizeMain: () => void;
  closeMain: () => void;
  openMainFromAlert: () => void;
  dismissAlert: () => void;
  getAlertData: () => Promise<AlertPayload | null>;
  onStateChanged: (cb: (state: AppStateSnapshot) => void) => () => void;
  onAlertData: (cb: (payload: AlertPayload) => void) => () => void;
  onOpenUpdateModal: (cb: (opts: { confirmClaude?: boolean }) => void) => () => void;
}

declare global { interface Window { guardAPI: GuardBridgeAPI; } }
