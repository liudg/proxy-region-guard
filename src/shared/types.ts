export type GuardStatus =
  | 'checking'   // 正在校验或探测通道
  | 'unset'      // 尚未配置代理节点
  | 'ok'         // 已配置通道正常就绪（正常 🟢）
  | 'mismatch'   // Claude 节点地区与系统时区/区域不一致（待处理 🔴）
  | 'error';     // 私有内核异常或连接不可用（异常 🔴）

export interface AppConfig {
  heartbeatIntervalSec: number; // 0 = 仅本地事件触发, >0 = Claude 运行期心跳秒数
  alertSoundEnabled: boolean;   // 全局警告弹窗提示音开关
  closeToTray: boolean;
  autoLaunch: boolean;

  // Claude 守护配置（Claude Desktop + 终端 claude CLI 共用）
  selectedClashNode: string | null;        // 选定的指定 Clash 节点名称
  selectedClashProfileUid: string | null;  // 选定节点所属的 Clash 订阅组 UID（支持跨订阅固定）
  selectedClashProfileName: string | null; // 选定节点所属的 Clash 订阅组名称
  dedicatedProxyPort: number;              // 本地独立专属代理端口（默认 27897）
  claudeExePath: string;                   // 自定义 Claude Desktop 启动路径（留空则自动探测）
  claudeCliEnabled: boolean;               // 是否接管终端 claude 命令（Claude Code）
  claudeExclusiveGuard: boolean;           // 唯一受管守护：拦截未受管外部启动（覆盖桌面端与绕过垫片的外部 CLI）
  claudeLockExitIp: boolean;               // 会话出口 IP 锁定：运行期 claude.ai 识别出口 IP 变更即熔断
  claudeForceIpv4: boolean;                // 强制 Claude 专属通道仅走 IPv4 出站（防止双栈节点 IPv4/IPv6 漂移）

  // 专属代理通道配置（Antigravity 桌面版 + 非 Claude Agent CLI 共用，纯代理绑定，不锁时区不强杀）
  antigravityClashNode: string | null;        // 独立指定的 Clash 节点名称
  antigravityClashProfileUid: string | null;  // 选定节点所属的 Clash 订阅组 UID
  antigravityClashProfileName: string | null; // 选定节点所属的 Clash 订阅组名称
  antigravityDedicatedPort: number;           // 独立专属本地代理端口（默认 27898）
  antigravityExePath: string;                 // 自定义 Antigravity.exe 启动路径（留空则自动探测）
  dedicatedCliCommands: string[];             // 启用接管的非 Claude CLI 命令列表（如 ['codex', 'gemini', 'agy']）

  // 版本更新配置
  autoCheckUpdates: boolean;                  // 启动与唤起主窗口时按需检查更新（30 分钟冷却），正式版自动预下载增量包
  useUpdateMirrorFallback: boolean;           // GitHub 直连与代理失败时允许经由镜像加速下载（强制公钥验签）
}

export interface WindowsLocaleState {
  timeZoneId: string;           // 例如 "China Standard Time"
  timeZoneDisplayName: string;  // 例如 "(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"
  regionCode: string;           // 例如 "CN", "US"
  regionName: string;           // 例如 "中国", "美国"
  readError?: string | null;    // 最近一次系统时区/区域读取失败原因（正常时为空）
}

export interface ClashProxyNodeOption {
  name: string;
  type: string;
  isGroup: boolean;
  server?: string;
  port?: number;
  profileUid?: string;
  profileName?: string;
  now?: string;
  delay?: number;
  alive?: boolean;
}

export interface ClashProfileGroupOption {
  uid: string;
  name: string;
  type: string;          // remote / local / merge / runtime
  isActive: boolean;     // 是否为当前 Clash Verge 激活的订阅组
  nodeCount: number;
  updatedAt?: number;
  nodes: ClashProxyNodeOption[];
}

export interface ClashRuntimeInfo {
  connected: boolean;
  error: string | null;
  tunEnabled: boolean | null;
  catalogErrors: string[];
  source: string;         // 例如: "Clash Verge (Pipe)" 或 "Clash (127.0.0.1:9097)"
  mode: string;           // rule / global / direct
  mixedPort: number | null;
  activeNode: string | null;
  activeProfileUid: string | null;
  activeProfileName: string | null;
  nodeChain: string[];    // 完整节点选择链
  availableNodes: ClashProxyNodeOption[];   // 汇总的所有可选具体节点列表
  profileGroups: ClashProfileGroupOption[]; // 按 Clash 订阅组分类的节点列表
}

export type PrivateChannelId = 'claude' | 'antigravity';
export interface PrivateChannelState {
  phase: 'idle' | 'starting' | 'ready' | 'recovering' | 'error';
  pid: number | null;
  port: number | null;
  nodeName: string | null;
  profileUid: string | null;
  profileName: string | null;
  generation: number;
  error: string | null;
  verificationError: string | null;
  sourceStatus: 'current' | 'changed' | 'missing' | 'unknown';
  sourceError: string | null;
  restartAttempts: number;
  nextRetryAt: number | null;
}

export interface ProbeResult {
  ip: string;
  countryCode: string;    // 离线 GeoIP mmdb 解析出的权威 ISO 国家代码，如 "US"
  countryName: string;    // 中文名称，如 "美国"
  edgeLoc?: string;       // Cloudflare Trace 边缘路由位置
  viaChannel: string;     // 本次检测实际使用的通道说明
  latencyMs: number;
  checkedAt: number;
  // 目标服务地区校验，包含启动检查、心跳和运行期复核
  googleCountryCode?: string;     // Google GFE 内部识别的国家/地区代码
  googleCountryName?: string;     // Google 识别地区中文名
  googleAiSupported?: boolean;    // NotebookLM 地区可用性探测结果
  claudeTraceLoc?: string;        // claude.ai/cdn-cgi/trace 边缘识别的国家代码
  claudeTraceIp?: string;         // claude.ai 看到的实际出口 IP
  claudeTraceCountryCode?: string; // claudeTraceIp 的离线 GeoIP 归属国家代码
  claudeTraceError?: string;      // Claude 请求或地区解析失败的具体原因
  claudeTraceCheckedAt?: number;  // 实际取得 Claude 地区结果的时间
  regionMismatchDetail?: string | null; // 当发现送中/假地区或分流不一致时的详细告警说明
}

export interface ClaudeVerificationFailure {
  startedAt: number;
  reason: string;
}

export interface ClaudeRuntimeState {
  detectedExePath: string | null;
  installType: 'msix-alias' | 'msix-direct' | 'squirrel' | 'custom' | 'not-found';
  running: boolean;               // 桌面端或终端 claude CLI 任一正在运行
  processCount: number;           // 活跃桌面进程 + 受管 CLI 会话总数
  desktopRunning: boolean;        // Claude Desktop 是否正在运行
  desktopProcessCount: number;    // Claude Desktop UI 进程数
  cliSessionCount: number;        // 正在受控运行的 claude CLI 会话数
  authorizedSession: boolean;     // 当前是否存在已授权会话（桌面或 CLI）
  envReady: boolean;              // 节点通道与三重环境校验是否全部通过（CLI 可直接运行）
  guardBlockReason: string | null; // 通道或三重环境校验未通过原因（不含桌面客户端是否安装）
  canLaunch: boolean;             // 是否可点击启动 Claude Desktop（envReady 且存在桌面客户端）
  launchBlockReason: string | null;
  threeWayMatched: boolean;       // 指定代理地区 == 系统区域 == 系统时区
  proxyCountryCode: string | null;
  proxyCountryName: string | null;
  winRegionMatched: boolean;
  winTimeZoneMatched: boolean;
  isProbingNode: boolean;         // 是否正在独立探测所选节点的出口信息
  nodeProbe: ProbeResult | null;  // 所选节点的独立出口 IP 与国家
  nodeProbeError: string | null;  // 节点独立探测失败提示
  verificationFailure: ClaudeVerificationFailure | null;
  lastVerificationSuccessAt: number | null;
  lockedSessionIp: string | null; // 当前会话锁定的初始 Claude 出口 IP
}

export interface AntigravityRuntimeState {
  detectedExePath: string | null;
  installType: 'standard' | 'custom' | 'not-found';
  running: boolean;
  uiProcessCount: number;         // Antigravity.exe 进程数量
  languageServerCount: number;    // language_server*.exe 进程数量
  totalProcessCount: number;      // 关联进程总数
  proxiedSession: boolean;        // 当前运行的实例是否已注入专属代理参数
  canLaunch: boolean;             // 是否满足启动条件（存在可执行文件 + 已选节点 + 专属端口就绪）
  launchHint: string | null;      // 未满足启动条件时的操作指引（非告警）
  isProbingNode: boolean;         // 是否正在探测所选节点的出口信息
  nodeProbe: ProbeResult | null;  // 所选节点的出口 IP 与国家（纯展示）
  nodeProbeError: string | null;  // 节点探测失败提示（纯展示）
}

export interface CliCommandStatusItem {
  command: string;
  channel: PrivateChannelId;
  enabled: boolean;
  shimReady: boolean;
  detectedTargetPath: string | null;
  shadowedByPath?: string | null;
  activeSessions: number;
}

export interface CliProtectionState {
  shimsDir: string;
  userPathRegistered: boolean;
  pathSyncError: string | null;
  claudeCli: CliCommandStatusItem;
  dedicatedClis: CliCommandStatusItem[];
  totalDedicatedActiveSessions: number;
}

export interface GuardEventLog {
  id: string;
  timestamp: number;
  level: 'info' | 'success' | 'warn' | 'danger';
  message: string;
}

export interface AlertPayload {
  source?: 'claude' | 'system';
  alertType:
    | 'mismatch'
    | 'ip-change'
    | 'disconnect'
    | 'locale-mismatch'
    | 'unauthorized-launch'
    | 'verification-unavailable'
    | 'tun-enabled'
    | 'kernel-error'
    | 'recovered';
  expectedCode: string | null;
  expectedName: string | null;
  expectedIp?: string | null;
  actualCode: string | null;
  actualName: string | null;
  actualIp: string | null;
  edgeLoc?: string;
  viaChannel?: string;
  activeNode?: string | null;
  triggerReason: string;
  errorDetail?: string;
  killedProcesses?: string[];
  killError?: string;
  sysRegionCode?: string;
  sysRegionName?: string;
  sysTimeZoneDisplay?: string;
  soundEnabled: boolean;
  timestamp: number;
}

export type UpdateStatus =
  | 'idle'
  | 'checking'
  | 'up-to-date'
  | 'available'
  | 'downloading'
  | 'downloaded'
  | 'applying'
  | 'error';

export type UpdateDeliveryMode = 'asar' | 'full-zip';

export interface UpdateStateSnapshot {
  currentVersion: string;
  electronVersion: string;
  isPackaged: boolean;
  status: UpdateStatus;
  hasUpdate: boolean;
  latestVersion: string | null;
  publishedAt: string | null;
  releaseNotes: string | null;
  deliveryMode: UpdateDeliveryMode | null;
  includeMmdbUpdate: boolean;
  downloadTotalBytes: number | null;
  downloadedBytes: number;
  progressPercent: number | null;
  signatureVerified: boolean;
  lastCheckedAt: number | null;
  lastSuccessfulCheckAt: number | null;
  viaChannel: string | null;
  error: string | null;
  releasePageUrl: string;
}

export interface UpdateActionResult {
  ok: boolean;
  message: string;
  state: AppStateSnapshot;
}

export interface AppStateSnapshot {
  status: GuardStatus;
  isSyncingLocale: boolean;
  config: AppConfig;
  winLocale: WindowsLocaleState;
  clashInfo: ClashRuntimeInfo;
  privateChannels: Record<PrivateChannelId, PrivateChannelState>;
  claudeState: ClaudeRuntimeState;
  antigravityState: AntigravityRuntimeState;
  cliState: CliProtectionState;
  updateState: UpdateStateSnapshot;
  geoDbSource: string;
  logs: GuardEventLog[];
}

export interface LocaleSyncResult {
  ok: boolean;
  message: string;
  killedProcesses: string[];
  state: AppStateSnapshot;
}

export interface ClaudeLaunchResult {
  ok: boolean;
  message: string;
  state: AppStateSnapshot;
}

export interface AntigravityLaunchResult {
  ok: boolean;
  message: string;
  state: AppStateSnapshot;
}

export interface UpdateConfigOptions {
  confirmTerminateClaude?: boolean;
}

export interface GuardBridgeAPI {
  getState: () => Promise<AppStateSnapshot>;
  updateConfig: (
    partial: Partial<AppConfig>,
    options?: UpdateConfigOptions
  ) => Promise<AppStateSnapshot>;
  clearLogs: () => Promise<AppStateSnapshot>;
  syncSystemLocaleToClaude: () => Promise<LocaleSyncResult>;
  restoreDefaultChinaLocale: () => Promise<LocaleSyncResult>;
  refreshCliState: () => Promise<AppStateSnapshot>;
  // Claude 守护控制
  selectClashNode: (
    nodeName: string | null,
    profileUid?: string | null
  ) => Promise<AppStateSnapshot>;
  probeClaudeNode: (reason?: string) => Promise<AppStateSnapshot>;
  launchClaude: () => Promise<ClaudeLaunchResult>;
  terminateClaudeNow: () => Promise<ClaudeLaunchResult>;
  browseClaudeExe: () => Promise<AppStateSnapshot>;
  // 专属代理通道（Antigravity & CLI）控制
  selectAntigravityClashNode: (
    nodeName: string | null,
    profileUid?: string | null
  ) => Promise<AppStateSnapshot>;
  probeAntigravityNode: () => Promise<AppStateSnapshot>;
  launchAntigravity: () => Promise<AntigravityLaunchResult>;
  terminateAntigravityNow: () => Promise<AntigravityLaunchResult>;
  browseAntigravityExe: () => Promise<AppStateSnapshot>;
  applyNodeUpdate: (channel: PrivateChannelId) => Promise<AppStateSnapshot>;
  restartPrivateKernel: (channel: PrivateChannelId) => Promise<AppStateSnapshot>;
  // 版本更新控制
  checkForUpdates: () => Promise<UpdateActionResult>;
  downloadUpdate: () => Promise<UpdateActionResult>;
  applyUpdateNow: (allowTerminateClaude?: boolean) => Promise<UpdateActionResult>;
  openReleasePage: () => Promise<void>;
  // 窗口控制（主面板与自绘警告窗通用）
  minimizeMain: () => void;
  closeMain: () => void;
  openMainFromAlert: () => void;
  dismissAlert: () => void;
  getAlertData: () => Promise<AlertPayload | null>;
  // 事件订阅
  onStateChanged: (cb: (state: AppStateSnapshot) => void) => () => void;
  onAlertData: (cb: (payload: AlertPayload) => void) => () => void;
  onOpenUpdateModal: (cb: (opts: { confirmClaude?: boolean }) => void) => () => void;
}

declare global {
  interface Window {
    guardAPI: GuardBridgeAPI;
  }
}
