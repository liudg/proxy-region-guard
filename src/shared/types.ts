export type ProxyMode = 'auto' | 'manual' | 'direct';
export type ManualProxyProtocol = 'http' | 'socks5';

export type GuardStatus =
  | 'checking'   // 正在检测中
  | 'unset'      // 已获取当前地区，尚未设置默认地区
  | 'ok'         // 当前地区与默认地区、系统时区/区域一致（正常 🟢）
  | 'mismatch'   // 当前地区与默认地区或系统时区/区域不一致（异常 🔴）
  | 'error';     // 代理连接失败 / 超时（异常 🔴）

export interface AppConfig {
  defaultCountryCode: string | null;
  defaultCountryName: string | null;
  proxyMode: ProxyMode;
  manualProxy: {
    protocol: ManualProxyProtocol;
    host: string;
    port: number;
  };
  heartbeatIntervalSec: number; // 0 = 仅事件触发, >0 = 心跳秒数
  customProbeUrl: string;
  alertSoundEnabled: boolean;   // 全局警告弹窗提示音开关
  alertOnDisconnect: boolean;   // 实时监控代理断连/超时弹窗报警子开关
  monitorAlertEnabled: boolean; // 实时监控（含联动进程强杀）异常弹窗告警总开关
  closeToTray: boolean;
  autoLaunch: boolean;

  // 进程守护配置
  killProcessesEnabled: boolean;       // 总开关：异常时自动强杀配置的进程
  killOnDisconnect: boolean;           // 代理断连/超时同样强杀进程
  killOnLocaleMismatch: boolean;       // 系统时区/区域与代理保护地区不一致时同样强杀进程
  protectedProcessPatterns: string[];  // 手动输入的进程匹配规则列表（支持通配符如 claude*.exe 与正则）

  // Clash 指定代理节点与 Claude 专栏配置
  selectedClashNode: string | null;        // 选定的指定 Clash 节点名称
  selectedClashProfileUid: string | null;  // 选定节点所属的 Clash 订阅组 UID（支持跨订阅固定）
  selectedClashProfileName: string | null; // 选定节点所属的 Clash 订阅组名称
  dedicatedProxyPort: number;              // 为所选节点分配的本地独立专属代理端口（默认 27897）
  claudeExePath: string;                   // 自定义 Claude Desktop 启动路径（留空则自动探测）
  claudeExclusiveGuard: boolean;           // 唯一入口守护：禁止任何外部途径启动 Claude，不一致立杀
  claudeLockExitIp: boolean;               // 会话出口 IP 锁定：运行期 claude.ai 识别出口 IP 变更即强杀
  claudeForceIpv4: boolean;                // 强制 Claude 专属通道仅走 IPv4 出站（防止双栈节点 IPv4/IPv6 漂移）

  // Antigravity 启动器专栏配置（纯代理绑定，无监控/预警/强杀）
  antigravityClashNode: string | null;        // Antigravity 独立指定的 Clash 节点名称
  antigravityClashProfileUid: string | null;  // Antigravity 选定节点所属的 Clash 订阅组 UID（支持跨订阅固定）
  antigravityClashProfileName: string | null; // Antigravity 选定节点所属的 Clash 订阅组名称
  antigravityDedicatedPort: number;           // Antigravity 独立专属本地代理端口（默认 27898）
  antigravityExePath: string;                 // 自定义 Antigravity.exe 启动路径（留空则自动探测）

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
  nodeChain: string[];    // 完整节点选择链，如 ["节点选择", "自动选择", "🇺🇸 美国 01"]
  availableNodes: ClashProxyNodeOption[];   // 汇总的所有可选具体节点列表
  profileGroups: ClashProfileGroupOption[]; // 按 Clash 订阅组分类的节点列表（含所有未激活订阅）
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
  edgeLoc?: string;       // Cloudflare Trace 边缘路由位置（用于辅助识别广播 IP）
  viaChannel: string;     // 本次检测实际使用的通道说明
  latencyMs: number;
  checkedAt: number;
  // 目标服务地区校验，包含启动检查、心跳和运行期复核
  googleCountryCode?: string;     // Google GFE 内部识别的国家/地区代码，如 "JP" / "CN" / "HK"
  googleCountryName?: string;     // Google 识别地区中文名
  googleAiSupported?: boolean;    // NotebookLM 地区可用性探测结果（仅供参考，不代表 Antigravity 地区或账号资格）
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
  running: boolean;
  processCount: number;
  authorizedSession: boolean;     // 是否通过本程序 Claude 专栏验证并授权启动
  canLaunch: boolean;             // 当前是否满足启动前全部校验条件
  launchBlockReason: string | null;
  threeWayMatched: boolean;       // 指定代理地区 == 系统区域 == 系统时区
  proxyCountryCode: string | null;
  proxyCountryName: string | null;
  winRegionMatched: boolean;
  winTimeZoneMatched: boolean;
  isProbingNode: boolean;         // 是否正在独立探测所选节点的出口信息
  nodeProbe: ProbeResult | null;  // 所选节点的独立出口 IP 与国家（与实时监控解耦）
  nodeProbeError: string | null;  // 节点独立探测失败提示
  verificationFailure: ClaudeVerificationFailure | null;
  lastVerificationSuccessAt: number | null;
  lockedSessionIp: string | null; // 当前会话锁定的初始 Claude 出口 IP（开启锁定且会话已建立基线时非空）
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
  nodeProbe: ProbeResult | null;  // 所选节点的出口 IP 与国家（纯展示，不触发任何报警或拦截）
  nodeProbeError: string | null;  // 节点探测失败提示（纯展示）
}

export interface GuardEventLog {
  id: string;
  timestamp: number;
  level: 'info' | 'success' | 'warn' | 'danger';
  message: string;
}

export interface AlertPayload {
  source?: 'claude' | 'monitor' | 'system';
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
  isChecking: boolean;
  isSyncingLocale: boolean;
  config: AppConfig;
  winLocale: WindowsLocaleState;
  lastProbe: ProbeResult | null;
  lastError: string | null;
  clashInfo: ClashRuntimeInfo;
  privateChannels: Record<PrivateChannelId, PrivateChannelState>;
  claudeState: ClaudeRuntimeState;
  antigravityState: AntigravityRuntimeState;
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
  checkNow: (reason?: string) => Promise<AppStateSnapshot>;
  setDefaultCurrent: () => Promise<AppStateSnapshot>;
  setDefaultRegion: (code: string | null) => Promise<AppStateSnapshot>;
  updateConfig: (
    partial: Partial<AppConfig>,
    options?: UpdateConfigOptions
  ) => Promise<AppStateSnapshot>;
  clearLogs: () => Promise<AppStateSnapshot>;
  syncSystemLocaleToDefault: (targetSource?: 'monitor' | 'claude') => Promise<LocaleSyncResult>;
  restoreDefaultChinaLocale: () => Promise<LocaleSyncResult>;
  // Clash 指定节点 & Claude 专栏控制
  selectClashNode: (
    nodeName: string | null,
    profileUid?: string | null
  ) => Promise<AppStateSnapshot>;
  probeClaudeNode: (reason?: string) => Promise<AppStateSnapshot>;
  launchClaude: () => Promise<ClaudeLaunchResult>;
  terminateClaudeNow: () => Promise<ClaudeLaunchResult>;
  browseClaudeExe: () => Promise<AppStateSnapshot>;
  // Antigravity 启动器专栏控制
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
  acceptCurrentAsDefaultFromAlert: () => Promise<void>;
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
