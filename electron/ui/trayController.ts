import { app, dialog, Menu, nativeImage, NativeImage, Tray } from 'electron';
import { AppStateSnapshot, GuardStatus } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { GuardCoordinator } from '../guard';
import { applyAutoLaunchSetting, ConfigStore, isLaunchedFromAutoStart, shouldStartSilentlyInTray } from '../system';
import { UpdaterService } from '../updater';
import { TrayHealthManager } from './trayHealth';
import { MainWindowManager } from './windowManagers';

interface RgbaColor { r: number; g: number; b: number; }

const STATUS_PALETTE: Record<GuardStatus, { outer: RgbaColor; inner: RgbaColor }> = {
  ok: { outer: { r: 16, g: 185, b: 129 }, inner: { r: 5, g: 150, b: 105 } },
  mismatch: { outer: { r: 239, g: 68, b: 68 }, inner: { r: 220, g: 38, b: 38 } },
  error: { outer: { r: 245, g: 158, b: 11 }, inner: { r: 220, g: 38, b: 38 } },
  unset: { outer: { r: 59, g: 130, b: 246 }, inner: { r: 37, g: 99, b: 235 } },
  checking: { outer: { r: 99, g: 102, b: 241 }, inner: { r: 79, g: 70, b: 229 } },
};

const STATUS_LABEL_MAP: Record<AppStateSnapshot['status'], string> = {
  ok: '🟢 专属通道与守护正常',
  mismatch: '🔴 Claude 地区或时区待对齐',
  error: '🔴 专属代理通道连接异常',
  unset: '🔵 待选择专属代理节点',
  checking: '⏳ 正在校验专属通道...',
};

const iconCache = new Map<string, NativeImage>();

function distToSegment(px: number, py: number, x1: number, y1: number, x2: number, y2: number): number {
  const l2 = (x2 - x1) ** 2 + (y2 - y1) ** 2;
  if (l2 === 0) return Math.hypot(px - x1, py - y1);
  const t = Math.max(0, Math.min(1, ((px - x1) * (x2 - x1) + (py - y1) * (y2 - y1)) / l2));
  return Math.hypot(px - (x1 + t * (x2 - x1)), py - (y1 + t * (y2 - y1)));
}

function smoothCoverage(dist: number, radius: number, feather: number): number {
  return dist <= radius - feather ? 1 : dist >= radius + feather ? 0 : (radius + feather - dist) / (2 * feather);
}

function renderStatusBitmap(status: GuardStatus, size: number): Buffer {
  const bitmap = Buffer.alloc(size * size * 4), { outer, inner } = STATUS_PALETTE[status];
  const center = (size - 1) / 2, maxR = size * 0.45, ringR = size * 0.37;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const dx = x - center, dy = y - center, dist = Math.hypot(dx, dy);
      if (dist > maxR + 0.8) continue;
      const alpha = dist > maxR - 0.8 ? Math.max(0, Math.min(1, (maxR + 0.8 - dist) / 1.6)) : 1;
      const bt = dist > ringR ? 0 : Math.min(1, dist / maxR) * 0.7;
      let r = Math.round(outer.r + (inner.r - outer.r) * bt);
      let g = Math.round(outer.g + (inner.g - outer.g) * bt);
      let b = Math.round(outer.b + (inner.b - outer.b) * bt);
      if (dy < 0 && dist < ringR) {
        const gloss = Math.max(0, (-dy / ringR) * 0.18);
        r = Math.min(255, Math.round(r + (255 - r) * gloss));
        g = Math.min(255, Math.round(g + (255 - g) * gloss));
        b = Math.min(255, Math.round(b + (255 - b) * gloss));
      }
      const nx = dx / (size * 0.5), ny = dy / (size * 0.5);
      const cov = status === 'ok'
        ? smoothCoverage(Math.min(distToSegment(nx, ny, -0.34, 0.03, -0.08, 0.29), distToSegment(nx, ny, -0.08, 0.29, 0.38, -0.24)), 0.125, 0.055)
        : status === 'mismatch' || status === 'error'
          ? smoothCoverage(Math.min(distToSegment(nx, ny, 0, -0.38, 0, 0.08), Math.hypot(nx, ny - 0.33) - 0.02), 0.125, 0.055)
          : smoothCoverage(Math.hypot(nx, ny), 0.2, 0.055);
      if (cov > 0) {
        r = Math.round(r * (1 - cov) + 255 * cov);
        g = Math.round(g * (1 - cov) + 255 * cov);
        b = Math.round(b * (1 - cov) + 255 * cov);
      }
      const idx = (y * size + x) * 4, alphaByte = Math.round(alpha * 255);
      bitmap[idx] = Math.round((b * alphaByte) / 255);
      bitmap[idx + 1] = Math.round((g * alphaByte) / 255);
      bitmap[idx + 2] = Math.round((r * alphaByte) / 255);
      bitmap[idx + 3] = alphaByte;
    }
  }
  return bitmap;
}

export function createStatusTrayIcon(status: GuardStatus): NativeImage {
  const key = `tray:${status}`, cached = iconCache.get(key);
  if (cached) return cached;
  const img = nativeImage.createEmpty();
  for (const [scaleFactor, size] of [[1.0, 16], [1.5, 24], [2.0, 32]] as const) {
    img.addRepresentation({ scaleFactor, width: size, height: size, buffer: renderStatusBitmap(status, size) });
  }
  iconCache.set(key, img);
  return img;
}

export function createWindowAppIcon(status: GuardStatus): NativeImage {
  const key = `win:${status}`, cached = iconCache.get(key);
  if (cached) return cached;
  const img = nativeImage.createFromBitmap(renderStatusBitmap(status, 64), { width: 64, height: 64 });
  iconCache.set(key, img);
  return img;
}

export interface TrayControllerDeps {
  configStore: ConfigStore;
  coordinator: GuardCoordinator;
  updaterService: UpdaterService;
  mainWindows: MainWindowManager;
  isQuitting: () => boolean;
}

export class TrayController {
  private tray: Tray | null = null;
  private trayHealth: TrayHealthManager | null = null;
  private lastTrayMenuSignature = '';
  private lastAppliedStatus: GuardStatus | null = null;
  private lastAppliedTooltip = '';
  private latestTrayTooltip = '代理地区卫士 · 正在初始化...';

  constructor(private readonly deps: TrayControllerDeps) {}

  public setup(): void {
    this.tray = new Tray(createStatusTrayIcon('checking'));
    this.lastAppliedStatus = 'checking';
    this.latestTrayTooltip = '代理地区卫士 · 正在初始化...';
    this.lastAppliedTooltip = this.latestTrayTooltip;
    this.tray.setToolTip(this.latestTrayTooltip);
    this.tray.on('click', () => (this.deps.mainWindows.isFocusedVisible() ? this.deps.mainWindows.hideToTray() : this.deps.mainWindows.showMainWindow()));
    this.tray.on('double-click', () => this.deps.mainWindows.showMainWindow());
    this.refreshFromState(this.deps.coordinator.getSnapshot());

    this.trayHealth?.stop();
    this.trayHealth = new TrayHealthManager({
      isAutoStart: isLaunchedFromAutoStart(process.argv),
      getTooltip: () => this.latestTrayTooltip,
      onSyncTray: (healed) => {
        if (!this.tray || this.deps.isQuitting()) return;
        if (healed) {
          this.lastTrayMenuSignature = '';
          this.lastAppliedStatus = null;
          this.lastAppliedTooltip = '';
          this.refreshFromState(this.deps.coordinator.getSnapshot());
        } else if (this.lastAppliedTooltip !== this.latestTrayTooltip) {
          this.lastAppliedTooltip = this.latestTrayTooltip;
          this.tray.setToolTip(this.latestTrayTooltip);
        }
      },
      onHealed: () => this.deps.coordinator.recordExternalLog('info', '检测到系统托盘延迟就绪或资源管理器重启，已自动恢复任务栏托盘图标'),
      onStartupRetriesExhausted: (lastRes) => {
        if (this.deps.isQuitting() || !shouldStartSilentlyInTray(process.argv) || !lastRes.probeOk || lastRes.iconAlive || !lastRes.desktopInteractive) return;
        if (!this.deps.mainWindows.getWindow()) {
          this.deps.coordinator.recordExternalLog('warn', '系统托盘长时间未就绪，已自动打开主控制面板以防后台不可达');
          this.deps.mainWindows.showMainWindow();
        }
      },
    });
    this.trayHealth.start();
  }

  public checkContinuityFast(): void { this.trayHealth?.checkContinuityFast(); }
  public ensureHealthyOnHideToTray(): void { this.trayHealth?.ensureHealthyOnHideToTray(); }
  public stopHealth(): void { this.trayHealth?.stop(); }
  public destroy(): void { this.trayHealth?.stop(); this.tray?.destroy(); this.tray = null; }

  public refreshFromState(state: AppStateSnapshot): void {
    if (!this.tray) return;
    if (this.lastAppliedStatus !== state.status) {
      this.lastAppliedStatus = state.status;
      this.tray.setImage(createStatusTrayIcon(state.status));
      this.deps.mainWindows.updateIcon(state.status);
    }

    const profilePrefix = state.config.selectedClashProfileName || state.privateChannels.claude.profileName;
    const effectiveClaudeIp = state.claudeState.lockedSessionIp || state.claudeState.nodeProbe?.claudeTraceIp || state.claudeState.nodeProbe?.ip;
    const claudeProbeSuffix = state.claudeState.nodeProbe
      ? ` (${state.claudeState.nodeProbe.countryCode} · ${state.claudeState.lockedSessionIp ? `🔒${effectiveClaudeIp}` : effectiveClaudeIp})`
      : state.claudeState.lockedSessionIp ? ` (🔒${state.claudeState.lockedSessionIp})` : '';
    const claudeNodeText = state.config.selectedClashNode
      ? `Claude节点: ${profilePrefix ? `${profilePrefix} / ` : ''}${state.config.selectedClashNode}${claudeProbeSuffix}`
      : 'Claude节点: 未选择';

    const agProfilePrefix = state.config.antigravityClashProfileName || state.privateChannels.antigravity.profileName;
    const agNodeText = state.config.antigravityClashNode
      ? `专属代理: ${agProfilePrefix ? `${agProfilePrefix} / ` : ''}${state.config.antigravityClashNode}`
      : '专属代理: 未选择';

    const claudeSessionParts: string[] = [];
    if (state.claudeState.desktopRunning) claudeSessionParts.push('桌面端');
    if (state.claudeState.cliSessionCount > 0) claudeSessionParts.push(`CLI ×${state.claudeState.cliSessionCount}`);
    const claudeText = state.claudeState.running
      ? `Claude: 🟢 受控运行中 (${claudeSessionParts.join(' + ') || `${state.claudeState.processCount} 项`})`
      : state.claudeState.envReady ? 'Claude: 🟢 三重校验通过' : state.config.selectedClashNode ? 'Claude: 🔒 待通过校验' : 'Claude: 待选择节点';

    const agActiveParts: string[] = [];
    if (state.antigravityState.running) agActiveParts.push(state.antigravityState.proxiedSession ? 'Antigravity' : 'Antigravity(外启)');
    if (state.cliState.totalDedicatedActiveSessions > 0) agActiveParts.push(`CLI ×${state.cliState.totalDedicatedActiveSessions}`);
    const agText = agActiveParts.length > 0 ? `专属通道运行: ${agActiveParts.join(' + ')}` : state.privateChannels.antigravity.phase === 'ready' ? '专属通道: 🟢 已就绪' : '专属通道: 待配置';

    const updateTooltipText = state.updateState.hasUpdate && state.updateState.latestVersion
      ? state.updateState.status === 'downloaded' ? `✨ 新版 v${state.updateState.latestVersion} 已就绪 (可重启更新)` : `⬇️ 发现新版本 v${state.updateState.latestVersion}`
      : '';

    const tooltip = [
      `代理地区卫士 · ${STATUS_LABEL_MAP[state.status]}`, updateTooltipText, claudeNodeText, claudeText,
      agNodeText, agText, `系统区域: ${state.winLocale.regionName} (${state.winLocale.regionCode})`,
    ].filter(Boolean).join('\n');

    this.latestTrayTooltip = tooltip;
    if (this.lastAppliedTooltip !== tooltip) { this.lastAppliedTooltip = tooltip; this.tray.setToolTip(tooltip); }

    const claudeValid = Boolean(state.claudeState.proxyCountryCode && isValidIsoCountryCode(state.claudeState.proxyCountryCode));
    const syncTargetName = claudeValid ? state.claudeState.proxyCountryName || '' : '';
    const claudeActiveForUpdate = state.claudeState.running || state.claudeState.authorizedSession;
    const dlProgressBucket = state.updateState.status === 'downloading' ? String(Math.floor((state.updateState.progressPercent ?? 0) / 10)) : '';

    const menuSig = [
      state.status, claudeNodeText, agNodeText, state.winLocale.regionName, claudeText, agText,
      state.claudeState.canLaunch ? '1' : '0', state.claudeState.running ? '1' : '0', String(state.claudeState.cliSessionCount),
      claudeActiveForUpdate ? '1' : '0', state.antigravityState.canLaunch ? '1' : '0', state.antigravityState.running ? '1' : '0',
      state.antigravityState.proxiedSession ? '1' : '0', String(state.cliState.totalDedicatedActiveSessions),
      syncTargetName, state.isSyncingLocale ? '1' : '0', state.config.autoLaunch ? '1' : '0',
      state.updateState.status, state.updateState.hasUpdate ? '1' : '0', state.updateState.latestVersion || '', dlProgressBucket,
    ].join('|');
    if (menuSig === this.lastTrayMenuSignature) return;
    this.lastTrayMenuSignature = menuSig;

    const { coordinator, configStore, updaterService, mainWindows } = this.deps, upd = state.updateState;
    const updateMenuLabel =
      upd.status === 'applying' ? '🚀 正在重启并应用更新...'
      : upd.status === 'downloading' ? `⏳ 正在下载新版本${upd.latestVersion ? ` v${upd.latestVersion}` : ''} (${upd.progressPercent ?? 0}%)`
      : upd.status === 'checking' ? '🔄 正在检查版本更新...'
      : upd.status === 'downloaded' && upd.latestVersion ? (claudeActiveForUpdate ? `✨ 新版本 v${upd.latestVersion} 已就绪 (点击确认更新)` : `✨ 立即重启更新至 v${upd.latestVersion}`)
      : upd.hasUpdate && upd.latestVersion ? `⬇️ 发现新版本 v${upd.latestVersion} (点击查看)`
      : `检查版本更新 (v${upd.currentVersion})`;

    this.tray.setContextMenu(Menu.buildFromTemplate([
      { label: STATUS_LABEL_MAP[state.status], enabled: false },
      { label: claudeNodeText, enabled: false },
      { label: agNodeText, enabled: false },
      { label: `系统区域: ${state.winLocale.regionName} (${state.winLocale.regionCode})`, enabled: false },
      { type: 'separator' },
      {
        label: state.claudeState.desktopRunning ? '🟢 Claude Desktop 运行中 (点击重新唤起)' : state.claudeState.canLaunch ? '🤖 安全启动 Claude Desktop' : `🔒 启动 Claude Desktop (${state.claudeState.launchBlockReason || '条件未满足'})`,
        enabled: state.claudeState.canLaunch,
        click: () => void coordinator.launchClaudeFromGuard(),
      },
      ...(state.claudeState.running ? [{
        label: state.claudeState.cliSessionCount > 0 ? `🛑 立即终止全部 Claude 会话 (含 CLI ×${state.claudeState.cliSessionCount})` : '🛑 立即终止 Claude 进程',
        click: () => void coordinator.terminateClaudeManually(),
      }] : []),
      { type: 'separator' },
      {
        label: state.antigravityState.running
          ? (state.antigravityState.proxiedSession ? '🟢 Antigravity 代理运行中 (点击重启)' : '🔄 重启 Antigravity 以注入专属代理')
          : (state.antigravityState.canLaunch ? `🚀 启动 Antigravity (${state.config.antigravityClashNode})` : `🚀 启动 Antigravity (${state.antigravityState.launchHint || '待配置节点'})`),
        enabled: state.antigravityState.canLaunch,
        click: () => {
          if (state.antigravityState.running) {
            void dialog.showMessageBox({
              type: 'question', buttons: ['确认重启', '取消'], defaultId: 0, cancelId: 1, title: '确认重启 Antigravity',
              message: 'Antigravity 当前正在运行，重启将先关闭现有实例后重新注入专属代理启动，是否继续？',
            }).then((res) => { if (res.response === 0) void coordinator.launchAntigravityFromGuard(); });
            return;
          }
          void coordinator.launchAntigravityFromGuard();
        },
      },
      ...(state.antigravityState.running ? [{ label: '🛑 关闭 Antigravity 进程', click: () => void coordinator.terminateAntigravityManually() }] : []),
      { type: 'separator' },
      {
        label: syncTargetName ? `一键同步系统时区至 Claude 节点 (${syncTargetName})` : '一键同步系统时区至 Claude 节点',
        enabled: claudeValid && !state.isSyncingLocale,
        click: () => void coordinator.syncSystemLocaleToClaude(),
      },
      {
        label: '还原默认中国时区与区域',
        enabled: !state.isSyncingLocale,
        click: () => {
          if (state.claudeState.running || state.claudeState.authorizedSession) {
            void dialog.showMessageBox({
              type: 'warning', buttons: ['关闭 Claude 并还原中国时区', '取消'], defaultId: 0, cancelId: 1, title: '确认还原默认中国时区',
              message: '当前存在运行中的 Claude 桌面或终端会话。还原中国时区前将先关闭全部 Claude 会话以防地区暴露，是否继续？',
            }).then((res) => { if (res.response === 0) void coordinator.restoreDefaultChinaLocale(); });
            return;
          }
          void coordinator.restoreDefaultChinaLocale();
        },
      },
      { type: 'separator' },
      {
        label: '开机自动启动', type: 'checkbox', checked: state.config.autoLaunch,
        click: (menuItem) => {
          const actual = applyAutoLaunchSetting(menuItem.checked);
          configStore.update({ autoLaunch: actual });
          coordinator.evaluateStatusOnly(actual ? '已开启开机自动启动' : '已关闭开机自动启动');
        },
      },
      {
        label: updateMenuLabel,
        enabled: upd.status !== 'checking' && upd.status !== 'downloading' && upd.status !== 'applying',
        click: () => {
          if (upd.status === 'downloaded') {
            if (claudeActiveForUpdate) return mainWindows.openUpdateModal(true, true);
            void updaterService.applyDownloadedUpdate(false).then((res) => {
              if (!res.ok) mainWindows.openUpdateModal(res.state.claudeState.running || res.state.claudeState.authorizedSession, true);
            });
            return;
          }
          if (upd.hasUpdate) return mainWindows.openUpdateModal(false);
          mainWindows.openUpdateModal(false, true);
          void updaterService.checkForUpdates({ silent: false });
        },
      },
      { label: '打开主控制面板', click: () => mainWindows.showMainWindow() },
      { type: 'separator' },
      { label: '退出代理地区卫士', click: () => app.quit() },
    ]));
  }
}
