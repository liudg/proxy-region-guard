import { app, dialog, Menu, nativeImage, NativeImage, Tray } from 'electron';
import { AppStateSnapshot, GuardStatus } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { DEFAULT_CHINA_REGION_CODE, DEFAULT_CHINA_TIMEZONE_ID, isWindowsLocaleReadable } from '../../src/shared/timezones';
import { GuardCoordinator } from '../guard';
import { applyAutoLaunchSetting, ConfigStore, isLaunchedFromAutoStart, shouldStartSilentlyInTray } from '../system';
import { UpdaterService } from '../updater';
import { TRAY_STATUS_ICON_B64, WINDOW_APP_ICON_64_B64 } from './appIconData';
import { TrayHealthManager } from './trayHealth';
import { MainWindowManager } from './windowManagers';

const STATUS_LABEL_MAP: Record<AppStateSnapshot['status'], string> = {
  ok: '保护环境正常',
  mismatch: '待对齐电脑时区或线路',
  error: '线路连接异常',
  unset: '待选择海外线路',
  checking: '正在检测线路…',
};

const iconCache = new Map<string, NativeImage>();

export function createStatusTrayIcon(status: GuardStatus): NativeImage {
  const key = `tray:${status}`, cached = iconCache.get(key);
  if (cached) return cached;
  const img = nativeImage.createEmpty();
  const frames = TRAY_STATUS_ICON_B64[status] ?? TRAY_STATUS_ICON_B64.unset;
  for (const [scaleFactor, size] of [[1.0, 16], [1.5, 24], [2.0, 32]] as const) {
    img.addRepresentation({ scaleFactor, width: size, height: size, buffer: Buffer.from(frames[size], 'base64') });
  }
  iconCache.set(key, img);
  return img;
}

export function createWindowAppIcon(_status?: GuardStatus): NativeImage {
  const key = 'win:brand', cached = iconCache.get(key);
  if (cached) return cached;
  const img = nativeImage.createFromBuffer(Buffer.from(WINDOW_APP_ICON_64_B64, 'base64'));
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
  private latestTrayTooltip = 'AI 专线 · 正在启动…';

  constructor(private readonly deps: TrayControllerDeps) {}

  public setup(): void {
    this.tray = new Tray(createStatusTrayIcon('checking'));
    this.lastAppliedStatus = 'checking';
    this.latestTrayTooltip = 'AI 专线 · 正在启动…';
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
      onHealed: () => this.deps.coordinator.recordExternalLog('info', '系统资源管理器重启后已自动恢复托盘图标'),
      onStartupRetriesExhausted: (lastRes) => {
        if (this.deps.isQuitting() || !shouldStartSilentlyInTray(process.argv) || !lastRes.probeOk || lastRes.iconAlive || !lastRes.desktopInteractive) return;
        if (!this.deps.mainWindows.getWindow()) {
          this.deps.coordinator.recordExternalLog('warn', '系统托盘未就绪，已自动打开主窗口');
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

    const isChinaDefault =
      isWindowsLocaleReadable(state.winLocale) &&
      state.winLocale.regionCode.toUpperCase() === DEFAULT_CHINA_REGION_CODE &&
      state.winLocale.timeZoneId.toLowerCase() === DEFAULT_CHINA_TIMEZONE_ID.toLowerCase();

    const claudeText = state.claudeState.running
      ? `Claude：保护运行中（${state.claudeState.proxyCountryName || '海外'}）`
      : state.claudeState.envReady
      ? `Claude：${state.claudeState.proxyCountryName || '海外'}环境已就绪`
      : state.config.selectedClashNode
      ? 'Claude：待完成时区对齐或检查'
      : 'Claude：未设置线路';

    const otherText = state.antigravityState.running && state.antigravityState.proxiedSession
      ? 'Antigravity：固定线路运行中'
      : state.privateChannels.antigravity.phase === 'ready'
      ? `固定线路：${state.config.antigravityClashNode}`
      : '固定线路：未设置';

    const tzText = isChinaDefault ? '电脑时区：北京时间' : `电脑时区：${state.winLocale.regionName || '海外'}时间`;

    const updateTooltipText = state.updateState.hasUpdate && state.updateState.latestVersion
      ? state.updateState.status === 'downloaded' ? `✨ 新版本 v${state.updateState.latestVersion} 可安装` : `⬇️ 发现新版本 v${state.updateState.latestVersion}`
      : '';

    const tooltip = [
      `AI 专线 · ${STATUS_LABEL_MAP[state.status]}`,
      updateTooltipText,
      claudeText,
      otherText,
      tzText,
    ].filter(Boolean).join('\n');

    this.latestTrayTooltip = tooltip;
    if (this.lastAppliedTooltip !== tooltip) { this.lastAppliedTooltip = tooltip; this.tray.setToolTip(tooltip); }

    const claudeValid = Boolean(state.claudeState.proxyCountryCode && isValidIsoCountryCode(state.claudeState.proxyCountryCode));
    const needsTzAlign = Boolean(claudeValid && (!state.claudeState.winRegionMatched || !state.claudeState.winTimeZoneMatched));
    const syncTargetName = claudeValid ? state.claudeState.proxyCountryName || '' : '';
    const claudeActiveForUpdate = state.claudeState.running || state.claudeState.authorizedSession;
    const dlProgressBucket = state.updateState.status === 'downloading' ? String(Math.floor((state.updateState.progressPercent ?? 0) / 10)) : '';

    const menuSig = [
      state.status, claudeText, otherText, tzText, isChinaDefault ? '1' : '0', needsTzAlign ? '1' : '0',
      state.claudeState.canLaunch ? '1' : '0', state.claudeState.desktopRunning ? '1' : '0', state.claudeState.running ? '1' : '0',
      String(state.claudeState.cliSessionCount), claudeActiveForUpdate ? '1' : '0',
      state.antigravityState.canLaunch ? '1' : '0', state.antigravityState.running ? '1' : '0',
      state.antigravityState.proxiedSession ? '1' : '0', syncTargetName, state.isSyncingLocale ? '1' : '0',
      state.config.autoLaunch ? '1' : '0', state.updateState.status, state.updateState.hasUpdate ? '1' : '0',
      state.updateState.latestVersion || '', dlProgressBucket,
    ].join('|');
    if (menuSig === this.lastTrayMenuSignature) return;
    this.lastTrayMenuSignature = menuSig;

    const { coordinator, configStore, updaterService, mainWindows } = this.deps, upd = state.updateState;
    const updateMenuLabel =
      upd.status === 'applying' ? '🚀 正在重启更新...'
      : upd.status === 'downloading' ? `⏳ 正在下载更新${upd.latestVersion ? ` v${upd.latestVersion}` : ''} (${upd.progressPercent ?? 0}%)`
      : upd.status === 'checking' ? '🔄 正在检查更新...'
      : upd.status === 'downloaded' && upd.latestVersion ? (claudeActiveForUpdate ? `✨ 新版本 v${upd.latestVersion} 可安装（点击确认）` : `✨ 立即重启更新至 v${upd.latestVersion}`)
      : upd.hasUpdate && upd.latestVersion ? `⬇️ 发现新版本 v${upd.latestVersion}`
      : `检查软件更新 (v${upd.currentVersion})`;

    this.tray.setContextMenu(Menu.buildFromTemplate([
      { label: `AI 专线 · ${STATUS_LABEL_MAP[state.status]}`, enabled: false },
      { label: tzText, enabled: false },
      { type: 'separator' },
      {
        label: state.claudeState.desktopRunning
          ? '🟢 Claude 桌面版运行中（点击唤起）'
          : state.claudeState.canLaunch
          ? `启动 Claude 桌面版（${state.claudeState.proxyCountryName || '已就绪'}）`
          : '启动 Claude 桌面版（请先在主窗口完成设置）',
        enabled: state.claudeState.canLaunch,
        click: () => void coordinator.launchClaudeFromGuard(),
      },
      ...(state.claudeState.running ? [{
        label: '停止全部 Claude 会话',
        click: () => void coordinator.terminateClaudeManually(),
      }] : []),
      { type: 'separator' },
      {
        label: state.antigravityState.running
          ? (state.antigravityState.proxiedSession ? '🟢 Antigravity 运行中（点击重启）' : '重启 Antigravity 以启用固定线路')
          : (state.antigravityState.canLaunch ? `启动 Antigravity（${state.config.antigravityClashNode}）` : '启动 Antigravity（请先选择固定线路）'),
        enabled: state.antigravityState.canLaunch,
        click: () => {
          if (state.antigravityState.running) {
            void dialog.showMessageBox({
              type: 'question', buttons: ['确认重启', '取消'], defaultId: 0, cancelId: 1, title: '确认重启 Antigravity',
              message: '重启将先关闭当前 Antigravity 窗口并以固定线路重新打开，请确认已保存未保存的内容。',
            }).then((res) => { if (res.response === 0) void coordinator.launchAntigravityFromGuard(); });
            return;
          }
          void coordinator.launchAntigravityFromGuard();
        },
      },
      ...(state.antigravityState.running ? [{ label: '关闭 Antigravity', click: () => void coordinator.terminateAntigravityManually() }] : []),
      { type: 'separator' },
      ...(needsTzAlign ? [{
        label: `一键对齐电脑时区至${syncTargetName}`,
        enabled: !state.isSyncingLocale,
        click: () => void coordinator.syncSystemLocaleToClaude(),
      }] : []),
      {
        label: state.claudeState.running ? '停止 Claude 并切回北京时间' : '切回北京时间',
        enabled: !isChinaDefault && !state.isSyncingLocale,
        click: () => {
          const latest = coordinator.getSnapshot();
          const claudeActive = latest.claudeState.running || latest.claudeState.authorizedSession;
          void dialog.showMessageBox({
            type: claudeActive ? 'warning' : 'question',
            buttons: [claudeActive ? '关闭 Claude 并切回北京时间' : '确认切回北京时间', '取消'],
            defaultId: 0,
            cancelId: 1,
            title: '切回北京时间',
            message: claudeActive
              ? '切回北京时间前，将先安全关闭正在运行的 Claude，防止账号暴露真实时区，确认继续？'
              : `将把电脑系统时区与区域从「${latest.winLocale.regionName || '海外'}」恢复为北京时间（中国），确认继续？`,
          }).then((res) => { if (res.response === 0) void coordinator.restoreDefaultChinaLocale(); });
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
      { label: '打开主窗口', click: () => mainWindows.showMainWindow() },
      { type: 'separator' },
      { label: '退出 AI 专线', click: () => app.quit() },
    ]));
  }
}
