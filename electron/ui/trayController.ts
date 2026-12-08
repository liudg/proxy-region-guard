import { app, dialog, Menu, Tray } from 'electron';
import { AppStateSnapshot } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { GuardCoordinator } from '../guard';
import {
  applyAutoLaunchSetting,
  ConfigStore,
  isLaunchedFromAutoStart,
  shouldStartSilentlyInTray,
} from '../system';
import { UpdaterService } from '../updater';
import { MainWindowManager } from './mainWindowManager';
import { TrayHealthManager } from './trayHealth';
import { createStatusTrayIcon } from './trayIcon';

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
  private latestTrayTooltip = '代理地区卫士 · 正在初始化...';

  constructor(private readonly deps: TrayControllerDeps) {}

  public setup(): void {
    const initialIcon = createStatusTrayIcon('checking');
    this.tray = new Tray(initialIcon);
    this.latestTrayTooltip = '代理地区卫士 · 正在初始化...';
    this.tray.setToolTip(this.latestTrayTooltip);

    this.tray.on('click', () => {
      if (this.deps.mainWindows.isFocusedVisible()) {
        this.deps.mainWindows.hideToTray();
      } else {
        this.deps.mainWindows.showMainWindow();
      }
    });

    this.tray.on('double-click', () => {
      this.deps.mainWindows.showMainWindow();
    });

    this.refreshFromState(this.deps.coordinator.getSnapshot());

    this.trayHealth?.stop();
    this.trayHealth = new TrayHealthManager({
      isAutoStart: isLaunchedFromAutoStart(process.argv),
      getTooltip: () => this.latestTrayTooltip,
      onSyncTray: (healed) => {
        if (!this.tray || this.deps.isQuitting()) return;
        if (healed) {
          this.lastTrayMenuSignature = '';
          this.refreshFromState(this.deps.coordinator.getSnapshot());
        } else {
          this.tray.setToolTip(this.latestTrayTooltip);
        }
      },
      onHealed: () => {
        this.deps.coordinator.recordExternalLog(
          'info',
          '检测到系统托盘延迟就绪或资源管理器重启，已自动恢复任务栏托盘图标'
        );
      },
      onStartupRetriesExhausted: (lastRes) => {
        if (
          this.deps.isQuitting() ||
          !shouldStartSilentlyInTray(process.argv) ||
          !lastRes.probeOk ||
          lastRes.iconAlive ||
          !lastRes.desktopInteractive
        ) {
          return;
        }
        if (!this.deps.mainWindows.getWindow()) {
          this.deps.coordinator.recordExternalLog(
            'warn',
            '系统托盘长时间未就绪，已自动打开主控制面板以防后台不可达'
          );
          this.deps.mainWindows.showMainWindow();
        }
      },
    });
    this.trayHealth.start();
  }

  public checkContinuityFast(): void {
    this.trayHealth?.checkContinuityFast();
  }

  public ensureHealthyOnHideToTray(): void {
    this.trayHealth?.ensureHealthyOnHideToTray();
  }

  public stopHealth(): void {
    this.trayHealth?.stop();
  }

  public destroy(): void {
    this.trayHealth?.stop();
    this.tray?.destroy();
    this.tray = null;
  }

  public refreshFromState(state: AppStateSnapshot): void {
    if (!this.tray) return;

    const icon = createStatusTrayIcon(state.status);
    this.tray.setImage(icon);
    this.deps.mainWindows.updateIcon(state.status);

    const profilePrefix =
      state.config.selectedClashProfileName || state.privateChannels.claude.profileName;
    const effectiveClaudeIp =
      state.claudeState.lockedSessionIp ||
      state.claudeState.nodeProbe?.claudeTraceIp ||
      state.claudeState.nodeProbe?.ip;
    const claudeProbeSuffix = state.claudeState.nodeProbe
      ? ` (${state.claudeState.nodeProbe.countryCode} · ${
          state.claudeState.lockedSessionIp ? `🔒${effectiveClaudeIp}` : effectiveClaudeIp
        })`
      : state.claudeState.lockedSessionIp
      ? ` (🔒${state.claudeState.lockedSessionIp})`
      : '';
    const claudeNodeText = state.config.selectedClashNode
      ? `Claude节点: ${profilePrefix ? `${profilePrefix} / ` : ''}${state.config.selectedClashNode}${claudeProbeSuffix}`
      : 'Claude节点: 未选择';

    const agProfilePrefix =
      state.config.antigravityClashProfileName ||
      state.privateChannels.antigravity.profileName;
    const agNodeText = state.config.antigravityClashNode
      ? `专属代理: ${agProfilePrefix ? `${agProfilePrefix} / ` : ''}${state.config.antigravityClashNode}`
      : '专属代理: 未选择';

    const claudeSessionParts: string[] = [];
    if (state.claudeState.desktopRunning) claudeSessionParts.push('桌面端');
    if (state.claudeState.cliSessionCount > 0) {
      claudeSessionParts.push(`CLI ×${state.claudeState.cliSessionCount}`);
    }
    const claudeText = state.claudeState.running
      ? `Claude: 🟢 受控运行中 (${claudeSessionParts.join(' + ') || `${state.claudeState.processCount} 项`})`
      : state.claudeState.envReady
      ? 'Claude: 🟢 三重校验通过'
      : state.config.selectedClashNode
      ? 'Claude: 🔒 待通过校验'
      : 'Claude: 待选择节点';

    const agActiveParts: string[] = [];
    if (state.antigravityState.running) {
      agActiveParts.push(
        state.antigravityState.proxiedSession ? 'Antigravity' : 'Antigravity(外启)'
      );
    }
    if (state.cliState.totalDedicatedActiveSessions > 0) {
      agActiveParts.push(`CLI ×${state.cliState.totalDedicatedActiveSessions}`);
    }
    const agText =
      agActiveParts.length > 0
        ? `专属通道运行: ${agActiveParts.join(' + ')}`
        : state.privateChannels.antigravity.phase === 'ready'
        ? '专属通道: 🟢 已就绪'
        : '专属通道: 待配置';

    const statusLabelMap: Record<AppStateSnapshot['status'], string> = {
      ok: '🟢 专属通道与守护正常',
      mismatch: '🔴 Claude 地区或时区待对齐',
      error: '🔴 专属代理通道连接异常',
      unset: '🔵 待选择专属代理节点',
      checking: '⏳ 正在校验专属通道...',
    };

    const updateTooltipText =
      state.updateState.hasUpdate && state.updateState.latestVersion
        ? state.updateState.status === 'downloaded'
          ? `✨ 新版 v${state.updateState.latestVersion} 已就绪 (可重启更新)`
          : `⬇️ 发现新版本 v${state.updateState.latestVersion}`
        : '';

    const tooltip = [
      `代理地区卫士 · ${statusLabelMap[state.status]}`,
      updateTooltipText,
      claudeNodeText,
      claudeText,
      agNodeText,
      agText,
      `系统区域: ${state.winLocale.regionName} (${state.winLocale.regionCode})`,
    ]
      .filter(Boolean)
      .join('\n');

    this.latestTrayTooltip = tooltip;
    this.tray.setToolTip(tooltip);

    const claudeValid = Boolean(
      state.claudeState.proxyCountryCode &&
        isValidIsoCountryCode(state.claudeState.proxyCountryCode)
    );
    const syncTargetName = claudeValid ? state.claudeState.proxyCountryName || '' : '';

    const claudeActiveForUpdate =
      state.claudeState.running || state.claudeState.authorizedSession;
    const dlProgressBucket =
      state.updateState.status === 'downloading'
        ? String(Math.floor((state.updateState.progressPercent ?? 0) / 10))
        : '';

    const menuSig = [
      state.status,
      claudeNodeText,
      agNodeText,
      state.winLocale.regionName,
      claudeText,
      agText,
      state.claudeState.canLaunch ? '1' : '0',
      state.claudeState.running ? '1' : '0',
      String(state.claudeState.cliSessionCount),
      claudeActiveForUpdate ? '1' : '0',
      state.antigravityState.canLaunch ? '1' : '0',
      state.antigravityState.running ? '1' : '0',
      state.antigravityState.proxiedSession ? '1' : '0',
      String(state.cliState.totalDedicatedActiveSessions),
      syncTargetName,
      state.isSyncingLocale ? '1' : '0',
      state.config.autoLaunch ? '1' : '0',
      state.updateState.status,
      state.updateState.hasUpdate ? '1' : '0',
      state.updateState.latestVersion || '',
      dlProgressBucket,
    ].join('|');

    if (menuSig === this.lastTrayMenuSignature) {
      return;
    }
    this.lastTrayMenuSignature = menuSig;

    const { coordinator, configStore, updaterService, mainWindows } = this.deps;

    const menu = Menu.buildFromTemplate([
      {
        label: statusLabelMap[state.status],
        enabled: false,
      },
      {
        label: claudeNodeText,
        enabled: false,
      },
      {
        label: agNodeText,
        enabled: false,
      },
      {
        label: `系统区域: ${state.winLocale.regionName} (${state.winLocale.regionCode})`,
        enabled: false,
      },
      { type: 'separator' },
      {
        label: state.claudeState.desktopRunning
          ? '🟢 Claude Desktop 运行中 (点击重新唤起)'
          : state.claudeState.canLaunch
          ? '🤖 安全启动 Claude Desktop'
          : `🔒 启动 Claude Desktop (${state.claudeState.launchBlockReason || '条件未满足'})`,
        enabled: state.claudeState.canLaunch,
        click: () => {
          void coordinator.launchClaudeFromGuard();
        },
      },
      ...(state.claudeState.running
        ? [
            {
              label:
                state.claudeState.cliSessionCount > 0
                  ? `🛑 立即终止全部 Claude 会话 (含 CLI ×${state.claudeState.cliSessionCount})`
                  : '🛑 立即终止 Claude 进程',
              click: () => {
                void coordinator.terminateClaudeManually();
              },
            },
          ]
        : []),
      { type: 'separator' },
      {
        label: state.antigravityState.running
          ? state.antigravityState.proxiedSession
            ? '🟢 Antigravity 代理运行中 (点击重启)'
            : '🔄 重启 Antigravity 以注入专属代理'
          : state.antigravityState.canLaunch
          ? `🚀 启动 Antigravity (${state.config.antigravityClashNode})`
          : `🚀 启动 Antigravity (${state.antigravityState.launchHint || '待配置节点'})`,
        enabled: state.antigravityState.canLaunch,
        click: () => {
          if (state.antigravityState.running) {
            void dialog
              .showMessageBox({
                type: 'question',
                buttons: ['确认重启', '取消'],
                defaultId: 0,
                cancelId: 1,
                title: '确认重启 Antigravity',
                message: 'Antigravity 当前正在运行，重启将先关闭现有实例后重新注入专属代理启动，是否继续？',
              })
              .then((res) => {
                if (res.response === 0) {
                  void coordinator.launchAntigravityFromGuard();
                }
              });
            return;
          }
          void coordinator.launchAntigravityFromGuard();
        },
      },
      ...(state.antigravityState.running
        ? [
            {
              label: '🛑 关闭 Antigravity 进程',
              click: () => {
                void coordinator.terminateAntigravityManually();
              },
            },
          ]
        : []),
      { type: 'separator' },
      {
        label: syncTargetName
          ? `一键同步系统时区至 Claude 节点 (${syncTargetName})`
          : '一键同步系统时区至 Claude 节点',
        enabled: claudeValid && !state.isSyncingLocale,
        click: () => {
          void coordinator.syncSystemLocaleToClaude();
        },
      },
      {
        label: '还原默认中国时区与区域',
        enabled: !state.isSyncingLocale,
        click: () => {
          if (state.claudeState.running || state.claudeState.authorizedSession) {
            void dialog
              .showMessageBox({
                type: 'warning',
                buttons: ['关闭 Claude 并还原中国时区', '取消'],
                defaultId: 0,
                cancelId: 1,
                title: '确认还原默认中国时区',
                message:
                  '当前存在运行中的 Claude 桌面或终端会话。还原中国时区前将先关闭全部 Claude 会话以防地区暴露，是否继续？',
              })
              .then((res) => {
                if (res.response === 0) {
                  void coordinator.restoreDefaultChinaLocale();
                }
              });
            return;
          }
          void coordinator.restoreDefaultChinaLocale();
        },
      },
      { type: 'separator' },
      {
        label: '开机自动启动',
        type: 'checkbox',
        checked: state.config.autoLaunch,
        click: (menuItem) => {
          const actual = applyAutoLaunchSetting(menuItem.checked);
          configStore.update({ autoLaunch: actual });
          coordinator.evaluateStatusOnly(
            actual ? '已开启开机自动启动' : '已关闭开机自动启动'
          );
        },
      },
      {
        label:
          state.updateState.status === 'applying'
            ? '🚀 正在重启并应用更新...'
            : state.updateState.status === 'downloading'
            ? `⏳ 正在下载新版本${
                state.updateState.latestVersion ? ` v${state.updateState.latestVersion}` : ''
              } (${state.updateState.progressPercent ?? 0}%)`
            : state.updateState.status === 'checking'
            ? '🔄 正在检查版本更新...'
            : state.updateState.status === 'downloaded' && state.updateState.latestVersion
            ? claudeActiveForUpdate
              ? `✨ 新版本 v${state.updateState.latestVersion} 已就绪 (点击确认更新)`
              : `✨ 立即重启更新至 v${state.updateState.latestVersion}`
            : state.updateState.hasUpdate && state.updateState.latestVersion
            ? `⬇️ 发现新版本 v${state.updateState.latestVersion} (点击查看)`
            : `检查版本更新 (v${state.updateState.currentVersion})`,
        enabled:
          state.updateState.status !== 'checking' &&
          state.updateState.status !== 'downloading' &&
          state.updateState.status !== 'applying',
        click: () => {
          if (state.updateState.status === 'downloaded') {
            if (claudeActiveForUpdate) {
              mainWindows.openUpdateModal(true, true);
              return;
            }
            void updaterService.applyDownloadedUpdate(false).then((res) => {
              if (!res.ok) {
                const needClaudeConfirm =
                  res.state.claudeState.running || res.state.claudeState.authorizedSession;
                mainWindows.openUpdateModal(needClaudeConfirm, true);
              }
            });
            return;
          }
          if (state.updateState.hasUpdate) {
            mainWindows.openUpdateModal(false);
            return;
          }
          mainWindows.openUpdateModal(false, true);
          void updaterService.checkForUpdates({ silent: false });
        },
      },
      {
        label: '打开主控制面板',
        click: () => mainWindows.showMainWindow(),
      },
      { type: 'separator' },
      {
        label: '退出代理地区卫士',
        click: () => app.quit(),
      },
    ]);

    this.tray.setContextMenu(menu);
  }
}
