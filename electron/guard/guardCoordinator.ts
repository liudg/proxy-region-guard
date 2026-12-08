import { EventEmitter } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  AlertPayload,
  AntigravityLaunchResult,
  AppConfig,
  AppStateSnapshot,
  ClaudeLaunchResult,
  CliProtectionState,
  GuardEventLog,
  GuardStatus,
  LocaleSyncResult,
  PrivateChannelId,
  UpdateStateSnapshot,
  WindowsLocaleState,
} from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { isWindowsLocaleReadable } from '../../src/shared/timezones';
import { ClashMonitor } from '../clash';
import {
  CliLeaseAcquireDecision,
  CliLeaseAcquireInput,
  CliSessionServer,
  CliShimManager,
} from '../cli';
import { PrivateProxyService } from '../kernel';
import {
  ConfigStore,
  countRunningClaudeProcesses,
  createUnreadableWindowsLocaleState,
  detectAntigravityInstallation,
  detectClaudeInstallation,
  GeoIpService,
  inspectRunningAntigravityProcesses,
  readWindowsLocaleState,
  readWindowsSystemProxy,
  SystemProxyState,
  WindowsLocaleReadOptions,
} from '../system';
import { UpdaterHostAdapter } from '../updater';
import {
  buildGuardAlertPayload,
  buildSystemAlertPayload,
  ClaudeSafetyCheck,
  createFallbackUpdateStateSnapshot,
  GuardAlertInput,
} from './alertBuilder';
import { AntigravityGuardController } from './antigravityGuardController';
import { ClaudeGuardController } from './claudeGuardController';
import { EventLogStore } from './eventLogStore';
import { GuardRuntimeContext } from './guardTypes';
import { LocaleSyncController } from './localeSyncController';
import { PrivateChannelCoordinator } from './privateChannelCoordinator';
import { ProcessKillQueue } from './processKillQueue';

export class GuardCoordinator extends EventEmitter implements UpdaterHostAdapter {
  public readonly logs = new EventLogStore();
  public readonly killQueue = new ProcessKillQueue();
  public readonly cliShims = new CliShimManager();
  public readonly cliSessions: CliSessionServer;
  public readonly channels: PrivateChannelCoordinator;
  public readonly claude: ClaudeGuardController;
  public readonly antigravity: AntigravityGuardController;
  public readonly localeSync: LocaleSyncController;

  public winLocale: WindowsLocaleState = {
    timeZoneId: '',
    timeZoneDisplayName: '读取中...',
    regionCode: '',
    regionName: '读取中...',
    readError: '尚未读取系统时区与区域',
  };

  private started = false;
  private stopped = false;
  private preparingForUpdate = false;
  private syncingLocale = false;
  private applicationChanges = new Set<PrivateChannelId | 'global'>();
  private cachedSysProxy: { state: SystemProxyState; readAt: number } | null = null;
  private updateStateProvider: (() => UpdateStateSnapshot) | null = null;

  private localEnvTimer: NodeJS.Timeout | null = null;
  private envWatcherAbort: AbortController | null = null;
  private envTickCounter = 0;
  private winLocaleWriteEpoch = 0;
  private lastLocaleReadErrorLog: string | null = null;

  constructor(
    private readonly configStore: ConfigStore,
    private readonly geoIp: GeoIpService,
    private readonly clashMonitor: ClashMonitor,
    private readonly privateProxies: PrivateProxyService,
    private readonly localeReadOptions?: WindowsLocaleReadOptions
  ) {
    super();

    this.cliSessions = new CliSessionServer(
      {
        onAcquireLease: (input) => this.handleAcquireCliLease(input),
        onSessionsChanged: () => {
          if (this.stopped) return;
          this.claude.handleCliSessionsChanged();
          this.emitState();
        },
      },
      undefined,
      () => this.cliShims.getShimsDir()
    );

    const ctx: GuardRuntimeContext = {
      configStore: this.configStore,
      geoIp: this.geoIp,
      clashMonitor: this.clashMonitor,
      privateProxies: this.privateProxies,
      logs: this.logs,
      killQueue: this.killQueue,
      cliSessions: this.cliSessions,
      cliShims: this.cliShims,
      isStarted: () => this.started,
      isStopped: () => this.stopped,
      isPreparingForUpdate: () => this.preparingForUpdate,
      getWinLocale: () => this.winLocale,
      setWinLocale: (locale) => {
        this.winLocaleWriteEpoch++;
        this.winLocale = locale;
      },
      getLocaleReadOptions: () => this.localeReadOptions,
      isSyncingLocale: () => this.syncingLocale,
      setSyncingLocale: (syncing) => {
        this.syncingLocale = syncing;
      },
      hasActiveApplicationChanges: () => this.applicationChanges.size > 0,
      runApplicationChange: (op, channel) => this.runApplicationChange(op, channel),
      getSystemProxyFresh: (force) => this.getSystemProxyFresh(force),
      emitState: () => this.emitState(),
      emitGuardAlert: (input) => this.emitGuardAlert(input),
      emitSystemAlert: (alertType, message) => this.emitSystemAlert(alertType, message),
      getSnapshot: () => this.getSnapshot(),
    };

    this.channels = new PrivateChannelCoordinator(ctx);
    this.claude = new ClaudeGuardController(ctx, this.channels);
    this.antigravity = new AntigravityGuardController(ctx, this.channels);
    this.localeSync = new LocaleSyncController(ctx, this.claude);

    this.bindSubsystemEvents();
  }

  private handleAcquireCliLease(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    if (input.channel === 'claude' || input.command === 'claude' || input.command.startsWith('claude-')) {
      return this.claude.acquireCliLease(input);
    }
    return this.antigravity.acquireDedicatedCliLease(input);
  }

  private bindSubsystemEvents(): void {
    this.privateProxies.on('state', () => {
      if (!this.stopped) this.emitState();
    });
    this.privateProxies.on('ready', (channel: PrivateChannelId) => {
      if (this.stopped) return;
      if (channel === 'claude') {
        this.claude.handleListenerRebound();
      } else {
        this.antigravity.handleListenerRebound();
      }
    });
    this.privateProxies.on('lost', (channel: PrivateChannelId, reason: string) => {
      if (this.stopped) return;
      if (channel === 'claude') {
        this.claude.handleChannelLost(reason);
      } else {
        this.antigravity.handleChannelLost(reason);
      }
      this.logs.add('danger', `${channel}：${reason}`);
    });
    this.privateProxies.on('port-conflict', (channel: PrivateChannelId, reason: string) => {
      if (this.stopped) return;
      if (channel === 'claude') {
        this.claude.handlePortConflict(reason);
      } else {
        this.antigravity.handlePortConflict(reason);
      }
    });
    this.privateProxies.on('fault', (channel: PrivateChannelId, reason: string) => {
      if (this.stopped) return;
      this.emitSystemAlert('kernel-error', `${channel} 私有内核故障：${reason}`);
    });

    this.clashMonitor.on('catalog-updated', () => {
      for (const kernel of Object.values(this.privateProxies.channels)) {
        kernel.refreshSource(this.clashMonitor.catalog);
      }
    });
    this.clashMonitor.on('tun-enabled', () => {
      this.emitSystemAlert(
        'tun-enabled',
        '检测到 Clash Verge 已开启 TUN。当前专属代理尚未兼容 TUN 模式，Clash Verge 切换订阅、重启或退出可能影响 Claude 和专属代理连接。请关闭 TUN。'
      );
    });
    this.clashMonitor.on('clash-status-updated', () => {
      if (!this.stopped) this.emitState();
    });
  }

  private emitSystemAlert(alertType: 'tun-enabled' | 'kernel-error', message: string): void {
    this.emit(
      'trigger-alert',
      buildSystemAlertPayload(
        alertType,
        message,
        this.configStore.get().alertSoundEnabled
      )
    );
  }

  private emitGuardAlert(input: GuardAlertInput): void {
    const payload: AlertPayload = buildGuardAlertPayload({
      input,
      cfg: this.configStore.get(),
      claudeNodeProbe: this.claude.getNodeProbe(),
      geoIp: this.geoIp,
      winLocale: this.winLocale,
    });
    this.emit('trigger-alert', payload);
  }

  private emitState(): void {
    this.emit('state-changed', this.getSnapshot());
  }

  private async getSystemProxyFresh(force = false): Promise<SystemProxyState> {
    const now = Date.now();
    if (!force && this.cachedSysProxy && now - this.cachedSysProxy.readAt < 2500) {
      return this.cachedSysProxy.state;
    }
    const state = await readWindowsSystemProxy();
    this.cachedSysProxy = { state, readAt: Date.now() };
    return state;
  }

  private async runApplicationChange<T>(
    operation: () => Promise<T>,
    channel: PrivateChannelId | 'global' = 'global'
  ): Promise<T> {
    if (
      this.applicationChanges.has('global') ||
      this.applicationChanges.has(channel) ||
      (channel === 'global' && this.applicationChanges.size > 0)
    ) {
      throw new Error('应用启动或代理配置操作正在进行，请等待完成');
    }
    this.applicationChanges.add(channel);
    try {
      return await operation();
    } finally {
      this.applicationChanges.delete(channel);
    }
  }

  public async syncCliShimsFromConfig(cfg: AppConfig = this.configStore.get()): Promise<void> {
    const res = await this.cliShims.sync({
      claudeCliEnabled: cfg.claudeCliEnabled,
      claudeDedicatedPort: cfg.dedicatedProxyPort,
      customClaudeDesktopExePath: cfg.claudeExePath,
      dedicatedCliCommands: cfg.dedicatedCliCommands,
      antigravityDedicatedPort: cfg.antigravityDedicatedPort,
    });
    if (res.pathSyncError) {
      this.logs.add('warn', res.pathSyncError);
    }
  }

  public async refreshCliState(): Promise<AppStateSnapshot> {
    await this.syncCliShimsFromConfig();
    this.emitState();
    return this.getSnapshot();
  }

  public async pollWindowsLocaleOnce(options?: {
    confirmDelayMs?: number;
    readOptions?: WindowsLocaleReadOptions;
  }): Promise<void> {
    if (this.stopped || this.syncingLocale) return;
    const signal = options?.readOptions?.signal ?? this.envWatcherAbort?.signal;
    const readOptions: WindowsLocaleReadOptions = {
      ...this.localeReadOptions,
      ...options?.readOptions,
      ...(signal ? { signal } : {}),
    };
    const confirmDelayMs = Math.max(0, options?.confirmDelayMs ?? 350);
    const epochAtPollStart = this.winLocaleWriteEpoch;

    const handleLocaleReadFailure = async (err: unknown): Promise<void> => {
      if (
        this.stopped ||
        signal?.aborted ||
        this.winLocaleWriteEpoch !== epochAtPollStart ||
        (err instanceof Error && err.name === 'AbortError')
      ) {
        return;
      }
      if (this.syncingLocale) return;
      const detail = err instanceof Error ? err.message : String(err);
      const currentLocale = this.winLocale;
      const prevError = currentLocale.readError || null;
      const nextLocale = createUnreadableWindowsLocaleState(detail, currentLocale);
      this.winLocaleWriteEpoch++;
      this.winLocale = nextLocale;
      if (this.lastLocaleReadErrorLog !== detail) {
        this.lastLocaleReadErrorLog = detail;
        this.logs.add('warn', `系统区域/时区读取异常（已保留当前会话待复核）：${detail}`);
      }
      if (this.claude.running) {
        await this.claude.enforceRunningSafety('系统时区或区域读取异常');
      }
      if (prevError !== detail) {
        this.emitState();
      }
    };

    let firstRead: WindowsLocaleState;
    try {
      firstRead = await readWindowsLocaleState(readOptions);
    } catch (err) {
      await handleLocaleReadFailure(err);
      return;
    }

    if (
      this.stopped ||
      signal?.aborted ||
      this.syncingLocale ||
      this.winLocaleWriteEpoch !== epochAtPollStart
    ) {
      return;
    }

    const currentLocale = this.winLocale;
    const sameLocale = (a: WindowsLocaleState, b: WindowsLocaleState) =>
      a.timeZoneId.toLowerCase() === b.timeZoneId.toLowerCase() &&
      a.regionCode.toUpperCase() === b.regionCode.toUpperCase();
    const hasPriorValidLocale = Boolean(
      currentLocale.timeZoneId &&
        currentLocale.timeZoneId.trim() &&
        isValidIsoCountryCode(currentLocale.regionCode)
    );

    let confirmedLocale = firstRead;
    if (hasPriorValidLocale && !sameLocale(firstRead, currentLocale)) {
      for (let confirmRound = 0; confirmRound < 2; confirmRound++) {
        if (confirmDelayMs > 0) {
          try {
            await sleep(confirmDelayMs, undefined, signal ? { signal } : undefined);
          } catch {
            return;
          }
        }
        if (
          this.stopped ||
          signal?.aborted ||
          this.syncingLocale ||
          this.winLocaleWriteEpoch !== epochAtPollStart
        ) {
          return;
        }
        let nextRead: WindowsLocaleState;
        try {
          nextRead = await readWindowsLocaleState(readOptions);
        } catch (err) {
          await handleLocaleReadFailure(err);
          return;
        }
        if (
          this.stopped ||
          signal?.aborted ||
          this.syncingLocale ||
          this.winLocaleWriteEpoch !== epochAtPollStart
        ) {
          return;
        }
        const prevCandidate = confirmedLocale;
        confirmedLocale = nextRead;
        if (sameLocale(confirmedLocale, currentLocale)) {
          break;
        }
        if (sameLocale(confirmedLocale, prevCandidate)) {
          break;
        }
      }
    }

    if (this.winLocaleWriteEpoch !== epochAtPollStart) {
      return;
    }

    const latestCurrent = this.winLocale;
    const latestWasUnreadable = !isWindowsLocaleReadable(latestCurrent);
    const localeChanged = !sameLocale(confirmedLocale, latestCurrent);

    this.lastLocaleReadErrorLog = null;
    if (!localeChanged && !latestWasUnreadable) {
      return;
    }

    this.winLocaleWriteEpoch++;
    this.winLocale = confirmedLocale;
    if (localeChanged) {
      this.logs.add(
        'info',
        `检测到系统区域/时区变更：${confirmedLocale.regionName} (${confirmedLocale.regionCode}) · ${confirmedLocale.timeZoneDisplayName}`
      );
    } else {
      this.logs.add(
        'info',
        `系统区域/时区读取已恢复：${confirmedLocale.regionName} (${confirmedLocale.regionCode}) · ${confirmedLocale.timeZoneDisplayName}`
      );
    }
    if (this.claude.running) {
      await this.claude.enforceRunningSafety(
        localeChanged ? '系统时区或区域变更' : '系统时区或区域读取恢复'
      );
    }
    this.emitState();
  }

  private startLocalEnvironmentWatcher(): void {
    if (this.envWatcherAbort && !this.envWatcherAbort.signal.aborted) {
      this.envWatcherAbort.abort(Object.assign(new Error('重启环境监听'), { name: 'AbortError' }));
    }
    this.envWatcherAbort = new AbortController();

    const scheduleNext = (delayMs: number) => {
      if (this.stopped) return;
      if (this.localEnvTimer) {
        clearTimeout(this.localEnvTimer);
      }
      this.localEnvTimer = setTimeout(() => {
        this.localEnvTimer = null;
        void runEnvTick();
      }, delayMs);
    };

    const runEnvTick = async () => {
      if (this.stopped) return;
      this.envTickCounter = (this.envTickCounter + 1) % 2;
      const cfg = this.configStore.get();

      try {
        const agChanged = await this.antigravity.pollRunningProcesses(
          cfg.antigravityDedicatedPort
        );
        if (agChanged) {
          this.emitState();
        }
      } catch {
        // Antigravity 状态展示轮询异常不阻塞下方系统时区安全检查
      }

      if (this.envTickCounter === 0 && !this.syncingLocale) {
        try {
          await this.pollWindowsLocaleOnce();
        } catch (localePollErr) {
          const detail =
            localePollErr instanceof Error ? localePollErr.message : String(localePollErr);
          this.logs.add('warn', `系统时区/区域巡检异常：${detail}`);
        }
      }

      scheduleNext(3500);
    };

    scheduleNext(3500);
  }

  private stopLocalEnvironmentWatcher(): void {
    if (this.localEnvTimer) {
      clearTimeout(this.localEnvTimer);
      this.localEnvTimer = null;
    }
    if (this.envWatcherAbort && !this.envWatcherAbort.signal.aborted) {
      this.envWatcherAbort.abort(Object.assign(new Error('停止环境监听'), { name: 'AbortError' }));
    }
    this.envWatcherAbort = null;
  }

  public async restorePrivateSelections(): Promise<void> {
    await this.privateProxies.restore();
    for (const channel of ['claude', 'antigravity'] as const) {
      const kernel = this.privateProxies.channels[channel];
      const cfg = this.configStore.get();
      if (kernel.getSnapshot()) {
        if (
          channel === 'claude' &&
          kernel.getIpv4Only() !== cfg.claudeForceIpv4 &&
          kernel.getState().port
        ) {
          if (this.claude.running) {
            this.logs.add(
              'warn',
              '检测到已有运行中的 Claude 会话，已暂留现有私有内核出站模式以避免中断外部会话；待 Claude 退出或下次启动前将自动应用「强制通道仅走 IPv4 出站」设置'
            );
          } else {
            this.claude.abortActiveProbe('升级 Claude 私有内核 IPv4 模式');
            try {
              await kernel.select(kernel.getSnapshot(), kernel.getState().port!, {
                ipv4Only: cfg.claudeForceIpv4,
              });
              kernel.refreshSource(this.clashMonitor.catalog);
            } catch (error) {
              const detail = error instanceof Error ? error.message : String(error);
              const message = `claude 私有内核切换 IPv4 模式失败：${detail}`;
              this.claude.setNodeProbeError(message);
              this.logs.add('danger', message);
              this.emitSystemAlert('kernel-error', message);
            }
          }
        }
        this.channels.persistPrivateSelection(channel);
        continue;
      }
      if (kernel.getState().phase !== 'idle') continue;
      const node = channel === 'claude' ? cfg.selectedClashNode : cfg.antigravityClashNode;
      if (!node) continue;
      const uid =
        channel === 'claude' ? cfg.selectedClashProfileUid : cfg.antigravityClashProfileUid;
      const port =
        channel === 'claude' ? cfg.dedicatedProxyPort : cfg.antigravityDedicatedPort;
      if (channel === 'claude') await this.claude.stopBeforeRoutingChange();
      const result = await this.channels.bindPrivateSelection(channel, node, port, uid);
      if (!result.ok) {
        const message = `${channel} 节点迁移失败：${result.error}`;
        if (channel === 'claude') this.claude.setNodeProbeError(message);
        else this.antigravity.setNodeProbeError(message);
        this.logs.add('danger', message);
        this.emitSystemAlert('kernel-error', message);
      }
    }
  }

  public ensurePrivateChannelReadyForLaunch(
    channel: PrivateChannelId
  ): Promise<{ ok: boolean; error?: string }> {
    return this.channels.ensurePrivateChannelReadyForLaunch(channel);
  }

  public async applyNodeUpdate(channel: PrivateChannelId): Promise<AppStateSnapshot> {
    return this.runApplicationChange(async () => {
      const state = this.privateProxies.channels[channel].getState();
      if (!state.nodeName || !state.profileUid || !state.port) {
        throw new Error('尚未保存专属节点');
      }
      if (channel === 'claude') {
        await this.claude.stopBeforeRoutingChange();
        this.claude.prepareManualNodeReset('手动应用节点更新');
      } else {
        this.antigravity.prepareManualNodeReset('手动应用节点更新');
      }
      const result = await this.channels.bindPrivateSelection(
        channel,
        state.nodeName,
        state.port,
        state.profileUid,
        { applyUpdate: true }
      );
      if (!result.ok) throw new Error(result.error);
      return channel === 'claude'
        ? this.claude.probeNodeNow('手动应用节点更新')
        : this.antigravity.probeNodeNow();
    }, channel);
  }

  public async restartPrivateKernel(channel: PrivateChannelId): Promise<AppStateSnapshot> {
    return this.runApplicationChange(async () => {
      if (channel === 'claude') {
        await this.claude.stopBeforeRoutingChange();
        this.claude.prepareManualNodeReset('手动重启私有内核');
      } else {
        this.antigravity.prepareManualNodeReset('手动重启私有内核');
      }
      await this.privateProxies.channels[channel].restart();
      return channel === 'claude'
        ? this.claude.probeNodeNow('手动重启私有内核')
        : this.antigravity.probeNodeNow();
    }, channel);
  }

  public async start(): Promise<void> {
    this.stopped = false;
    this.preparingForUpdate = false;
    this.started = true;
    let cfg = this.configStore.get();
    const readInitialLocaleSafe = async (): Promise<WindowsLocaleState> => {
      try {
        return await readWindowsLocaleState(this.localeReadOptions);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        this.logs.add('warn', `启动初期读取系统时区/区域失败，将自动后台重试：${detail}`);
        return createUnreadableWindowsLocaleState(detail, null);
      }
    };

    const [, initialLocale, claudeInstall, claudeProc, agInstall, agProc] =
      await Promise.all([
        this.getSystemProxyFresh(true),
        readInitialLocaleSafe(),
        detectClaudeInstallation(cfg.claudeExePath),
        countRunningClaudeProcesses(false, cfg.claudeExePath),
        detectAntigravityInstallation(cfg.antigravityExePath),
        inspectRunningAntigravityProcesses(cfg.antigravityDedicatedPort),
      ]);

    this.winLocale = initialLocale;
    this.claude.applyDetectedState(claudeInstall, claudeProc);
    this.antigravity.applyDetectedState(agInstall, agProc);

    this.clashMonitor.start();
    await this.restorePrivateSelections();
    await this.cliSessions.start();
    cfg = this.configStore.get();
    try {
      await this.syncCliShimsFromConfig(cfg);
    } catch (shimErr) {
      const detail = shimErr instanceof Error ? shimErr.message : String(shimErr);
      const errMsg = `同步终端 CLI 命令垫片失败：${detail}`;
      this.cliShims.recordSyncFailure(errMsg);
      this.logs.add('danger', errMsg);
    }

    this.startLocalEnvironmentWatcher();
    this.claude.startExclusiveWatcher();
    this.claude.syncHeartbeatSchedule();

    if (cfg.selectedClashNode) {
      this.claude.beginStartupExternalBaselineIfNeeded(cfg);
      void this.claude.probeNodeNow('应用启动检测 Claude 专属节点');
    }
    if (cfg.antigravityClashNode) {
      void this.antigravity.probeNodeNow();
    }
    this.emitState();
  }

  public stop(): void {
    if (this.stopped) return;
    const wasStarted = this.started;
    this.stopped = true;
    this.started = false;
    this.preparingForUpdate = false;

    this.stopLocalEnvironmentWatcher();
    this.claude.prepareExitDisconnectSync(wasStarted);
    this.cliSessions.stop(wasStarted);
    this.claude.stop(wasStarted);
    this.antigravity.stop();
    this.clashMonitor.stop();
  }

  public setPreparingForUpdate(preparing: boolean): void {
    this.preparingForUpdate = preparing;
    if (preparing) {
      this.claude.bumpRoutingEpoch('正在准备应用软件更新');
    }
  }

  public async prepareForUpdate(): Promise<void> {
    this.setPreparingForUpdate(true);
    this.stop();
    await this.privateProxies.shutdown();
  }

  public async resumeAfterUpdateFailure(): Promise<void> {
    this.preparingForUpdate = false;
    await this.start();
  }

  public restartHeartbeatTimer(): void {
    this.claude.syncHeartbeatSchedule();
  }

  public async updateConfig(
    partial: Partial<AppConfig>,
    options?: { confirmTerminateClaude?: boolean }
  ): Promise<AppConfig> {
    return this.runApplicationChange(async () => {
      const previous = this.configStore.get();
      const requested = this.configStore.preview(partial);
      const claudeNodeOrPortChanged =
        previous.selectedClashNode !== requested.selectedClashNode ||
        previous.selectedClashProfileUid !== requested.selectedClashProfileUid ||
        previous.dedicatedProxyPort !== requested.dedicatedProxyPort;
      const claudeIpv4Changed = previous.claudeForceIpv4 !== requested.claudeForceIpv4;
      const claudeChanged = claudeNodeOrPortChanged || claudeIpv4Changed;
      const needsClaudeChannelRebuild =
        (claudeNodeOrPortChanged &&
          (Boolean(previous.selectedClashNode) || Boolean(requested.selectedClashNode))) ||
        (claudeIpv4Changed && Boolean(requested.selectedClashNode));
      const antigravityChanged =
        previous.antigravityClashNode !== requested.antigravityClashNode ||
        previous.antigravityClashProfileUid !== requested.antigravityClashProfileUid ||
        previous.antigravityDedicatedPort !== requested.antigravityDedicatedPort;

      const cliShimInputsChanged =
        previous.claudeCliEnabled !== requested.claudeCliEnabled ||
        previous.claudeExePath !== requested.claudeExePath ||
        previous.dedicatedProxyPort !== requested.dedicatedProxyPort ||
        previous.antigravityDedicatedPort !== requested.antigravityDedicatedPort ||
        previous.dedicatedCliCommands.join(',') !== requested.dedicatedCliCommands.join(',');

      if (needsClaudeChannelRebuild) {
        if (claudeIpv4Changed && !claudeNodeOrPortChanged && !options?.confirmTerminateClaude) {
          if (this.started) {
            await this.claude.refreshLiveProcessState();
          }
          if (this.claude.running || this.claude.authorizedSession) {
            this.emitState();
            throw new Error(
              'CLAUDE_RUNNING_CONFIRM_REQUIRED:检测到正在运行的 Claude 会话，切换 IPv4 出站模式将终止并重建代理通道，请先确认'
            );
          }
          this.claude.resetVerificationStateWithoutKilling('调整 Claude 专属代理配置');
        } else {
          await this.claude.stopBeforeRoutingChange();
        }
      } else if (previous.claudeCliEnabled && !requested.claudeCliEnabled) {
        // 关闭终端 claude CLI 守护时，先阻塞新租约并同步安全关闭所有运行中的受管 claude CLI 会话（未杀净必须显式报错阻断）
        this.claude.bumpRoutingEpoch('已关闭终端 claude 命令守护');
        const cliStop = await this.cliSessions.terminateChannelSessions(
          'claude',
          '已关闭终端 claude 命令守护'
        );
        if (cliStop.killedCount > 0) {
          this.logs.add('info', `关闭 CLI 守护，已结束活跃会话：${cliStop.killedSummary.join(', ')}`);
        }
        if (cliStop.failedPids.length > 0) {
          const failMsg =
            cliStop.errorDetail ||
            `部分运行中的终端 claude 会话未能终止 (PID=${cliStop.failedPids.join(',')})，已取消关闭守护`;
          this.logs.add('danger', failMsg);
          this.emitState();
          throw new Error(failMsg);
        }
      }

      const rebuiltClaudeForIpv4 = Boolean(claudeIpv4Changed && requested.selectedClashNode);
      if (rebuiltClaudeForIpv4) {
        this.claude.resetProbeForModeSwitch('切换 Claude 通道 IPv4 出站模式');
        this.claude.incrementSwitchingCount();
        let bindRes: { ok: boolean; error?: string };
        try {
          bindRes = await this.channels.bindPrivateSelection(
            'claude',
            requested.selectedClashNode,
            requested.dedicatedProxyPort,
            requested.selectedClashProfileUid,
            { ipv4OnlyOverride: requested.claudeForceIpv4, persistSelection: false }
          );
        } finally {
          this.claude.decrementSwitchingCount();
        }
        if (!bindRes.ok) {
          const errText = bindRes.error || '切换 Claude 通道 IPv4 出站模式失败';
          this.claude.setNodeProbeError(errText);
          this.logs.add('danger', errText);
          this.emitState();
          throw new Error(errText);
        }
      }

      let next: AppConfig;
      try {
        const finalPartial: Partial<AppConfig> = rebuiltClaudeForIpv4
          ? {
              ...partial,
              ...(this.privateProxies.channels.claude.getState().profileName
                ? {
                    selectedClashProfileName:
                      this.privateProxies.channels.claude.getState().profileName,
                  }
                : {}),
            }
          : partial;
        next = this.configStore.update(finalPartial);
      } catch (saveError) {
        if (rebuiltClaudeForIpv4) {
          this.claude.incrementSwitchingCount();
          try {
            if (previous.selectedClashNode) {
              await this.channels.bindPrivateSelection(
                'claude',
                previous.selectedClashNode,
                previous.dedicatedProxyPort,
                previous.selectedClashProfileUid,
                { ipv4OnlyOverride: previous.claudeForceIpv4, persistSelection: false }
              );
            } else {
              await this.privateProxies.channels.claude
                .select(null, previous.dedicatedProxyPort)
                .catch(() => undefined);
            }
          } finally {
            this.claude.decrementSwitchingCount();
          }
          const detail = saveError instanceof Error ? saveError.message : String(saveError);
          const errText = `保存配置文件失败，已撤销 Claude IPv4 模式切换：${detail}`;
          this.claude.setNodeProbeError(errText);
          this.logs.add('danger', errText);
          this.emitState();
        }
        throw saveError;
      }

      if (cliShimInputsChanged && this.started) {
        await this.syncCliShimsFromConfig(next);
        if (previous.claudeCliEnabled !== next.claudeCliEnabled) {
          this.logs.add(
            'info',
            next.claudeCliEnabled
              ? '已开启终端 claude 命令守护（启动前自动执行三重校验，违规或退出即熔断）'
              : '已关闭终端 claude 命令守护并移除命令垫片'
          );
        } else if (
          previous.dedicatedCliCommands.join(',') !== next.dedicatedCliCommands.join(',')
        ) {
          this.logs.add(
            'info',
            next.dedicatedCliCommands.length > 0
              ? `已更新专属代理 CLI 接管列表：${next.dedicatedCliCommands.join(', ')}`
              : '已清空专属代理 CLI 接管列表'
          );
        }
      }

      if (previous.heartbeatIntervalSec !== next.heartbeatIntervalSec && this.started) {
        this.claude.syncHeartbeatSchedule();
      }

      if (!previous.claudeExclusiveGuard && next.claudeExclusiveGuard && this.started) {
        this.claude.startExclusiveWatcher();
      }

      if (claudeChanged) {
        if (claudeIpv4Changed && !next.selectedClashNode) {
          if (claudeNodeOrPortChanged) {
            await this.claude.selectClashNodeInternal(null, null);
          }
          this.logs.add(
            'info',
            next.claudeForceIpv4
              ? '已开启 Claude 通道强制仅走 IPv4 出站'
              : '已关闭 Claude 通道强制仅走 IPv4 出站（允许双栈/IPv6 节点）'
          );
          this.emitState();
        } else if (claudeIpv4Changed && next.selectedClashNode) {
          this.logs.add(
            'success',
            next.claudeForceIpv4
              ? `已开启 Claude 通道强制仅走 IPv4 出站 (127.0.0.1:${next.dedicatedProxyPort})`
              : `已关闭 Claude 通道强制仅走 IPv4 出站，允许双栈/IPv6 出站 (127.0.0.1:${next.dedicatedProxyPort})`
          );
          this.emitState();
          await this.claude.probeNodeNow(
            next.claudeForceIpv4 ? '开启 Claude 仅 IPv4 出站' : '关闭 Claude 仅 IPv4 出站'
          );
        } else {
          await this.claude.selectClashNodeInternal(
            next.selectedClashNode,
            next.selectedClashProfileUid
          );
        }
      } else if (previous.claudeLockExitIp !== next.claudeLockExitIp) {
        this.logs.add(
          'info',
          next.claudeLockExitIp
            ? '已开启 Claude 会话出口 IP 锁定（运行期出口 IP 变更将立即熔断保护）'
            : '已关闭 Claude 会话出口 IP 锁定（仍保留地区与系统时区一致性保护）'
        );
        this.emitState();
        if (next.claudeLockExitIp && this.claude.running) {
          const killed = await this.claude.enforceRunningSafety('开启 Claude 会话出口 IP 锁定');
          if (
            !killed &&
            this.claude.running &&
            next.selectedClashNode &&
            !this.claude.isProbingNode()
          ) {
            void this.claude.probeNodeNow('开启 Claude 会话出口 IP 锁定实时复核');
          }
        }
      }

      if (antigravityChanged) {
        await this.antigravity.selectClashNodeInternal(
          next.antigravityClashNode,
          next.antigravityClashProfileUid
        );
      }

      this.emitState();
      return this.configStore.get();
    });
  }

  private computeOverallStatus(
    cfg: AppConfig,
    channels: Record<PrivateChannelId, ReturnType<PrivateProxyService['channels']['claude']['getState']>>,
    claudeState: ReturnType<ClaudeGuardController['buildRuntimeState']>,
    antigravityState: ReturnType<AntigravityGuardController['buildRuntimeState']>
  ): GuardStatus {
    const hasClaude = Boolean(cfg.selectedClashNode);
    const hasAg = Boolean(cfg.antigravityClashNode);
    if (!hasClaude && !hasAg) {
      return 'unset';
    }
    if (
      (hasClaude &&
        (channels.claude.phase === 'error' ||
          channels.claude.phase === 'recovering' ||
          Boolean(channels.claude.verificationError) ||
          Boolean(claudeState.nodeProbeError))) ||
      (hasAg &&
        (channels.antigravity.phase === 'error' ||
          channels.antigravity.phase === 'recovering' ||
          Boolean(channels.antigravity.verificationError)))
    ) {
      return 'error';
    }
    if (
      (hasClaude && (claudeState.isProbingNode || channels.claude.phase === 'starting')) ||
      (!hasClaude && hasAg && (antigravityState.isProbingNode || channels.antigravity.phase === 'starting')) ||
      claudeState.verificationFailure !== null
    ) {
      return 'checking';
    }
    if (hasClaude && !claudeState.threeWayMatched) {
      return 'mismatch';
    }
    return 'ok';
  }

  private buildCliProtectionState(cfg: AppConfig): CliProtectionState {
    const inspected = this.cliShims.inspectCommandsStatus({
      claudeCliEnabled: cfg.claudeCliEnabled,
      customClaudeDesktopExePath: cfg.claudeExePath,
      dedicatedCliCommands: cfg.dedicatedCliCommands,
      activeClaudeCommands: this.cliSessions.getActiveCountsByCommand('claude'),
      activeDedicatedCommands: this.cliSessions.getActiveCountsByCommand('antigravity'),
    });
    return {
      shimsDir: this.cliShims.getShimsDir(),
      userPathRegistered: this.cliShims.isUserPathRegistered(),
      pathSyncError: this.cliShims.getPathSyncError(),
      claudeCli: inspected.claudeCli,
      dedicatedClis: inspected.dedicatedClis,
      totalDedicatedActiveSessions: this.cliSessions.getActiveSessionCount('antigravity'),
    };
  }

  public getSnapshot(): AppStateSnapshot {
    const cfg = this.configStore.get();
    const privateChannels = this.privateProxies.getState();
    const claudeState = this.claude.buildRuntimeState();
    const antigravityState = this.antigravity.buildRuntimeState();
    const cliState = this.buildCliProtectionState(cfg);

    return {
      status: this.computeOverallStatus(cfg, privateChannels, claudeState, antigravityState),
      isSyncingLocale: this.syncingLocale,
      config: cfg,
      winLocale: { ...this.winLocale },
      clashInfo: this.clashMonitor.getRuntimeInfo(),
      privateChannels,
      claudeState,
      antigravityState,
      cliState,
      updateState: this.updateStateProvider
        ? this.updateStateProvider()
        : createFallbackUpdateStateSnapshot(),
      geoDbSource: this.geoIp.getSourceDescription(),
      logs: this.logs.getSnapshot(),
    };
  }

  public clearLogs(): AppStateSnapshot {
    this.logs.clear();
    this.emitState();
    return this.getSnapshot();
  }

  // --- Delegated domain operations ---

  public refreshClaudeInstallDetection(): Promise<void> {
    return this.claude.refreshInstallDetection();
  }

  public refreshAntigravityInstallDetection(): Promise<void> {
    return this.antigravity.refreshInstallDetection();
  }

  public selectAntigravityClashNode(
    nodeName: string | null,
    profileUid?: string | null
  ): Promise<AppStateSnapshot> {
    return this.antigravity.selectClashNode(nodeName, profileUid);
  }

  public probeAntigravityNodeNow(): Promise<AppStateSnapshot> {
    return this.antigravity.probeNodeNow();
  }

  public launchAntigravityFromGuard(): Promise<AntigravityLaunchResult> {
    return this.antigravity.launchFromGuard();
  }

  public terminateAntigravityManually(): Promise<AntigravityLaunchResult> {
    return this.antigravity.terminateManually();
  }

  public selectClashNode(
    nodeName: string | null,
    profileUid?: string | null
  ): Promise<AppStateSnapshot> {
    return this.claude.selectClashNode(nodeName, profileUid);
  }

  public probeClaudeNodeNow(
    reason?: string,
    skipSafetyEnforcement?: boolean
  ): Promise<AppStateSnapshot> {
    return this.claude.probeNodeNow(reason, skipSafetyEnforcement);
  }

  public launchClaudeFromGuard(): Promise<ClaudeLaunchResult> {
    return this.claude.launchFromGuard();
  }

  public terminateClaudeManually(): Promise<ClaudeLaunchResult> {
    return this.claude.terminateManually();
  }

  public evaluateClaudeSafety(requireDedicatedNode = true): ClaudeSafetyCheck {
    return this.claude.evaluateSafety(requireDedicatedNode);
  }

  public evaluateStatusOnly(logReason?: string): AppStateSnapshot {
    if (logReason) {
      this.logs.add('info', logReason);
    }
    this.emitState();
    return this.getSnapshot();
  }

  public shouldStopClaudeBeforeLocaleChange(
    targetCode: string,
    targetTimeZone: string
  ): boolean {
    return this.claude.shouldStopBeforeLocaleChange(targetCode, targetTimeZone);
  }

  public resolveLocaleSyncTarget(_targetSource?: 'claude') {
    return this.localeSync.resolveLocaleSyncTarget();
  }

  public syncSystemLocaleToClaude(): Promise<LocaleSyncResult> {
    return this.localeSync.syncSystemLocaleToClaude();
  }

  public restoreDefaultChinaLocale(): Promise<LocaleSyncResult> {
    return this.localeSync.restoreDefaultChinaLocale();
  }

  // --- UpdaterHostAdapter implementation ---

  public setUpdateStateProvider(provider: () => UpdateStateSnapshot): void {
    this.updateStateProvider = provider;
  }

  public recordExternalLog(
    level: GuardEventLog['level'],
    message: string,
    broadcast = true
  ): void {
    this.logs.add(level, message);
    if (broadcast) {
      this.emitState();
    }
  }

  public notifyExternalStateChanged(): void {
    this.emitState();
  }

  public isClaudeActiveForUpdateInterlock(): Promise<boolean> {
    return this.claude.isActiveForUpdateInterlock();
  }

  public async resolveUpdateDownloadProxies(
    targetUrl?: string
  ): Promise<Array<{ proxyUrl: string | null; label: string }>> {
    if (targetUrl) {
      try {
        const parsed = new URL(targetUrl);
        const h = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (h === '127.0.0.1' || h === 'localhost' || h === '::1') {
          return [{ proxyUrl: null, label: '本机回环直连' }];
        }
      } catch {
        // ignore invalid url and fall through
      }
    }

    const out: Array<{ proxyUrl: string | null; label: string }> = [];
    const seen = new Set<string>();
    const pushUnique = (proxyUrl: string | null, label: string) => {
      const key = proxyUrl || '__DIRECT__';
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ proxyUrl, label });
    };

    const clash = this.clashMonitor.getRuntimeInfo();
    const isClashGlobalDirect = clash.mode?.trim().toLowerCase() === 'direct';
    if (clash.connected && clash.mixedPort && !isClashGlobalDirect) {
      pushUnique(
        `http://127.0.0.1:${clash.mixedPort}`,
        `Clash 混合端口 (127.0.0.1:${clash.mixedPort})`
      );
    }
    for (const [channel, kernel] of Object.entries(this.privateProxies.getState())) {
      if (kernel.phase === 'ready' && kernel.port) {
        pushUnique(`http://127.0.0.1:${kernel.port}`, `${channel} 私有代理端口`);
      }
    }

    const sys = await this.getSystemProxyFresh(false);
    const clashDirectMixedUrl =
      clash.connected && isClashGlobalDirect && clash.mixedPort
        ? `http://127.0.0.1:${clash.mixedPort}`
        : null;
    if (sys.enabled && sys.proxyUrl && sys.proxyUrl !== clashDirectMixedUrl) {
      pushUnique(sys.proxyUrl, 'Windows 系统代理');
    }

    pushUnique(null, '本机直连 / TUN');
    return out;
  }
}

export { GuardCoordinator as ProbeEngine };
