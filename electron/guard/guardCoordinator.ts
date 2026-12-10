import { EventEmitter } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  AlertPayload, AntigravityLaunchResult, AppConfig, AppStateSnapshot, ClaudeLaunchResult, CliProtectionState,
  GuardEventLog, GuardStatus, LocaleSyncResult, PrivateChannelId, UpdateStateSnapshot, WindowsLocaleState,
} from '../../src/shared/types';
import { getCountryNameZh, isValidIsoCountryCode } from '../../src/shared/countries';
import { getTargetServiceVerificationError } from '../../src/shared/probeValidation';
import {
  DEFAULT_CHINA_REGION_CODE, DEFAULT_CHINA_TIMEZONE_ID, hasOfflineTimeZoneMapping, isMultiTimeZoneCountry,
  isWindowsLocaleReadable, resolveWindowsTimeZoneForCountry,
} from '../../src/shared/timezones';
import { ClashMonitor } from '../clash';
import { CliLeaseAcquireDecision, CliLeaseAcquireInput, CliSessionServer, CliShimManager } from '../cli';
import { PrivateProxyService } from '../kernel';
import {
  applyWindowsTimeZoneAndRegion, ConfigStore, countRunningClaudeProcesses, createUnreadableWindowsLocaleState,
  detectAntigravityInstallation, detectClaudeInstallation, GeoIpService, inspectRunningAntigravityProcesses,
  NodeQualityStore, ProcessKillReport, queryExactExitIanaTimeZone, readWindowsLocaleState, readWindowsSystemProxy, SystemProxyState,
  terminateProtectedProcesses, WindowsLocaleReadOptions,
} from '../system';
import { UpdaterHostAdapter } from '../updater';
import { AntigravityGuardController } from './antigravityGuardController';
import { EventLogStoreLike, GuardRuntimeContext, PrivateChannelCoordinator, ProcessKillQueueLike } from './channelProbeRunner';
import { ClaudeGuardController } from './claudeGuardController';
import { buildGuardAlertPayload, buildSystemAlertPayload, ClaudeSafetyCheck, createFallbackUpdateStateSnapshot, GuardAlertInput } from './claudeSafetyPolicy';

const MAX_LOG_ENTRIES = 60;

export class EventLogStore implements EventLogStoreLike {
  private logs: GuardEventLog[] = [];
  public add(level: GuardEventLog['level'], message: string): void {
    this.logs.unshift({ id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, timestamp: Date.now(), level, message });
    if (this.logs.length > MAX_LOG_ENTRIES) this.logs.length = MAX_LOG_ENTRIES;
  }
  public clear(): void { this.logs = []; }
  public getSnapshot(): GuardEventLog[] { return [...this.logs]; }
}

export class ProcessKillQueue implements ProcessKillQueueLike {
  private activeCount = 0;
  private queue: Promise<unknown> = Promise.resolve();
  private onAfterKill?: () => Promise<void>;
  public setAfterKillHook(hook: () => Promise<void>): void { this.onAfterKill = hook; }
  public get isBusy(): boolean { return this.activeCount > 0; }
  public executeSafely(patterns: string[], runAfterKillHook = true): Promise<ProcessKillReport> {
    return this.executeCustomSafely(() => terminateProtectedProcesses(patterns), runAfterKillHook);
  }
  public executeCustomSafely(operation: () => Promise<ProcessKillReport>, runAfterKillHook = true): Promise<ProcessKillReport> {
    const run = async (): Promise<ProcessKillReport> => {
      this.activeCount++;
      try {
        const report = await operation();
        if (runAfterKillHook && this.onAfterKill) await this.onAfterKill();
        return report;
      } finally { this.activeCount--; }
    };
    const task = this.queue.then(run, run);
    this.queue = task.then(() => undefined, () => undefined);
    return task;
  }
}

export class LocaleSyncController {
  constructor(private readonly ctx: GuardRuntimeContext, private readonly claude: ClaudeGuardController) {}

  private async runLocaleChange(operation: () => Promise<Omit<LocaleSyncResult, 'state'>>): Promise<LocaleSyncResult> {
    this.ctx.setSyncingLocale(true);
    this.ctx.emitState();
    let result: Omit<LocaleSyncResult, 'state'>;
    try { result = await operation(); }
    finally { this.ctx.setSyncingLocale(false); this.ctx.emitState(); }
    return { ...result, state: this.ctx.getSnapshot() };
  }

  public resolveLocaleSyncTarget(): { ok: true; targetCode: string; claudeCode: string } | { ok: false; message: string } {
    const claudeCode = this.claude.getVerifiedProbeCountryCode(), claudeProbe = this.claude.getNodeProbe();
    if (!claudeCode) {
      const verifyError = claudeProbe ? getTargetServiceVerificationError(claudeProbe, 'claude') : null;
      return {
        ok: false,
        message: verifyError ? `Claude 节点地区校验未通过，无法同步系统时区与区域：${verifyError}` : '请先在【Claude 守护】选择代理节点并等待检测出有效出口地区',
      };
    }
    if (!hasOfflineTimeZoneMapping(claudeCode)) return { ok: false, message: `尚未收录国家 ${claudeCode} 的 Windows 时区映射，无法安全同步` };
    return { ok: true, targetCode: claudeCode, claudeCode };
  }

  private async stopClaudeBeforeLocaleChangeIfRequired(targetCode: string, targetTimeZone: string, reason: string): Promise<ProcessKillReport> {
    if (!this.claude.shouldStopBeforeLocaleChange(targetCode, targetTimeZone)) {
      return { killedSummary: [], killedCount: 0, failedSummary: [], failedPids: [], accessDenied: false };
    }
    this.claude.clearVerificationRecovery();
    const report = await this.claude.terminateAllClaudeSessions(reason);
    await this.claude.assertAllClaudeSessionsStopped(report);
    this.claude.unsetAuthLock();
    if (report.killedCount > 0) this.ctx.logs.add('info', `修改系统时区与区域前已关闭 Claude 会话：${report.killedSummary.join(', ')}`);
    return report;
  }

  public syncSystemLocaleToClaude(): Promise<LocaleSyncResult> {
    return this.ctx.runApplicationChange(() => this.runLocaleChange(() => this.syncSystemLocaleInternal()));
  }

  private async syncSystemLocaleInternal(): Promise<Omit<LocaleSyncResult, 'state'>> {
    const cfg = this.ctx.configStore.get(), resolvedTarget = this.resolveLocaleSyncTarget();
    if (!resolvedTarget.ok) return { ok: false, message: resolvedTarget.message, killedProcesses: [] };
    const { targetCode } = resolvedTarget, killedProcesses: string[] = [];

    let exactIanaTz: string | null = null;
    const claudeProbe = this.claude.getNodeProbe();
    if ((isMultiTimeZoneCountry(targetCode) || !hasOfflineTimeZoneMapping(targetCode)) && claudeProbe) {
      const lookupIp = claudeProbe.claudeTraceIp && !claudeProbe.claudeTraceIp.includes(':') ? claudeProbe.claudeTraceIp : claudeProbe.ip;
      exactIanaTz = await queryExactExitIanaTimeZone(`http://127.0.0.1:${cfg.dedicatedProxyPort}`, targetCode, lookupIp);
    }

    const resolved = resolveWindowsTimeZoneForCountry(targetCode, exactIanaTz);
    let currentLocale: WindowsLocaleState;
    try { currentLocale = await readWindowsLocaleState(this.ctx.getLocaleReadOptions()); }
    catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.ctx.setWinLocale(createUnreadableWindowsLocaleState(detail, this.ctx.getWinLocale()));
      const errMsg = `无法读取当前系统时区或区域，已取消同步（${detail}）`;
      this.ctx.logs.add('warn', errMsg);
      return { ok: false, message: errMsg, killedProcesses };
    }

    if (currentLocale.regionCode !== targetCode || currentLocale.timeZoneId !== resolved.windowsTimeZoneId) {
      const report = await this.stopClaudeBeforeLocaleChangeIfRequired(targetCode, resolved.windowsTimeZoneId, `同步系统时区与区域至 ${getCountryNameZh(targetCode)}`);
      killedProcesses.push(...report.killedSummary);
    }

    const applyRes = await applyWindowsTimeZoneAndRegion(resolved.windowsTimeZoneId, targetCode);
    if (applyRes.updated) this.ctx.setWinLocale(applyRes.updated);
    if (!applyRes.ok || !applyRes.updated) {
      const errMsg = applyRes.error || '修改系统时区或区域失败';
      this.ctx.logs.add('warn', `一键同步时区/区域失败：${errMsg}`);
      return { ok: false, message: errMsg, killedProcesses };
    }

    const detailNote = resolved.fromExactIp && exactIanaTz ? `（精确匹配城市时区 ${exactIanaTz}）` : '';
    const okMsg = `已同步 Windows 区域为 [${applyRes.updated.regionName}]，时区为 [${applyRes.updated.timeZoneDisplayName}]${detailNote}`;
    this.ctx.logs.add('success', okMsg);
    return { ok: true, message: okMsg, killedProcesses };
  }

  public restoreDefaultChinaLocale(): Promise<LocaleSyncResult> {
    return this.ctx.runApplicationChange(() => this.runLocaleChange(() => this.restoreDefaultChinaLocaleInternal()));
  }

  private async restoreDefaultChinaLocaleInternal(): Promise<Omit<LocaleSyncResult, 'state'>> {
    const killedProcesses: string[] = [], claudeProbe = this.claude.getNodeProbe();
    const claudeCountry = claudeProbe?.countryCode && isValidIsoCountryCode(claudeProbe.countryCode) ? claudeProbe.countryCode.toUpperCase() : null;

    this.claude.bumpRoutingEpoch('还原默认中国时区');
    this.claude.clearVerificationRecovery();
    const killReport = await this.claude.terminateAllClaudeSessions('还原中国时区前安全关闭 Claude 会话');
    if (!this.claude.running && killReport.failedPids.length === 0) this.claude.unsetAuthLock();
    if (killReport.killedCount > 0) {
      killedProcesses.push(...killReport.killedSummary);
      this.ctx.logs.add('danger', `还原中国时区前已先行关闭 Claude 会话：${killReport.killedSummary.join(', ')}`);
    }
    if (killReport.failedPids.length > 0) {
      const abortMsg = `${killReport.errorDetail || '部分 Claude 会话无法终止'}，已中止还原中国时区以防暴露！`;
      this.ctx.logs.add('danger', abortMsg);
      const expectedCode = claudeCountry || DEFAULT_CHINA_REGION_CODE;
      this.ctx.emitGuardAlert({
        source: 'claude', alertType: 'locale-mismatch', expectedCode,
        expectedName: claudeProbe?.countryName || getCountryNameZh(expectedCode),
        triggerReason: '还原中国时区被安全拦截（Claude 会话未能终止）',
        killedProcesses: killedProcesses.length > 0 ? killedProcesses : undefined, killError: killReport.errorDetail,
      });
      return { ok: false, message: abortMsg, killedProcesses };
    }
    await this.claude.assertAllClaudeSessionsStopped(killReport);
    this.claude.unsetAuthLock();

    const applyRes = await applyWindowsTimeZoneAndRegion(DEFAULT_CHINA_TIMEZONE_ID, DEFAULT_CHINA_REGION_CODE);
    if (applyRes.updated) this.ctx.setWinLocale(applyRes.updated);
    if (!applyRes.ok || !applyRes.updated) {
      const errMsg = applyRes.error || '还原默认时区失败';
      this.ctx.logs.add('warn', `还原默认时区/区域失败：${errMsg}`);
      return { ok: false, message: errMsg, killedProcesses };
    }

    const killedSuffix = killedProcesses.length > 0 ? `（已先行关闭：${killedProcesses.join(', ')}）` : '';
    const okMsg = `已还原为默认时区 [${applyRes.updated.timeZoneDisplayName}] · 区域 [${applyRes.updated.regionName}]${killedSuffix}`;
    this.ctx.logs.add('info', okMsg);
    return { ok: true, message: okMsg, killedProcesses };
  }
}

export class GuardCoordinator extends EventEmitter implements UpdaterHostAdapter {
  public readonly logs = new EventLogStore();
  public readonly nodeQuality: NodeQualityStore;
  public readonly killQueue = new ProcessKillQueue();
  public readonly cliShims = new CliShimManager();
  public readonly cliSessions: CliSessionServer;
  public readonly channels: PrivateChannelCoordinator;
  public readonly claude: ClaudeGuardController;
  public readonly antigravity: AntigravityGuardController;
  public readonly localeSync: LocaleSyncController;
  public winLocale: WindowsLocaleState = {
    timeZoneId: '', timeZoneDisplayName: '读取中...', regionCode: '', regionName: '读取中...', readError: '尚未读取系统时区与区域',
  };

  private started = false;
  private stopped = false;
  private preparingForUpdate = false;
  private syncingLocale = false;
  private mainWindowVisible = false;
  private startupRestorePromise: Promise<void> | null = null;
  private readonly applicationChanges = new Set<PrivateChannelId | 'global'>();
  private cachedSysProxy: { state: SystemProxyState; readAt: number } | null = null;
  private updateStateProvider: (() => UpdateStateSnapshot) | null = null;
  private localEnvTimer: NodeJS.Timeout | null = null;
  private envWatcherAbort: AbortController | null = null;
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
    this.nodeQuality = new NodeQualityStore({
      onWarning: (msg) => this.logs.add('warn', msg),
    });
    this.cliSessions = new CliSessionServer(
      {
        onAcquireLease: (input) => this.handleAcquireCliLease(input),
        onSessionsChanged: () => { if (!this.stopped) { this.claude.handleCliSessionsChanged(); this.emitState(); } },
      },
      undefined,
      () => this.cliShims.getShimsDir()
    );

    const ctx: GuardRuntimeContext = {
      configStore: this.configStore, geoIp: this.geoIp, nodeQuality: this.nodeQuality, clashMonitor: this.clashMonitor, privateProxies: this.privateProxies,
      logs: this.logs, killQueue: this.killQueue, cliSessions: this.cliSessions, cliShims: this.cliShims,
      isStarted: () => this.started, isStopped: () => this.stopped, isPreparingForUpdate: () => this.preparingForUpdate,
      isMainWindowVisible: () => this.mainWindowVisible,
      getWinLocale: () => this.winLocale,
      setWinLocale: (locale) => { this.winLocaleWriteEpoch++; this.winLocale = locale; },
      getLocaleReadOptions: () => this.localeReadOptions,
      isSyncingLocale: () => this.syncingLocale,
      setSyncingLocale: (syncing) => { this.syncingLocale = syncing; },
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

  private async handleAcquireCliLease(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    if (this.startupRestorePromise) await this.startupRestorePromise.catch(() => undefined);
    return input.channel === 'claude' || input.command === 'claude' || input.command.startsWith('claude-')
      ? this.claude.acquireCliLease(input)
      : this.antigravity.acquireDedicatedCliLease(input);
  }

  private bindSubsystemEvents(): void {
    this.privateProxies.on('state', () => { if (!this.stopped) this.emitState(); });
    this.privateProxies.on('ready', (ch: PrivateChannelId) => {
      if (!this.stopped) (ch === 'claude' ? this.claude : this.antigravity).handleListenerRebound();
    });
    this.privateProxies.on('lost', (ch: PrivateChannelId, reason: string) => {
      if (this.stopped) return;
      (ch === 'claude' ? this.claude : this.antigravity).handleChannelLost(reason);
      this.logs.add('danger', `${ch}：${reason}`);
    });
    this.privateProxies.on('port-conflict', (ch: PrivateChannelId, reason: string) => {
      if (!this.stopped) (ch === 'claude' ? this.claude : this.antigravity).handlePortConflict(reason);
    });
    this.privateProxies.on('fault', (ch: PrivateChannelId, reason: string) => {
      if (!this.stopped) this.emitSystemAlert('kernel-error', `${ch} 私有内核故障：${reason}`);
    });
    this.clashMonitor.on('catalog-updated', () => {
      for (const kernel of Object.values(this.privateProxies.channels)) kernel.refreshSource(this.clashMonitor.catalog);
    });
    this.clashMonitor.on('tun-enabled', () => {
      this.emitSystemAlert('tun-enabled', '检测到 Clash Verge 已开启 TUN。当前专属代理尚未兼容 TUN 模式，Clash Verge 切换订阅、重启或退出可能影响 Claude 和专属代理连接。请关闭 TUN。');
    });
    this.clashMonitor.on('clash-status-updated', () => { if (!this.stopped) this.emitState(); });
  }

  private emitSystemAlert(alertType: 'tun-enabled' | 'kernel-error', message: string): void {
    this.emit('trigger-alert', buildSystemAlertPayload(alertType, message, this.configStore.get().alertSoundEnabled));
  }

  private emitGuardAlert(input: GuardAlertInput): void {
    const payload: AlertPayload = buildGuardAlertPayload({
      input, cfg: this.configStore.get(), claudeNodeProbe: this.claude.getNodeProbe(), geoIp: this.geoIp, winLocale: this.winLocale,
    });
    this.emit('trigger-alert', payload);
  }

  private emitState(): void { this.emit('state-changed', this.getSnapshot()); }

  private async getSystemProxyFresh(force = false): Promise<SystemProxyState> {
    if (!force && this.cachedSysProxy && Date.now() - this.cachedSysProxy.readAt < 2500) return this.cachedSysProxy.state;
    const state = await readWindowsSystemProxy();
    this.cachedSysProxy = { state, readAt: Date.now() };
    return state;
  }

  private async runApplicationChange<T>(operation: () => Promise<T>, channel: PrivateChannelId | 'global' = 'global'): Promise<T> {
    if (this.applicationChanges.has('global') || this.applicationChanges.has(channel) || (channel === 'global' && this.applicationChanges.size > 0)) {
      throw new Error('应用启动或代理配置操作正在进行，请等待完成');
    }
    this.applicationChanges.add(channel);
    try { return await operation(); } finally { this.applicationChanges.delete(channel); }
  }

  public async syncCliShimsFromConfig(cfg: AppConfig = this.configStore.get()): Promise<void> {
    const res = await this.cliShims.sync({
      claudeCliEnabled: cfg.claudeCliEnabled, claudeDedicatedPort: cfg.dedicatedProxyPort,
      customClaudeDesktopExePath: cfg.claudeExePath, antigravityCliEnabled: cfg.antigravityCliEnabled,
      antigravityDedicatedPort: cfg.antigravityDedicatedPort,
    });
    if (res.pathSyncError) this.logs.add('warn', res.pathSyncError);
  }

  public async refreshCliState(): Promise<AppStateSnapshot> {
    await this.syncCliShimsFromConfig();
    this.emitState();
    return this.getSnapshot();
  }

  public async pollWindowsLocaleOnce(options?: { confirmDelayMs?: number; readOptions?: WindowsLocaleReadOptions }): Promise<void> {
    if (this.stopped || this.syncingLocale) return;
    const signal = options?.readOptions?.signal ?? this.envWatcherAbort?.signal;
    const readOptions: WindowsLocaleReadOptions = { ...this.localeReadOptions, ...options?.readOptions, ...(signal ? { signal } : {}) };
    const confirmDelayMs = Math.max(0, options?.confirmDelayMs ?? 350), epochAtPollStart = this.winLocaleWriteEpoch;
    const isStale = () => this.stopped || Boolean(signal?.aborted) || this.syncingLocale || this.winLocaleWriteEpoch !== epochAtPollStart;

    const handleLocaleReadFailure = async (err: unknown): Promise<void> => {
      if (isStale() || (err instanceof Error && err.name === 'AbortError')) return;
      const detail = err instanceof Error ? err.message : String(err), prevError = this.winLocale.readError || null;
      this.winLocaleWriteEpoch++;
      this.winLocale = createUnreadableWindowsLocaleState(detail, this.winLocale);
      if (this.lastLocaleReadErrorLog !== detail) {
        this.lastLocaleReadErrorLog = detail;
        this.logs.add('warn', `系统区域/时区读取异常（已保留当前会话待复核）：${detail}`);
      }
      if (this.claude.running) await this.claude.enforceRunningSafety('系统时区或区域读取异常');
      if (prevError !== detail) this.emitState();
    };

    let firstRead: WindowsLocaleState;
    try { firstRead = await readWindowsLocaleState(readOptions); } catch (err) { return void (await handleLocaleReadFailure(err)); }
    if (isStale()) return;

    const currentLocale = this.winLocale;
    const sameLocale = (a: WindowsLocaleState, b: WindowsLocaleState) =>
      a.timeZoneId.toLowerCase() === b.timeZoneId.toLowerCase() && a.regionCode.toUpperCase() === b.regionCode.toUpperCase();
    const hasPriorValid = Boolean(currentLocale.timeZoneId?.trim() && isValidIsoCountryCode(currentLocale.regionCode));

    let confirmedLocale = firstRead;
    if (hasPriorValid && !sameLocale(firstRead, currentLocale)) {
      for (let round = 0; round < 2; round++) {
        if (confirmDelayMs > 0) { try { await sleep(confirmDelayMs, undefined, signal ? { signal } : undefined); } catch { return; } }
        if (isStale()) return;
        let nextRead: WindowsLocaleState;
        try { nextRead = await readWindowsLocaleState(readOptions); } catch (err) { return void (await handleLocaleReadFailure(err)); }
        if (isStale()) return;
        const prevCandidate = confirmedLocale;
        confirmedLocale = nextRead;
        if (sameLocale(confirmedLocale, currentLocale) || sameLocale(confirmedLocale, prevCandidate)) break;
      }
    }

    if (this.winLocaleWriteEpoch !== epochAtPollStart) return;
    const latestWasUnreadable = !isWindowsLocaleReadable(this.winLocale), localeChanged = !sameLocale(confirmedLocale, this.winLocale);
    this.lastLocaleReadErrorLog = null;
    if (!localeChanged && !latestWasUnreadable) return;

    this.winLocaleWriteEpoch++;
    this.winLocale = confirmedLocale;
    this.logs.add(
      'info',
      localeChanged
        ? `检测到系统区域/时区变更：${confirmedLocale.regionName} (${confirmedLocale.regionCode}) · ${confirmedLocale.timeZoneDisplayName}`
        : `系统区域/时区读取已恢复：${confirmedLocale.regionName} (${confirmedLocale.regionCode}) · ${confirmedLocale.timeZoneDisplayName}`
    );
    if (this.claude.running) await this.claude.enforceRunningSafety(localeChanged ? '系统时区或区域变更' : '系统时区或区域读取恢复');
    this.emitState();
  }

  private startLocalEnvironmentWatcher(): void {
    if (this.envWatcherAbort && !this.envWatcherAbort.signal.aborted) {
      this.envWatcherAbort.abort(Object.assign(new Error('重启环境监听'), { name: 'AbortError' }));
    }
    this.envWatcherAbort = new AbortController();
    const scheduleNext = (delayMs: number) => {
      if (this.stopped) return;
      if (this.localEnvTimer) clearTimeout(this.localEnvTimer);
      this.localEnvTimer = setTimeout(() => { this.localEnvTimer = null; void runEnvTick(); }, delayMs);
    };
    const runEnvTick = async () => {
      if (this.stopped) return;
      try { if (await this.antigravity.pollRunningProcesses(this.configStore.get().antigravityDedicatedPort)) this.emitState(); } catch { /* non-blocking */ }
      if (!this.syncingLocale) {
        try { await this.pollWindowsLocaleOnce(); }
        catch (err) { this.logs.add('warn', `系统时区/区域巡检异常：${err instanceof Error ? err.message : String(err)}`); }
      }
      scheduleNext(3500);
    };
    scheduleNext(3500);
  }

  private stopLocalEnvironmentWatcher(): void {
    if (this.localEnvTimer) { clearTimeout(this.localEnvTimer); this.localEnvTimer = null; }
    if (this.envWatcherAbort && !this.envWatcherAbort.signal.aborted) {
      this.envWatcherAbort.abort(Object.assign(new Error('停止环境监听'), { name: 'AbortError' }));
    }
    this.envWatcherAbort = null;
  }

  public async restorePrivateSelections(): Promise<void> {
    await this.privateProxies.restore();
    for (const channel of ['claude', 'antigravity'] as const) {
      const kernel = this.privateProxies.channels[channel], cfg = this.configStore.get();
      if (kernel.getSnapshot()) {
        if (channel === 'claude' && kernel.getIpv4Only() !== cfg.claudeForceIpv4 && kernel.getState().port) {
          if (this.claude.running) {
            this.logs.add('warn', '检测到已有运行中的 Claude 会话，已暂留现有私有内核出站模式以避免中断外部会话；待 Claude 退出或下次启动前将自动应用「强制通道仅走 IPv4 出站」设置');
          } else {
            this.claude.abortActiveProbe('升级 Claude 私有内核 IPv4 模式');
            try {
              await kernel.select(kernel.getSnapshot(), kernel.getState().port!, { ipv4Only: cfg.claudeForceIpv4 });
              kernel.refreshSource(this.clashMonitor.catalog);
            } catch (error) {
              const message = `claude 私有内核切换 IPv4 模式失败：${error instanceof Error ? error.message : String(error)}`;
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
      const uid = channel === 'claude' ? cfg.selectedClashProfileUid : cfg.antigravityClashProfileUid;
      const port = channel === 'claude' ? cfg.dedicatedProxyPort : cfg.antigravityDedicatedPort;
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

  public ensurePrivateChannelReadyForLaunch(channel: PrivateChannelId): Promise<{ ok: boolean; error?: string }> {
    return this.channels.ensurePrivateChannelReadyForLaunch(channel);
  }

  public async applyNodeUpdate(channel: PrivateChannelId): Promise<AppStateSnapshot> {
    return this.runApplicationChange(async () => {
      const state = this.privateProxies.channels[channel].getState();
      if (!state.nodeName || !state.profileUid || !state.port) throw new Error('尚未保存专属节点');
      if (channel === 'claude') { await this.claude.stopBeforeRoutingChange(); this.claude.prepareManualNodeReset('手动应用节点更新'); }
      else this.antigravity.prepareManualNodeReset('手动应用节点更新');
      const result = await this.channels.bindPrivateSelection(channel, state.nodeName, state.port, state.profileUid, { applyUpdate: true });
      if (!result.ok) throw new Error(result.error);
      return channel === 'claude' ? this.claude.probeNodeNow('手动应用节点更新') : this.antigravity.probeNodeNow();
    }, channel);
  }

  public async restartPrivateKernel(channel: PrivateChannelId): Promise<AppStateSnapshot> {
    return this.runApplicationChange(async () => {
      if (channel === 'claude') { await this.claude.stopBeforeRoutingChange(); this.claude.prepareManualNodeReset('手动重启私有内核'); }
      else this.antigravity.prepareManualNodeReset('手动重启私有内核');
      await this.privateProxies.channels[channel].restart();
      return channel === 'claude' ? this.claude.probeNodeNow('手动重启私有内核') : this.antigravity.probeNodeNow();
    }, channel);
  }

  public async start(): Promise<void> {
    this.stopped = false;
    this.preparingForUpdate = false;
    this.started = true;
    let cfg = this.configStore.get();

    const [, initialLocale, claudeInstall, claudeProc, agInstall, agProc] = await Promise.all([
      this.getSystemProxyFresh(true),
      readWindowsLocaleState(this.localeReadOptions).catch((err) => {
        const detail = err instanceof Error ? err.message : String(err);
        this.logs.add('warn', `启动初期读取系统时区/区域失败，将自动后台重试：${detail}`);
        return createUnreadableWindowsLocaleState(detail, null);
      }),
      detectClaudeInstallation(cfg.claudeExePath),
      countRunningClaudeProcesses(false, cfg.claudeExePath),
      detectAntigravityInstallation(cfg.antigravityExePath),
      inspectRunningAntigravityProcesses(cfg.antigravityDedicatedPort),
    ]);

    this.winLocale = initialLocale;
    this.claude.applyDetectedState(claudeInstall, claudeProc);
    this.antigravity.applyDetectedState(agInstall, agProc);

    this.clashMonitor.start();
    const restoreTask = this.restorePrivateSelections();
    this.startupRestorePromise = restoreTask;
    try { await Promise.all([restoreTask, this.cliSessions.start()]); }
    finally { if (this.startupRestorePromise === restoreTask) this.startupRestorePromise = null; }

    cfg = this.configStore.get();
    try { await this.syncCliShimsFromConfig(cfg); }
    catch (shimErr) {
      const errMsg = `同步终端 CLI 命令垫片失败：${shimErr instanceof Error ? shimErr.message : String(shimErr)}`;
      this.cliShims.recordSyncFailure(errMsg);
      this.logs.add('danger', errMsg);
    }

    this.startLocalEnvironmentWatcher();
    this.claude.startExclusiveWatcher();
    this.claude.syncHeartbeatSchedule();
    this.antigravity.syncPollingSchedule();

    if (cfg.selectedClashNode) {
      this.claude.beginStartupExternalBaselineIfNeeded(cfg);
      void this.claude.probeNodeNow('应用启动检测 Claude 专属节点');
    }
    if (cfg.antigravityClashNode) void this.antigravity.probeNodeNow();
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
    this.nodeQuality.dispose();
  }

  public setMainWindowVisible(visible: boolean): void {
    const next = Boolean(visible);
    if (this.mainWindowVisible === next) return;
    this.mainWindowVisible = next;
    if (this.started && !this.stopped) {
      this.claude.syncHeartbeatSchedule();
      this.antigravity.syncPollingSchedule();
    }
  }

  public setPreparingForUpdate(preparing: boolean): void {
    this.preparingForUpdate = preparing;
    if (preparing) this.claude.bumpRoutingEpoch('正在准备应用软件更新');
  }
  public async prepareForUpdate(): Promise<void> { this.setPreparingForUpdate(true); this.stop(); await this.privateProxies.shutdown(); }
  public async resumeAfterUpdateFailure(): Promise<void> { this.preparingForUpdate = false; await this.start(); }
  public restartHeartbeatTimer(): void {
    this.claude.syncHeartbeatSchedule();
    this.antigravity.syncPollingSchedule();
  }

  public async updateConfig(partial: Partial<AppConfig>, options?: { confirmTerminateClaude?: boolean }): Promise<AppConfig> {
    return this.runApplicationChange(async () => {
      const previous = this.configStore.get(), requested = this.configStore.preview(partial);
      const claudeNodeOrPortChanged =
        previous.selectedClashNode !== requested.selectedClashNode ||
        previous.selectedClashProfileUid !== requested.selectedClashProfileUid ||
        previous.dedicatedProxyPort !== requested.dedicatedProxyPort;
      const claudeIpv4Changed = previous.claudeForceIpv4 !== requested.claudeForceIpv4;
      const claudeChanged = claudeNodeOrPortChanged || claudeIpv4Changed;
      const needsClaudeChannelRebuild =
        (claudeNodeOrPortChanged && (Boolean(previous.selectedClashNode) || Boolean(requested.selectedClashNode))) ||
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
        previous.antigravityCliEnabled !== requested.antigravityCliEnabled;

      if (needsClaudeChannelRebuild) {
        if (claudeIpv4Changed && !claudeNodeOrPortChanged && !options?.confirmTerminateClaude) {
          if (this.started) await this.claude.refreshLiveProcessState();
          if (this.claude.running || this.claude.authorizedSession) {
            this.emitState();
            throw new Error('CLAUDE_RUNNING_CONFIRM_REQUIRED:检测到正在运行的 Claude 会话，切换 IPv4 出站模式将终止并重建代理通道，请先确认');
          }
          this.claude.resetVerificationStateWithoutKilling('调整 Claude 专属代理配置');
        } else await this.claude.stopBeforeRoutingChange();
      } else if (previous.claudeCliEnabled && !requested.claudeCliEnabled) {
        this.claude.bumpRoutingEpoch('已关闭终端 claude 命令守护');
        const cliStop = await this.cliSessions.terminateChannelSessions('claude', '已关闭终端 claude 命令守护');
        if (cliStop.killedCount > 0) this.logs.add('info', `关闭 CLI 守护，已结束活跃会话：${cliStop.killedSummary.join(', ')}`);
        if (cliStop.failedPids.length > 0) {
          const failMsg = cliStop.errorDetail || `部分运行中的终端 claude 会话未能终止 (PID=${cliStop.failedPids.join(',')})，已取消关闭守护`;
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
          bindRes = await this.channels.bindPrivateSelection('claude', requested.selectedClashNode, requested.dedicatedProxyPort, requested.selectedClashProfileUid, {
            ipv4OnlyOverride: requested.claudeForceIpv4, persistSelection: false,
          });
        } finally { this.claude.decrementSwitchingCount(); }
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
        const profileName = this.privateProxies.channels.claude.getState().profileName;
        next = this.configStore.update(rebuiltClaudeForIpv4 && profileName ? { ...partial, selectedClashProfileName: profileName } : partial);
      } catch (saveError) {
        if (rebuiltClaudeForIpv4) {
          this.claude.incrementSwitchingCount();
          try {
            if (previous.selectedClashNode) {
              await this.channels.bindPrivateSelection('claude', previous.selectedClashNode, previous.dedicatedProxyPort, previous.selectedClashProfileUid, {
                ipv4OnlyOverride: previous.claudeForceIpv4, persistSelection: false,
              });
            } else await this.privateProxies.channels.claude.select(null, previous.dedicatedProxyPort).catch(() => undefined);
          } finally { this.claude.decrementSwitchingCount(); }
          const errText = `保存配置文件失败，已撤销 Claude IPv4 模式切换：${saveError instanceof Error ? saveError.message : String(saveError)}`;
          this.claude.setNodeProbeError(errText);
          this.logs.add('danger', errText);
          this.emitState();
        }
        throw saveError;
      }

      if (cliShimInputsChanged && this.started) {
        await this.syncCliShimsFromConfig(next);
        if (previous.claudeCliEnabled !== next.claudeCliEnabled) {
          this.logs.add('info', next.claudeCliEnabled ? '已开启终端 claude 命令保护（启动前自动执行三重校验，违规或退出即熔断）' : '已关闭终端 claude 命令保护并移除命令垫片');
        }
        if (previous.antigravityCliEnabled !== next.antigravityCliEnabled) {
          this.logs.add('info', next.antigravityCliEnabled ? '已开启终端 agy 命令接管（新开终端自动走 Antigravity 固定线路）' : '已关闭终端 agy 命令接管并移除命令垫片');
        }
      }

      if (previous.heartbeatIntervalSec !== next.heartbeatIntervalSec && this.started) {
        this.claude.syncHeartbeatSchedule();
        this.antigravity.syncPollingSchedule();
      }
      if (!previous.claudeExclusiveGuard && next.claudeExclusiveGuard && this.started) this.claude.startExclusiveWatcher();

      if (claudeChanged) {
        if (claudeIpv4Changed && !next.selectedClashNode) {
          if (claudeNodeOrPortChanged) await this.claude.selectClashNodeInternal(null, null);
          this.logs.add('info', next.claudeForceIpv4 ? '已开启 Claude 通道强制仅走 IPv4 出站' : '已关闭 Claude 通道强制仅走 IPv4 出站（允许双栈/IPv6 节点）');
          this.emitState();
        } else if (claudeIpv4Changed && next.selectedClashNode) {
          this.logs.add('success', next.claudeForceIpv4
            ? `已开启 Claude 通道强制仅走 IPv4 出站 (127.0.0.1:${next.dedicatedProxyPort})`
            : `已关闭 Claude 通道强制仅走 IPv4 出站，允许双栈/IPv6 出站 (127.0.0.1:${next.dedicatedProxyPort})`);
          this.emitState();
          await this.claude.probeNodeNow(next.claudeForceIpv4 ? '开启 Claude 仅 IPv4 出站' : '关闭 Claude 仅 IPv4 出站');
        } else {
          await this.claude.selectClashNodeInternal(next.selectedClashNode, next.selectedClashProfileUid);
        }
      } else if (previous.claudeLockExitIp !== next.claudeLockExitIp) {
        this.logs.add('info', next.claudeLockExitIp ? '已开启 Claude 会话出口 IP 锁定（运行期出口 IP 变更将立即熔断保护）' : '已关闭 Claude 会话出口 IP 锁定（仍保留地区与系统时区一致性保护）');
        this.emitState();
        if (next.claudeLockExitIp && this.claude.running) {
          const killed = await this.claude.enforceRunningSafety('开启 Claude 会话出口 IP 锁定');
          if (!killed && this.claude.running && next.selectedClashNode && !this.claude.isProbingNode()) {
            void this.claude.probeNodeNow('开启 Claude 会话出口 IP 锁定实时复核');
          }
        }
      }

      if (antigravityChanged) await this.antigravity.selectClashNodeInternal(next.antigravityClashNode, next.antigravityClashProfileUid);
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
    const hasClaude = Boolean(cfg.selectedClashNode), hasAg = Boolean(cfg.antigravityClashNode);
    if (!hasClaude && !hasAg) return 'unset';
    if (
      (hasClaude && (channels.claude.phase === 'error' || channels.claude.phase === 'recovering' || Boolean(channels.claude.verificationError) || Boolean(claudeState.nodeProbeError))) ||
      (hasAg && (channels.antigravity.phase === 'error' || channels.antigravity.phase === 'recovering' || Boolean(channels.antigravity.verificationError)))
    ) return 'error';
    if (
      (hasClaude && ((claudeState.isProbingNode && !claudeState.nodeProbe && !claudeState.nodeProbeError) || channels.claude.phase === 'starting')) ||
      (!hasClaude && hasAg && ((antigravityState.isProbingNode && !antigravityState.nodeProbe && !antigravityState.nodeProbeError) || channels.antigravity.phase === 'starting')) ||
      claudeState.verificationFailure !== null
    ) return 'checking';
    if (hasClaude && !claudeState.threeWayMatched) return 'mismatch';
    return 'ok';
  }

  private buildCliProtectionState(cfg: AppConfig): CliProtectionState {
    const inspected = this.cliShims.inspectCommandsStatus({
      claudeCliEnabled: cfg.claudeCliEnabled, customClaudeDesktopExePath: cfg.claudeExePath,
      antigravityCliEnabled: cfg.antigravityCliEnabled,
      activeClaudeCommands: this.cliSessions.getActiveCountsByCommand('claude'),
      activeDedicatedCommands: this.cliSessions.getActiveCountsByCommand('antigravity'),
    });
    return {
      shimsDir: this.cliShims.getShimsDir(), userPathRegistered: this.cliShims.isUserPathRegistered(),
      pathSyncError: this.cliShims.getPathSyncError(), claudeCli: inspected.claudeCli,
      antigravityCli: inspected.antigravityCli,
    };
  }

  public getSnapshot(): AppStateSnapshot {
    const cfg = this.configStore.get(), privateChannels = this.privateProxies.getState();
    const claudeState = this.claude.buildRuntimeState(), antigravityState = this.antigravity.buildRuntimeState();
    return {
      status: this.computeOverallStatus(cfg, privateChannels, claudeState, antigravityState),
      isSyncingLocale: this.syncingLocale, config: cfg, winLocale: { ...this.winLocale },
      clashInfo: this.clashMonitor.getRuntimeInfo(), privateChannels, claudeState, antigravityState,
      cliState: this.buildCliProtectionState(cfg),
      updateState: this.updateStateProvider ? this.updateStateProvider() : createFallbackUpdateStateSnapshot(),
      geoDbSource: this.geoIp.getSourceDescription(), logs: this.logs.getSnapshot(),
      nodeQualityIndex: this.nodeQuality.buildPickerIndex(this.claude.isEffectiveForceIpv4(cfg)),
    };
  }

  public clearLogs(): AppStateSnapshot { this.logs.clear(); this.emitState(); return this.getSnapshot(); }
  public refreshClaudeInstallDetection(): Promise<void> { return this.claude.refreshInstallDetection(); }
  public refreshAntigravityInstallDetection(): Promise<void> { return this.antigravity.refreshInstallDetection(); }
  public selectAntigravityClashNode(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> { return this.antigravity.selectClashNode(nodeName, profileUid); }
  public probeAntigravityNodeNow(): Promise<AppStateSnapshot> { return this.antigravity.probeNodeNow(); }
  public launchAntigravityFromGuard(): Promise<AntigravityLaunchResult> { return this.antigravity.launchFromGuard(); }
  public terminateAntigravityManually(): Promise<AntigravityLaunchResult> { return this.antigravity.terminateManually(); }
  public selectClashNode(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> { return this.claude.selectClashNode(nodeName, profileUid); }
  public probeClaudeNodeNow(reason?: string, skipSafetyEnforcement?: boolean): Promise<AppStateSnapshot> { return this.claude.probeNodeNow(reason, skipSafetyEnforcement); }
  public launchClaudeFromGuard(): Promise<ClaudeLaunchResult> { return this.claude.launchFromGuard(); }
  public terminateClaudeManually(): Promise<ClaudeLaunchResult> { return this.claude.terminateManually(); }
  public evaluateClaudeSafety(requireDedicatedNode = true): ClaudeSafetyCheck { return this.claude.evaluateSafety(requireDedicatedNode); }
  public evaluateStatusOnly(logReason?: string): AppStateSnapshot { if (logReason) this.logs.add('info', logReason); this.emitState(); return this.getSnapshot(); }
  public shouldStopClaudeBeforeLocaleChange(targetCode: string, targetTimeZone: string): boolean { return this.claude.shouldStopBeforeLocaleChange(targetCode, targetTimeZone); }
  public resolveLocaleSyncTarget(_targetSource?: 'claude') { return this.localeSync.resolveLocaleSyncTarget(); }
  public syncSystemLocaleToClaude(): Promise<LocaleSyncResult> { return this.localeSync.syncSystemLocaleToClaude(); }
  public restoreDefaultChinaLocale(): Promise<LocaleSyncResult> { return this.localeSync.restoreDefaultChinaLocale(); }
  public setUpdateStateProvider(provider: () => UpdateStateSnapshot): void { this.updateStateProvider = provider; }
  public recordExternalLog(level: GuardEventLog['level'], message: string, broadcast = true): void { this.logs.add(level, message); if (broadcast) this.emitState(); }
  public notifyExternalStateChanged(): void { this.emitState(); }
  public isClaudeActiveForUpdateInterlock(): Promise<boolean> { return this.claude.isActiveForUpdateInterlock(); }

  public async resolveUpdateDownloadProxies(targetUrl?: string): Promise<Array<{ proxyUrl: string | null; label: string }>> {
    if (targetUrl) {
      try {
        const h = new URL(targetUrl).hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (h === '127.0.0.1' || h === 'localhost' || h === '::1') return [{ proxyUrl: null, label: '本机回环直连' }];
      } catch { /* fall through */ }
    }
    const out: Array<{ proxyUrl: string | null; label: string }> = [], seen = new Set<string>();
    const pushUnique = (proxyUrl: string | null, label: string) => {
      const key = proxyUrl || '__DIRECT__';
      if (!seen.has(key)) { seen.add(key); out.push({ proxyUrl, label }); }
    };
    const clash = this.clashMonitor.getRuntimeInfo(), isClashGlobalDirect = clash.mode?.trim().toLowerCase() === 'direct';
    if (clash.connected && clash.mixedPort && !isClashGlobalDirect) pushUnique(`http://127.0.0.1:${clash.mixedPort}`, `Clash 混合端口 (127.0.0.1:${clash.mixedPort})`);
    for (const [channel, kernel] of Object.entries(this.privateProxies.getState())) {
      if (kernel.phase === 'ready' && kernel.port) pushUnique(`http://127.0.0.1:${kernel.port}`, `${channel} 私有代理端口`);
    }
    const sys = await this.getSystemProxyFresh(false);
    const clashDirectMixedUrl = clash.connected && isClashGlobalDirect && clash.mixedPort ? `http://127.0.0.1:${clash.mixedPort}` : null;
    if (sys.enabled && sys.proxyUrl && sys.proxyUrl !== clashDirectMixedUrl) pushUnique(sys.proxyUrl, 'Windows 系统代理');
    pushUnique(null, '本机直连 / TUN');
    return out;
  }
}

export { GuardCoordinator as ProbeEngine };
