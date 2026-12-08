import {
  AppConfig,
  AppStateSnapshot,
  ClaudeLaunchResult,
  ClaudeRuntimeState,
  ProbeResult,
} from '../../src/shared/types';
import { getCountryNameZh } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import { isWindowsLocaleReadable } from '../../src/shared/timezones';
import { CliLeaseAcquireDecision, CliLeaseAcquireInput } from '../cli';
import {
  CLAUDE_DESKTOP_HELPER_PATTERNS,
  createUnreadableWindowsLocaleState,
  detectClaudeInstallation,
  inspectClaudeProcesses,
  markClaudeLaunchedByGuard,
  mergeKillReports,
  ProcessKillReport,
  readWindowsLocaleState,
  terminateClaudeDesktopProcessesSync,
  terminateProcessesByPids,
  terminateProtectedProcesses,
} from '../system';
import { CLAUDE_MAX_RUNTIME_POLL_SEC } from '../probe';
import { ClaudeSafetyCheck } from './alertBuilder';
import { validateClaudeCliExternalSettingsReadOnly } from './claudeCliEnvInspector';
import { ClaudeNodeProbeRunner } from './claudeNodeProbeRunner';
import {
  ClaudeSessionSupervisorHost,
  executeAuthorizedClaudeLaunch,
  runClaudeExclusiveWatchTick,
} from './claudeProcessSupervisor';
import {
  buildClaudeRuntimeStateSnapshot,
  ClaudePolicySnapshotInput,
  evaluateClaudeFullSafety,
  evaluateClaudeLocalSafety,
  evaluateShouldStopClaudeBeforeLocaleChange,
  getVerifiedClaudeCountryCode,
  resolveExpectedClaudeRegion,
} from './claudeSafetyPolicy';
import {
  CLAUDE_VERIFICATION_RETRY_MS,
  ClaudeVerificationRecovery,
} from './claudeVerificationRecovery';
import { GuardRuntimeContext } from './guardTypes';
import { PrivateChannelCoordinator } from './privateChannelCoordinator';

export class ClaudeGuardController implements ClaudeSessionSupervisorHost {
  public detectedExe: string | null = null;
  public installType: ClaudeRuntimeState['installType'] = 'not-found';
  public desktopRunning = false;
  public desktopProcessCount = 0;
  public desktopPids: number[] = [];
  public desktopHelperPids: number[] = [];
  public desktopAuthorized = false;
  public unmanagedCliPids: Array<{ pid: number; label: string }> = [];

  public sessionInitialIp: string | null = null;

  public get running(): boolean {
    const cliCount = this.ctx.cliSessions.getActiveSessionCount('claude');
    const externalCount = this.ctx.configStore.get().claudeExclusiveGuard
      ? 0
      : this.unmanagedCliPids.length;
    return this.desktopRunning || cliCount > 0 || externalCount > 0;
  }

  public set running(value: boolean) {
    this.desktopRunning = value;
    if (value && this.desktopProcessCount === 0) {
      this.desktopProcessCount = 1;
    } else if (!value) {
      this.desktopProcessCount = 0;
      this.desktopPids = [];
    }
  }

  public get authorizedSession(): boolean {
    return (
      this.desktopAuthorized ||
      this.ctx.cliSessions.getActiveSessionCount('claude') > 0
    );
  }

  public set authorizedSession(value: boolean) {
    this.desktopAuthorized = value;
  }

  public get processCount(): number {
    const cliCount = this.ctx.cliSessions.getActiveSessionCount('claude');
    const externalCount = this.ctx.configStore.get().claudeExclusiveGuard
      ? 0
      : this.unmanagedCliPids.length;
    return this.desktopProcessCount + cliCount + externalCount;
  }

  public set processCount(value: number) {
    this.desktopProcessCount = Math.max(0, value);
  }

  public fastCheckTicks = 0;
  public externalBaselinePending = false;
  public externalBaselineMinSeq = 0;
  public seenDesktopSinceAuth = false;
  public launchGraceUntil = 0;

  private switchingCount = 0;
  private routingEpoch = 0;
  private watchLoopSeq = 0;
  private activeTerminateCount = 0;
  private exitKillPending = false;
  private lastFailedKillAlertKey = '';
  private lastFailedKillAlertAt = 0;
  private lastProcessInspectErrorAt = 0;
  private safetyKillPromise: Promise<boolean> | null = null;
  private readonly inFlightTerminations = new Set<Promise<unknown>>();
  private cliAcquireQueue: Promise<unknown> = Promise.resolve();
  private readonly verificationRecovery: ClaudeVerificationRecovery;
  private readonly prober: ClaudeNodeProbeRunner;

  private claudeHeartbeatTimer: NodeJS.Timeout | null = null;
  private watchTimer: NodeJS.Timeout | null = null;
  private debounceTimer: NodeJS.Timeout | null = null;

  constructor(
    public readonly ctx: GuardRuntimeContext,
    public readonly channels: PrivateChannelCoordinator
  ) {
    this.prober = new ClaudeNodeProbeRunner({
      ctx,
      channels,
      isRunning: () => this.running,
      isAuthorizedSession: () => this.authorizedSession,
      getSessionInitialIp: () => this.sessionInitialIp,
      recordSessionBaselineIp: (ip, countryName, countryCode) => {
        this.sessionInitialIp = ip;
        this.externalBaselinePending = false;
        this.externalBaselineMinSeq = 0;
        this.ctx.logs.add(
          'info',
          `已记录运行中 Claude 会话初始出口 IP 基线：${this.sessionInitialIp} (${countryName} ${countryCode})`
        );
      },
      isExternalBaselinePending: () => this.externalBaselinePending,
      getExternalBaselineMinSeq: () => this.externalBaselineMinSeq,
      getSwitchingCount: () => this.switchingCount,
      hasSafetyKillInFlight: () => this.safetyKillPromise !== null,
      isEffectiveForceIpv4: (cfg) => this.isEffectiveForceIpv4(cfg),
      getPolicySnapshotInput: (cfg) => this.getPolicySnapshotInput(cfg),
      evaluateSafety: (requireDedicatedNode) => this.evaluateSafety(requireDedicatedNode),
      clearVerificationFailureIfRecovered: () => this.clearVerificationFailureIfRecovered(),
      recordVerificationFailure: (reason) => this.recordVerificationFailure(reason),
      enforceRunningSafety: (triggerContext) => this.enforceRunningSafety(triggerContext),
      clearHeartbeatTimer: () => this.clearHeartbeatTimer(),
      syncHeartbeatSchedule: () => this.syncHeartbeatSchedule(),
    });

    this.verificationRecovery = new ClaudeVerificationRecovery(
      async (signal) => {
        if (this.ctx.isStopped() || signal.aborted || !this.running) {
          this.verificationRecovery.clear();
          return;
        }
        if (!this.prober.probePromise && !this.safetyKillPromise) {
          const onAbort = () => {
            this.abortActiveProbe('Claude 后台复核已取消');
          };
          signal.addEventListener('abort', onAbort, { once: true });
          try {
            await this.refreshWinLocaleForRecovery(signal);
            if (this.ctx.isStopped() || signal.aborted || !this.running) return;
            if (this.ctx.configStore.get().selectedClashNode) {
              await this.probeNodeNow('Claude 运行期后台复核');
            } else {
              await this.enforceRunningSafety('Claude 运行期后台复核');
            }
          } finally {
            signal.removeEventListener('abort', onAbort);
          }
        }
      },
      CLAUDE_VERIFICATION_RETRY_MS,
      (error) => {
        if (this.ctx.isStopped() || !this.running) {
          this.verificationRecovery.clear();
          return;
        }
        const detail = error instanceof Error ? error.message : String(error);
        this.recordVerificationFailure(`Claude 后台复核异常：${detail}`);
      }
    );

    this.ctx.killQueue.setAfterKillHook(async () => {
      await this.refreshLiveProcessState();
    });
  }

  public bumpRoutingEpoch(reason: string): void {
    this.routingEpoch++;
    this.ctx.cliSessions.abortInFlightAcquires(reason);
  }

  public getRoutingEpoch(): number {
    return this.routingEpoch;
  }

  public recordProcessInspectionFailure(reason: string): void {
    const now = Date.now();
    if (now - this.lastProcessInspectErrorAt >= 15000) {
      this.lastProcessInspectErrorAt = now;
      this.ctx.logs.add('warn', `Claude 进程巡检暂不可用，稍后自动重试：${reason}`);
    }
    if (this.running) {
      this.recordVerificationFailure(`进程枚举异常：${reason}`);
    }
  }

  public shouldSuppressFailedKillAlert(
    alertType: string,
    failedPids: readonly number[]
  ): boolean {
    if (failedPids.length === 0) return false;
    const key = `${alertType}:${[...failedPids].sort((a, b) => a - b).join(',')}`;
    const now = Date.now();
    if (key === this.lastFailedKillAlertKey && now - this.lastFailedKillAlertAt < 30000) {
      return true;
    }
    this.lastFailedKillAlertKey = key;
    this.lastFailedKillAlertAt = now;
    return false;
  }

  public recomputeCompositeSessionFlags(): void {
    // running / authorizedSession / processCount 由动态 getter 实时聚合，无需缓存同步
  }

  public handleCliSessionsChanged(): void {
    const nowRunning = this.running;
    if (!nowRunning && !this.desktopAuthorized && Date.now() > this.launchGraceUntil) {
      this.unsetAuthLock();
    } else if (nowRunning) {
      if (!this.claudeHeartbeatTimer && this.verificationRecovery.snapshot === null) {
        this.syncHeartbeatSchedule();
      }
    } else {
      this.clearHeartbeatTimer();
    }
  }

  /**
   * 终端 claude CLI 启动前门禁校验与会话租约签发（Fail-Closed）
   */
  public acquireCliLease(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    if (input.signal?.aborted) {
      return Promise.resolve({ ok: false, error: '终端已取消启动请求' });
    }
    const run = (): Promise<CliLeaseAcquireDecision> => {
      if (input.signal?.aborted) {
        return Promise.resolve({ ok: false, error: '终端已取消启动请求' });
      }
      return this.acquireCliLeaseInternal(input);
    };
    const queuedTask = this.cliAcquireQueue.then(run, run);
    this.cliAcquireQueue = queuedTask.then(
      () => undefined,
      () => undefined
    );
    if (!input.signal) {
      return queuedTask;
    }
    return new Promise<CliLeaseAcquireDecision>((resolve) => {
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        resolve({ ok: false, error: '终端已取消启动请求' });
      };
      input.signal.addEventListener('abort', onAbort, { once: true });
      queuedTask.then(
        (res) => {
          input.signal.removeEventListener('abort', onAbort);
          if (!settled) {
            settled = true;
            resolve(res);
          }
        },
        (err) => {
          input.signal.removeEventListener('abort', onAbort);
          if (!settled) {
            settled = true;
            const detail = err instanceof Error ? err.message : String(err);
            resolve({ ok: false, error: detail });
          }
        }
      );
    });
  }

  private async acquireCliLeaseInternal(
    input: CliLeaseAcquireInput
  ): Promise<CliLeaseAcquireDecision> {
    await this.waitForInFlightTermination(input.signal);
    if (
      input.signal?.aborted ||
      this.ctx.isStopped() ||
      !this.ctx.isStarted() ||
      this.ctx.isPreparingForUpdate()
    ) {
      return { ok: false, error: '代理地区卫士正在停止、更新或尚未初始化完成' };
    }
    const epochAtStart = this.routingEpoch;
    const initialCfg = this.ctx.configStore.get();
    if (!initialCfg.claudeCliEnabled) {
      return {
        ok: false,
        error: '尚未开启「终端 claude 命令守护」，请先在代理地区卫士【Claude 守护】页开启该开关',
      };
    }
    if (
      this.switchingCount > 0 ||
      this.ctx.isSyncingLocale() ||
      this.ctx.hasActiveApplicationChanges()
    ) {
      return {
        ok: false,
        error: 'Claude 专属代理节点、配置或系统时区正在变更，请稍后重试',
      };
    }
    if (!initialCfg.selectedClashNode) {
      return {
        ok: false,
        error: '尚未选择 Claude 专属代理节点，请先在代理地区卫士中选择节点',
      };
    }

    const extSettingsErr = validateClaudeCliExternalSettingsReadOnly(
      input,
      initialCfg.dedicatedProxyPort
    );
    if (extSettingsErr) {
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${extSettingsErr}`);
      this.ctx.emitState();
      return { ok: false, error: `启动被拦截：${extSettingsErr}` };
    }

    const checkAcquireStillValid = (): string | null => {
      if (input.signal?.aborted) {
        return '终端已取消启动请求';
      }
      if (this.ctx.isStopped() || !this.ctx.isStarted() || this.ctx.isPreparingForUpdate()) {
        return '代理地区卫士正在停止或应用更新，已中止启动';
      }
      if (
        this.routingEpoch !== epochAtStart ||
        this.switchingCount > 0 ||
        this.ctx.isSyncingLocale() ||
        this.ctx.hasActiveApplicationChanges()
      ) {
        return 'Claude 代理路由或系统时区在校验期间发生变更，已阻断启动，请重试';
      }
      const curCfg = this.ctx.configStore.get();
      if (!curCfg.claudeCliEnabled) {
        return '校验期间已关闭「终端 claude 命令守护」，已阻断启动';
      }
      if (
        curCfg.selectedClashNode !== initialCfg.selectedClashNode ||
        curCfg.selectedClashProfileUid !== initialCfg.selectedClashProfileUid ||
        curCfg.dedicatedProxyPort !== initialCfg.dedicatedProxyPort ||
        curCfg.claudeForceIpv4 !== initialCfg.claudeForceIpv4
      ) {
        return '校验期间 Claude 专属节点或端口配置已变更，请重新执行命令';
      }
      const kernel = this.ctx.privateProxies.channels.claude;
      if (
        kernel.isTrafficQuarantined() ||
        kernel.getState().phase !== 'ready' ||
        kernel.getState().port !== curCfg.dedicatedProxyPort
      ) {
        return 'Claude 专属代理端口当前处于封锁或未就绪状态，已阻断启动';
      }
      return null;
    };

    const bindRes = await this.channels.ensurePrivateChannelReadyForLaunch(
      'claude',
      input.signal
    );
    if (input.signal?.aborted) {
      return { ok: false, error: '终端已取消启动请求' };
    }
    if (!bindRes.ok) {
      const msg = `无法建立节点 [${initialCfg.selectedClashNode}] 的专属代理端口 (${
        bindRes.error || '端口未监听'
      })`;
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${msg}`);
      this.ctx.emitState();
      return { ok: false, error: msg };
    }
    const postBindInvalid = checkAcquireStillValid();
    if (postBindInvalid) {
      return { ok: false, error: postBindInvalid };
    }

    const kernelGenBeforeProbe = this.ctx.privateProxies.channels.claude.getState().generation;

    try {
      this.ctx.setWinLocale(
        await readWindowsLocaleState({
          ...this.ctx.getLocaleReadOptions(),
          signal: input.signal,
        })
      );
    } catch (err) {
      if (input.signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
        return { ok: false, error: '终端已取消启动请求' };
      }
      const detail = err instanceof Error ? err.message : String(err);
      this.ctx.setWinLocale(
        createUnreadableWindowsLocaleState(detail, this.ctx.getWinLocale())
      );
      const msg = `无法读取系统时区或区域（${detail}）`;
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${msg}`);
      this.ctx.emitState();
      return { ok: false, error: msg };
    }
    const postLocaleInvalid = checkAcquireStillValid();
    if (postLocaleInvalid) {
      return { ok: false, error: postLocaleInvalid };
    }

    // 每次启动严格 Claude CLI 均必须执行在本次请求发起后启动的实时出口与 claude.ai 回显探测，绝不复用旧探测缓存
    const minRequiredProbeSeq = this.prober.probeSeq + 1;
    await this.probeNodeNow(
      `终端 ${input.command} CLI 启动前三重安全校验`,
      true,
      input.signal
    );
    if (!input.signal?.aborted && this.prober.probeSeq < minRequiredProbeSeq) {
      await this.probeNodeNow(
        `终端 ${input.command} CLI 启动前三重安全校验`,
        true,
        input.signal
      );
    }

    const postProbeInvalid = checkAcquireStillValid();
    if (postProbeInvalid) {
      return { ok: false, error: postProbeInvalid };
    }
    if (
      this.ctx.privateProxies.channels.claude.getState().generation !== kernelGenBeforeProbe
    ) {
      return {
        ok: false,
        error: 'Claude 专属内核世代已刷新，请重新执行命令以完成最新出口校验',
      };
    }

    const latestCfg = this.ctx.configStore.get();
    const preState = this.buildRuntimeState();
    const probedClaudeIp = normalizeIpAddress(this.getNodeProbe()?.claudeTraceIp);
    if (!preState.envReady || !preState.proxyCountryCode || !probedClaudeIp) {
      const reason = preState.guardBlockReason || '未获取到有效的 Claude 出口 IP';
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${reason}`);
      this.ctx.emitState();
      if (this.running) {
        await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前检出运行环境违规`);
      }
      return { ok: false, error: `启动被拦截：${reason}` };
    }

    if (
      this.running &&
      latestCfg.claudeLockExitIp &&
      this.sessionInitialIp &&
      this.sessionInitialIp !== probedClaudeIp
    ) {
      await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前检测到出口 IP 漂移`);
      return {
        ok: false,
        error: `启动被拦截：出口 IP 已从 ${this.sessionInitialIp} 漂移至 ${probedClaudeIp}`,
      };
    }

    if (!this.evaluateSafety(true).safe) {
      const safetyCheck = this.evaluateSafety(true);
      if (this.running) {
        await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前安全复核未通过`);
      }
      return { ok: false, error: `启动被拦截：${safetyCheck.reason}` };
    }

    const finalInvalid = checkAcquireStillValid();
    if (finalInvalid) {
      return { ok: false, error: finalInvalid };
    }

    const effectiveLockedIp = this.sessionInitialIp || probedClaudeIp;
    this.sessionInitialIp = effectiveLockedIp;
    this.externalBaselinePending = false;
    this.externalBaselineMinSeq = 0;
    markClaudeLaunchedByGuard(latestCfg.dedicatedProxyPort);

    const proxyCountryName =
      preState.proxyCountryName || getCountryNameZh(preState.proxyCountryCode);
    const ipLockTag = latestCfg.claudeLockExitIp
      ? `🔒 ${effectiveLockedIp}`
      : `出口 ${effectiveLockedIp}`;
    this.ctx.logs.add(
      'success',
      `终端 ${input.command} CLI 三重校验通过，已接入专属通道 (127.0.0.1:${latestCfg.dedicatedProxyPort} · ${proxyCountryName} · ${ipLockTag})`
    );
    this.ctx.emitState();

    return {
      ok: true,
      port: latestCfg.dedicatedProxyPort,
      strict: true,
    };
  }

  private async refreshWinLocaleForRecovery(signal: AbortSignal): Promise<void> {
    if (
      this.ctx.isStopped() ||
      signal.aborted ||
      this.ctx.isSyncingLocale() ||
      isWindowsLocaleReadable(this.ctx.getWinLocale())
    ) {
      return;
    }
    try {
      const fresh = await readWindowsLocaleState({
        ...this.ctx.getLocaleReadOptions(),
        signal,
      });
      if (this.ctx.isStopped() || signal.aborted || this.ctx.isSyncingLocale()) return;
      this.ctx.setWinLocale(fresh);
      this.ctx.logs.add(
        'info',
        `系统区域/时区读取已恢复：${fresh.regionName} (${fresh.regionCode}) · ${fresh.timeZoneDisplayName}`
      );
      this.ctx.emitState();
    } catch (err) {
      if (signal.aborted || (err instanceof Error && err.name === 'AbortError')) {
        return;
      }
      if (this.ctx.isStopped() || this.ctx.isSyncingLocale()) return;
      const detail = err instanceof Error ? err.message : String(err);
      this.ctx.setWinLocale(
        createUnreadableWindowsLocaleState(detail, this.ctx.getWinLocale())
      );
    }
  }

  private getPolicySnapshotInput(
    cfg: AppConfig = this.ctx.configStore.get()
  ): ClaudePolicySnapshotInput {
    this.recomputeCompositeSessionFlags();
    const cliCount = this.ctx.cliSessions.getActiveSessionCount('claude');
    return {
      cfg,
      kernel: this.ctx.privateProxies.channels.claude.getState(),
      winLocale: this.ctx.getWinLocale(),
      detectedExe: this.detectedExe,
      installType: this.installType,
      running: this.running,
      processCount: this.processCount,
      desktopRunning: this.desktopRunning,
      desktopProcessCount: this.desktopProcessCount,
      cliSessionCount: cliCount,
      authorizedSession: this.authorizedSession,
      sessionInitialIp: this.sessionInitialIp,
      externalBaselinePending: this.externalBaselinePending,
      isProbing: this.prober.isProbing,
      nodeProbe: this.prober.nodeProbe,
      nodeProbeError: this.prober.nodeProbeError,
      lastVerificationSuccessAt: this.prober.lastVerificationSuccessAt,
      lastVerifiedRegion: this.prober.lastVerifiedRegion,
      verificationFailure: this.verificationRecovery.snapshot,
      effectiveForceIpv4: this.isEffectiveForceIpv4(cfg),
    };
  }

  public getNodeProbe(): ProbeResult | null {
    return this.prober.nodeProbe;
  }

  public isProbingNode(): boolean {
    return this.prober.isProbing;
  }

  public applyDetectedState(
    install: { exePath: string | null; installType: ClaudeRuntimeState['installType'] },
    proc: {
      running: boolean;
      count: number;
      pids: number[];
      unmanagedCliPids?: Array<{ pid: number; label: string }>;
    }
  ): void {
    this.detectedExe = install.exePath;
    this.installType = install.installType;
    this.desktopRunning = proc.running;
    this.desktopProcessCount = proc.count;
    this.desktopPids = proc.pids;
    this.unmanagedCliPids = proc.unmanagedCliPids ? [...proc.unmanagedCliPids] : [];
    this.recomputeCompositeSessionFlags();
  }

  public beginStartupExternalBaselineIfNeeded(cfg: AppConfig): void {
    if (this.running && !cfg.claudeExclusiveGuard) {
      this.externalBaselinePending = true;
      this.externalBaselineMinSeq = this.prober.probeSeq + 1;
    }
  }

  public async refreshInstallDetection(): Promise<void> {
    const cfg = this.ctx.configStore.get();
    const info = await detectClaudeInstallation(cfg.claudeExePath, true);
    this.detectedExe = info.exePath;
    this.installType = info.installType;
    this.ctx.emitState();
  }

  public async refreshLiveProcessState(): Promise<void> {
    const cfg = this.ctx.configStore.get();
    const inspected = await inspectClaudeProcesses({
      shimsDir: this.ctx.cliShims.getShimsDir(),
      authorizedCliPids: this.ctx.cliSessions.getAuthorizedPids('claude'),
      customDesktopExePath: cfg.claudeExePath,
      scanNodeUnmanagedCli: true,
      forceFresh: true,
    });
    this.desktopRunning = inspected.desktopRunning;
    this.desktopProcessCount = inspected.desktopUiPids.length;
    this.desktopPids = inspected.desktopUiPids;
    this.desktopHelperPids = inspected.desktopHelperPids;
    this.unmanagedCliPids = inspected.unmanagedCliPids;
    this.fastCheckTicks = 0;
    this.recomputeCompositeSessionFlags();
  }

  public async isActiveForUpdateInterlock(): Promise<boolean> {
    this.recomputeCompositeSessionFlags();
    if (
      this.running ||
      this.authorizedSession ||
      this.unmanagedCliPids.length > 0 ||
      this.desktopHelperPids.length > 0
    ) {
      return true;
    }
    await this.refreshLiveProcessState();
    return (
      this.running ||
      this.authorizedSession ||
      this.unmanagedCliPids.length > 0 ||
      this.desktopHelperPids.length > 0
    );
  }

  public isEffectiveForceIpv4(cfg: AppConfig = this.ctx.configStore.get()): boolean {
    if (!cfg.claudeForceIpv4) return false;
    const kernel = this.ctx.privateProxies.channels.claude;
    if (this.running && kernel.getSnapshot() && !kernel.getIpv4Only()) {
      return false;
    }
    return true;
  }

  public abortActiveProbe(reason = 'Claude 探测已取消'): void {
    this.prober.abortActiveProbe(reason);
  }

  public clearHeartbeatTimer(): void {
    if (this.claudeHeartbeatTimer) {
      clearTimeout(this.claudeHeartbeatTimer);
      this.claudeHeartbeatTimer = null;
    }
  }

  public syncHeartbeatSchedule(): void {
    this.clearHeartbeatTimer();
    if (this.ctx.isStopped() || !this.ctx.isStarted()) return;
    const cfg = this.ctx.configStore.get();
    this.recomputeCompositeSessionFlags();
    if (
      !this.running ||
      !cfg.selectedClashNode ||
      this.verificationRecovery.snapshot !== null
    ) {
      return;
    }

    const sec = cfg.heartbeatIntervalSec;
    const claudePollSec =
      sec > 0 ? Math.min(sec, CLAUDE_MAX_RUNTIME_POLL_SEC) : CLAUDE_MAX_RUNTIME_POLL_SEC;
    const pollIntervalMs = claudePollSec * 1000;
    const elapsedMs =
      this.prober.lastClaudeProbeCompletedAt > 0
        ? Math.max(0, Date.now() - this.prober.lastClaudeProbeCompletedAt)
        : 0;
    const delayMs =
      this.prober.lastClaudeProbeCompletedAt > 0
        ? Math.max(1000, pollIntervalMs - elapsedMs)
        : pollIntervalMs;

    this.claudeHeartbeatTimer = setTimeout(() => {
      this.claudeHeartbeatTimer = null;
      if (this.ctx.isStopped()) return;
      const latestCfg = this.ctx.configStore.get();
      this.recomputeCompositeSessionFlags();
      if (
        !this.running ||
        !latestCfg.selectedClashNode ||
        this.verificationRecovery.snapshot !== null
      ) {
        return;
      }
      if (!this.prober.probePromise && !this.safetyKillPromise) {
        void this.probeNodeNow('Claude 运行期心跳巡检');
      } else {
        this.syncHeartbeatSchedule();
      }
    }, delayMs);
  }

  public prepareManualNodeReset(reason: string): void {
    this.bumpRoutingEpoch(reason);
    this.prober.probeSeq++;
    this.abortActiveProbe(reason);
    this.prober.lastClaudeProbeCompletedAt = 0;
    this.prober.nodeProbe = null;
  }

  public resetProbeForModeSwitch(reason: string): void {
    this.bumpRoutingEpoch(reason);
    this.prober.probeSeq++;
    this.abortActiveProbe(reason);
    this.prober.lastClaudeProbeCompletedAt = 0;
    this.prober.nodeProbe = null;
    this.prober.nodeProbeError = null;
  }

  public resetVerificationStateWithoutKilling(reason: string): void {
    this.bumpRoutingEpoch(reason);
    this.verificationRecovery.clear();
    this.abortActiveProbe(reason);
    this.unsetAuthLock();
    this.prober.lastVerificationSuccessAt = null;
    this.prober.lastVerifiedRegion = null;
    this.prober.lastClaudeProbeCompletedAt = 0;
  }

  public setNodeProbeError(err: string | null): void {
    this.prober.nodeProbeError = err;
  }

  public incrementSwitchingCount(): void {
    this.switchingCount++;
  }

  public decrementSwitchingCount(): void {
    this.switchingCount--;
  }

  public clearVerificationRecovery(): void {
    this.verificationRecovery.clear();
  }

  public unsetAuthLock(): void {
    this.verificationRecovery.clear();
    this.desktopAuthorized = false;
    this.sessionInitialIp = null;
    this.externalBaselinePending = false;
    this.externalBaselineMinSeq = 0;
    this.seenDesktopSinceAuth = false;
    this.launchGraceUntil = 0;
    markClaudeLaunchedByGuard(null);
    this.fastCheckTicks = 0;
    this.syncHeartbeatSchedule();
  }

  public handleListenerRebound(): void {
    if (this.ctx.isStopped()) return;
    if (this.prober.isProbing) {
      this.prober.reboundDuringProbe = true;
    }
    this.ctx.emitState();

    const cfg = this.ctx.configStore.get();
    const channelState = this.ctx.privateProxies.getState();
    if (
      cfg.selectedClashNode &&
      channelState.claude.phase === 'ready' &&
      this.switchingCount === 0 &&
      !this.prober.isProbing &&
      this.prober.needsRecoveryProbe()
    ) {
      if (this.debounceTimer) clearTimeout(this.debounceTimer);
      this.debounceTimer = setTimeout(() => {
        this.debounceTimer = null;
        if (this.ctx.isStopped()) return;
        void this.probeNodeNow('Claude 专属代理端口恢复重测');
      }, 250);
    }
  }

  public handleChannelLost(reason: string): void {
    this.bumpRoutingEpoch(reason);
    this.ctx.privateProxies.channels.claude.disconnectActiveConnections(reason);
    this.prober.probeSeq++;
    this.abortActiveProbe(reason);
    this.prober.lastClaudeProbeCompletedAt = 0;
    this.prober.nodeProbe = null;
    this.prober.nodeProbeError = reason;
    void this.enforceRunningSafety(reason);
  }

  public handlePortConflict(reason: string): void {
    this.bumpRoutingEpoch(reason);
    this.ctx.privateProxies.channels.claude.disconnectActiveConnections(reason);
    this.prober.probeSeq++;
    this.abortActiveProbe(reason);
    this.prober.pendingProbe = null;
    this.prober.lastClaudeProbeCompletedAt = 0;
    this.prober.nodeProbe = null;
    this.prober.nodeProbeError = reason;
    this.ctx.logs.add('danger', `claude：${reason}`);
    this.ctx.emitState();
    if (!this.prober.activeProbeSkipSafety && this.running) {
      void this.enforceRunningSafety(reason);
    }
  }

  public async migrateDeferredIpv4IfIdle(): Promise<void> {
    if (this.ctx.isStopped() || this.running || this.ctx.hasActiveApplicationChanges()) return;
    const cfg = this.ctx.configStore.get();
    const kernel = this.ctx.privateProxies.channels.claude;
    if (
      !cfg.selectedClashNode ||
      !kernel.getSnapshot() ||
      kernel.getIpv4Only() === cfg.claudeForceIpv4
    ) {
      return;
    }
    try {
      await this.ctx.runApplicationChange(async () => {
        if (this.ctx.isStopped() || this.running) return;
        const latestCfg = this.ctx.configStore.get();
        if (
          !latestCfg.selectedClashNode ||
          !kernel.getSnapshot() ||
          kernel.getIpv4Only() === latestCfg.claudeForceIpv4
        ) {
          return;
        }
        this.resetProbeForModeSwitch('执行延后的 Claude 私有内核 IPv4 模式迁移');
        this.switchingCount++;
        let bindRes: { ok: boolean; error?: string };
        try {
          bindRes = await this.channels.bindPrivateSelection(
            'claude',
            latestCfg.selectedClashNode,
            latestCfg.dedicatedProxyPort,
            latestCfg.selectedClashProfileUid,
            { ipv4OnlyOverride: latestCfg.claudeForceIpv4 }
          );
        } finally {
          this.switchingCount--;
        }
        if (!bindRes.ok) {
          const message = `延后迁移 Claude 私有内核 IPv4 模式失败：${
            bindRes.error || '未知错误'
          }`;
          this.prober.nodeProbeError = message;
          this.ctx.logs.add('danger', message);
          this.ctx.emitState();
          return;
        }
        this.ctx.logs.add(
          'success',
          latestCfg.claudeForceIpv4
            ? `外部 Claude 会话已退出，已自动将私有内核切换至强制仅走 IPv4 出站 (127.0.0.1:${latestCfg.dedicatedProxyPort})`
            : `外部 Claude 会话已退出，已自动将私有内核切换至双栈出站 (127.0.0.1:${latestCfg.dedicatedProxyPort})`
        );
        this.ctx.emitState();
        void this.probeNodeNow('应用延后的 Claude IPv4 出站模式迁移');
      }, 'claude');
    } catch {
      // 并发变更进行中时自动交由下次巡检或下次启动完成迁移
    }
  }

  /**
   * 仅清理旧 Claude Desktop 实例与辅助进程（保留活跃终端 claude CLI 会话），用于点击“启动 Claude Desktop”
   */
  public async terminateDesktopOnlyBeforeRelaunch(): Promise<ProcessKillReport> {
    const cfg = this.ctx.configStore.get();
    return this.ctx.killQueue.executeCustomSafely(async () => {
      const inspected = await inspectClaudeProcesses({
        shimsDir: this.ctx.cliShims.getShimsDir(),
        authorizedCliPids: this.ctx.cliSessions.getAuthorizedPids('claude'),
        customDesktopExePath: cfg.claudeExePath,
        forceFresh: true,
      });
      const uiReport = await terminateProcessesByPids(inspected.desktopUiTargets);
      const helperReport = await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS);
      return mergeKillReports(uiReport, helperReport);
    });
  }

  /**
   * 立即封锁并掐断 Claude 通道活跃连接，终止全部 Claude 会话（桌面客户端 + 受管终端 CLI + 外部 CLI），
   * 仅在确认所有关联进程均已退出且进程身份查询未失败时才解除网络封锁（Fail-Closed）
   */
  public async waitForInFlightTermination(signal?: AbortSignal): Promise<void> {
    while (this.inFlightTerminations.size > 0 && !signal?.aborted && !this.ctx.isStopped()) {
      const pending = Promise.allSettled([...this.inFlightTerminations]);
      if (!signal) {
        await pending;
      } else {
        await new Promise<void>((resolve) => {
          const onAbort = () => resolve();
          signal.addEventListener('abort', onAbort, { once: true });
          void pending.finally(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
          });
        });
      }
    }
  }

  public async terminateAllClaudeSessions(reason: string): Promise<ProcessKillReport> {
    const task = this.executeTerminateAllClaudeSessions(reason);
    this.inFlightTerminations.add(task);
    try {
      return await task;
    } finally {
      this.inFlightTerminations.delete(task);
    }
  }

  private async executeTerminateAllClaudeSessions(reason: string): Promise<ProcessKillReport> {
    this.bumpRoutingEpoch(reason);
    this.activeTerminateCount++;
    let canReleaseQuarantine = false;
    try {
      await this.ctx.privateProxies.channels.claude.quarantineConnections(reason);
      const cfg = this.ctx.configStore.get();
      let verifiedAllStopped = false;
      const report = await this.ctx.killQueue.executeCustomSafely(async () => {
        const cliRes = await this.ctx.cliSessions.terminateChannelSessions('claude', reason);
        const cliReport: ProcessKillReport = {
          killedSummary: cliRes.killedSummary,
          killedCount: cliRes.killedCount,
          failedSummary:
            cliRes.failedPids.length > 0 ? [`claude CLI (${cliRes.failedPids.join(',')})`] : [],
          failedPids: cliRes.failedPids,
          accessDenied: false,
          errorDetail: cliRes.errorDetail,
        };

        const inspected = await inspectClaudeProcesses({
          shimsDir: this.ctx.cliShims.getShimsDir(),
          authorizedCliPids: new Set(),
          customDesktopExePath: cfg.claudeExePath,
          scanNodeUnmanagedCli: true,
          forceFresh: true,
        });
        const pidTargets = [...inspected.desktopUiTargets, ...inspected.unmanagedCliPids];
        const pidReport = await terminateProcessesByPids(pidTargets);
        const helperReport = await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS);
        const merged = mergeKillReports(cliReport, pidReport, helperReport);

        const afterCheck = await inspectClaudeProcesses({
          shimsDir: this.ctx.cliShims.getShimsDir(),
          authorizedCliPids: new Set(),
          customDesktopExePath: cfg.claudeExePath,
          scanNodeUnmanagedCli: true,
          forceFresh: true,
        });
        const lookupFailed = Boolean(inspected.lookupFailed || afterCheck.lookupFailed);
        const residualPids = [
          ...afterCheck.desktopUiPids,
          ...afterCheck.desktopHelperPids,
          ...afterCheck.unmanagedCliPids.map((item) => item.pid),
        ];
        if (residualPids.length > 0) {
          const allFailed = new Set<number>([...merged.failedPids, ...residualPids]);
          merged.failedPids = [...allFailed].sort((a, b) => a - b);
          if (!merged.errorDetail) {
            merged.errorDetail = `检测到 Claude 关联进程仍未完全退出 (PID=${merged.failedPids.join(',')})`;
          }
        }
        if (lookupFailed && !merged.errorDetail) {
          merged.errorDetail = '无法完成 Claude 进程身份核验，已保持代理通道封锁以防泄露';
        }
        verifiedAllStopped =
          !lookupFailed &&
          merged.failedPids.length === 0 &&
          this.ctx.cliSessions.getActiveSessionCount('claude') === 0 &&
          !afterCheck.desktopRunning &&
          afterCheck.desktopHelperPids.length === 0 &&
          afterCheck.unmanagedCliPids.length === 0;
        return merged;
      });

      canReleaseQuarantine = verifiedAllStopped;
      return report;
    } finally {
      this.activeTerminateCount = Math.max(0, this.activeTerminateCount - 1);
      if (canReleaseQuarantine && this.activeTerminateCount === 0 && !this.ctx.isStopped()) {
        await this.ctx.privateProxies.channels.claude.releaseQuarantine().catch((err) => {
          const detail = err instanceof Error ? err.message : String(err);
          this.ctx.logs.add('danger', `解除 Claude 通道封锁时恢复监听失败：${detail}`);
        });
      }
    }
  }

  public async assertAllClaudeSessionsStopped(report: ProcessKillReport): Promise<void> {
    if (report.failedPids.length > 0) {
      throw new Error(report.errorDetail || 'Claude 关联会话未能全部终止，操作已取消');
    }
    if (this.ctx.cliSessions.getActiveSessionCount('claude') > 0) {
      throw new Error('仍有活跃的终端 claude CLI 会话未退出，操作已取消');
    }
    const cfg = this.ctx.configStore.get();
    const remaining = await inspectClaudeProcesses({
      shimsDir: this.ctx.cliShims.getShimsDir(),
      authorizedCliPids: new Set(),
      customDesktopExePath: cfg.claudeExePath,
      scanNodeUnmanagedCli: true,
      forceFresh: true,
    });
    if (remaining.lookupFailed) {
      throw new Error('无法完成 Claude 进程身份核验，为防流量泄露已取消当前操作');
    }
    if (
      remaining.desktopRunning ||
      remaining.desktopHelperPids.length > 0 ||
      remaining.unmanagedCliPids.length > 0
    ) {
      throw new Error('检测到 Claude 关联进程仍在运行，为防流量泄露已取消当前操作');
    }
  }

  public async stopBeforeRoutingChange(forceTerminate = false): Promise<ProcessKillReport> {
    this.bumpRoutingEpoch('调整 Claude 专属代理配置');
    this.verificationRecovery.clear();
    this.abortActiveProbe('调整 Claude 专属代理配置');
    this.recomputeCompositeSessionFlags();
    const shouldTerminateClaude =
      forceTerminate ||
      this.ctx.isStarted() ||
      this.running ||
      this.authorizedSession ||
      this.ctx.configStore.get().claudeExclusiveGuard;
    const report: ProcessKillReport = shouldTerminateClaude
      ? await this.terminateAllClaudeSessions('Claude 代理节点或路由配置变更，已先行关闭现有会话')
      : {
          killedSummary: [],
          killedCount: 0,
          failedSummary: [],
          failedPids: [],
          accessDenied: false,
        };
    if (shouldTerminateClaude) {
      await this.assertAllClaudeSessionsStopped(report);
    }
    this.unsetAuthLock();
    this.prober.lastVerificationSuccessAt = null;
    this.prober.lastVerifiedRegion = null;
    this.prober.lastClaudeProbeCompletedAt = 0;
    if (report.killedCount > 0) {
      this.ctx.logs.add(
        'info',
        `调整 Claude 专属代理前已终止关联会话：${report.killedSummary.join(', ')}`
      );
    }
    return report;
  }

  public async selectClashNode(
    nodeName: string | null,
    profileUid?: string | null
  ): Promise<AppStateSnapshot> {
    return this.ctx.runApplicationChange(async () => {
      await this.stopBeforeRoutingChange();
      return this.selectClashNodeInternal(nodeName, profileUid);
    }, 'claude');
  }

  public async selectClashNodeInternal(
    nodeName: string | null,
    profileUid?: string | null
  ): Promise<AppStateSnapshot> {
    const cleanNode = nodeName && nodeName.trim() ? nodeName.trim() : null;
    const prevCfg = this.ctx.configStore.get();
    const effectiveProfileUid =
      profileUid !== undefined
        ? profileUid && profileUid.trim()
          ? profileUid.trim()
          : null
        : prevCfg.selectedClashProfileUid;

    this.resetProbeForModeSwitch('切换 Claude 专属节点');

    if (cleanNode) {
      this.switchingCount++;
      this.ctx.logs.add(
        'info',
        `正在将 Claude 专属代理通道切换至 Clash 节点：[${cleanNode}] (127.0.0.1:${prevCfg.dedicatedProxyPort})...`
      );
      let bindRes: { ok: boolean; error?: string };
      try {
        bindRes = await this.channels.bindPrivateSelection(
          'claude',
          cleanNode,
          prevCfg.dedicatedProxyPort,
          effectiveProfileUid
        );
      } finally {
        this.switchingCount--;
      }

      const cfg = this.ctx.configStore.get();
      const fullLabel = cfg.selectedClashProfileName
        ? `${cfg.selectedClashProfileName} / ${cleanNode}`
        : cleanNode;

      if (!bindRes.ok) {
        const errText = bindRes.error || `绑定 Claude 节点 [${fullLabel}] 失败`;
        this.prober.nodeProbeError = errText;
        this.ctx.logs.add('warn', errText);
        this.ctx.emitState();
        if (this.running) {
          await this.enforceRunningSafety(`绑定 Claude 节点 [${fullLabel}] 失败`);
        }
        return this.ctx.getSnapshot();
      }

      this.ctx.logs.add(
        'success',
        `已锁定 Claude 专属节点 [${fullLabel}] → 本地专属端口 127.0.0.1:${cfg.dedicatedProxyPort}`
      );

      return this.probeNodeNow(`切换 Claude 专属节点: ${fullLabel}`);
    }

    this.prober.pendingProbe = null;
    this.switchingCount++;
    try {
      await this.channels.bindPrivateSelection(
        'claude',
        null,
        prevCfg.dedicatedProxyPort,
        null
      );
    } finally {
      this.switchingCount--;
    }
    this.prober.nodeProbe = null;
    this.prober.nodeProbeError = null;
    if (prevCfg.selectedClashNode) {
      this.ctx.logs.add('info', '已取消 Claude 专属 Clash 节点绑定');
    }
    this.ctx.emitState();
    if (this.running) {
      await this.enforceRunningSafety('取消 Claude 专属节点绑定');
    }
    return this.ctx.getSnapshot();
  }

  public async probeNodeNow(
    reason = '检测 Claude 专属节点',
    skipSafetyEnforcement = false,
    callerSignal?: AbortSignal
  ): Promise<AppStateSnapshot> {
    await this.waitForInFlightTermination(callerSignal);
    return this.prober.probeNodeNow(reason, skipSafetyEnforcement, callerSignal);
  }

  public async launchFromGuard(): Promise<ClaudeLaunchResult> {
    return this.ctx.runApplicationChange(async () => {
      await this.waitForInFlightTermination();
      return executeAuthorizedClaudeLaunch(this);
    }, 'claude');
  }

  public async terminateManually(): Promise<ClaudeLaunchResult> {
    this.verificationRecovery.clear();

    const report = await this.terminateAllClaudeSessions('手动关闭全部 Claude 会话');
    const allStopped =
      report.failedPids.length === 0 &&
      !this.running &&
      this.unmanagedCliPids.length === 0 &&
      this.desktopHelperPids.length === 0;

    if (allStopped) {
      this.unsetAuthLock();
    }

    const msg = !allStopped
      ? report.errorDetail || '部分 Claude 关联会话未能成功终止，已封锁专属代理端口防止泄露'
      : report.killedCount > 0
        ? `已安全终止全部 Claude 会话：${report.killedSummary.join(', ')}`
        : '当前无运行中的 Claude 会话，已重置启动授权锁';
    this.ctx.logs.add(allStopped ? 'info' : 'danger', msg);
    this.ctx.emitState();

    return {
      ok: allStopped,
      message: msg,
      state: this.ctx.getSnapshot(),
    };
  }

  public startExclusiveWatcher(): void {
    const loopSeq = ++this.watchLoopSeq;
    if (this.watchTimer) {
      clearTimeout(this.watchTimer);
      this.watchTimer = null;
    }
    const scheduleNext = (delayMs: number) => {
      if (this.ctx.isStopped() || loopSeq !== this.watchLoopSeq) return;
      if (this.watchTimer) {
        clearTimeout(this.watchTimer);
      }
      this.watchTimer = setTimeout(() => {
        this.watchTimer = null;
        if (this.ctx.isStopped() || loopSeq !== this.watchLoopSeq) return;
        void runClaudeExclusiveWatchTick(this).then((nextDelay) => {
          scheduleNext(nextDelay);
        });
      }, delayMs);
    };

    scheduleNext(1200);
  }

  public ensureExternalBaselineProbe(cfg: AppConfig = this.ctx.configStore.get()): void {
    this.recomputeCompositeSessionFlags();
    if (
      this.running &&
      !this.authorizedSession &&
      !cfg.claudeExclusiveGuard &&
      this.sessionInitialIp === null &&
      cfg.selectedClashNode &&
      !this.externalBaselinePending
    ) {
      this.externalBaselinePending = true;
      this.externalBaselineMinSeq = this.prober.probeSeq + 1;
      this.ctx.emitState();
      void this.probeNodeNow('检测到外部运行 Claude，建立会话出口 IP 基线');
    }
  }

  public async enforceRunningSafety(triggerContext: string): Promise<boolean> {
    this.recomputeCompositeSessionFlags();
    if (!this.ctx.isStarted() || !this.running || this.ctx.isStopped()) {
      this.verificationRecovery.clear();
      return false;
    }
    if (this.safetyKillPromise) return this.safetyKillPromise;
    const cfg = this.ctx.configStore.get();
    this.ensureExternalBaselineProbe(cfg);
    const requireDedicatedNode = this.authorizedSession || cfg.claudeExclusiveGuard;
    if (this.prober.isProbing || this.switchingCount > 0) {
      const localCheck = evaluateClaudeLocalSafety(
        requireDedicatedNode,
        this.getPolicySnapshotInput(cfg)
      );
      if (localCheck) return this.terminateUnsafe(localCheck, triggerContext);
      const kernel = this.ctx.privateProxies.channels.claude.getState();
      if (cfg.selectedClashNode && kernel.verificationError) {
        this.recordVerificationFailure(kernel.verificationError);
      }
      const winLocale = this.ctx.getWinLocale();
      if (!isWindowsLocaleReadable(winLocale)) {
        this.recordVerificationFailure(
          `系统时区/区域校验暂不可用：${
            winLocale.readError || '尚未获取到有效的系统时区或区域'
          }`
        );
      }
      return false;
    }
    const check = this.evaluateSafety(requireDedicatedNode);
    if (check.safe) {
      let stateChanged = false;
      if (this.running && this.authorizedSession && this.sessionInitialIp === null) {
        const traceIp = normalizeIpAddress(this.prober.nodeProbe?.claudeTraceIp);
        if (traceIp) {
          this.sessionInitialIp = traceIp;
          stateChanged = true;
        }
      }
      if (this.clearVerificationFailureIfRecovered()) {
        stateChanged = true;
      }
      if (stateChanged) {
        this.ctx.emitState();
      }
      return false;
    }
    if (check.alertType === 'verification-unavailable') {
      this.recordVerificationFailure(check.reason);
      return false;
    }
    return this.terminateUnsafe(check, triggerContext);
  }

  private clearVerificationFailureIfRecovered(): boolean {
    if (!this.verificationRecovery.clear()) return false;
    this.syncHeartbeatSchedule();
    this.ctx.logs.add('success', 'Claude 地区校验已恢复，后台复核结束');
    return true;
  }

  private recordVerificationFailure(reason: string): void {
    this.clearHeartbeatTimer();
    const { shouldLog, stateChanged } = this.verificationRecovery.recordFailure(reason);
    if (shouldLog) {
      this.ctx.logs.add('warn', `Claude 地区校验暂时不可用，正在后台复核：${reason}`);
    }
    if (shouldLog || stateChanged) {
      this.ctx.emitState();
    }
  }

  private terminateUnsafe(check: ClaudeSafetyCheck, triggerContext: string): Promise<boolean> {
    if (this.safetyKillPromise) return this.safetyKillPromise;
    const operation = async () => {
      this.verificationRecovery.clear();

      // 毫秒级先封锁并切断所有活跃网络隧道，随后连根清理桌面端与终端 CLI 会话
      const report = await this.terminateAllClaudeSessions(check.reason);
      if (!this.running && report.failedPids.length === 0) {
        this.unsetAuthLock();
      }
      const suppressDuplicateFailAlert =
        report.killedCount === 0 &&
        report.failedPids.length > 0 &&
        this.shouldSuppressFailedKillAlert(check.alertType, report.failedPids);

      if (report.killedCount > 0) {
        this.ctx.logs.add(
          'danger',
          `Claude 保护终止 (${check.reason})：${report.killedSummary.join(', ')}`
        );
      } else if (report.errorDetail && !suppressDuplicateFailAlert) {
        this.ctx.logs.add('warn', `${report.errorDetail}（已持续封锁 Claude 本地代理端口）`);
      }
      this.ctx.emitState();

      if ((report.killedCount > 0 || report.errorDetail) && !suppressDuplicateFailAlert) {
        const winLocale = this.ctx.getWinLocale();
        const expectedRegion = resolveExpectedClaudeRegion(
          this.ctx.configStore.get(),
          this.prober.nodeProbe,
          this.prober.lastVerifiedRegion
        );
        const expectedCode = expectedRegion?.countryCode || winLocale.regionCode;
        const expectedName = expectedRegion?.countryName || winLocale.regionName;
        this.ctx.emitGuardAlert({
          source: 'claude',
          alertType: check.alertType,
          expectedCode,
          expectedName,
          expectedIp: check.expectedIp,
          actualIp: check.actualIp,
          triggerReason: `${triggerContext}：${check.reason}`,
          errorDetail: check.reason,
          killedProcesses: report.killedCount > 0 ? report.killedSummary : undefined,
          killError: report.errorDetail,
        });
      }

      return true;
    };
    this.safetyKillPromise = operation().finally(() => {
      this.safetyKillPromise = null;
    });
    return this.safetyKillPromise;
  }

  public evaluateSafety(requireDedicatedNode = true): ClaudeSafetyCheck {
    return evaluateClaudeFullSafety(requireDedicatedNode, this.getPolicySnapshotInput());
  }

  public getVerifiedProbeCountryCode(): string | null {
    return getVerifiedClaudeCountryCode(this.prober.nodeProbe);
  }

  public shouldStopBeforeLocaleChange(targetCode: string, targetTimeZone: string): boolean {
    return evaluateShouldStopClaudeBeforeLocaleChange(
      targetCode,
      targetTimeZone,
      this.getPolicySnapshotInput()
    );
  }

  public buildRuntimeState(): ClaudeRuntimeState {
    return buildClaudeRuntimeStateSnapshot(this.getPolicySnapshotInput());
  }

  /**
   * 退出停机第一步（在清理 cliSessions 之前执行）：快照 Claude 退出期清场条件并先行切断代理连接
   */
  public prepareExitDisconnectSync(wasStarted: boolean): void {
    this.bumpRoutingEpoch('代理地区卫士退出');
    this.recomputeCompositeSessionFlags();
    const shouldKill =
      wasStarted &&
      (this.running ||
        this.authorizedSession ||
        this.unmanagedCliPids.length > 0 ||
        this.ctx.configStore.get().claudeExclusiveGuard);
    this.exitKillPending = shouldKill;
    if (shouldKill) {
      // 同步关闭桥接并在双栈模式下终止 Claude 通道私有内核以彻底释放端口（不影响保留运行的 Antigravity 私有内核）
      this.ctx.privateProxies.channels.claude.terminateOwnedKernelOnExitSync();
    }
  }

  public stop(wasStarted: boolean): void {
    this.watchLoopSeq++;
    this.bumpRoutingEpoch('应用已停止');
    this.abortActiveProbe('应用已停止');
    this.verificationRecovery.clear();
    this.recomputeCompositeSessionFlags();

    const desktopPidsAtExit = [...this.desktopPids];
    const unmanagedPidsAtExit = this.unmanagedCliPids.map((p) => p.pid);
    const shouldKillClaudeOnExit =
      this.exitKillPending ||
      (wasStarted &&
        (this.running ||
          this.authorizedSession ||
          unmanagedPidsAtExit.length > 0 ||
          this.ctx.configStore.get().claudeExclusiveGuard));
    this.exitKillPending = false;

    this.desktopAuthorized = false;
    this.sessionInitialIp = null;
    this.externalBaselinePending = false;
    this.externalBaselineMinSeq = 0;
    this.seenDesktopSinceAuth = false;
    this.launchGraceUntil = 0;
    markClaudeLaunchedByGuard(null);

    if (shouldKillClaudeOnExit) {
      this.ctx.privateProxies.channels.claude.terminateOwnedKernelOnExitSync();
      terminateClaudeDesktopProcessesSync(desktopPidsAtExit, unmanagedPidsAtExit);
    }

    this.clearHeartbeatTimer();
    if (this.watchTimer) {
      clearTimeout(this.watchTimer);
      this.watchTimer = null;
    }
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
  }
}
