import { setTimeout as sleep } from 'node:timers/promises';
import { AppConfig, AppStateSnapshot, ClaudeLaunchResult, ClaudeRuntimeState, ProbeResult } from '../../src/shared/types';
import { getCountryNameZh } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import { isWindowsLocaleReadable } from '../../src/shared/timezones';
import { CliLeaseAcquireDecision, CliLeaseAcquireInput } from '../cli';
import { CLAUDE_MAX_RUNTIME_POLL_SEC } from '../probe';
import {
  areAnyPidsAlive, CLAUDE_DESKTOP_HELPER_PATTERNS, createUnreadableWindowsLocaleState, detectClaudeInstallation,
  inspectClaudeProcesses, markClaudeLaunchedByGuard, mergeKillReports, type PidKillTarget, ProcessKillReport,
  readWindowsLocaleState, spawnClaudeWithDedicatedProxy, terminateClaudeDesktopProcessesSync, terminateProcessesByPids, terminateProtectedProcesses,
} from '../system';
import { ClaudeNodeProbeRunner, GuardRuntimeContext, PrivateChannelCoordinator } from './channelProbeRunner';
import {
  buildClaudeRuntimeStateSnapshot, ClaudePolicySnapshotInput, ClaudeSafetyCheck, evaluateClaudeFullSafety,
  evaluateClaudeLocalSafety, evaluateShouldStopClaudeBeforeLocaleChange, getVerifiedClaudeCountryCode, resolveExpectedClaudeRegion,
} from './claudeSafetyPolicy';
import { CLAUDE_VERIFICATION_RETRY_MS, ClaudeVerificationRecovery, validateClaudeCliExternalSettingsReadOnly } from './claudeVerificationRecovery';

const emptyKillReport = (): ProcessKillReport => ({ killedSummary: [], killedCount: 0, failedSummary: [], failedPids: [], accessDenied: false });

export interface ClaudeSessionSupervisorHost {
  readonly ctx: GuardRuntimeContext;
  readonly channels: PrivateChannelCoordinator;
  detectedExe: string | null;
  installType: ClaudeRuntimeState['installType'];
  desktopRunning: boolean;
  desktopProcessCount: number;
  desktopPids: number[];
  desktopHelperPids: number[];
  desktopAuthorized: boolean;
  unmanagedCliPids: Array<PidKillTarget & { label: string }>;
  desktopEmbeddedCliPids: number[];
  running: boolean;
  processCount: number;
  authorizedSession: boolean;
  sessionInitialIp: string | null;
  fastCheckTicks: number;
  externalBaselinePending: boolean;
  externalBaselineMinSeq: number;
  seenDesktopSinceAuth: boolean;
  launchGraceUntil: number;
  getNodeProbe(): ProbeResult | null;
  getRoutingEpoch(): number;
  evaluateSafety(requireDedicatedNode?: boolean): ClaudeSafetyCheck;
  recomputeCompositeSessionFlags(): void;
  clearVerificationRecovery(): void;
  unsetAuthLock(): void;
  syncHeartbeatSchedule(): void;
  buildRuntimeState(): ClaudeRuntimeState;
  probeNodeNow(reason?: string, skipSafetyEnforcement?: boolean): Promise<AppStateSnapshot>;
  terminateDesktopOnlyBeforeRelaunch(): Promise<ProcessKillReport>;
  stopBeforeRoutingChange(forceTerminate?: boolean): Promise<ProcessKillReport>;
  recordProcessInspectionFailure(reason: string): void;
  shouldSuppressFailedKillAlert(alertType: string, failedPids: readonly number[]): boolean;
  ensureExternalBaselineProbe(cfg?: AppConfig): void;
  enforceRunningSafety(triggerContext: string): Promise<boolean>;
  migrateDeferredIpv4IfIdle(): Promise<void>;
}

function inspectClaudeForHost(
  ctx: GuardRuntimeContext,
  cfg: AppConfig,
  opts: { authorized?: boolean; desktopAuthorized?: boolean; scanNodeUnmanagedCli?: boolean; forceFresh?: boolean } = {}
) {
  return inspectClaudeProcesses({
    shimsDir: ctx.cliShims.getShimsDir(),
    authorizedCliPids: opts.authorized === false ? new Set() : ctx.cliSessions.getAuthorizedPids('claude'),
    customDesktopExePath: cfg.claudeExePath,
    scanNodeUnmanagedCli: opts.scanNodeUnmanagedCli,
    forceFresh: opts.forceFresh,
    desktopSessionAuthorized: opts.authorized !== false && opts.desktopAuthorized === true,
  });
}

export async function executeAuthorizedClaudeLaunch(host: ClaudeSessionSupervisorHost): Promise<ClaudeLaunchResult> {
  const fail = (message: string, log = false): ClaudeLaunchResult => {
    if (log) { host.ctx.logs.add('danger', message); host.ctx.emitState(); }
    return { ok: false, message, state: host.ctx.getSnapshot() };
  };
  if (host.ctx.isStopped() || host.ctx.isPreparingForUpdate()) return fail('AI 专线正在准备更新或停机，已阻断启动');
  const epochAtStart = host.getRoutingEpoch(), cfg = host.ctx.configStore.get();
  const install = await detectClaudeInstallation(cfg.claudeExePath);
  host.detectedExe = install.exePath;
  host.installType = install.installType;
  if (!install.exePath) return fail('未检测到 Claude Desktop 安装路径');

  await host.terminateDesktopOnlyBeforeRelaunch();
  const [bindRes, localeOutcome] = await Promise.all([
    cfg.selectedClashNode ? host.channels.ensurePrivateChannelReadyForLaunch('claude') : Promise.resolve({ ok: true as boolean, error: undefined as string | undefined }),
    readWindowsLocaleState(host.ctx.getLocaleReadOptions()).then(
      (loc) => ({ ok: true as const, loc }),
      (err: unknown) => ({ ok: false as const, detail: err instanceof Error ? err.message : String(err) })
    ),
  ]);
  if (!bindRes.ok) return fail(`启动被拦截：无法建立节点 [${cfg.selectedClashNode}] 的专属代理端口 (${bindRes.error || '端口未监听'})`, true);
  if (!localeOutcome.ok) {
    host.ctx.setWinLocale(createUnreadableWindowsLocaleState(localeOutcome.detail, host.ctx.getWinLocale()));
    return fail(`启动被拦截：无法读取系统时区或区域（${localeOutcome.detail}）`, true);
  }
  host.ctx.setWinLocale(localeOutcome.loc);

  await host.probeNodeNow('Claude 启动前三重安全校验', true);
  const kernelGenAfterProbe = host.ctx.privateProxies.channels.claude.getState().generation;
  const prelaunchState = host.buildRuntimeState(), probedClaudeIp = normalizeIpAddress(host.getNodeProbe()?.claudeTraceIp);
  if (!prelaunchState.canLaunch || !install.exePath || !prelaunchState.proxyCountryCode || !probedClaudeIp) {
    const msg = `启动被拦截：${prelaunchState.launchBlockReason || '未获取到有效 Claude 出口 IP'}`;
    host.ctx.logs.add('danger', msg);
    host.ctx.emitState();
    if (host.running) await host.enforceRunningSafety('启动 Claude Desktop 前检出运行环境违规');
    return { ok: false, message: msg, state: host.ctx.getSnapshot() };
  }
  if (host.running && cfg.claudeLockExitIp && host.sessionInitialIp && host.sessionInitialIp !== probedClaudeIp) {
    await host.enforceRunningSafety('启动 Claude Desktop 前检测到出口 IP 漂移');
    return fail(`启动被拦截：当前出口 IP (${probedClaudeIp}) 与活跃会话锁定 IP (${host.sessionInitialIp}) 不一致`);
  }

  const effectiveLockedIp = host.sessionInitialIp || probedClaudeIp;
  const proxyCountryName = prelaunchState.proxyCountryName || getCountryNameZh(prelaunchState.proxyCountryCode);
  const preCheck = await inspectClaudeForHost(host.ctx, cfg, { forceFresh: true });
  if (preCheck.lookupFailed) throw new Error('无法完成 Claude 进程身份核验，为防流量泄露已取消启动');
  if (preCheck.desktopRunning || preCheck.desktopHelperPids.length > 0) throw new Error('旧 Claude Desktop 关联进程仍在运行，启动已取消');

  const latestCfg = host.ctx.configStore.get(), claudeKernel = host.ctx.privateProxies.channels.claude, ks = claudeKernel.getState();
  const safetyBeforeAuth = host.evaluateSafety(true);
  if (
    host.ctx.isStopped() || host.ctx.isPreparingForUpdate() || host.ctx.isSyncingLocale() || host.getRoutingEpoch() !== epochAtStart ||
    latestCfg.selectedClashNode !== cfg.selectedClashNode || latestCfg.selectedClashProfileUid !== cfg.selectedClashProfileUid ||
    latestCfg.dedicatedProxyPort !== cfg.dedicatedProxyPort || latestCfg.claudeForceIpv4 !== cfg.claudeForceIpv4 ||
    claudeKernel.isTrafficQuarantined() || ks.phase !== 'ready' || ks.generation !== kernelGenAfterProbe ||
    ks.port !== cfg.dedicatedProxyPort || Boolean(ks.verificationError) || !safetyBeforeAuth.safe
  ) {
    return fail(`启动被拦截：${!safetyBeforeAuth.safe ? safetyBeforeAuth.reason : '启动校验期间代理通道状态或守护策略已变更，请重新点击启动'}`, true);
  }

  host.desktopAuthorized = true;
  host.sessionInitialIp = effectiveLockedIp;
  host.externalBaselinePending = false;
  host.externalBaselineMinSeq = 0;
  host.seenDesktopSinceAuth = false;
  host.launchGraceUntil = Date.now() + 12000;
  markClaudeLaunchedByGuard(cfg.dedicatedProxyPort);

  const spawnRes = await spawnClaudeWithDedicatedProxy(install.exePath, install.fallbackDirectPath, `http://127.0.0.1:${cfg.dedicatedProxyPort}`);
  if (!spawnRes.ok) {
    host.desktopAuthorized = false;
    host.launchGraceUntil = 0;
    if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) host.unsetAuthLock();
    return fail(`拉起 Claude 进程失败：${spawnRes.error || '未知错误'}`, true);
  }

  let afterDesktopPids: number[] = [];
  while (Date.now() < host.launchGraceUntil) {
    await sleep(200);
    const inspected = await inspectClaudeForHost(host.ctx, cfg, { forceFresh: true, desktopAuthorized: host.desktopAuthorized });
    if (inspected.desktopRunning) { afterDesktopPids = inspected.desktopUiPids; break; }
  }
  host.desktopRunning = afterDesktopPids.length > 0;
  host.desktopProcessCount = afterDesktopPids.length;
  host.desktopPids = afterDesktopPids;
  host.fastCheckTicks = 0;

  if (!host.desktopRunning) {
    host.desktopAuthorized = false;
    host.launchGraceUntil = 0;
    await host.terminateDesktopOnlyBeforeRelaunch().catch(() => undefined);
    if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) host.unsetAuthLock();
    return fail('启动 Claude Desktop 失败：未检测到桌面主进程运行', true);
  }

  host.seenDesktopSinceAuth = true;
  host.syncHeartbeatSchedule();
  const fullNodeLabel = cfg.selectedClashProfileName ? `${cfg.selectedClashProfileName} / ${cfg.selectedClashNode}` : cfg.selectedClashNode;
  const ipLockTag = cfg.claudeLockExitIp ? `锁定出口 IP ${effectiveLockedIp}` : `初始出口 IP ${effectiveLockedIp}`;
  const okMsg = `三重校验通过！已通过专属节点 [${fullNodeLabel}] (127.0.0.1:${cfg.dedicatedProxyPort}${cfg.claudeForceIpv4 ? ' · 仅IPv4' : ''} · ${proxyCountryName} · ${ipLockTag}) 安全启动 Claude Desktop`;
  host.ctx.logs.add('success', okMsg);
  host.ctx.emitState();
  return { ok: true, message: okMsg, state: host.ctx.getSnapshot() };
}

export async function runClaudeExclusiveWatchTick(host: ClaudeSessionSupervisorHost): Promise<number> {
  if (host.ctx.isStopped() || host.ctx.killQueue.isBusy) return 2000;
  let nextDelay = 2000;
  try {
    const cfg = host.ctx.configStore.get(), prevRunning = host.running, prevCount = host.processCount;
    let desktopRunningNow = host.desktopRunning, desktopPidsNow = host.desktopPids;
    let desktopUiTargetsNow: PidKillTarget[] = host.desktopPids.map((pid) => ({
      pid, label: 'Claude Desktop (外部未授权)', expectedImageNames: ['claude.exe', 'claude-desktop.exe'],
    }));
    let desktopHelpersNow = host.desktopHelperPids, unmanagedCliNow = host.unmanagedCliPids, desktopEmbeddedNow = host.desktopEmbeddedCliPids;
    let lookupFailedNow = false, inspectionSucceeded = false;

    const runFullInspect = async () => {
      host.fastCheckTicks = 0;
      const inspected = await inspectClaudeForHost(host.ctx, cfg, { scanNodeUnmanagedCli: true, desktopAuthorized: host.desktopAuthorized });
      desktopRunningNow = inspected.desktopRunning;
      desktopPidsNow = inspected.desktopUiPids;
      desktopUiTargetsNow = inspected.desktopUiTargets;
      desktopHelpersNow = inspected.desktopHelperPids;
      unmanagedCliNow = inspected.unmanagedCliPids;
      desktopEmbeddedNow = inspected.desktopEmbeddedCliPids;
      lookupFailedNow = Boolean(inspected.lookupFailed);
      inspectionSucceeded = true;
    };

    try {
      if (!cfg.claudeExclusiveGuard && host.desktopAuthorized && host.seenDesktopSinceAuth && host.desktopPids.length > 0 && host.unmanagedCliPids.length === 0 && host.fastCheckTicks < 2) {
        host.fastCheckTicks++;
        const fast = areAnyPidsAlive(host.desktopPids);
        if (fast.aliveCount > 0) { desktopRunningNow = true; desktopPidsNow = fast.alivePids; inspectionSucceeded = true; }
        else await runFullInspect();
      } else await runFullInspect();
    } catch (err) {
      host.recordProcessInspectionFailure(err instanceof Error ? err.message : String(err));
    }

    if (lookupFailedNow) { host.recordProcessInspectionFailure('无法完成部分候选进程的命令行身份核验'); nextDelay = 1000; }
    if (inspectionSucceeded) {
      host.desktopRunning = desktopRunningNow;
      host.desktopProcessCount = desktopPidsNow.length;
      host.desktopPids = desktopPidsNow;
      host.desktopHelperPids = desktopHelpersNow;
      host.unmanagedCliPids = unmanagedCliNow;
      host.desktopEmbeddedCliPids = desktopEmbeddedNow;
    }
    if (!host.running) host.clearVerificationRecovery();

    if (desktopRunningNow) {
      if (host.desktopAuthorized) host.seenDesktopSinceAuth = true;
    } else if (host.desktopAuthorized && (host.seenDesktopSinceAuth || Date.now() > host.launchGraceUntil)) {
      host.desktopAuthorized = false;
      host.seenDesktopSinceAuth = false;
      host.launchGraceUntil = 0;
      await host.ctx.killQueue.executeSafely(CLAUDE_DESKTOP_HELPER_PATTERNS);
      if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) {
        host.unsetAuthLock();
        host.ctx.logs.add('info', '检测到 Claude Desktop 已退出，已自动清理关联后台进程并回收会话授权锁');
      } else {
        host.ctx.logs.add('info', '检测到 Claude Desktop 已退出（当前仍有受控终端 claude CLI 会话保持运行）');
      }
      host.ctx.emitState();
      return 1500;
    } else if (!host.running && !host.authorizedSession && Date.now() > host.launchGraceUntil && (host.sessionInitialIp !== null || host.externalBaselinePending)) {
      host.unsetAuthLock();
      host.ctx.emitState();
    }

    const activeManagedCliCount = host.ctx.cliSessions.getActiveSessionCount('claude');
    const hasUnauthorizedDesktop = inspectionSucceeded && desktopRunningNow && !host.desktopAuthorized;
    const hasUnauthorizedCli = inspectionSucceeded && unmanagedCliNow.length > 0 && !(lookupFailedNow && activeManagedCliCount > 0);
    if (cfg.claudeExclusiveGuard && (hasUnauthorizedDesktop || hasUnauthorizedCli)) {
      const pidTargets: PidKillTarget[] = [
        ...(hasUnauthorizedDesktop ? desktopUiTargetsNow.map((t) => ({ ...t, label: 'Claude Desktop (外部未授权)' })) : []),
        ...(hasUnauthorizedCli ? unmanagedCliNow : []),
      ];
      const report = await host.ctx.killQueue.executeCustomSafely(async () => {
        const byPid = await terminateProcessesByPids(pidTargets);
        return hasUnauthorizedDesktop ? mergeKillReports(byPid, await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS)) : byPid;
      });
      if (!host.running && report.failedPids.length === 0) host.unsetAuthLock();
      const reason = hasUnauthorizedCli && !hasUnauthorizedDesktop
        ? '拦截到绕过卫士垫片直接裸奔启动的 Claude CLI！请开启并经由卫士受管通道运行'
        : '拦截到未通过 AI 专线校验直接启动的 Claude！已阻止裸奔防泄露';
      const suppressDup = report.killedCount === 0 && report.failedPids.length > 0 && host.shouldSuppressFailedKillAlert('unauthorized-launch', report.failedPids);
      if (report.killedCount > 0) host.ctx.logs.add('danger', `${reason}，已立即终止：${report.killedSummary.join(', ')}`);
      else if (report.errorDetail && !suppressDup) host.ctx.logs.add('warn', `${reason}，但终止受阻：${report.errorDetail}`);
      host.ctx.emitState();
      if ((report.killedCount > 0 || report.errorDetail) && !suppressDup) {
        const nodeProbe = host.getNodeProbe();
        host.ctx.emitGuardAlert({
          source: 'claude', alertType: 'unauthorized-launch',
          expectedCode: nodeProbe?.countryCode || null, expectedName: nodeProbe?.countryName || null,
          triggerReason: reason, killedProcesses: report.killedCount > 0 ? report.killedSummary : undefined, killError: report.errorDetail,
        });
      }
    }

    host.ensureExternalBaselineProbe(cfg);
    if (host.running) {
      if (await host.enforceRunningSafety('Claude 运行期实时守护')) return 1500;
    } else if (
      cfg.selectedClashNode && host.ctx.privateProxies.channels.claude.getSnapshot() &&
      host.ctx.privateProxies.channels.claude.getIpv4Only() !== cfg.claudeForceIpv4 && !host.ctx.hasActiveApplicationChanges()
    ) {
      void host.migrateDeferredIpv4IfIdle();
    }

    if (prevRunning !== host.running || prevCount !== host.processCount) {
      if (prevRunning !== host.running) host.syncHeartbeatSchedule();
      host.ctx.emitState();
    }
    nextDelay = host.running || Date.now() < host.launchGraceUntil ? 1200 : cfg.claudeExclusiveGuard ? 2000 : 5000;
  } catch (tickErr) {
    host.recordProcessInspectionFailure(tickErr instanceof Error ? tickErr.message : String(tickErr));
  }
  return nextDelay;
}

export class ClaudeGuardController implements ClaudeSessionSupervisorHost {
  public detectedExe: string | null = null;
  public installType: ClaudeRuntimeState['installType'] = 'not-found';
  public desktopRunning = false;
  public desktopProcessCount = 0;
  public desktopPids: number[] = [];
  public desktopHelperPids: number[] = [];
  public desktopAuthorized = false;
  public unmanagedCliPids: Array<PidKillTarget & { label: string }> = [];
  public desktopEmbeddedCliPids: number[] = [];
  public sessionInitialIp: string | null = null;
  public fastCheckTicks = 0;
  public externalBaselinePending = false;
  public externalBaselineMinSeq = 0;
  public seenDesktopSinceAuth = false;
  public launchGraceUntil = 0;

  public get running(): boolean {
    const ext = this.ctx.configStore.get().claudeExclusiveGuard ? 0 : this.unmanagedCliPids.length;
    return this.desktopRunning || this.ctx.cliSessions.getActiveSessionCount('claude') > 0 || ext > 0;
  }
  public set running(value: boolean) {
    this.desktopRunning = value;
    if (value && this.desktopProcessCount === 0) this.desktopProcessCount = 1;
    else if (!value) { this.desktopProcessCount = 0; this.desktopPids = []; }
  }
  public get authorizedSession(): boolean { return this.desktopAuthorized || this.ctx.cliSessions.getActiveSessionCount('claude') > 0; }
  public set authorizedSession(value: boolean) { this.desktopAuthorized = value; }
  public get processCount(): number {
    const ext = this.ctx.configStore.get().claudeExclusiveGuard ? 0 : this.unmanagedCliPids.length;
    return this.desktopProcessCount + this.ctx.cliSessions.getActiveSessionCount('claude') + ext;
  }
  public set processCount(value: number) { this.desktopProcessCount = Math.max(0, value); }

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

  constructor(public readonly ctx: GuardRuntimeContext, public readonly channels: PrivateChannelCoordinator) {
    this.prober = new ClaudeNodeProbeRunner({
      ctx, channels,
      isRunning: () => this.running,
      isAuthorizedSession: () => this.authorizedSession,
      getSessionInitialIp: () => this.sessionInitialIp,
      recordSessionBaselineIp: (ip, countryName, countryCode) => {
        this.sessionInitialIp = ip;
        this.externalBaselinePending = false;
        this.externalBaselineMinSeq = 0;
        this.ctx.logs.add('info', `已记录运行中 Claude 会话初始出口 IP 基线：${this.sessionInitialIp} (${countryName} ${countryCode})`);
      },
      isExternalBaselinePending: () => this.externalBaselinePending,
      getExternalBaselineMinSeq: () => this.externalBaselineMinSeq,
      getSwitchingCount: () => this.switchingCount,
      hasSafetyKillInFlight: () => this.safetyKillPromise !== null,
      isEffectiveForceIpv4: (cfg) => this.isEffectiveForceIpv4(cfg),
      getPolicySnapshotInput: (cfg) => this.getPolicySnapshotInput(cfg),
      evaluateSafety: (req) => this.evaluateSafety(req),
      clearVerificationFailureIfRecovered: () => this.clearVerificationFailureIfRecovered(),
      recordVerificationFailure: (r) => this.recordVerificationFailure(r),
      enforceRunningSafety: (t) => this.enforceRunningSafety(t),
      clearHeartbeatTimer: () => this.clearHeartbeatTimer(),
      syncHeartbeatSchedule: () => this.syncHeartbeatSchedule(),
    });

    this.verificationRecovery = new ClaudeVerificationRecovery(
      async (signal) => {
        if (this.ctx.isStopped() || signal.aborted || !this.running) return void this.verificationRecovery.clear();
        if (!this.prober.probePromise && !this.safetyKillPromise) {
          const onAbort = () => this.abortActiveProbe('Claude 后台复核已取消');
          signal.addEventListener('abort', onAbort, { once: true });
          try {
            await this.refreshWinLocaleForRecovery(signal);
            if (this.ctx.isStopped() || signal.aborted || !this.running) return;
            if (this.ctx.configStore.get().selectedClashNode) await this.probeNodeNow('Claude 运行期后台复核');
            else await this.enforceRunningSafety('Claude 运行期后台复核');
          } finally { signal.removeEventListener('abort', onAbort); }
        }
      },
      CLAUDE_VERIFICATION_RETRY_MS,
      (err) => {
        if (this.ctx.isStopped() || !this.running) return void this.verificationRecovery.clear();
        this.recordVerificationFailure(`Claude 后台复核异常：${err instanceof Error ? err.message : String(err)}`);
      }
    );
    this.ctx.killQueue.setAfterKillHook(async () => { await this.refreshLiveProcessState(); });
  }

  public bumpRoutingEpoch(reason: string): void { this.routingEpoch++; this.ctx.cliSessions.abortInFlightAcquires(reason); }
  public getRoutingEpoch(): number { return this.routingEpoch; }
  public recomputeCompositeSessionFlags(): void { /* dynamic getters */ }
  public getNodeProbe(): ProbeResult | null { return this.prober.nodeProbe; }
  public isProbingNode(): boolean { return this.prober.isProbing; }
  public setNodeProbeError(err: string | null): void { this.prober.nodeProbeError = err; }
  public incrementSwitchingCount(): void { this.switchingCount++; }
  public decrementSwitchingCount(): void { this.switchingCount--; }
  public clearVerificationRecovery(): void { this.verificationRecovery.clear(); }
  public abortActiveProbe(reason = 'Claude 探测已取消'): void { this.prober.abortActiveProbe(reason); }

  public recordProcessInspectionFailure(reason: string): void {
    const now = Date.now();
    if (now - this.lastProcessInspectErrorAt >= 15000) {
      this.lastProcessInspectErrorAt = now;
      this.ctx.logs.add('warn', `Claude 进程巡检暂不可用，稍后自动重试：${reason}`);
    }
    if (this.running) this.recordVerificationFailure(`进程枚举异常：${reason}`);
  }

  public shouldSuppressFailedKillAlert(alertType: string, failedPids: readonly number[]): boolean {
    if (failedPids.length === 0) return false;
    const key = `${alertType}:${[...failedPids].sort((a, b) => a - b).join(',')}`, now = Date.now();
    if (key === this.lastFailedKillAlertKey && now - this.lastFailedKillAlertAt < 30000) return true;
    this.lastFailedKillAlertKey = key;
    this.lastFailedKillAlertAt = now;
    return false;
  }

  public handleCliSessionsChanged(): void {
    const nowRunning = this.running;
    if (!nowRunning && !this.desktopAuthorized && Date.now() > this.launchGraceUntil) this.unsetAuthLock();
    else if (nowRunning) { if (!this.claudeHeartbeatTimer && this.verificationRecovery.snapshot === null) this.syncHeartbeatSchedule(); }
    else this.clearHeartbeatTimer();
  }

  public acquireCliLease(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    if (input.signal?.aborted) return Promise.resolve({ ok: false, error: '终端已取消启动请求' });
    const run = (): Promise<CliLeaseAcquireDecision> =>
      input.signal?.aborted ? Promise.resolve({ ok: false, error: '终端已取消启动请求' }) : this.acquireCliLeaseInternal(input);
    const queuedTask = this.cliAcquireQueue.then(run, run);
    this.cliAcquireQueue = queuedTask.then(() => undefined, () => undefined);
    if (!input.signal) return queuedTask;
    return new Promise<CliLeaseAcquireDecision>((resolve) => {
      let settled = false;
      const done = (res: CliLeaseAcquireDecision) => { if (!settled) { settled = true; resolve(res); } };
      const onAbort = () => done({ ok: false, error: '终端已取消启动请求' });
      input.signal!.addEventListener('abort', onAbort, { once: true });
      queuedTask.then(
        (res) => { input.signal!.removeEventListener('abort', onAbort); done(res); },
        (err) => { input.signal!.removeEventListener('abort', onAbort); done({ ok: false, error: err instanceof Error ? err.message : String(err) }); }
      );
    });
  }

  private async acquireCliLeaseInternal(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    await this.waitForInFlightTermination(input.signal);
    if (input.signal?.aborted || this.ctx.isStopped() || !this.ctx.isStarted() || this.ctx.isPreparingForUpdate()) {
      return { ok: false, error: 'AI 专线正在停止、更新或尚未初始化完成' };
    }
    const epochAtStart = this.routingEpoch, initialCfg = this.ctx.configStore.get();
    if (!initialCfg.claudeCliEnabled) return { ok: false, error: '尚未开启「终端 claude 命令」保护，请先在 AI 专线「Claude」页开启该开关' };
    if (this.switchingCount > 0 || this.ctx.isSyncingLocale() || this.ctx.hasActiveApplicationChanges()) {
      return { ok: false, error: 'Claude 专属代理节点、配置或系统时区正在变更，请稍后重试' };
    }
    if (!initialCfg.selectedClashNode) return { ok: false, error: '尚未选择 Claude 专属代理节点，请先在 AI 专线中选择线路' };

    const extSettingsErr = await validateClaudeCliExternalSettingsReadOnly(input, initialCfg.dedicatedProxyPort);
    if (extSettingsErr) {
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${extSettingsErr}`);
      this.ctx.emitState();
      return { ok: false, error: `启动被拦截：${extSettingsErr}` };
    }

    const checkValid = (): string | null => {
      if (input.signal?.aborted) return '终端已取消启动请求';
      if (this.ctx.isStopped() || !this.ctx.isStarted() || this.ctx.isPreparingForUpdate()) return 'AI 专线正在停止或应用更新，已中止启动';
      if (this.routingEpoch !== epochAtStart || this.switchingCount > 0 || this.ctx.isSyncingLocale() || this.ctx.hasActiveApplicationChanges()) {
        return 'Claude 代理路由或系统时区在校验期间发生变更，已阻断启动，请重试';
      }
      const curCfg = this.ctx.configStore.get();
      if (!curCfg.claudeCliEnabled) return '校验期间已关闭「终端 claude 命令守护」，已阻断启动';
      if (
        curCfg.selectedClashNode !== initialCfg.selectedClashNode || curCfg.selectedClashProfileUid !== initialCfg.selectedClashProfileUid ||
        curCfg.dedicatedProxyPort !== initialCfg.dedicatedProxyPort || curCfg.claudeForceIpv4 !== initialCfg.claudeForceIpv4
      ) return '校验期间 Claude 专属节点或端口配置已变更，请重新执行命令';
      const kernel = this.ctx.privateProxies.channels.claude;
      if (kernel.isTrafficQuarantined() || kernel.getState().phase !== 'ready' || kernel.getState().port !== curCfg.dedicatedProxyPort) {
        return 'Claude 专属代理端口当前处于封锁或未就绪状态，已阻断启动';
      }
      return null;
    };

    const [bindRes, localeOutcome] = await Promise.all([
      this.channels.ensurePrivateChannelReadyForLaunch('claude', input.signal),
      readWindowsLocaleState({ ...this.ctx.getLocaleReadOptions(), signal: input.signal }).then(
        (loc) => ({ ok: true as const, loc }),
        (err: unknown) => ({ ok: false as const, err })
      ),
    ]);
    if (input.signal?.aborted) return { ok: false, error: '终端已取消启动请求' };
    if (!bindRes.ok) {
      const msg = `无法建立节点 [${initialCfg.selectedClashNode}] 的专属代理端口 (${bindRes.error || '端口未监听'})`;
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${msg}`);
      this.ctx.emitState();
      return { ok: false, error: msg };
    }
    const postBindInvalid = checkValid();
    if (postBindInvalid) return { ok: false, error: postBindInvalid };

    const kernelGenBeforeProbe = this.ctx.privateProxies.channels.claude.getState().generation;
    if (!localeOutcome.ok) {
      const err = localeOutcome.err;
      if (input.signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return { ok: false, error: '终端已取消启动请求' };
      const detail = err instanceof Error ? err.message : String(err);
      this.ctx.setWinLocale(createUnreadableWindowsLocaleState(detail, this.ctx.getWinLocale()));
      const msg = `无法读取系统时区或区域（${detail}）`;
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${msg}`);
      this.ctx.emitState();
      return { ok: false, error: msg };
    }
    this.ctx.setWinLocale(localeOutcome.loc);
    const postLocaleInvalid = checkValid();
    if (postLocaleInvalid) return { ok: false, error: postLocaleInvalid };

    const minRequiredProbeSeq = this.prober.probeSeq + 1;
    await this.probeNodeNow(`终端 ${input.command} CLI 启动前三重安全校验`, true, input.signal);
    if (!input.signal?.aborted && this.prober.probeSeq < minRequiredProbeSeq) {
      await this.probeNodeNow(`终端 ${input.command} CLI 启动前三重安全校验`, true, input.signal);
    }

    const postProbeInvalid = checkValid();
    if (postProbeInvalid) return { ok: false, error: postProbeInvalid };
    if (this.ctx.privateProxies.channels.claude.getState().generation !== kernelGenBeforeProbe) {
      return { ok: false, error: 'Claude 专属内核世代已刷新，请重新执行命令以完成最新出口校验' };
    }

    const latestCfg = this.ctx.configStore.get(), preState = this.buildRuntimeState();
    const probedClaudeIp = normalizeIpAddress(this.getNodeProbe()?.claudeTraceIp);
    if (!preState.envReady || !preState.proxyCountryCode || !probedClaudeIp) {
      const reason = preState.guardBlockReason || '未获取到有效的 Claude 出口 IP';
      this.ctx.logs.add('danger', `拦截终端 ${input.command} 启动：${reason}`);
      this.ctx.emitState();
      if (this.running) await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前检出运行环境违规`);
      return { ok: false, error: `启动被拦截：${reason}` };
    }
    if (this.running && latestCfg.claudeLockExitIp && this.sessionInitialIp && this.sessionInitialIp !== probedClaudeIp) {
      await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前检测到出口 IP 漂移`);
      return { ok: false, error: `启动被拦截：出口 IP 已从 ${this.sessionInitialIp} 漂移至 ${probedClaudeIp}` };
    }

    const safetyCheck = this.evaluateSafety(true);
    if (!safetyCheck.safe) {
      if (this.running) await this.enforceRunningSafety(`终端 ${input.command} CLI 启动前安全复核未通过`);
      return { ok: false, error: `启动被拦截：${safetyCheck.reason}` };
    }
    const finalInvalid = checkValid();
    if (finalInvalid) return { ok: false, error: finalInvalid };

    const effectiveLockedIp = this.sessionInitialIp || probedClaudeIp;
    this.sessionInitialIp = effectiveLockedIp;
    this.externalBaselinePending = false;
    this.externalBaselineMinSeq = 0;
    markClaudeLaunchedByGuard(latestCfg.dedicatedProxyPort);
    const proxyCountryName = preState.proxyCountryName || getCountryNameZh(preState.proxyCountryCode);
    const ipLockTag = latestCfg.claudeLockExitIp ? `🔒 ${effectiveLockedIp}` : `出口 ${effectiveLockedIp}`;
    this.ctx.logs.add('success', `终端 ${input.command} CLI 三重校验通过，已接入专属通道 (127.0.0.1:${latestCfg.dedicatedProxyPort} · ${proxyCountryName} · ${ipLockTag})`);
    this.ctx.emitState();
    return { ok: true, port: latestCfg.dedicatedProxyPort, strict: true };
  }

  private async refreshWinLocaleForRecovery(signal: AbortSignal): Promise<void> {
    if (this.ctx.isStopped() || signal.aborted || this.ctx.isSyncingLocale() || isWindowsLocaleReadable(this.ctx.getWinLocale())) return;
    try {
      const fresh = await readWindowsLocaleState({ ...this.ctx.getLocaleReadOptions(), signal });
      if (this.ctx.isStopped() || signal.aborted || this.ctx.isSyncingLocale()) return;
      this.ctx.setWinLocale(fresh);
      this.ctx.logs.add('info', `系统区域/时区读取已恢复：${fresh.regionName} (${fresh.regionCode}) · ${fresh.timeZoneDisplayName}`);
      this.ctx.emitState();
    } catch (err) {
      if (signal.aborted || (err instanceof Error && err.name === 'AbortError') || this.ctx.isStopped() || this.ctx.isSyncingLocale()) return;
      this.ctx.setWinLocale(createUnreadableWindowsLocaleState(err instanceof Error ? err.message : String(err), this.ctx.getWinLocale()));
    }
  }

  private getPolicySnapshotInput(cfg: AppConfig = this.ctx.configStore.get()): ClaudePolicySnapshotInput {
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
      cliSessionCount: this.ctx.cliSessions.getActiveSessionCount('claude'),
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

  public applyDetectedState(
    install: { exePath: string | null; installType: ClaudeRuntimeState['installType'] },
    proc: { running: boolean; count: number; pids: number[]; unmanagedCliPids?: Array<{ pid: number; label: string }> }
  ): void {
    this.detectedExe = install.exePath;
    this.installType = install.installType;
    this.desktopRunning = proc.running;
    this.desktopProcessCount = proc.count;
    this.desktopPids = proc.pids;
    this.unmanagedCliPids = proc.unmanagedCliPids ? [...proc.unmanagedCliPids] : [];
    this.desktopEmbeddedCliPids = [];
  }

  public beginStartupExternalBaselineIfNeeded(cfg: AppConfig): void {
    if (this.running && !cfg.claudeExclusiveGuard) {
      this.externalBaselinePending = true;
      this.externalBaselineMinSeq = this.prober.probeSeq + 1;
    }
  }

  public async refreshInstallDetection(): Promise<void> {
    const info = await detectClaudeInstallation(this.ctx.configStore.get().claudeExePath, true);
    this.detectedExe = info.exePath;
    this.installType = info.installType;
    this.ctx.emitState();
  }

  public async refreshLiveProcessState(): Promise<void> {
    const inspected = await inspectClaudeForHost(this.ctx, this.ctx.configStore.get(), { scanNodeUnmanagedCli: true, forceFresh: true, desktopAuthorized: this.desktopAuthorized });
    this.desktopRunning = inspected.desktopRunning;
    this.desktopProcessCount = inspected.desktopUiPids.length;
    this.desktopPids = inspected.desktopUiPids;
    this.desktopHelperPids = inspected.desktopHelperPids;
    this.unmanagedCliPids = inspected.unmanagedCliPids;
    this.desktopEmbeddedCliPids = inspected.desktopEmbeddedCliPids;
    this.fastCheckTicks = 0;
  }

  public async isActiveForUpdateInterlock(): Promise<boolean> {
    const active = () => this.running || this.authorizedSession || this.unmanagedCliPids.length > 0 || this.desktopHelperPids.length > 0;
    if (active()) return true;
    await this.refreshLiveProcessState();
    return active();
  }

  public isEffectiveForceIpv4(cfg: AppConfig = this.ctx.configStore.get()): boolean {
    if (!cfg.claudeForceIpv4) return false;
    const kernel = this.ctx.privateProxies.channels.claude;
    return !(this.running && kernel.getSnapshot() && !kernel.getIpv4Only());
  }

  public clearHeartbeatTimer(): void {
    if (this.claudeHeartbeatTimer) { clearTimeout(this.claudeHeartbeatTimer); this.claudeHeartbeatTimer = null; }
  }

  public syncHeartbeatSchedule(): void {
    this.clearHeartbeatTimer();
    if (this.ctx.isStopped() || !this.ctx.isStarted()) return;
    const cfg = this.ctx.configStore.get();
    if (!cfg.selectedClashNode) return;

    const isRunningNow = this.running;
    if (isRunningNow) {
      if (this.verificationRecovery.snapshot !== null) return;
      const sec = cfg.heartbeatIntervalSec;
      const pollIntervalMs = (sec > 0 ? Math.min(sec, CLAUDE_MAX_RUNTIME_POLL_SEC) : CLAUDE_MAX_RUNTIME_POLL_SEC) * 1000;
      const elapsedMs = this.prober.lastClaudeProbeCompletedAt > 0 ? Math.max(0, Date.now() - this.prober.lastClaudeProbeCompletedAt) : 0;
      const delayMs = this.prober.lastClaudeProbeCompletedAt > 0 ? Math.max(1000, pollIntervalMs - elapsedMs) : pollIntervalMs;

      this.claudeHeartbeatTimer = setTimeout(() => {
        this.claudeHeartbeatTimer = null;
        if (this.ctx.isStopped()) return;
        const latestCfg = this.ctx.configStore.get();
        if (!this.running || !latestCfg.selectedClashNode || this.verificationRecovery.snapshot !== null) {
          this.syncHeartbeatSchedule();
          return;
        }
        if (!this.prober.probePromise && !this.safetyKillPromise && this.switchingCount === 0) void this.probeNodeNow('Claude 运行期心跳巡检');
        else this.syncHeartbeatSchedule();
      }, delayMs);
      return;
    }

    if (!this.ctx.isMainWindowVisible()) return;
    const sec = cfg.heartbeatIntervalSec;
    if (sec <= 0) return;
    if (this.ctx.privateProxies.channels.claude.getState().phase !== 'ready') return;
    const pollIntervalMs = Math.max(5, sec) * 1000;
    const elapsedMs = this.prober.lastClaudeProbeCompletedAt > 0 ? Math.max(0, Date.now() - this.prober.lastClaudeProbeCompletedAt) : 0;
    const delayMs = this.prober.lastClaudeProbeCompletedAt > 0 ? Math.max(1000, pollIntervalMs - elapsedMs) : pollIntervalMs;

    this.claudeHeartbeatTimer = setTimeout(() => {
      this.claudeHeartbeatTimer = null;
      if (this.ctx.isStopped()) return;
      const latestCfg = this.ctx.configStore.get();
      if (this.running) {
        this.syncHeartbeatSchedule();
        return;
      }
      if (
        !this.ctx.isMainWindowVisible() ||
        !latestCfg.selectedClashNode ||
        latestCfg.heartbeatIntervalSec <= 0 ||
        this.ctx.privateProxies.channels.claude.getState().phase !== 'ready'
      ) return;
      if (!this.prober.probePromise && !this.safetyKillPromise && this.switchingCount === 0) void this.probeNodeNow('Claude 空闲质量心跳');
      else this.syncHeartbeatSchedule();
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
    this.prepareManualNodeReset(reason);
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
    if (this.prober.isProbing) this.prober.reboundDuringProbe = true;
    this.ctx.emitState();
    const cfg = this.ctx.configStore.get();
    if (cfg.selectedClashNode && this.ctx.privateProxies.getState().claude.phase === 'ready' && this.switchingCount === 0 && !this.prober.isProbing && this.prober.needsRecoveryProbe()) {
      if (this.debounceTimer) clearTimeout(this.debounceTimer);
      this.debounceTimer = setTimeout(() => {
        this.debounceTimer = null;
        if (!this.ctx.isStopped()) void this.probeNodeNow('Claude 专属代理端口恢复重测');
      }, 250);
    } else if (cfg.selectedClashNode && this.ctx.privateProxies.getState().claude.phase === 'ready' && this.switchingCount === 0) {
      this.syncHeartbeatSchedule();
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
    if (!this.prober.activeProbeSkipSafety && this.running) void this.enforceRunningSafety(reason);
  }

  public async migrateDeferredIpv4IfIdle(): Promise<void> {
    if (this.ctx.isStopped() || this.running || this.ctx.hasActiveApplicationChanges()) return;
    const cfg = this.ctx.configStore.get(), kernel = this.ctx.privateProxies.channels.claude;
    if (!cfg.selectedClashNode || !kernel.getSnapshot() || kernel.getIpv4Only() === cfg.claudeForceIpv4) return;
    try {
      await this.ctx.runApplicationChange(async () => {
        if (this.ctx.isStopped() || this.running) return;
        const latestCfg = this.ctx.configStore.get();
        if (!latestCfg.selectedClashNode || !kernel.getSnapshot() || kernel.getIpv4Only() === latestCfg.claudeForceIpv4) return;
        this.resetProbeForModeSwitch('执行延后的 Claude 私有内核 IPv4 模式迁移');
        this.switchingCount++;
        let bindRes: { ok: boolean; error?: string };
        try {
          bindRes = await this.channels.bindPrivateSelection('claude', latestCfg.selectedClashNode, latestCfg.dedicatedProxyPort, latestCfg.selectedClashProfileUid, { ipv4OnlyOverride: latestCfg.claudeForceIpv4 });
        } finally { this.switchingCount--; }
        if (!bindRes.ok) {
          const message = `延后迁移 Claude 私有内核 IPv4 模式失败：${bindRes.error || '未知错误'}`;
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
    } catch { /* deferred to next idle tick */ }
  }

  public async terminateDesktopOnlyBeforeRelaunch(): Promise<ProcessKillReport> {
    const cfg = this.ctx.configStore.get();
    return this.ctx.killQueue.executeCustomSafely(async () => {
      const inspected = await inspectClaudeForHost(this.ctx, cfg, { forceFresh: true });
      if (!inspected.lookupFailed && inspected.desktopUiTargets.length === 0 && inspected.desktopHelperPids.length === 0) return emptyKillReport();
      return mergeKillReports(await terminateProcessesByPids(inspected.desktopUiTargets), await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS));
    });
  }

  public async waitForInFlightTermination(signal?: AbortSignal): Promise<void> {
    while (this.inFlightTerminations.size > 0 && !signal?.aborted && !this.ctx.isStopped()) {
      const pending = Promise.allSettled([...this.inFlightTerminations]);
      if (!signal) await pending;
      else {
        await new Promise<void>((resolve) => {
          const onAbort = () => resolve();
          signal.addEventListener('abort', onAbort, { once: true });
          void pending.finally(() => { signal.removeEventListener('abort', onAbort); resolve(); });
        });
      }
    }
  }

  public async terminateAllClaudeSessions(reason: string): Promise<ProcessKillReport> {
    const task = this.executeTerminateAllClaudeSessions(reason);
    this.inFlightTerminations.add(task);
    try { return await task; } finally { this.inFlightTerminations.delete(task); }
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
          killedSummary: cliRes.killedSummary, killedCount: cliRes.killedCount,
          failedSummary: cliRes.failedPids.length > 0 ? [`claude CLI (${cliRes.failedPids.join(',')})`] : [],
          failedPids: cliRes.failedPids, accessDenied: false, errorDetail: cliRes.errorDetail,
        };
        const inspected = await inspectClaudeForHost(this.ctx, cfg, { authorized: false, scanNodeUnmanagedCli: true, forceFresh: true });
        const pidTargets = [...inspected.desktopUiTargets, ...inspected.unmanagedCliPids];
        if (!inspected.lookupFailed && pidTargets.length === 0 && inspected.desktopHelperPids.length === 0) {
          verifiedAllStopped = cliReport.failedPids.length === 0 && this.ctx.cliSessions.getActiveSessionCount('claude') === 0;
          return cliReport;
        }
        const merged = mergeKillReports(cliReport, await terminateProcessesByPids(pidTargets), await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS));
        const afterCheck = await inspectClaudeForHost(this.ctx, cfg, { authorized: false, scanNodeUnmanagedCli: true, forceFresh: true });
        const lookupFailed = Boolean(inspected.lookupFailed || afterCheck.lookupFailed);
        const residualPids = [...afterCheck.desktopUiPids, ...afterCheck.desktopHelperPids, ...afterCheck.unmanagedCliPids.map((item) => item.pid)];
        if (residualPids.length > 0) {
          merged.failedPids = [...new Set<number>([...merged.failedPids, ...residualPids])].sort((a, b) => a - b);
          if (!merged.errorDetail) merged.errorDetail = `检测到 Claude 关联进程仍未完全退出 (PID=${merged.failedPids.join(',')})`;
        }
        if (lookupFailed && !merged.errorDetail) merged.errorDetail = '无法完成 Claude 进程身份核验，已保持代理通道封锁以防泄露';
        verifiedAllStopped = !lookupFailed && merged.failedPids.length === 0 && this.ctx.cliSessions.getActiveSessionCount('claude') === 0 &&
          !afterCheck.desktopRunning && afterCheck.desktopHelperPids.length === 0 && afterCheck.unmanagedCliPids.length === 0;
        return merged;
      });
      canReleaseQuarantine = verifiedAllStopped;
      return report;
    } finally {
      this.activeTerminateCount = Math.max(0, this.activeTerminateCount - 1);
      if (canReleaseQuarantine && this.activeTerminateCount === 0 && !this.ctx.isStopped()) {
        await this.ctx.privateProxies.channels.claude.releaseQuarantine().catch((err) => {
          this.ctx.logs.add('danger', `解除 Claude 通道封锁时恢复监听失败：${err instanceof Error ? err.message : String(err)}`);
        });
      }
    }
  }

  public async assertAllClaudeSessionsStopped(report: ProcessKillReport): Promise<void> {
    if (report.failedPids.length > 0) throw new Error(report.errorDetail || 'Claude 关联会话未能全部终止，操作已取消');
    if (this.ctx.cliSessions.getActiveSessionCount('claude') > 0) throw new Error('仍有活跃的终端 claude CLI 会话未退出，操作已取消');
    const remaining = await inspectClaudeForHost(this.ctx, this.ctx.configStore.get(), { authorized: false, scanNodeUnmanagedCli: true, forceFresh: true });
    if (remaining.lookupFailed) throw new Error('无法完成 Claude 进程身份核验，为防流量泄露已取消当前操作');
    if (remaining.desktopRunning || remaining.desktopHelperPids.length > 0 || remaining.unmanagedCliPids.length > 0) {
      throw new Error('检测到 Claude 关联进程仍在运行，为防流量泄露已取消当前操作');
    }
  }

  public async stopBeforeRoutingChange(forceTerminate = false): Promise<ProcessKillReport> {
    this.bumpRoutingEpoch('调整 Claude 专属代理配置');
    this.verificationRecovery.clear();
    this.abortActiveProbe('调整 Claude 专属代理配置');
    const shouldTerminate = forceTerminate || this.ctx.isStarted() || this.running || this.authorizedSession || this.ctx.configStore.get().claudeExclusiveGuard;
    const report = shouldTerminate ? await this.terminateAllClaudeSessions('Claude 代理节点或路由配置变更，已先行关闭现有会话') : emptyKillReport();
    if (shouldTerminate) await this.assertAllClaudeSessionsStopped(report);
    this.unsetAuthLock();
    this.prober.lastVerificationSuccessAt = null;
    this.prober.lastVerifiedRegion = null;
    this.prober.lastClaudeProbeCompletedAt = 0;
    if (report.killedCount > 0) this.ctx.logs.add('info', `调整 Claude 专属代理前已终止关联会话：${report.killedSummary.join(', ')}`);
    return report;
  }

  public async selectClashNode(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> {
    return this.ctx.runApplicationChange(async () => {
      await this.stopBeforeRoutingChange();
      return this.selectClashNodeInternal(nodeName, profileUid);
    }, 'claude');
  }

  public async selectClashNodeInternal(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> {
    const cleanNode = nodeName?.trim() ? nodeName.trim() : null, prevCfg = this.ctx.configStore.get();
    const effectiveProfileUid = profileUid !== undefined ? (profileUid?.trim() ? profileUid.trim() : null) : prevCfg.selectedClashProfileUid;
    this.resetProbeForModeSwitch('切换 Claude 专属节点');

    if (cleanNode) {
      this.switchingCount++;
      this.ctx.logs.add('info', `正在将 Claude 专属代理通道切换至 Clash 节点：[${cleanNode}] (127.0.0.1:${prevCfg.dedicatedProxyPort})...`);
      let bindRes: { ok: boolean; error?: string };
      try { bindRes = await this.channels.bindPrivateSelection('claude', cleanNode, prevCfg.dedicatedProxyPort, effectiveProfileUid); }
      finally { this.switchingCount--; }
      const cfg = this.ctx.configStore.get(), fullLabel = cfg.selectedClashProfileName ? `${cfg.selectedClashProfileName} / ${cleanNode}` : cleanNode;
      if (!bindRes.ok) {
        const errText = bindRes.error || `绑定 Claude 节点 [${fullLabel}] 失败`;
        this.prober.nodeProbeError = errText;
        this.ctx.logs.add('warn', errText);
        this.ctx.emitState();
        if (this.running) await this.enforceRunningSafety(`绑定 Claude 节点 [${fullLabel}] 失败`);
        return this.ctx.getSnapshot();
      }
      this.ctx.logs.add('success', `已锁定 Claude 专属节点 [${fullLabel}] → 本地专属端口 127.0.0.1:${cfg.dedicatedProxyPort}`);
      return this.probeNodeNow(`切换 Claude 专属节点: ${fullLabel}`);
    }

    this.prober.pendingProbe = null;
    this.switchingCount++;
    try { await this.channels.bindPrivateSelection('claude', null, prevCfg.dedicatedProxyPort, null); }
    finally { this.switchingCount--; }
    this.prober.nodeProbe = null;
    this.prober.nodeProbeError = null;
    if (prevCfg.selectedClashNode) this.ctx.logs.add('info', '已取消 Claude 专属 Clash 节点绑定');
    this.ctx.emitState();
    if (this.running) await this.enforceRunningSafety('取消 Claude 专属节点绑定');
    return this.ctx.getSnapshot();
  }

  public async probeNodeNow(reason = '检测 Claude 专属节点', skipSafetyEnforcement = false, callerSignal?: AbortSignal): Promise<AppStateSnapshot> {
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
    const allStopped = report.failedPids.length === 0 && !this.running && this.unmanagedCliPids.length === 0 && this.desktopHelperPids.length === 0;
    if (allStopped) this.unsetAuthLock();
    const msg = !allStopped
      ? report.errorDetail || '部分 Claude 关联会话未能成功终止，已封锁专属代理端口防止泄露'
      : report.killedCount > 0 ? `已安全终止全部 Claude 会话：${report.killedSummary.join(', ')}` : '当前无运行中的 Claude 会话，已重置启动授权锁';
    this.ctx.logs.add(allStopped ? 'info' : 'danger', msg);
    this.ctx.emitState();
    return { ok: allStopped, message: msg, state: this.ctx.getSnapshot() };
  }

  public startExclusiveWatcher(): void {
    const loopSeq = ++this.watchLoopSeq;
    if (this.watchTimer) { clearTimeout(this.watchTimer); this.watchTimer = null; }
    const scheduleNext = (delayMs: number) => {
      if (this.ctx.isStopped() || loopSeq !== this.watchLoopSeq) return;
      if (this.watchTimer) clearTimeout(this.watchTimer);
      this.watchTimer = setTimeout(() => {
        this.watchTimer = null;
        if (!this.ctx.isStopped() && loopSeq === this.watchLoopSeq) void runClaudeExclusiveWatchTick(this).then(scheduleNext);
      }, delayMs);
    };
    scheduleNext(1200);
  }

  public ensureExternalBaselineProbe(cfg: AppConfig = this.ctx.configStore.get()): void {
    if (this.running && !this.authorizedSession && !cfg.claudeExclusiveGuard && this.sessionInitialIp === null && cfg.selectedClashNode && !this.externalBaselinePending) {
      this.externalBaselinePending = true;
      this.externalBaselineMinSeq = this.prober.probeSeq + 1;
      this.ctx.emitState();
      void this.probeNodeNow('检测到外部运行 Claude，建立会话出口 IP 基线');
    }
  }

  public async enforceRunningSafety(triggerContext: string): Promise<boolean> {
    if (!this.ctx.isStarted() || !this.running || this.ctx.isStopped()) { this.verificationRecovery.clear(); return false; }
    if (this.safetyKillPromise) return this.safetyKillPromise;
    const cfg = this.ctx.configStore.get();
    this.ensureExternalBaselineProbe(cfg);
    const requireDedicatedNode = this.authorizedSession || cfg.claudeExclusiveGuard;
    if (this.prober.isProbing || this.switchingCount > 0) {
      const localCheck = evaluateClaudeLocalSafety(requireDedicatedNode, this.getPolicySnapshotInput(cfg));
      if (localCheck) return this.terminateUnsafe(localCheck, triggerContext);
      const kernel = this.ctx.privateProxies.channels.claude.getState();
      if (cfg.selectedClashNode && kernel.verificationError) this.recordVerificationFailure(kernel.verificationError);
      const winLocale = this.ctx.getWinLocale();
      if (!isWindowsLocaleReadable(winLocale)) {
        this.recordVerificationFailure(`系统时区/区域校验暂不可用：${winLocale.readError || '尚未获取到有效的系统时区或区域'}`);
      }
      return false;
    }
    const check = this.evaluateSafety(requireDedicatedNode);
    if (check.safe) {
      let stateChanged = false;
      if (this.running && this.authorizedSession && this.sessionInitialIp === null) {
        const traceIp = normalizeIpAddress(this.prober.nodeProbe?.claudeTraceIp);
        if (traceIp) { this.sessionInitialIp = traceIp; stateChanged = true; }
      }
      if (this.clearVerificationFailureIfRecovered()) stateChanged = true;
      if (stateChanged) this.ctx.emitState();
      return false;
    }
    if (check.alertType === 'verification-unavailable') { this.recordVerificationFailure(check.reason); return false; }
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
    if (shouldLog) this.ctx.logs.add('warn', `Claude 地区校验暂时不可用，正在后台复核：${reason}`);
    if (shouldLog || stateChanged) this.ctx.emitState();
  }

  private terminateUnsafe(check: ClaudeSafetyCheck, triggerContext: string): Promise<boolean> {
    if (this.safetyKillPromise) return this.safetyKillPromise;
    const operation = async () => {
      this.verificationRecovery.clear();
      const report = await this.terminateAllClaudeSessions(check.reason);
      if (!this.running && report.failedPids.length === 0) this.unsetAuthLock();
      const suppressDup = report.killedCount === 0 && report.failedPids.length > 0 && this.shouldSuppressFailedKillAlert(check.alertType, report.failedPids);
      if (report.killedCount > 0) this.ctx.logs.add('danger', `Claude 保护终止 (${check.reason})：${report.killedSummary.join(', ')}`);
      else if (report.errorDetail && !suppressDup) this.ctx.logs.add('warn', `${report.errorDetail}（已持续封锁 Claude 本地代理端口）`);
      this.ctx.emitState();
      if ((report.killedCount > 0 || report.errorDetail) && !suppressDup) {
        const winLocale = this.ctx.getWinLocale();
        const expectedRegion = resolveExpectedClaudeRegion(this.ctx.configStore.get(), this.prober.nodeProbe, this.prober.lastVerifiedRegion);
        this.ctx.emitGuardAlert({
          source: 'claude', alertType: check.alertType,
          expectedCode: expectedRegion?.countryCode || winLocale.regionCode,
          expectedName: expectedRegion?.countryName || winLocale.regionName,
          expectedIp: check.expectedIp, actualIp: check.actualIp,
          triggerReason: `${triggerContext}：${check.reason}`, errorDetail: check.reason,
          killedProcesses: report.killedCount > 0 ? report.killedSummary : undefined, killError: report.errorDetail,
        });
      }
      return true;
    };
    this.safetyKillPromise = operation().finally(() => { this.safetyKillPromise = null; });
    return this.safetyKillPromise;
  }

  public evaluateSafety(requireDedicatedNode = true): ClaudeSafetyCheck { return evaluateClaudeFullSafety(requireDedicatedNode, this.getPolicySnapshotInput()); }
  public getVerifiedProbeCountryCode(): string | null { return getVerifiedClaudeCountryCode(this.prober.nodeProbe); }
  public shouldStopBeforeLocaleChange(targetCode: string, targetTimeZone: string): boolean { return evaluateShouldStopClaudeBeforeLocaleChange(targetCode, targetTimeZone, this.getPolicySnapshotInput()); }
  public buildRuntimeState(): ClaudeRuntimeState {
    const cfg = this.ctx.configStore.get();
    const kernel = this.ctx.privateProxies.channels.claude;
    const snapshot = buildClaudeRuntimeStateSnapshot(this.getPolicySnapshotInput(cfg));
    snapshot.nodeQuality = this.ctx.nodeQuality.getSummary(
      'claude',
      cfg.selectedClashProfileUid,
      cfg.selectedClashNode,
      this.isEffectiveForceIpv4(cfg),
      kernel.getSnapshot()?.fingerprint ?? null
    );
    return snapshot;
  }

  public prepareExitDisconnectSync(wasStarted: boolean): void {
    this.bumpRoutingEpoch('AI 专线退出');
    const shouldKill = wasStarted && (this.running || this.authorizedSession || this.unmanagedCliPids.length > 0 || this.ctx.configStore.get().claudeExclusiveGuard);
    this.exitKillPending = shouldKill;
    if (shouldKill) this.ctx.privateProxies.channels.claude.terminateOwnedKernelOnExitSync();
  }

  public stop(wasStarted: boolean): void {
    this.watchLoopSeq++;
    this.bumpRoutingEpoch('应用已停止');
    this.abortActiveProbe('应用已停止');
    this.verificationRecovery.clear();
    const desktopPidsAtExit = [...this.desktopPids], unmanagedPidsAtExit = [...this.unmanagedCliPids.map((p) => p.pid), ...this.desktopEmbeddedCliPids];
    const shouldKillClaudeOnExit = this.exitKillPending || (wasStarted && (this.running || this.authorizedSession || unmanagedPidsAtExit.length > 0 || this.ctx.configStore.get().claudeExclusiveGuard));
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
    if (this.watchTimer) { clearTimeout(this.watchTimer); this.watchTimer = null; }
    if (this.debounceTimer) { clearTimeout(this.debounceTimer); this.debounceTimer = null; }
  }
}
