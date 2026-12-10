import * as net from 'node:net';
import { AppConfig, AppStateSnapshot, GuardEventLog, PrivateChannelId, ProbeResult, WindowsLocaleState } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { getTargetServiceVerificationError, isValidIpAddress, normalizeIpAddress } from '../../src/shared/probeValidation';
import { isWindowsLocaleMatchingCountry, isWindowsLocaleReadable } from '../../src/shared/timezones';
import { ClashMonitor } from '../clash';
import { CliSessionServer, CliShimManager } from '../cli';
import { PrivateProxyService } from '../kernel';
import { BUILTIN_TRACE_ENDPOINTS, probeAndVerifyClaudeExitConsensus, selectProbeEndpointsForTransportHosts } from '../probe';
import { ConfigStore, GeoIpService, NodeQualityStore, ProcessKillReport, SystemProxyState, WindowsLocaleReadOptions } from '../system';
import {
  ClaudePolicySnapshotInput, ClaudeSafetyCheck, GuardAlertInput, hasConfirmedClaudeProbeViolation, VerifiedRegionSnapshot,
} from './claudeSafetyPolicy';

export const MAX_IN_FLIGHT_REBOUND_CONTINUES = 2;

export interface EventLogStoreLike {
  add(level: GuardEventLog['level'], message: string): void;
  clear(): void;
  getSnapshot(): GuardEventLog[];
}

export interface ProcessKillQueueLike {
  readonly isBusy: boolean;
  setAfterKillHook(hook: () => Promise<void>): void;
  executeSafely(patterns: string[], runAfterKillHook?: boolean): Promise<ProcessKillReport>;
  executeCustomSafely(operation: () => Promise<ProcessKillReport>, runAfterKillHook?: boolean): Promise<ProcessKillReport>;
}

export interface GuardRuntimeContext {
  readonly configStore: ConfigStore;
  readonly geoIp: GeoIpService;
  readonly nodeQuality: NodeQualityStore;
  readonly clashMonitor: ClashMonitor;
  readonly privateProxies: PrivateProxyService;
  readonly logs: EventLogStoreLike;
  readonly killQueue: ProcessKillQueueLike;
  readonly cliSessions: CliSessionServer;
  readonly cliShims: CliShimManager;
  isStarted(): boolean;
  isStopped(): boolean;
  isPreparingForUpdate(): boolean;
  isMainWindowVisible(): boolean;
  getWinLocale(): WindowsLocaleState;
  setWinLocale(locale: WindowsLocaleState): void;
  getLocaleReadOptions(): WindowsLocaleReadOptions | undefined;
  isSyncingLocale(): boolean;
  setSyncingLocale(syncing: boolean): void;
  hasActiveApplicationChanges(): boolean;
  runApplicationChange<T>(operation: () => Promise<T>, channel?: PrivateChannelId | 'global'): Promise<T>;
  getSystemProxyFresh(force?: boolean): Promise<SystemProxyState>;
  emitState(): void;
  emitGuardAlert(input: GuardAlertInput): void;
  emitSystemAlert(alertType: 'tun-enabled' | 'kernel-error', message: string): void;
  getSnapshot(): AppStateSnapshot;
}

export interface BindPrivateSelectionOptions { applyUpdate?: boolean; ipv4OnlyOverride?: boolean; persistSelection?: boolean; }

export class PrivateChannelCoordinator {
  constructor(private readonly ctx: GuardRuntimeContext) {}

  public persistPrivateSelection(channel: PrivateChannelId): void {
    const state = this.ctx.privateProxies.channels[channel].getState(), cfg = this.ctx.configStore.get();
    this.ctx.configStore.update(
      channel === 'claude'
        ? { selectedClashNode: state.nodeName, selectedClashProfileUid: state.profileUid, selectedClashProfileName: state.profileName, dedicatedProxyPort: state.port || cfg.dedicatedProxyPort }
        : { antigravityClashNode: state.nodeName, antigravityClashProfileUid: state.profileUid, antigravityClashProfileName: state.profileName, antigravityDedicatedPort: state.port || cfg.antigravityDedicatedPort }
    );
  }

  public async checkPrivateReady(channel: PrivateChannelId, signal?: AbortSignal): Promise<{ ok: boolean; error?: string }> {
    try { await this.ctx.privateProxies.channels[channel].checkReady(signal); return { ok: true }; }
    catch (error) { return { ok: false, error: error instanceof Error ? error.message : String(error) }; }
  }

  public async bindPrivateSelection(
    channel: PrivateChannelId, node: string | null, port: number, uid: string | null, options?: BindPrivateSelectionOptions
  ): Promise<{ ok: boolean; error?: string }> {
    const applyUpdate = options?.applyUpdate ?? false, persistSelection = options?.persistSelection ?? true;
    const kernel = this.ctx.privateProxies.channels[channel];
    let selectionCompleted = false;
    try {
      const current = kernel.getSnapshot();
      const targetIpv4Only = channel === 'claude' ? options?.ipv4OnlyOverride ?? this.ctx.configStore.get().claudeForceIpv4 : false;
      if (node && !uid) throw new Error('请选择节点所属的订阅');
      let snapshot = current;
      if (!node) snapshot = null;
      else if (applyUpdate || current?.nodeName !== node || current.profileUid !== uid) {
        await this.ctx.clashMonitor.refresh();
        snapshot = this.ctx.clashMonitor.catalog.capture(uid!, node);
      }
      if (snapshot?.fingerprint === current?.fingerprint && kernel.getState().port === port && kernel.getState().phase === 'ready' && kernel.getIpv4Only() === targetIpv4Only) {
        return { ok: true };
      }
      await kernel.select(snapshot, port, { ipv4Only: targetIpv4Only });
      selectionCompleted = true;
      kernel.refreshSource(this.ctx.clashMonitor.catalog);
      return { ok: true };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    } finally {
      if (persistSelection && (kernel.getSnapshot() || selectionCompleted)) this.persistPrivateSelection(channel);
    }
  }

  public async ensurePrivateChannelReadyForLaunch(channel: PrivateChannelId, signal?: AbortSignal): Promise<{ ok: boolean; error?: string }> {
    if (signal?.aborted) return { ok: false, error: '请求已取消' };
    if (channel === 'claude') {
      const cfg = this.ctx.configStore.get(), kernel = this.ctx.privateProxies.channels.claude;
      if (cfg.selectedClashNode && kernel.getSnapshot() && kernel.getIpv4Only() !== cfg.claudeForceIpv4) {
        const migrated = await this.bindPrivateSelection('claude', cfg.selectedClashNode, cfg.dedicatedProxyPort, cfg.selectedClashProfileUid, { ipv4OnlyOverride: cfg.claudeForceIpv4 });
        if (!migrated.ok) return migrated;
        if (signal?.aborted) return { ok: false, error: '请求已取消' };
      }
    }
    let bindRes = await this.checkPrivateReady(channel, signal);
    if (signal?.aborted) return { ok: false, error: '请求已取消' };
    if (!bindRes.ok || this.ctx.privateProxies.channels[channel].getState().verificationError) {
      const recovered = await this.ctx.privateProxies.channels[channel].recoverListenerIfNeeded(signal);
      if (signal?.aborted) return { ok: false, error: '请求已取消' };
      if (recovered !== 'failed') bindRes = await this.checkPrivateReady(channel, signal);
    }
    return bindRes;
  }
}

export interface ClaudeProbeRunnerCallbacks {
  ctx: GuardRuntimeContext;
  channels: PrivateChannelCoordinator;
  isRunning: () => boolean;
  isAuthorizedSession: () => boolean;
  getSessionInitialIp: () => string | null;
  recordSessionBaselineIp: (ip: string, countryName: string, countryCode: string) => void;
  isExternalBaselinePending: () => boolean;
  getExternalBaselineMinSeq: () => number;
  getSwitchingCount: () => number;
  hasSafetyKillInFlight: () => boolean;
  isEffectiveForceIpv4: (cfg: AppConfig) => boolean;
  getPolicySnapshotInput: (cfg?: AppConfig) => ClaudePolicySnapshotInput;
  evaluateSafety: (requireDedicatedNode: boolean) => ClaudeSafetyCheck;
  clearVerificationFailureIfRecovered: () => boolean;
  recordVerificationFailure: (reason: string) => void;
  enforceRunningSafety: (triggerContext: string) => Promise<boolean>;
  clearHeartbeatTimer: () => void;
  syncHeartbeatSchedule: () => void;
}

export class ClaudeNodeProbeRunner {
  public isProbing = false;
  public activeProbeSkipSafety = false;
  public probePromise: Promise<AppStateSnapshot> | null = null;
  public probeSeq = 0;
  public pendingProbe: { reason: string; skipSafetyEnforcement: boolean } | null = null;
  public nodeProbe: ProbeResult | null = null;
  public nodeProbeError: string | null = null;
  public lastVerificationSuccessAt: number | null = null;
  public lastVerifiedRegion: VerifiedRegionSnapshot | null = null;
  public lastClaudeProbeCompletedAt = 0;
  public reboundDuringProbe = false;

  private probeAbortController: AbortController | null = null;
  private activeCancelableWaiters = 0;
  private activeNonCancelableWaiters = 0;

  constructor(private readonly cb: ClaudeProbeRunnerCallbacks) {}

  public abortActiveProbe(reason = 'Claude 探测已取消'): void {
    const controller = this.probeAbortController;
    if (controller && !controller.signal.aborted) controller.abort(Object.assign(new Error(reason), { name: 'AbortError' }));
  }

  public needsRecoveryProbe(): boolean {
    return !this.nodeProbe || Boolean(this.nodeProbeError) || Boolean(getTargetServiceVerificationError(this.nodeProbe, 'claude'));
  }

  private isCurrentProbe(sequence: number, config: AppConfig): boolean {
    const current = this.cb.ctx.configStore.get();
    return (
      this.cb.getSwitchingCount() === 0 && this.probeSeq === sequence &&
      current.selectedClashNode === config.selectedClashNode &&
      current.selectedClashProfileUid === config.selectedClashProfileUid &&
      current.dedicatedProxyPort === config.dedicatedProxyPort &&
      current.claudeForceIpv4 === config.claudeForceIpv4
    );
  }

  private async tryRecoverBindingAfterFailure(curCfg: AppConfig, seqAtStart: number, localProxyRefused: boolean, signal: AbortSignal): Promise<boolean> {
    if (this.cb.ctx.isStopped() || signal.aborted || !this.isCurrentProbe(seqAtStart, curCfg)) return false;
    const kernel = this.cb.ctx.privateProxies.channels.claude, ks = kernel.getState();
    if (
      !(ks.phase === 'ready' || (ks.phase === 'error' && ks.pid !== null)) ||
      ks.nodeName !== curCfg.selectedClashNode || ks.port !== curCfg.dedicatedProxyPort || ks.profileUid !== curCfg.selectedClashProfileUid
    ) return false;
    if (!localProxyRefused) {
      const ready = await this.cb.channels.checkPrivateReady('claude', signal);
      if (ready.ok || this.cb.ctx.isStopped() || signal.aborted || !this.isCurrentProbe(seqAtStart, curCfg)) return false;
    }
    const outcome = await kernel.recoverListenerIfNeeded(signal);
    return outcome !== 'failed' && !this.cb.ctx.isStopped() && !signal.aborted && this.isCurrentProbe(seqAtStart, curCfg);
  }

  public async probeNodeNow(reason = '检测 Claude 专属节点', skipSafetyEnforcement = false, callerSignal?: AbortSignal): Promise<AppStateSnapshot> {
    const { ctx, channels } = this.cb;
    if (callerSignal?.aborted || ctx.isStopped() || this.cb.getSwitchingCount() > 0) return ctx.getSnapshot();
    const cfg = ctx.configStore.get();
    if (!cfg.selectedClashNode) {
      this.probeSeq++;
      this.abortActiveProbe('未选择 Claude 节点');
      this.lastClaudeProbeCompletedAt = 0;
      this.pendingProbe = null;
      this.reboundDuringProbe = false;
      this.nodeProbe = null;
      this.nodeProbeError = null;
      this.cb.clearHeartbeatTimer();
      ctx.emitState();
      return ctx.getSnapshot();
    }

    const attachWaiterLifecycle = (promise: Promise<AppStateSnapshot>): Promise<AppStateSnapshot> => {
      if (!callerSignal) {
        this.activeNonCancelableWaiters++;
        return promise.finally(() => { this.activeNonCancelableWaiters = Math.max(0, this.activeNonCancelableWaiters - 1); });
      }
      this.activeCancelableWaiters++;
      let released = false;
      const release = () => { if (!released) { released = true; this.activeCancelableWaiters = Math.max(0, this.activeCancelableWaiters - 1); } };
      const onCallerAbort = () => {
        release();
        if (this.activeCancelableWaiters === 0 && this.activeNonCancelableWaiters === 0 && !this.pendingProbe) {
          this.abortActiveProbe('CLI 启动探测已随终端取消');
        }
      };
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      return promise.finally(() => { callerSignal.removeEventListener('abort', onCallerAbort); release(); });
    };

    if (this.probePromise) {
      if (!skipSafetyEnforcement) this.activeProbeSkipSafety = false;
      if (!reason.includes('心跳')) {
        this.pendingProbe = { reason, skipSafetyEnforcement: (this.pendingProbe?.skipSafetyEnforcement ?? true) && skipSafetyEnforcement };
      } else if (!skipSafetyEnforcement && this.pendingProbe) {
        this.pendingProbe.skipSafetyEnforcement = false;
      }
      return attachWaiterLifecycle(this.probePromise);
    }

    let activeReason = reason;
    this.activeProbeSkipSafety = skipSafetyEnforcement;
    let p: Promise<AppStateSnapshot> | null = null;

    const runProbe = async (): Promise<AppStateSnapshot> => {
      try {
        this.isProbing = true;
        ctx.emitState();
        let reboundCount = 0, retriedBinding = false;

        while (!ctx.isStopped() && this.cb.getSwitchingCount() === 0) {
          const seqAtStart = ++this.probeSeq, curCfg = ctx.configStore.get(), targetNode = curCfg.selectedClashNode;
          if (!targetNode) { this.nodeProbe = null; this.nodeProbeError = null; break; }
          const claudeKernel = ctx.privateProxies.channels.claude;

          const tryContinueNext = (includeSuperseded: boolean): boolean => {
            if (ctx.isStopped()) return false;
            const latestNode = ctx.configStore.get().selectedClashNode;
            if (this.pendingProbe && latestNode) {
              const next = this.pendingProbe;
              this.pendingProbe = null;
              activeReason = next.reason;
              this.activeProbeSkipSafety = this.activeProbeSkipSafety && next.skipSafetyEnforcement;
              retriedBinding = false; reboundCount = 0;
              return true;
            }
            if (this.pendingProbe && !latestNode) this.pendingProbe = null;
            if (includeSuperseded) {
              if (latestNode) {
                if (claudeKernel.getState().phase !== 'ready') return false;
                retriedBinding = false; reboundCount = 0;
                return true;
              }
              this.nodeProbe = null; this.nodeProbeError = null;
            }
            return false;
          };

          const settleIterationSafety = (): 'must-break' | 'ok' => {
            if (this.activeProbeSkipSafety || !this.cb.isRunning() || this.cb.hasSafetyKillInFlight() || ctx.isStopped() || !this.isCurrentProbe(seqAtStart, curCfg)) return 'ok';
            const check = this.cb.evaluateSafety(this.cb.isAuthorizedSession() || ctx.configStore.get().claudeExclusiveGuard);
            if (check.safe) { this.cb.clearVerificationFailureIfRecovered(); return 'ok'; }
            if (check.alertType === 'verification-unavailable') { this.cb.recordVerificationFailure(check.reason); return 'ok'; }
            this.pendingProbe = null;
            return 'must-break';
          };

          const controller = new AbortController();
          this.probeAbortController = controller;
          let probeSuccess: ProbeResult | null = null, lastErrMsg = '探测超时', localProxyRefused = false;
          let effectiveProfileUid: string | null = null, label = targetNode, channelDesc = '', bindFailed = false, bindError: string | undefined;

          try {
            const bindRes = await channels.checkPrivateReady('claude', controller.signal);
            if (ctx.isStopped() || controller.signal.aborted) { if (tryContinueNext(!this.isCurrentProbe(seqAtStart, curCfg))) continue; break; }
            if (!bindRes.ok) {
              if (!retriedBinding && (await this.tryRecoverBindingAfterFailure(curCfg, seqAtStart, true, controller.signal))) { retriedBinding = true; continue; }
              if (ctx.isStopped() || controller.signal.aborted) { if (tryContinueNext(!this.isCurrentProbe(seqAtStart, curCfg))) continue; break; }
              bindFailed = true;
              bindError = claudeKernel.getState().error || bindRes.error;
            } else {
              if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueNext(true)) continue; break; }
              this.reboundDuringProbe = false;
              effectiveProfileUid = curCfg.selectedClashProfileUid;
              label = curCfg.selectedClashProfileName ? `${curCfg.selectedClashProfileName} / ${targetNode}` : targetNode;
              const proxyUrl = `http://127.0.0.1:${curCfg.dedicatedProxyPort}`;
              channelDesc = `Claude 专属节点 [${label}] (127.0.0.1:${curCfg.dedicatedProxyPort}${claudeKernel.getIpv4Only() ? ' · 仅IPv4' : ''})`;

              const consensus = await probeAndVerifyClaudeExitConsensus({
                proxyUrl, viaChannel: channelDesc,
                endpoints: selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, claudeKernel.getBoundTransportHosts()),
                geoIp: ctx.geoIp,
                getSession: () => {
                  const latestCfg = ctx.configStore.get();
                  return {
                    hasSessionBaseline: this.cb.isRunning() || this.cb.isAuthorizedSession() || this.cb.getSessionInitialIp() !== null,
                    claudeExternalBaselinePending: this.cb.isExternalBaselinePending(),
                    claudeLockExitIp: latestCfg.claudeLockExitIp,
                    effectiveForceIpv4: this.cb.isEffectiveForceIpv4(latestCfg),
                    sessionInitialIp: this.cb.getSessionInitialIp(),
                    winLocale: ctx.getWinLocale(),
                  };
                },
                signal: controller.signal,
              });
              if (ctx.isStopped() || controller.signal.aborted) { if (tryContinueNext(!this.isCurrentProbe(seqAtStart, curCfg))) continue; break; }
              probeSuccess = consensus.result;
              lastErrMsg = consensus.errMsg;
              localProxyRefused = consensus.localProxyRefused;

              const hasConfirmedViolationEarly = hasConfirmedClaudeProbeViolation(probeSuccess, this.cb.getPolicySnapshotInput(curCfg));
              if (!hasConfirmedViolationEarly && !retriedBinding && (!probeSuccess || probeSuccess.claudeTraceError || localProxyRefused) && (await this.tryRecoverBindingAfterFailure(curCfg, seqAtStart, localProxyRefused, controller.signal))) {
                retriedBinding = true;
                continue;
              }
              if (ctx.isStopped() || controller.signal.aborted) { if (tryContinueNext(!this.isCurrentProbe(seqAtStart, curCfg))) continue; break; }
            }
          } finally {
            if (this.probeAbortController === controller) this.probeAbortController = null;
            controller.abort();
          }

          if (ctx.isStopped()) break;
          if (bindFailed) {
            if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueNext(true)) continue; break; }
            this.lastClaudeProbeCompletedAt = Date.now();
            this.nodeProbe = null;
            this.nodeProbeError = bindError || `Claude 专属端口 127.0.0.1:${curCfg.dedicatedProxyPort} 未就绪`;
            if (settleIterationSafety() === 'must-break') break;
            if (tryContinueNext(false)) continue;
            break;
          }

          const hasConfirmedViolation = hasConfirmedClaudeProbeViolation(probeSuccess, this.cb.getPolicySnapshotInput(curCfg));
          const isSilentPoll = activeReason.includes('心跳') || activeReason.includes('后台复核');
          if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueNext(true)) continue; break; }

          if (
            !hasConfirmedViolation && this.reboundDuringProbe && reboundCount < MAX_IN_FLIGHT_REBOUND_CONTINUES &&
            (!probeSuccess || !isValidIsoCountryCode(probeSuccess.claudeTraceLoc) || !isValidIpAddress(probeSuccess.claudeTraceIp) || Boolean(probeSuccess.claudeTraceError))
          ) {
            reboundCount++;
            if (reboundCount >= 2 && !this.activeProbeSkipSafety && this.cb.isRunning() && !this.cb.hasSafetyKillInFlight() && !ctx.isStopped() && this.isCurrentProbe(seqAtStart, curCfg)) {
              const reboundErrDetail = probeSuccess ? getTargetServiceVerificationError(probeSuccess, 'claude') || '目标服务校验未完成' : lastErrMsg;
              this.cb.recordVerificationFailure(`${channelDesc}：${reboundErrDetail}`);
            }
            activeReason = 'Claude 专属代理端口恢复重测';
            continue;
          }

          this.lastClaudeProbeCompletedAt = Date.now();
          const runningNow = this.cb.isRunning();
          if (probeSuccess) {
            const prevIp = normalizeIpAddress(this.nodeProbe?.claudeTraceIp) || this.nodeProbe?.ip;
            const prevCountry = this.nodeProbe?.countryCode;
            const previousVerificationError = getTargetServiceVerificationError(this.nodeProbe, 'claude');
            const verificationError = getTargetServiceVerificationError(probeSuccess, 'claude');
            const normalizedTraceIp = normalizeIpAddress(probeSuccess.claudeTraceIp);
            if (normalizedTraceIp) probeSuccess.claudeTraceIp = normalizedTraceIp;
            this.nodeProbe = probeSuccess;
            this.nodeProbeError = null;
            if (!verificationError) claudeKernel.clearForwardingError();

            if (!probeSuccess.claudeTraceError && normalizedTraceIp) {
              const recorded = ctx.nodeQuality.recordSample({
                channel: 'claude',
                profileUid: effectiveProfileUid,
                nodeName: targetNode,
                ipv4Only: claudeKernel.getIpv4Only(),
                fingerprint: claudeKernel.getSnapshot()?.fingerprint ?? null,
                ip: normalizedTraceIp,
                latencyMs: probeSuccess.latencyMs,
                checkedAt: probeSuccess.claudeTraceCheckedAt || probeSuccess.checkedAt,
                splitExitIp: probeSuccess.ip,
              });
              if (recorded && recorded.previousLevel !== 'hopping' && recorded.summary.level === 'hopping') {
                ctx.logs.add(
                  'warn',
                  `Claude 线路 [${label}] 近期出口 IP 反复跳变（近 ${recorded.summary.sampleCount} 次跳变 ${recorded.summary.ipChangeCount} 次 · ${recorded.summary.distinctIpCount} 个 IP）`
                );
              }
            }

            const unexpectedIpv6Violation = Boolean(this.cb.isEffectiveForceIpv4(curCfg) && normalizedTraceIp && net.isIPv6(normalizedTraceIp));
            const winLocale = ctx.getWinLocale();
            if (!verificationError && !unexpectedIpv6Violation && !claudeKernel.getState().verificationError) {
              this.lastVerificationSuccessAt = probeSuccess.claudeTraceCheckedAt || probeSuccess.checkedAt;
              this.lastVerifiedRegion = {
                node: targetNode, profileUid: effectiveProfileUid, port: curCfg.dedicatedProxyPort,
                countryCode: probeSuccess.countryCode, countryName: probeSuccess.countryName,
              };
              const canRecordSessionBaseline = this.cb.isAuthorizedSession()
                ? true
                : !curCfg.claudeExclusiveGuard && this.cb.isExternalBaselinePending() && seqAtStart >= this.cb.getExternalBaselineMinSeq();
              if (
                runningNow && this.cb.getSessionInitialIp() === null && canRecordSessionBaseline && normalizedTraceIp &&
                isWindowsLocaleReadable(winLocale) && isWindowsLocaleMatchingCountry(winLocale.timeZoneId, winLocale.regionCode, probeSuccess.countryCode)
              ) {
                this.cb.recordSessionBaselineIp(normalizedTraceIp, probeSuccess.countryName, probeSuccess.countryCode);
              }
            }

            const normalizedLockedIp = normalizeIpAddress(this.cb.getSessionInitialIp()), effectiveTraceIp = normalizedTraceIp || probeSuccess.ip;
            const willTriggerIpDriftKill = Boolean(
              !this.activeProbeSkipSafety && runningNow &&
              (unexpectedIpv6Violation || (!this.cb.isExternalBaselinePending() && curCfg.claudeLockExitIp && normalizedLockedIp && normalizedTraceIp && normalizedTraceIp !== normalizedLockedIp))
            );

            if (verificationError) {
              if (!runningNow && (previousVerificationError !== verificationError || !isSilentPoll)) {
                ctx.logs.add('danger', `Claude 目标服务地区校验未通过 [${label}]：${verificationError}`);
              }
            } else if (!willTriggerIpDriftKill && (prevIp !== effectiveTraceIp || prevCountry !== probeSuccess.countryCode || !isSilentPoll)) {
              const verifiedTag = probeSuccess.claudeTraceLoc ? ' · 目标服务地区校验通过' : '';
              const splitExitTag = probeSuccess.claudeTraceIp && probeSuccess.claudeTraceIp !== probeSuccess.ip ? ` (常规回显: ${probeSuccess.ip})` : '';
              ctx.logs.add('info', `Claude 节点检测 [${label}]：${probeSuccess.countryName} (${probeSuccess.countryCode})${verifiedTag} · Claude 出口 IP: ${effectiveTraceIp}${splitExitTag} (${probeSuccess.latencyMs}ms)`);
            }
          } else {
            this.nodeProbe = null;
            this.nodeProbeError = `${channelDesc}：${lastErrMsg}`;
            if (!runningNow) ctx.logs.add('warn', `Claude 节点检测失败：${this.nodeProbeError}`);
          }

          if (settleIterationSafety() === 'must-break') break;
          if (tryContinueNext(false)) continue;
          break;
        }
      } finally {
        this.isProbing = false;
        if (this.probePromise === p) this.probePromise = null;
        ctx.emitState();
      }
      if (!this.activeProbeSkipSafety && this.cb.isRunning()) await this.cb.enforceRunningSafety(activeReason);
      this.cb.syncHeartbeatSchedule();
      return ctx.getSnapshot();
    };

    p = runProbe();
    this.probePromise = p;
    return attachWaiterLifecycle(p);
  }
}
