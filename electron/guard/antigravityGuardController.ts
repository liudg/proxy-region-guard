import { setTimeout as sleep } from 'node:timers/promises';
import { ANTIGRAVITY_CLI_COMMAND } from '../../src/shared/cliCommands';
import { AntigravityLaunchResult, AntigravityRuntimeState, AppConfig, AppStateSnapshot, ProbeResult } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { CliLeaseAcquireDecision, CliLeaseAcquireInput } from '../cli';
import { applyGoogleRegionToProbe, probeGoogleRegionViaProxy, probeOnceViaChannel, simplifyNetworkError } from '../probe';
import {
  assertAntigravityProcessesStopped, detectAntigravityInstallation, inspectRunningAntigravityProcesses,
  markAntigravityLaunchedByGuard, spawnAntigravityWithDedicatedProxy, terminateAntigravityProcessesVerified,
} from '../system';
import { GuardRuntimeContext, MAX_IN_FLIGHT_REBOUND_CONTINUES, PrivateChannelCoordinator } from './channelProbeRunner';

export class AntigravityGuardController {
  public detectedExe: string | null = null;
  public installType: AntigravityRuntimeState['installType'] = 'not-found';
  public running = false;
  public uiCount = 0;
  public lsCount = 0;
  public totalCount = 0;
  public proxiedSession = false;

  private isProbing = false;
  private probePromise: Promise<AppStateSnapshot> | null = null;
  private probeSeq = 0;
  private pendingReprobe = false;
  private switchingCount = 0;
  private nodeProbe: ProbeResult | null = null;
  private nodeProbeError: string | null = null;
  private probeAbortController: AbortController | null = null;
  private debounceTimer: NodeJS.Timeout | null = null;
  private reboundDuringProbe = false;

  constructor(private readonly ctx: GuardRuntimeContext, private readonly channels: PrivateChannelCoordinator) {}

  private setProcCounts(proc: { running: boolean; uiProcessCount: number; languageServerCount: number; totalProcessCount: number; proxiedSession: boolean }): void {
    this.running = proc.running;
    this.uiCount = proc.uiProcessCount;
    this.lsCount = proc.languageServerCount;
    this.totalCount = proc.totalProcessCount;
    this.proxiedSession = proc.proxiedSession;
  }

  public applyDetectedState(
    install: { exePath: string | null; installType: AntigravityRuntimeState['installType'] },
    proc: { running: boolean; uiProcessCount: number; languageServerCount: number; totalProcessCount: number; proxiedSession: boolean }
  ): void {
    this.detectedExe = install.exePath;
    this.installType = install.installType;
    this.setProcCounts(proc);
  }

  public async pollRunningProcesses(dedicatedPort: number): Promise<boolean> {
    const agProc = await inspectRunningAntigravityProcesses(dedicatedPort);
    const changed = agProc.running !== this.running || agProc.uiProcessCount !== this.uiCount || agProc.languageServerCount !== this.lsCount || agProc.proxiedSession !== this.proxiedSession;
    if (changed) this.setProcCounts(agProc);
    return changed;
  }

  public async refreshInstallDetection(): Promise<void> {
    const info = await detectAntigravityInstallation(this.ctx.configStore.get().antigravityExePath);
    this.detectedExe = info.exePath;
    this.installType = info.installType;
    this.ctx.emitState();
  }

  public abortActiveProbe(reason = 'Antigravity 探测已取消'): void {
    const controller = this.probeAbortController;
    if (controller && !controller.signal.aborted) controller.abort(Object.assign(new Error(reason), { name: 'AbortError' }));
  }

  public prepareManualNodeReset(reason: string): void {
    this.probeSeq++;
    this.abortActiveProbe(reason);
    this.nodeProbe = null;
  }

  public setNodeProbeError(err: string | null): void { this.nodeProbeError = err; }

  public handleListenerRebound(): void {
    if (this.ctx.isStopped()) return;
    if (this.isProbing) this.reboundDuringProbe = true;
    this.ctx.emitState();
    const cfg = this.ctx.configStore.get();
    const needsRecovery = !this.nodeProbe || Boolean(this.nodeProbeError) || !isValidIsoCountryCode(this.nodeProbe.googleCountryCode);
    if (cfg.antigravityClashNode && this.ctx.privateProxies.getState().antigravity.phase === 'ready' && this.switchingCount === 0 && !this.isProbing && needsRecovery) {
      if (this.debounceTimer) clearTimeout(this.debounceTimer);
      this.debounceTimer = setTimeout(() => {
        this.debounceTimer = null;
        if (!this.ctx.isStopped()) void this.probeNodeNow();
      }, 250);
    }
  }

  public handleChannelLost(reason: string): void {
    this.probeSeq++;
    this.abortActiveProbe(reason);
    this.nodeProbe = null;
    this.nodeProbeError = reason;
  }

  public handlePortConflict(reason: string): void {
    this.probeSeq++;
    this.abortActiveProbe(reason);
    this.pendingReprobe = false;
    this.nodeProbe = null;
    this.nodeProbeError = reason;
    this.ctx.logs.add('warn', `antigravity：${reason}`);
    this.ctx.emitState();
  }

  private isCurrentProbe(sequence: number, config: AppConfig): boolean {
    const current = this.ctx.configStore.get();
    return (
      this.switchingCount === 0 && this.probeSeq === sequence &&
      current.antigravityClashNode === config.antigravityClashNode &&
      current.antigravityClashProfileUid === config.antigravityClashProfileUid &&
      current.antigravityDedicatedPort === config.antigravityDedicatedPort
    );
  }

  public selectClashNode(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> {
    return this.ctx.runApplicationChange(() => this.selectClashNodeInternal(nodeName, profileUid), 'antigravity');
  }

  public async selectClashNodeInternal(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> {
    this.probeSeq++;
    this.abortActiveProbe('切换 Antigravity 专属节点');
    this.nodeProbe = null;
    this.nodeProbeError = null;
    this.switchingCount++;
    try { await this.bindSelection(nodeName, profileUid); } finally { this.switchingCount--; }
    if (this.ctx.configStore.get().antigravityClashNode && this.ctx.privateProxies.channels.antigravity.getState().phase === 'ready') {
      return this.probeNodeNow();
    }
    return this.ctx.getSnapshot();
  }

  private async bindSelection(nodeName: string | null, profileUid?: string | null): Promise<AppStateSnapshot> {
    const cleanNode = nodeName?.trim() ? nodeName.trim() : null, prevCfg = this.ctx.configStore.get();
    const effectiveProfileUid = profileUid !== undefined ? (profileUid?.trim() ? profileUid.trim() : null) : prevCfg.antigravityClashProfileUid;

    if (cleanNode) {
      this.ctx.logs.add('info', `正在将 Antigravity 专属代理通道切换至节点：[${cleanNode}] (127.0.0.1:${prevCfg.antigravityDedicatedPort})...`);
      const bindRes = await this.channels.bindPrivateSelection('antigravity', cleanNode, prevCfg.antigravityDedicatedPort, effectiveProfileUid);
      const cfg = this.ctx.configStore.get(), fullLabel = cfg.antigravityClashProfileName ? `${cfg.antigravityClashProfileName} / ${cleanNode}` : cleanNode;
      if (!bindRes.ok) {
        const errText = bindRes.error || `绑定 Antigravity 节点 [${fullLabel}] 失败`;
        this.nodeProbeError = errText;
        this.ctx.logs.add('warn', errText);
        this.ctx.emitState();
        return this.ctx.getSnapshot();
      }
      this.ctx.logs.add('success', `Antigravity 私有内核已启动 [${fullLabel}] → 127.0.0.1:${cfg.antigravityDedicatedPort}`);
      return this.ctx.getSnapshot();
    }

    this.pendingReprobe = false;
    await this.channels.bindPrivateSelection('antigravity', null, prevCfg.antigravityDedicatedPort, null);
    this.nodeProbe = null;
    this.nodeProbeError = null;
    if (prevCfg.antigravityClashNode) this.ctx.logs.add('info', '已取消 Antigravity 专属 Clash 节点绑定');
    this.ctx.emitState();
    return this.ctx.getSnapshot();
  }

  public async probeNodeNow(): Promise<AppStateSnapshot> {
    if (this.ctx.isStopped() || this.switchingCount > 0) return this.ctx.getSnapshot();
    if (!this.ctx.configStore.get().antigravityClashNode) {
      this.probeSeq++;
      this.abortActiveProbe('未选择 Antigravity 节点');
      this.pendingReprobe = false;
      this.reboundDuringProbe = false;
      this.nodeProbe = null;
      this.nodeProbeError = null;
      this.ctx.emitState();
      return this.ctx.getSnapshot();
    }
    if (this.probePromise) { this.pendingReprobe = true; return this.probePromise; }

    let p: Promise<AppStateSnapshot> | null = null;
    const runProbe = async (): Promise<AppStateSnapshot> => {
      try {
        this.isProbing = true;
        this.ctx.emitState();
        let reboundCount = 0, retriedBinding = false;
        const agKernel = this.ctx.privateProxies.channels.antigravity;

        while (!this.ctx.isStopped() && this.switchingCount === 0) {
          this.pendingReprobe = false;
          const seqAtStart = ++this.probeSeq, curCfg = this.ctx.configStore.get(), targetNode = curCfg.antigravityClashNode;
          if (!targetNode) { this.nodeProbe = null; this.nodeProbeError = null; break; }

          const tryContinueSuperseded = (): boolean => {
            if (!this.ctx.isStopped() && !this.isCurrentProbe(seqAtStart, curCfg)) {
              if (this.ctx.configStore.get().antigravityClashNode) {
                if (agKernel.getState().phase !== 'ready') return false;
                retriedBinding = false; reboundCount = 0;
                return true;
              }
              this.nodeProbe = null; this.nodeProbeError = null;
            }
            return false;
          };

          const agController = new AbortController();
          this.probeAbortController = agController;
          let probeSuccess: ProbeResult | null = null, lastErrMsg = '探测超时';
          const proxyUrl = `http://127.0.0.1:${curCfg.antigravityDedicatedPort}`;
          const channelDesc = `Antigravity 专属端口 (127.0.0.1:${curCfg.antigravityDedicatedPort})`;

          try {
            const bindRes = await this.channels.checkPrivateReady('antigravity', agController.signal);
            if (this.ctx.isStopped() || agController.signal.aborted) { if (tryContinueSuperseded()) continue; break; }
            if (!bindRes.ok) {
              if (!retriedBinding && this.isCurrentProbe(seqAtStart, curCfg)) {
                const recovered = await agKernel.recoverListenerIfNeeded(agController.signal);
                if (this.ctx.isStopped() || agController.signal.aborted) { if (tryContinueSuperseded()) continue; break; }
                if (recovered !== 'failed' && this.isCurrentProbe(seqAtStart, curCfg)) { retriedBinding = true; continue; }
              }
              if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueSuperseded()) continue; break; }
              this.nodeProbe = null;
              this.nodeProbeError = agKernel.getState().error || bindRes.error || `专属端口 127.0.0.1:${curCfg.antigravityDedicatedPort} 未就绪`;
              if (this.pendingReprobe && this.ctx.configStore.get().antigravityClashNode) { retriedBinding = false; reboundCount = 0; continue; }
              break;
            }

            if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueSuperseded()) continue; break; }
            this.reboundDuringProbe = false;
            const [firstPass, googleObs] = await Promise.all([
              probeOnceViaChannel({
                proxyUrl, viaChannel: channelDesc, timeoutMs: 7500, defaultErrMsg: '探测超时', includeCustom: false,
                transportHosts: agKernel.getBoundTransportHosts(), signal: agController.signal, geoIp: this.ctx.geoIp,
              }),
              probeGoogleRegionViaProxy(proxyUrl, agController.signal),
            ]);

            if (this.ctx.isStopped() || agController.signal.aborted) { if (tryContinueSuperseded()) continue; break; }
            if (firstPass.localProxyRefused && !retriedBinding && this.isCurrentProbe(seqAtStart, curCfg)) {
              const recovered = await agKernel.recoverListenerIfNeeded(agController.signal);
              if (this.ctx.isStopped() || agController.signal.aborted) { if (tryContinueSuperseded()) continue; break; }
              if (recovered !== 'failed' && this.isCurrentProbe(seqAtStart, curCfg)) { retriedBinding = true; continue; }
            }
            probeSuccess = firstPass.result;
            lastErrMsg = firstPass.errMsg;
            if (probeSuccess && this.isCurrentProbe(seqAtStart, curCfg)) {
              agKernel.clearForwardingError();
              applyGoogleRegionToProbe(probeSuccess, googleObs);
            }
          } finally {
            if (this.probeAbortController === agController) this.probeAbortController = null;
            agController.abort();
          }

          if (!this.isCurrentProbe(seqAtStart, curCfg)) { if (tryContinueSuperseded()) continue; break; }
          if (this.reboundDuringProbe && reboundCount < MAX_IN_FLIGHT_REBOUND_CONTINUES && (!probeSuccess || !isValidIsoCountryCode(probeSuccess.googleCountryCode))) {
            reboundCount++;
            continue;
          }

          if (probeSuccess) {
            this.nodeProbe = probeSuccess;
            this.nodeProbeError = null;
            if (probeSuccess.regionMismatchDetail) this.ctx.logs.add('warn', `Antigravity 节点地区预警 [${targetNode}]：${probeSuccess.regionMismatchDetail}`);
          } else {
            this.nodeProbe = null;
            this.nodeProbeError = simplifyNetworkError(lastErrMsg, channelDesc);
          }

          if (this.pendingReprobe && this.ctx.configStore.get().antigravityClashNode) { retriedBinding = false; reboundCount = 0; continue; }
          break;
        }
      } finally {
        this.isProbing = false;
        if (this.probePromise === p) this.probePromise = null;
        this.ctx.emitState();
      }
      return this.ctx.getSnapshot();
    };

    p = runProbe();
    this.probePromise = p;
    return p;
  }

  public launchFromGuard(): Promise<AntigravityLaunchResult> {
    return this.ctx.runApplicationChange(() => this.launchInternal(), 'antigravity');
  }

  private failLaunch(level: 'warn' | 'danger', message: string): AntigravityLaunchResult {
    this.ctx.logs.add(level, message);
    this.ctx.emitState();
    return { ok: false, message, state: this.ctx.getSnapshot() };
  }

  private async launchInternal(): Promise<AntigravityLaunchResult> {
    const cfg = this.ctx.configStore.get(), install = await detectAntigravityInstallation(cfg.antigravityExePath);
    this.detectedExe = install.exePath;
    this.installType = install.installType;
    if (!install.exePath) return this.failLaunch('warn', '未检测到 Antigravity.exe 安装路径，请先点击下方「浏览」手动指定');
    if (!cfg.antigravityClashNode) return this.failLaunch('warn', '请先在下拉框中选择要为 Antigravity 绑定的 Clash 代理节点');

    const bindRes = await this.channels.ensurePrivateChannelReadyForLaunch('antigravity');
    if (!bindRes.ok) {
      return this.failLaunch('warn', `无法建立节点 [${cfg.antigravityClashNode}] 的专属代理端口 (127.0.0.1:${cfg.antigravityDedicatedPort})：${bindRes.error || '端口未监听'}`);
    }
    const agKernelState = this.ctx.privateProxies.channels.antigravity.getState();
    if (agKernelState.verificationError) return this.failLaunch('warn', `无法通过节点 [${cfg.antigravityClashNode}] 启动 Antigravity：${agKernelState.verificationError}`);

    markAntigravityLaunchedByGuard(null);
    const killReport = await this.ctx.killQueue.executeCustomSafely(() => terminateAntigravityProcessesVerified(install.exePath), false);
    await assertAntigravityProcessesStopped(install.exePath, killReport);

    markAntigravityLaunchedByGuard(cfg.antigravityDedicatedPort);
    const spawnRes = await spawnAntigravityWithDedicatedProxy(install.exePath, cfg.antigravityDedicatedPort);
    if (!spawnRes.ok) {
      markAntigravityLaunchedByGuard(null);
      return this.failLaunch('danger', `拉起 Antigravity 失败：${spawnRes.error || '未知错误'}`);
    }

    let afterProc = await inspectRunningAntigravityProcesses(cfg.antigravityDedicatedPort, true);
    const launchDeadline = Date.now() + 6000;
    while (Date.now() < launchDeadline && (afterProc.uiProcessCount === 0 || !afterProc.proxiedSession)) {
      await sleep(200);
      afterProc = await inspectRunningAntigravityProcesses(cfg.antigravityDedicatedPort, true);
    }
    this.setProcCounts(afterProc);

    if (afterProc.uiProcessCount === 0 || !afterProc.proxiedSession) {
      markAntigravityLaunchedByGuard(null);
      return this.failLaunch('danger', afterProc.uiProcessCount === 0 ? '启动 Antigravity 失败：未检测到主进程运行' : '启动 Antigravity 失败：未确认主进程绑定指定代理端口');
    }

    if (!this.nodeProbe && !this.isProbing) void this.probeNodeNow();
    const okMsg = `已通过专属节点 [${cfg.antigravityClashNode}] (127.0.0.1:${cfg.antigravityDedicatedPort}) 启动 Antigravity，并设置代理启动参数与环境变量`;
    this.ctx.logs.add('success', okMsg);
    this.ctx.emitState();
    return { ok: true, message: okMsg, state: this.ctx.getSnapshot() };
  }

  public async terminateManually(): Promise<AntigravityLaunchResult> {
    markAntigravityLaunchedByGuard(null);
    const cfg = this.ctx.configStore.get(), install = await detectAntigravityInstallation(cfg.antigravityExePath);
    const report = await this.ctx.killQueue.executeCustomSafely(() => terminateAntigravityProcessesVerified(install.exePath), false);
    this.setProcCounts(await inspectRunningAntigravityProcesses(cfg.antigravityDedicatedPort, true));
    const msg = report.killedCount > 0 ? `已关闭 Antigravity 关联进程：${report.killedSummary.join(', ')}` : '当前无运行中的 Antigravity 进程';
    this.ctx.logs.add('info', msg);
    this.ctx.emitState();
    return { ok: !this.running, message: report.errorDetail || msg, state: this.ctx.getSnapshot() };
  }

  public buildRuntimeState(): AntigravityRuntimeState {
    const cfg = this.ctx.configStore.get(), kernel = this.ctx.privateProxies.channels.antigravity.getState();
    let launchHint: string | null = null;
    if (!this.detectedExe) launchHint = '未检测到 Antigravity.exe 安装路径，请在下方手动浏览指定';
    else if (!cfg.antigravityClashNode) launchHint = '请先在上方下拉框中选择要绑定的 Clash 代理节点';
    else if (kernel.phase !== 'ready') launchHint = kernel.error || 'Antigravity 私有内核尚未就绪';
    else if (kernel.verificationError) launchHint = kernel.verificationError;

    return {
      detectedExePath: this.detectedExe, installType: this.installType, running: this.running,
      uiProcessCount: this.uiCount, languageServerCount: this.lsCount, totalProcessCount: this.totalCount,
      cliSessionCount: this.ctx.cliSessions.getActiveSessionCount('antigravity'),
      proxiedSession: this.proxiedSession, canLaunch: launchHint === null, launchHint,
      isProbingNode: this.isProbing, nodeProbe: this.nodeProbe ? { ...this.nodeProbe } : null, nodeProbeError: this.nodeProbeError,
    };
  }

  public async acquireDedicatedCliLease(input: CliLeaseAcquireInput): Promise<CliLeaseAcquireDecision> {
    if (input.signal?.aborted) return { ok: false, error: '终端已取消启动请求' };
    if (this.ctx.isStopped() || !this.ctx.isStarted()) return { ok: false, error: 'AI 专线正在停止或尚未初始化完成' };
    if (input.command !== ANTIGRAVITY_CLI_COMMAND) {
      return { ok: false, error: `命令 "${input.command}" 不在 AI 专线管理范围内，请重新同步终端命令配置` };
    }
    const initialCfg = this.ctx.configStore.get();
    if (!initialCfg.antigravityCliEnabled) {
      return { ok: false, error: '终端 agy 命令接管尚未开启，请先在 AI 专线「Antigravity」页启用' };
    }
    if (!initialCfg.antigravityClashNode) {
      return { ok: false, error: '尚未为 Antigravity 选择固定线路，请先在 AI 专线「Antigravity」页选择线路后再运行 agy' };
    }
    const bindRes = await this.channels.ensurePrivateChannelReadyForLaunch('antigravity', input.signal);
    if (input.signal?.aborted) return { ok: false, error: '终端已取消启动请求' };
    if (this.ctx.isStopped() || !this.ctx.isStarted()) return { ok: false, error: 'AI 专线正在停止，已中止启动' };
    const latestCfg = this.ctx.configStore.get();
    if (!latestCfg.antigravityCliEnabled) return { ok: false, error: '校验期间已停用终端 agy 命令接管' };
    if (
      !latestCfg.antigravityClashNode || latestCfg.antigravityClashNode !== initialCfg.antigravityClashNode ||
      latestCfg.antigravityClashProfileUid !== initialCfg.antigravityClashProfileUid || latestCfg.antigravityDedicatedPort !== initialCfg.antigravityDedicatedPort
    ) {
      return { ok: false, error: '校验期间 Antigravity 线路或监听端口配置已发生变更，请重新执行命令' };
    }
    if (!bindRes.ok) {
      return { ok: false, error: `无法建立节点 [${latestCfg.antigravityClashNode}] 的专属代理端口 (127.0.0.1:${latestCfg.antigravityDedicatedPort})：${bindRes.error || '端口未监听'}` };
    }
    const kernelState = this.ctx.privateProxies.channels.antigravity.getState();
    if (kernelState.phase !== 'ready' || !kernelState.port || kernelState.port !== latestCfg.antigravityDedicatedPort) {
      return { ok: false, error: 'Antigravity 专属代理端口状态正在切换，请重新执行命令' };
    }
    if (kernelState.verificationError) {
      return { ok: false, error: `Antigravity 节点 [${latestCfg.antigravityClashNode}] 转发校验异常：${kernelState.verificationError}` };
    }

    this.ctx.logs.add('info', `终端 agy 命令已接入 Antigravity 固定线路 [${latestCfg.antigravityClashNode}] (127.0.0.1:${kernelState.port})`);
    this.ctx.emitState();
    return { ok: true, port: kernelState.port, strict: false };
  }

  public stop(): void {
    this.abortActiveProbe('应用已停止');
    if (this.debounceTimer) { clearTimeout(this.debounceTimer); this.debounceTimer = null; }
  }
}
