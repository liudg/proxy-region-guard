import { setTimeout as sleep } from 'node:timers/promises';
import {
  AppConfig,
  AppStateSnapshot,
  ClaudeLaunchResult,
  ClaudeRuntimeState,
  ProbeResult,
} from '../../src/shared/types';
import { getCountryNameZh } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import {
  areAnyPidsAlive,
  CLAUDE_DESKTOP_HELPER_PATTERNS,
  createUnreadableWindowsLocaleState,
  detectClaudeInstallation,
  inspectClaudeProcesses,
  markClaudeLaunchedByGuard,
  mergeKillReports,
  type PidKillTarget,
  ProcessKillReport,
  readWindowsLocaleState,
  spawnClaudeWithDedicatedProxy,
  terminateProcessesByPids,
  terminateProtectedProcesses,
} from '../system';
import { ClaudeSafetyCheck } from './alertBuilder';
import { GuardRuntimeContext } from './guardTypes';
import { PrivateChannelCoordinator } from './privateChannelCoordinator';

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

export async function executeAuthorizedClaudeLaunch(
  host: ClaudeSessionSupervisorHost
): Promise<ClaudeLaunchResult> {
  if (host.ctx.isStopped() || host.ctx.isPreparingForUpdate()) {
    return {
      ok: false,
      message: '代理地区卫士正在准备更新或停机，已阻断启动',
      state: host.ctx.getSnapshot(),
    };
  }
  const epochAtStart = host.getRoutingEpoch();
  const cfg = host.ctx.configStore.get();

  // 1. 确认 Claude Desktop 安装路径
  const install = await detectClaudeInstallation(cfg.claudeExePath);
  host.detectedExe = install.exePath;
  host.installType = install.installType;

  if (!install.exePath) {
    return {
      ok: false,
      message: '未检测到 Claude Desktop 安装路径',
      state: host.ctx.getSnapshot(),
    };
  }

  // 仅清理旧桌面实例，保留正在运行中的受管 claude CLI 终端会话
  await host.terminateDesktopOnlyBeforeRelaunch();

  // 2. 若已选择节点，确保专属端口绑定就绪
  if (cfg.selectedClashNode) {
    const bindRes = await host.channels.ensurePrivateChannelReadyForLaunch('claude');
    if (!bindRes.ok) {
      const msg = `启动被拦截：无法建立节点 [${cfg.selectedClashNode}] 的专属代理端口 (${
        bindRes.error || '端口未监听'
      })`;
      host.ctx.logs.add('danger', msg);
      host.ctx.emitState();
      return { ok: false, message: msg, state: host.ctx.getSnapshot() };
    }
  }

  // 3. 实时刷新读取本机最新 Windows 时区/区域，并对 Claude 选定节点发起真实出口探测
  try {
    host.ctx.setWinLocale(await readWindowsLocaleState(host.ctx.getLocaleReadOptions()));
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    host.ctx.setWinLocale(
      createUnreadableWindowsLocaleState(detail, host.ctx.getWinLocale())
    );
    const msg = `启动被拦截：无法读取系统时区或区域（${detail}）`;
    host.ctx.logs.add('danger', msg);
    host.ctx.emitState();
    return { ok: false, message: msg, state: host.ctx.getSnapshot() };
  }
  await host.probeNodeNow('Claude 启动前三重安全校验', true);
  const kernelGenAfterProbe = host.ctx.privateProxies.channels.claude.getState().generation;

  // 4. 统一复用 buildRuntimeState 校验结果
  const prelaunchState = host.buildRuntimeState();
  const probedClaudeIp = normalizeIpAddress(host.getNodeProbe()?.claudeTraceIp);
  if (
    !prelaunchState.canLaunch ||
    !install.exePath ||
    !prelaunchState.proxyCountryCode ||
    !probedClaudeIp
  ) {
    const msg = `启动被拦截：${prelaunchState.launchBlockReason || '未获取到有效 Claude 出口 IP'}`;
    host.ctx.logs.add('danger', msg);
    host.ctx.emitState();
    if (host.running) {
      await host.enforceRunningSafety('启动 Claude Desktop 前检出运行环境违规');
    }
    return { ok: false, message: msg, state: host.ctx.getSnapshot() };
  }

  // 若当前已有受管 CLI 会话锁定了出口 IP，启动桌面端前必须核对出口未发生漂移
  if (
    host.running &&
    cfg.claudeLockExitIp &&
    host.sessionInitialIp &&
    host.sessionInitialIp !== probedClaudeIp
  ) {
    await host.enforceRunningSafety('启动 Claude Desktop 前检测到出口 IP 漂移');
    const msg = `启动被拦截：当前出口 IP (${probedClaudeIp}) 与活跃会话锁定 IP (${host.sessionInitialIp}) 不一致`;
    return { ok: false, message: msg, state: host.ctx.getSnapshot() };
  }

  const effectiveLockedIp = host.sessionInitialIp || probedClaudeIp;
  const proxyCountry = prelaunchState.proxyCountryCode;
  const proxyCountryName = prelaunchState.proxyCountryName || getCountryNameZh(proxyCountry);

  // 5. 授权前再次确认无残留旧桌面进程，且等待期间代理通道世代、封锁状态与守护配置未发生漂移
  const preCheck = await inspectClaudeProcesses({
    shimsDir: host.ctx.cliShims.getShimsDir(),
    authorizedCliPids: host.ctx.cliSessions.getAuthorizedPids('claude'),
    customDesktopExePath: cfg.claudeExePath,
    forceFresh: true,
  });
  if (preCheck.lookupFailed) {
    throw new Error('无法完成 Claude 进程身份核验，为防流量泄露已取消启动');
  }
  if (preCheck.desktopRunning || preCheck.desktopHelperPids.length > 0) {
    throw new Error('旧 Claude Desktop 关联进程仍在运行，启动已取消');
  }

  const latestCfgBeforeAuth = host.ctx.configStore.get();
  const claudeKernel = host.ctx.privateProxies.channels.claude;
  const kernelStateBeforeAuth = claudeKernel.getState();
  const safetyBeforeAuth = host.evaluateSafety(true);
  if (
    host.ctx.isStopped() ||
    host.ctx.isPreparingForUpdate() ||
    host.ctx.isSyncingLocale() ||
    host.getRoutingEpoch() !== epochAtStart ||
    latestCfgBeforeAuth.selectedClashNode !== cfg.selectedClashNode ||
    latestCfgBeforeAuth.selectedClashProfileUid !== cfg.selectedClashProfileUid ||
    latestCfgBeforeAuth.dedicatedProxyPort !== cfg.dedicatedProxyPort ||
    latestCfgBeforeAuth.claudeForceIpv4 !== cfg.claudeForceIpv4 ||
    claudeKernel.isTrafficQuarantined() ||
    kernelStateBeforeAuth.phase !== 'ready' ||
    kernelStateBeforeAuth.generation !== kernelGenAfterProbe ||
    kernelStateBeforeAuth.port !== cfg.dedicatedProxyPort ||
    Boolean(kernelStateBeforeAuth.verificationError) ||
    !safetyBeforeAuth.safe
  ) {
    const reason = !safetyBeforeAuth.safe
      ? safetyBeforeAuth.reason
      : '启动校验期间代理通道状态或守护策略已变更，请重新点击启动';
    const msg = `启动被拦截：${reason}`;
    host.ctx.logs.add('danger', msg);
    host.ctx.emitState();
    return { ok: false, message: msg, state: host.ctx.getSnapshot() };
  }

  // 6. 授予桌面会话授权锁、锁定初始会话出口 IP 并注入专属代理参数拉起 Claude Desktop
  host.desktopAuthorized = true;
  host.sessionInitialIp = effectiveLockedIp;
  host.externalBaselinePending = false;
  host.externalBaselineMinSeq = 0;
  host.seenDesktopSinceAuth = false;
  host.launchGraceUntil = Date.now() + 12000;
  host.recomputeCompositeSessionFlags();
  markClaudeLaunchedByGuard(cfg.dedicatedProxyPort);

  const dedicatedProxyUrl = `http://127.0.0.1:${cfg.dedicatedProxyPort}`;
  const spawnRes = await spawnClaudeWithDedicatedProxy(
    install.exePath,
    install.fallbackDirectPath,
    dedicatedProxyUrl
  );

  if (!spawnRes.ok) {
    host.desktopAuthorized = false;
    host.launchGraceUntil = 0;
    if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) {
      host.unsetAuthLock();
    } else {
      host.recomputeCompositeSessionFlags();
    }
    const errMsg = `拉起 Claude 进程失败：${spawnRes.error || '未知错误'}`;
    host.ctx.logs.add('danger', errMsg);
    host.ctx.emitState();
    return { ok: false, message: errMsg, state: host.ctx.getSnapshot() };
  }

  let afterDesktopPids: number[] = [];
  while (Date.now() < host.launchGraceUntil) {
    await sleep(250);
    const inspected = await inspectClaudeProcesses({
      shimsDir: host.ctx.cliShims.getShimsDir(),
      authorizedCliPids: host.ctx.cliSessions.getAuthorizedPids('claude'),
      customDesktopExePath: cfg.claudeExePath,
      forceFresh: true,
    });
    if (inspected.desktopRunning) {
      afterDesktopPids = inspected.desktopUiPids;
      break;
    }
  }

  host.desktopRunning = afterDesktopPids.length > 0;
  host.desktopProcessCount = afterDesktopPids.length;
  host.desktopPids = afterDesktopPids;
  host.fastCheckTicks = 0;
  host.recomputeCompositeSessionFlags();

  if (!host.desktopRunning) {
    host.desktopAuthorized = false;
    host.launchGraceUntil = 0;
    await host.terminateDesktopOnlyBeforeRelaunch().catch(() => undefined);
    if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) {
      host.unsetAuthLock();
    } else {
      host.recomputeCompositeSessionFlags();
    }
    const message = '启动 Claude Desktop 失败：未检测到桌面主进程运行';
    host.ctx.logs.add('danger', message);
    host.ctx.emitState();
    return { ok: false, message, state: host.ctx.getSnapshot() };
  }

  host.seenDesktopSinceAuth = true;
  host.syncHeartbeatSchedule();

  const fullNodeLabel = cfg.selectedClashProfileName
    ? `${cfg.selectedClashProfileName} / ${cfg.selectedClashNode}`
    : cfg.selectedClashNode;
  const ipLockTag = cfg.claudeLockExitIp
    ? `锁定出口 IP ${effectiveLockedIp}`
    : `初始出口 IP ${effectiveLockedIp}`;
  const ipv4Tag = cfg.claudeForceIpv4 ? ' · 仅IPv4' : '';
  const okMsg = `三重校验通过！已通过专属节点 [${fullNodeLabel}] (127.0.0.1:${cfg.dedicatedProxyPort}${ipv4Tag} · ${proxyCountryName} · ${ipLockTag}) 安全启动 Claude Desktop`;
  host.ctx.logs.add('success', okMsg);
  host.ctx.emitState();
  return {
    ok: true,
    message: okMsg,
    state: host.ctx.getSnapshot(),
  };
}

export async function runClaudeExclusiveWatchTick(
  host: ClaudeSessionSupervisorHost
): Promise<number> {
  if (host.ctx.isStopped()) return 2000;
  let nextDelay = 2000;

  if (host.ctx.killQueue.isBusy) {
    return nextDelay;
  }

  try {
    const cfg = host.ctx.configStore.get();
    const prevRunning = host.running;
    const prevCount = host.processCount;

    let desktopRunningNow = host.desktopRunning;
    let desktopPidsNow: number[] = host.desktopPids;
    let desktopUiTargetsNow: PidKillTarget[] = host.desktopPids.map((pid) => ({
      pid,
      label: 'Claude Desktop (外部未授权)',
      expectedImageNames: ['claude.exe', 'claude-desktop.exe'],
    }));
    let desktopHelpersNow: number[] = host.desktopHelperPids;
    let unmanagedCliNow: Array<PidKillTarget & { label: string }> = host.unmanagedCliPids;
    let lookupFailedNow = false;
    let inspectionSucceeded = false;

    try {
      if (
        !cfg.claudeExclusiveGuard &&
        host.desktopAuthorized &&
        host.seenDesktopSinceAuth &&
        host.desktopPids.length > 0 &&
        host.unmanagedCliPids.length === 0 &&
        host.fastCheckTicks < 2
      ) {
        host.fastCheckTicks++;
        const fast = areAnyPidsAlive(host.desktopPids);
        if (fast.aliveCount > 0) {
          desktopRunningNow = true;
          desktopPidsNow = fast.alivePids;
          inspectionSucceeded = true;
        } else {
          host.fastCheckTicks = 0;
          const inspected = await inspectClaudeProcesses({
            shimsDir: host.ctx.cliShims.getShimsDir(),
            authorizedCliPids: host.ctx.cliSessions.getAuthorizedPids('claude'),
            customDesktopExePath: cfg.claudeExePath,
            scanNodeUnmanagedCli: true,
          });
          desktopRunningNow = inspected.desktopRunning;
          desktopPidsNow = inspected.desktopUiPids;
          desktopUiTargetsNow = inspected.desktopUiTargets;
          desktopHelpersNow = inspected.desktopHelperPids;
          unmanagedCliNow = inspected.unmanagedCliPids;
          lookupFailedNow = Boolean(inspected.lookupFailed);
          inspectionSucceeded = true;
        }
      } else {
        host.fastCheckTicks = 0;
        const inspected = await inspectClaudeProcesses({
          shimsDir: host.ctx.cliShims.getShimsDir(),
          authorizedCliPids: host.ctx.cliSessions.getAuthorizedPids('claude'),
          customDesktopExePath: cfg.claudeExePath,
          scanNodeUnmanagedCli: true,
        });
        desktopRunningNow = inspected.desktopRunning;
        desktopPidsNow = inspected.desktopUiPids;
        desktopUiTargetsNow = inspected.desktopUiTargets;
        desktopHelpersNow = inspected.desktopHelperPids;
        unmanagedCliNow = inspected.unmanagedCliPids;
        lookupFailedNow = Boolean(inspected.lookupFailed);
        inspectionSucceeded = true;
      }
    } catch (inspectErr) {
      const detail = inspectErr instanceof Error ? inspectErr.message : String(inspectErr);
      host.recordProcessInspectionFailure(detail);
    }

    if (lookupFailedNow) {
      host.recordProcessInspectionFailure('无法完成部分候选进程的命令行身份核验');
      nextDelay = 1000;
    }

    if (inspectionSucceeded) {
      host.desktopRunning = desktopRunningNow;
      host.desktopProcessCount = desktopPidsNow.length;
      host.desktopPids = desktopPidsNow;
      host.desktopHelperPids = desktopHelpersNow;
      host.unmanagedCliPids = unmanagedCliNow;
      host.recomputeCompositeSessionFlags();
    }

    if (!host.running) {
      host.clearVerificationRecovery();
    }

    if (desktopRunningNow) {
      if (host.desktopAuthorized) {
        host.seenDesktopSinceAuth = true;
      }
    } else if (
      host.desktopAuthorized &&
      (host.seenDesktopSinceAuth || Date.now() > host.launchGraceUntil)
    ) {
      // 用户已关闭 Claude Desktop：清理残留桌面辅助进程，若无活跃 CLI 会话则一并回收出口锁定基线
      host.desktopAuthorized = false;
      host.seenDesktopSinceAuth = false;
      host.launchGraceUntil = 0;
      await host.ctx.killQueue.executeSafely(CLAUDE_DESKTOP_HELPER_PATTERNS);
      if (host.ctx.cliSessions.getActiveSessionCount('claude') === 0) {
        host.unsetAuthLock();
        host.ctx.logs.add(
          'info',
          '检测到 Claude Desktop 已退出，已自动清理关联后台进程并回收会话授权锁'
        );
      } else {
        host.recomputeCompositeSessionFlags();
        host.ctx.logs.add(
          'info',
          '检测到 Claude Desktop 已退出（当前仍有受控终端 claude CLI 会话保持运行）'
        );
      }
      host.ctx.emitState();
      return 1500;
    } else if (
      !host.running &&
      !host.authorizedSession &&
      Date.now() > host.launchGraceUntil &&
      (host.sessionInitialIp !== null || host.externalBaselinePending)
    ) {
      host.unsetAuthLock();
      host.ctx.emitState();
    }

    // 拦截 1：开启唯一受管守护时，任何未通过卫士桌面入口或卫士 CLI 垫片授权的裸奔 Claude 进程 -> 精准强杀该未授权进程树！
    // 注意：若本轮发生 WMI 查询异常 (lookupFailedNow) 且当前存在活跃受管 CLI 会话，跳过本轮未受管 CLI 清理以免中间父进程断链误伤合法子进程
    const activeManagedCliCount = host.ctx.cliSessions.getActiveSessionCount('claude');
    const hasUnauthorizedDesktop =
      inspectionSucceeded && desktopRunningNow && !host.desktopAuthorized;
    const hasUnauthorizedCli =
      inspectionSucceeded &&
      unmanagedCliNow.length > 0 &&
      !(lookupFailedNow && activeManagedCliCount > 0);
    if (cfg.claudeExclusiveGuard && (hasUnauthorizedDesktop || hasUnauthorizedCli)) {
      const pidTargets: PidKillTarget[] = [
        ...(hasUnauthorizedDesktop
          ? desktopUiTargetsNow.map((t) => ({ ...t, label: 'Claude Desktop (外部未授权)' }))
          : []),
        ...(hasUnauthorizedCli ? unmanagedCliNow : []),
      ];
      const report = await host.ctx.killQueue.executeCustomSafely(async () => {
        const byPid = await terminateProcessesByPids(pidTargets);
        if (!hasUnauthorizedDesktop) return byPid;
        const helpers = await terminateProtectedProcesses(CLAUDE_DESKTOP_HELPER_PATTERNS);
        return mergeKillReports(byPid, helpers);
      });
      if (!host.running && report.failedPids.length === 0) {
        host.unsetAuthLock();
      }
      const reason = hasUnauthorizedCli && !hasUnauthorizedDesktop
        ? '拦截到绕过卫士垫片直接裸奔启动的 Claude CLI！请开启并经由卫士受管通道运行'
        : '拦截到未通过代理地区卫士校验直接启动的 Claude！已阻止裸奔防泄露';
      const suppressDuplicateFailAlert =
        report.killedCount === 0 &&
        report.failedPids.length > 0 &&
        host.shouldSuppressFailedKillAlert('unauthorized-launch', report.failedPids);

      if (report.killedCount > 0) {
        host.ctx.logs.add(
          'danger',
          `${reason}，已立即终止：${report.killedSummary.join(', ')}`
        );
      } else if (report.errorDetail && !suppressDuplicateFailAlert) {
        host.ctx.logs.add('warn', `${reason}，但终止受阻：${report.errorDetail}`);
      }
      host.ctx.emitState();

      if ((report.killedCount > 0 || report.errorDetail) && !suppressDuplicateFailAlert) {
        const nodeProbe = host.getNodeProbe();
        host.ctx.emitGuardAlert({
          source: 'claude',
          alertType: 'unauthorized-launch',
          expectedCode: nodeProbe?.countryCode || null,
          expectedName: nodeProbe?.countryName || null,
          triggerReason: reason,
          killedProcesses: report.killedCount > 0 ? report.killedSummary : undefined,
          killError: report.errorDetail,
        });
      }
      // 注意：此处不得提前 return，以免同时在线的已授权会话跳过下方的 enforceRunningSafety 检查
    }

    // 若关闭了唯一入口拦截且检测到外部拉起的 Claude 尚未建立会话出口 IP 基线，立即发起实时重测
    host.ensureExternalBaselineProbe(cfg);

    // 运行期安全检查独立于唯一入口设置（同时守护桌面端与终端 CLI 会话）
    if (host.running) {
      const killedOrBlocked = await host.enforceRunningSafety('Claude 运行期实时守护');
      if (killedOrBlocked) {
        return 1500;
      }
    } else if (
      cfg.selectedClashNode &&
      host.ctx.privateProxies.channels.claude.getSnapshot() &&
      host.ctx.privateProxies.channels.claude.getIpv4Only() !== cfg.claudeForceIpv4 &&
      !host.ctx.hasActiveApplicationChanges()
    ) {
      void host.migrateDeferredIpv4IfIdle();
    }

    if (prevRunning !== host.running || prevCount !== host.processCount) {
      if (prevRunning !== host.running) {
        host.syncHeartbeatSchedule();
      }
      host.ctx.emitState();
    }

    if (host.running || Date.now() < host.launchGraceUntil) {
      nextDelay = 1200;
    } else if (cfg.claudeExclusiveGuard) {
      nextDelay = 2000;
    } else {
      nextDelay = 5000;
    }
  } catch (tickErr) {
    const detail = tickErr instanceof Error ? tickErr.message : String(tickErr);
    host.recordProcessInspectionFailure(detail);
  }

  return nextDelay;
}
