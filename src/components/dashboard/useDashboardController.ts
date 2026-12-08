import { useEffect, useState } from 'react';
import { validateDedicatedCliCommand } from '../../shared/cliCommands';
import { isValidIsoCountryCode } from '../../shared/countries';
import { getTargetServiceVerificationError } from '../../shared/probeValidation';
import {
  DEFAULT_CHINA_REGION_CODE,
  DEFAULT_CHINA_TIMEZONE_ID,
  isWindowsLocaleReadable,
} from '../../shared/timezones';
import { AppConfig, AppStateSnapshot } from '../../shared/types';
import {
  ActiveTab,
  extractErrorMessage,
  FeedbackMessage,
  FeedbackScope,
  PendingAgConfirm,
  PendingClaudeConfirm,
} from './dashboardTypes';

export function useDashboardController() {
  const [state, setState] = useState<AppStateSnapshot | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('claude');
  const [copiedAgIp, setCopiedAgIp] = useState(false);
  const [copiedAgProxy, setCopiedAgProxy] = useState(false);

  const [dedicatedPortInput, setDedicatedPortInput] = useState('27897');
  const [agDedicatedPortInput, setAgDedicatedPortInput] = useState('27898');

  // 自定义 CLI 命令输入态
  const [customCliInput, setCustomCliInput] = useState('');
  const [customCliErr, setCustomCliErr] = useState<string | null>(null);
  const [isRefreshingCli, setIsRefreshingCli] = useState(false);

  // Claude 操作状态与反馈
  const [isLaunchingClaude, setIsLaunchingClaude] = useState(false);
  const [isSwitchingNode, setIsSwitchingNode] = useState(false);
  const [claudeFeedback, setClaudeFeedback] = useState<FeedbackMessage | null>(null);

  // 专属代理（Antigravity & CLI）操作状态与反馈
  const [isLaunchingAg, setIsLaunchingAg] = useState(false);
  const [isSwitchingAgNode, setIsSwitchingAgNode] = useState(false);
  const [agFeedback, setAgFeedback] = useState<FeedbackMessage | null>(null);

  // 低频端口与路径设置折叠态
  const [agSettingsOpen, setAgSettingsOpen] = useState(false);
  const [claudeSettingsOpen, setClaudeSettingsOpen] = useState(false);
  const [isUpdatingCli, setIsUpdatingCli] = useState(false);
  const [isActionBusy, setIsActionBusy] = useState(false);

  // 运行中破坏性操作二次确认态
  const [pendingAgConfirm, setPendingAgConfirm] = useState<PendingAgConfirm>(null);
  const [pendingClaudeConfirm, setPendingClaudeConfirm] =
    useState<PendingClaudeConfirm>(null);

  // 全局非工作区页操作提示
  const [globalNotice, setGlobalNotice] = useState<FeedbackMessage | null>(null);

  // 版本更新弹窗与二次确认态
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [pendingUpdateConfirm, setPendingUpdateConfirm] = useState(false);
  const [isApplyingUpdate, setIsApplyingUpdate] = useState(false);
  const [updateFeedback, setUpdateFeedback] = useState<FeedbackMessage | null>(null);

  useEffect(() => {
    const initialHash = window.location.hash.replace(/^#/, '');
    if (initialHash === 'update-modal' || initialHash === 'update-confirm') {
      setUpdateModalOpen(true);
      if (initialHash === 'update-confirm') {
        setPendingUpdateConfirm(true);
      }
      window.history.replaceState(
        null,
        '',
        window.location.pathname + window.location.search
      );
    }

    void window.guardAPI
      .getState()
      .then((initial) => {
        setState(initial);
        setDedicatedPortInput(String(initial.config.dedicatedProxyPort));
        setAgDedicatedPortInput(String(initial.config.antigravityDedicatedPort));
      })
      .catch(() => {
        // ignore initial load error
      });

    const unsubState = window.guardAPI.onStateChanged((next) => {
      setState(next);
      if (next.updateState.status !== 'applying') {
        setIsApplyingUpdate(false);
      }
    });

    const unsubOpenUpdate = window.guardAPI.onOpenUpdateModal(({ confirmClaude }) => {
      setPendingUpdateConfirm(Boolean(confirmClaude));
      setUpdateModalOpen(true);
    });

    return () => {
      unsubState();
      unsubOpenUpdate();
    };
  }, []);

  useEffect(() => {
    if (!updateModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isApplyingUpdate && state?.updateState.status !== 'applying') {
        setUpdateModalOpen(false);
        setPendingUpdateConfirm(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [updateModalOpen, isApplyingUpdate, state?.updateState.status]);

  useEffect(() => {
    if (!state) return;
    setDedicatedPortInput(String(state.config.dedicatedProxyPort));
    setAgDedicatedPortInput(String(state.config.antigravityDedicatedPort));
  }, [state?.config.dedicatedProxyPort, state?.config.antigravityDedicatedPort]);

  useEffect(() => {
    if (!state?.antigravityState.running && pendingAgConfirm) {
      setPendingAgConfirm(null);
    }
  }, [state?.antigravityState.running, pendingAgConfirm]);

  useEffect(() => {
    if (!state) return;
    const claudeActive = Boolean(
      state.claudeState.running || state.claudeState.authorizedSession
    );
    if (
      !claudeActive &&
      pendingClaudeConfirm &&
      pendingClaudeConfirm.type !== 'restore-locale'
    ) {
      setPendingClaudeConfirm(null);
    }
    if (!claudeActive && pendingUpdateConfirm) {
      setPendingUpdateConfirm(false);
    }
  }, [state, pendingClaudeConfirm, pendingUpdateConfirm]);

  const showTimedClaudeFeedback = (ok: boolean, text: string) => {
    setClaudeFeedback({ ok, text });
    setTimeout(() => {
      setClaudeFeedback((prev) => (prev && prev.text === text ? null : prev));
    }, 6000);
  };

  const showTimedAgFeedback = (ok: boolean, text: string) => {
    setAgFeedback({ ok, text });
    setTimeout(() => {
      setAgFeedback((prev) => (prev && prev.text === text ? null : prev));
    }, 6000);
  };

  const showTimedGlobalNotice = (ok: boolean, text: string) => {
    setGlobalNotice({ ok, text });
    setTimeout(() => {
      setGlobalNotice((prev) => (prev && prev.text === text ? null : prev));
    }, 5000);
  };

  const showTimedUpdateFeedback = (ok: boolean, text: string) => {
    setUpdateFeedback({ ok, text });
    setTimeout(() => {
      setUpdateFeedback((cur) => (cur?.text === text ? null : cur));
    }, 5500);
  };

  const notifyError = (err: unknown, target: FeedbackScope = 'global') => {
    const msg = extractErrorMessage(err);
    if (target === 'ag') showTimedAgFeedback(false, msg);
    else if (target === 'claude') showTimedClaudeFeedback(false, msg);
    else showTimedGlobalNotice(false, msg);
  };

  const updateConfigSafe = async (
    partial: Partial<AppConfig>,
    target: FeedbackScope = 'global',
    options?: { confirmTerminateClaude?: boolean }
  ): Promise<AppStateSnapshot | null> => {
    const touchesCli =
      partial.claudeCliEnabled !== undefined ||
      partial.dedicatedCliCommands !== undefined;
    if (touchesCli) {
      setIsUpdatingCli(true);
    }
    try {
      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          const next = await window.guardAPI.updateConfig(partial, options);
          setState(next);
          return next;
        } catch (err) {
          const msg = extractErrorMessage(err);
          if (attempt < 4 && msg.includes('正在进行')) {
            await new Promise((r) => setTimeout(r, 450));
            continue;
          }
          if (
            msg.includes('CLAUDE_RUNNING_CONFIRM_REQUIRED:') &&
            typeof partial.claudeForceIpv4 === 'boolean'
          ) {
            const fresh = await window.guardAPI.getState().catch(() => null);
            if (fresh) setState(fresh);
            setPendingClaudeConfirm({
              type: 'toggle-ipv4',
              enabled: partial.claudeForceIpv4,
            });
            return null;
          }
          notifyError(err, target);
          return null;
        }
      }
      return null;
    } finally {
      if (touchesCli) {
        setIsUpdatingCli(false);
      }
    }
  };

  const handleCopyAgIp = () => {
    if (!state?.antigravityState.nodeProbe?.ip) return;
    void navigator.clipboard.writeText(state.antigravityState.nodeProbe.ip);
    setCopiedAgIp(true);
    setTimeout(() => setCopiedAgIp(false), 1800);
  };

  const handleCopyAgProxyUrl = () => {
    if (!state) return;
    void navigator.clipboard.writeText(
      `http://127.0.0.1:${state.config.antigravityDedicatedPort}`
    );
    setCopiedAgProxy(true);
    setTimeout(() => setCopiedAgProxy(false), 1800);
  };

  const handleRefreshCliState = async (target: FeedbackScope = 'ag') => {
    setIsRefreshingCli(true);
    try {
      const next = await window.guardAPI.refreshCliState();
      setState(next);
      if (target === 'claude') {
        showTimedClaudeFeedback(true, '已刷新本机 claude CLI 检测与命令垫片');
      } else {
        showTimedAgFeedback(true, '已刷新本机 CLI 命令检测与 PATH 垫片');
      }
    } catch (err) {
      notifyError(err, target);
    } finally {
      setIsRefreshingCli(false);
    }
  };

  // --- Claude 守护控制 ---

  const executeSelectClaudeNode = async (
    nodeName: string | null,
    profileUid: string | null
  ) => {
    setPendingClaudeConfirm(null);
    setIsSwitchingNode(true);
    try {
      const next = await window.guardAPI.selectClashNode(nodeName, profileUid);
      setState(next);
    } catch (err) {
      notifyError(err, 'claude');
    } finally {
      setIsSwitchingNode(false);
    }
  };

  const handleSelectClaudeNode = async (
    nodeName: string | null,
    profileUid: string | null = null
  ) => {
    if (!state) return;
    if (
      nodeName === state.config.selectedClashNode &&
      profileUid === state.config.selectedClashProfileUid
    ) {
      return;
    }
    const claudeActive =
      state.claudeState.running || state.claudeState.authorizedSession;
    if (claudeActive) {
      setPendingClaudeConfirm({ type: 'switch-node', nodeName, profileUid });
      return;
    }
    await executeSelectClaudeNode(nodeName, profileUid);
  };

  const executeSaveDedicatedPort = async (p: number) => {
    setPendingClaudeConfirm(null);
    setIsSwitchingNode(true);
    try {
      const next = await updateConfigSafe({ dedicatedProxyPort: p }, 'claude');
      if (next) {
        showTimedClaudeFeedback(true, `Claude 专属监听端口已更新为 127.0.0.1:${p}`);
      }
    } finally {
      setIsSwitchingNode(false);
    }
  };

  const handleSaveDedicatedPort = async () => {
    if (!state) return;
    const p = Number(dedicatedPortInput);
    if (!Number.isInteger(p) || p < 1024 || p > 65535) {
      showTimedClaudeFeedback(false, '专属监听端口需在 1024 - 65535 之间');
      return;
    }
    if (p === state.config.antigravityDedicatedPort) {
      showTimedClaudeFeedback(
        false,
        `端口 ${p} 已被专属代理通道占用，请指定不同端口`
      );
      return;
    }
    if (p === state.config.dedicatedProxyPort) return;
    const claudeActive =
      state.claudeState.running || state.claudeState.authorizedSession;
    if (claudeActive) {
      setPendingClaudeConfirm({ type: 'change-port', port: p });
      return;
    }
    await executeSaveDedicatedPort(p);
  };

  const executeToggleClaudeForceIpv4 = async (
    enabled: boolean,
    confirmed = false
  ) => {
    setPendingClaudeConfirm(null);
    setIsSwitchingNode(true);
    try {
      const next = await updateConfigSafe(
        { claudeForceIpv4: enabled },
        'claude',
        confirmed ? { confirmTerminateClaude: true } : undefined
      );
      if (next) {
        showTimedClaudeFeedback(
          true,
          enabled
            ? '已开启强制仅走 IPv4 出站'
            : '已关闭强制仅走 IPv4 出站（允许双栈/IPv6 出站）'
        );
      }
    } finally {
      setIsSwitchingNode(false);
    }
  };

  const handleToggleClaudeForceIpv4 = (enabled: boolean) => {
    if (!state) return;
    if (enabled === state.config.claudeForceIpv4) return;
    const claudeActive =
      state.claudeState.running || state.claudeState.authorizedSession;
    if (claudeActive && state.config.selectedClashNode) {
      setPendingClaudeConfirm({ type: 'toggle-ipv4', enabled });
      return;
    }
    void executeToggleClaudeForceIpv4(enabled);
  };

  const handleSyncLocaleFromClaude = async () => {
    if (isActionBusy) return;
    setIsActionBusy(true);
    try {
      const res = await window.guardAPI.syncSystemLocaleToClaude();
      setState(res.state);
      showTimedClaudeFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'claude');
    } finally {
      setIsActionBusy(false);
    }
  };

  const executeRestoreChinaLocale = async () => {
    if (isActionBusy) return;
    setPendingClaudeConfirm(null);
    setIsActionBusy(true);
    try {
      const res = await window.guardAPI.restoreDefaultChinaLocale();
      setState(res.state);
      showTimedClaudeFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'claude');
    } finally {
      setIsActionBusy(false);
    }
  };

  const handleClickRestoreChinaLocale = () => {
    if (!state) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) {
      setPendingClaudeConfirm({ type: 'restore-locale' });
      return;
    }
    void executeRestoreChinaLocale();
  };

  const handleLaunchClaude = async () => {
    setPendingClaudeConfirm(null);
    setIsLaunchingClaude(true);
    setClaudeFeedback(null);
    try {
      const res = await window.guardAPI.launchClaude();
      setState(res.state);
      showTimedClaudeFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'claude');
    } finally {
      setIsLaunchingClaude(false);
    }
  };

  const executeTerminateClaude = async () => {
    if (isActionBusy) return;
    setPendingClaudeConfirm(null);
    setIsActionBusy(true);
    try {
      const res = await window.guardAPI.terminateClaudeNow();
      setState(res.state);
      showTimedClaudeFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'claude');
    } finally {
      setIsActionBusy(false);
    }
  };

  const executeDisableClaudeCli = async () => {
    setPendingClaudeConfirm(null);
    await updateConfigSafe({ claudeCliEnabled: false }, 'claude');
  };

  const handleToggleClaudeCli = (enabled: boolean) => {
    if (!state || isUpdatingCli) return;
    if (!enabled && state.claudeState.cliSessionCount > 0) {
      setPendingClaudeConfirm({ type: 'disable-claude-cli' });
      return;
    }
    void updateConfigSafe({ claudeCliEnabled: enabled }, 'claude');
  };

  const handleTerminateClaude = () => {
    if (!state) return;
    if (state.claudeState.running) {
      setPendingClaudeConfirm({ type: 'kill' });
      return;
    }
    void executeTerminateClaude();
  };

  // --- 专属代理通道（Antigravity & 非 Claude Agent CLI）控制 ---

  const handleSelectAntigravityNode = async (
    nodeName: string | null,
    profileUid: string | null = null
  ) => {
    setIsSwitchingAgNode(true);
    try {
      const next = await window.guardAPI.selectAntigravityClashNode(nodeName, profileUid);
      setState(next);
    } catch (err) {
      notifyError(err, 'ag');
    } finally {
      setIsSwitchingAgNode(false);
    }
  };

  const handleSaveAgDedicatedPort = async () => {
    if (!state) return;
    const p = Number(agDedicatedPortInput);
    if (!Number.isInteger(p) || p < 1024 || p > 65535) {
      showTimedAgFeedback(false, '专属监听端口需在 1024 - 65535 之间');
      return;
    }
    if (p === state.config.dedicatedProxyPort) {
      showTimedAgFeedback(
        false,
        `端口 ${p} 已被 Claude 守护占用，请指定不同端口`
      );
      return;
    }
    if (p === state.config.antigravityDedicatedPort) return;
    setIsSwitchingAgNode(true);
    try {
      const next = await updateConfigSafe({ antigravityDedicatedPort: p }, 'ag');
      if (next) {
        showTimedAgFeedback(
          true,
          `专属代理端口已更新为 127.0.0.1:${p}`
        );
      }
    } finally {
      setIsSwitchingAgNode(false);
    }
  };

  const executeLaunchAntigravity = async () => {
    setPendingAgConfirm(null);
    setIsLaunchingAg(true);
    setAgFeedback(null);
    try {
      const res = await window.guardAPI.launchAntigravity();
      setState(res.state);
      showTimedAgFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'ag');
    } finally {
      setIsLaunchingAg(false);
    }
  };

  const handleLaunchAntigravity = () => {
    if (!state) return;
    if (state.antigravityState.running) {
      setPendingAgConfirm('restart');
      return;
    }
    void executeLaunchAntigravity();
  };

  const executeTerminateAntigravity = async () => {
    if (isActionBusy) return;
    setPendingAgConfirm(null);
    setIsActionBusy(true);
    try {
      const res = await window.guardAPI.terminateAntigravityNow();
      setState(res.state);
      showTimedAgFeedback(res.ok, res.message);
    } catch (err) {
      notifyError(err, 'ag');
    } finally {
      setIsActionBusy(false);
    }
  };

  const handleTerminateAntigravity = () => {
    if (!state) return;
    if (state.antigravityState.running) {
      setPendingAgConfirm('kill');
      return;
    }
    void executeTerminateAntigravity();
  };

  const handleToggleDedicatedCliCommand = async (command: string, enabled: boolean) => {
    if (!state) return;
    const current = state.config.dedicatedCliCommands;
    const nextList = enabled
      ? current.includes(command)
        ? current
        : [...current, command]
      : current.filter((c) => c !== command);
    await updateConfigSafe({ dedicatedCliCommands: nextList }, 'ag');
  };

  const handleAddCustomDedicatedCli = async () => {
    if (!state) return;
    const check = validateDedicatedCliCommand(customCliInput);
    if (!check.ok) {
      setCustomCliErr(check.error);
      return;
    }
    if (state.config.dedicatedCliCommands.includes(check.command)) {
      setCustomCliErr(`命令 "${check.command}" 已在接管列表中`);
      return;
    }
    setCustomCliErr(null);
    const next = await updateConfigSafe(
      { dedicatedCliCommands: [...state.config.dedicatedCliCommands, check.command] },
      'ag'
    );
    if (next) {
      setCustomCliInput('');
      showTimedAgFeedback(true, `已开启终端 "${check.command}" 命令专属代理接管`);
    }
  };

  // --- 版本更新操作 ---

  const handleCheckForUpdates = async () => {
    setPendingUpdateConfirm(false);
    setUpdateFeedback(null);
    try {
      const res = await window.guardAPI.checkForUpdates();
      setState(res.state);
      showTimedUpdateFeedback(res.ok, res.message);
    } catch (err) {
      showTimedUpdateFeedback(false, extractErrorMessage(err));
    }
  };

  const handleDownloadUpdate = async () => {
    setPendingUpdateConfirm(false);
    setUpdateFeedback(null);
    try {
      const res = await window.guardAPI.downloadUpdate();
      setState(res.state);
      showTimedUpdateFeedback(res.ok, res.message);
    } catch (err) {
      showTimedUpdateFeedback(false, extractErrorMessage(err));
    }
  };

  const executeApplyUpdate = async (allowTerminateClaude: boolean) => {
    if (isApplyingUpdate) return;
    setIsApplyingUpdate(true);
    setPendingUpdateConfirm(false);
    setUpdateFeedback(null);
    try {
      const res = await window.guardAPI.applyUpdateNow(allowTerminateClaude);
      setState(res.state);
      if (!res.ok) {
        setIsApplyingUpdate(false);
        const claudeStillActive =
          res.state.claudeState.running || res.state.claudeState.authorizedSession;
        if (!allowTerminateClaude && claudeStillActive) {
          setPendingUpdateConfirm(true);
        }
        showTimedUpdateFeedback(false, res.message);
      }
    } catch (err) {
      setIsApplyingUpdate(false);
      showTimedUpdateFeedback(false, extractErrorMessage(err));
    }
  };

  const handleClickApplyUpdate = () => {
    if (!state || isApplyingUpdate) return;
    const claudeActive =
      state.claudeState.running || state.claudeState.authorizedSession;
    if (claudeActive) {
      setPendingUpdateConfirm(true);
      return;
    }
    void executeApplyUpdate(false);
  };

  const handleOpenReleasePage = () => {
    void window.guardAPI.openReleasePage();
  };

  const closeUpdateModal = () => {
    if (isApplyingUpdate || state?.updateState.status === 'applying') return;
    setUpdateModalOpen(false);
    setPendingUpdateConfirm(false);
  };

  const handleSwitchMainTab = (nextTab: ActiveTab) => {
    setPendingAgConfirm(null);
    setPendingClaudeConfirm(null);
    setPendingUpdateConfirm(false);
    setActiveTab(nextTab);
  };

  if (!state) {
    return { ready: false as const };
  }

  const { config, winLocale, clashInfo, claudeState, antigravityState, cliState, updateState } =
    state;

  const winLocaleReadable = isWindowsLocaleReadable(winLocale);
  const isAlreadyChinaDefaultLocale =
    winLocaleReadable &&
    winLocale.regionCode.toUpperCase() === DEFAULT_CHINA_REGION_CODE &&
    winLocale.timeZoneId.toLowerCase() === DEFAULT_CHINA_TIMEZONE_ID.toLowerCase();

  const installTypeLabelMap: Record<typeof claudeState.installType, string> = {
    'msix-alias': '商店版',
    'msix-direct': '商店版',
    squirrel: '独立安装版',
    custom: '手动指定',
    'not-found': '未安装桌面端',
  };
  const installTypeLabel = installTypeLabelMap[claudeState.installType];

  const agInstallTypeLabelMap: Record<typeof antigravityState.installType, string> = {
    standard: '自动探测',
    custom: '手动指定',
    'not-found': '未安装桌面端',
  };
  const agInstallTypeLabel = agInstallTypeLabelMap[antigravityState.installType];

  const clashHeaderBadgeText =
    clashInfo.profileGroups.length > 1
      ? `${clashInfo.connected ? 'Clash 在线' : '本地订阅'} · ${
          clashInfo.profileGroups.length
        } 组 / ${clashInfo.availableNodes.length} 节点`
      : clashInfo.connected
      ? `Clash 在线 (${clashInfo.availableNodes.length} 节点)`
      : clashInfo.availableNodes.length > 0
      ? `本地订阅 (${clashInfo.availableNodes.length} 节点)`
      : '未找到 Clash 订阅';

  const claudeVerificationError = claudeState.nodeProbe
    ? getTargetServiceVerificationError(claudeState.nodeProbe)
    : null;
  const claudeFallbackDetectedCode = claudeState.nodeProbe
    ? [
        claudeState.nodeProbe.claudeTraceCountryCode,
        claudeState.nodeProbe.claudeTraceLoc,
        claudeState.nodeProbe.countryCode,
      ]
        .find((code) => isValidIsoCountryCode(code))
        ?.toUpperCase() ?? null
    : null;

  const isClaudeActiveForUpdate =
    claudeState.running || claudeState.authorizedSession;
  const isUpdateBusy =
    isApplyingUpdate ||
    updateState.status === 'checking' ||
    updateState.status === 'downloading' ||
    updateState.status === 'applying';
  const hasNewUpdate = Boolean(updateState.hasUpdate && updateState.latestVersion);

  const claudeDotClass = claudeState.verificationFailure
    ? 'checking'
    : claudeState.running
    ? 'running'
    : claudeState.envReady
    ? 'ready'
    : claudeState.isProbingNode
    ? 'checking'
    : config.selectedClashNode
    ? 'locked'
    : 'Idle';

  const dedicatedDotClass =
    (antigravityState.running && antigravityState.proxiedSession) ||
    cliState.totalDedicatedActiveSessions > 0
      ? 'running'
      : antigravityState.running
      ? 'external'
      : state.privateChannels.antigravity.phase === 'ready'
      ? 'ready'
      : 'Idle';

  const claudeActiveCount =
    (claudeState.desktopRunning ? 1 : 0) + claudeState.cliSessionCount;
  const dedicatedActiveCount =
    (antigravityState.running && antigravityState.proxiedSession ? 1 : 0) +
    cliState.totalDedicatedActiveSessions;

  const titlebarDotClass =
    state.status === 'ok'
      ? 'status-ok'
      : state.status === 'mismatch' || state.status === 'error'
      ? 'status-mismatch'
      : '';

  const closeButtonTitle = config.closeToTray
    ? '隐藏到托盘（后台服务继续运行）'
    : '关闭主面板（后台服务继续运行）';

  return {
    ready: true as const,
    state,
    setState,
    activeTab,
    copiedAgIp,
    copiedAgProxy,
    dedicatedPortInput,
    setDedicatedPortInput,
    agDedicatedPortInput,
    setAgDedicatedPortInput,
    customCliInput,
    setCustomCliInput,
    customCliErr,
    setCustomCliErr,
    isRefreshingCli,
    isUpdatingCli,
    isActionBusy,
    isLaunchingClaude,
    isSwitchingNode,
    claudeFeedback,
    isLaunchingAg,
    isSwitchingAgNode,
    agFeedback,
    agSettingsOpen,
    setAgSettingsOpen,
    claudeSettingsOpen,
    setClaudeSettingsOpen,
    pendingAgConfirm,
    setPendingAgConfirm,
    pendingClaudeConfirm,
    setPendingClaudeConfirm,
    globalNotice,
    updateModalOpen,
    setUpdateModalOpen,
    pendingUpdateConfirm,
    setPendingUpdateConfirm,
    isApplyingUpdate,
    updateFeedback,

    // Derived values
    isAlreadyChinaDefaultLocale,
    installTypeLabel,
    agInstallTypeLabel,
    clashHeaderBadgeText,
    claudeVerificationError,
    claudeFallbackDetectedCode,
    isClaudeActiveForUpdate,
    isUpdateBusy,
    hasNewUpdate,
    claudeDotClass,
    claudeActiveCount,
    dedicatedDotClass,
    dedicatedActiveCount,
    titlebarDotClass,
    closeButtonTitle,

    // Handlers
    notifyError,
    updateConfigSafe,
    handleCopyAgIp,
    handleCopyAgProxyUrl,
    handleRefreshCliState,
    executeSelectClaudeNode,
    handleSelectClaudeNode,
    executeSaveDedicatedPort,
    handleSaveDedicatedPort,
    executeToggleClaudeForceIpv4,
    handleToggleClaudeForceIpv4,
    handleSyncLocaleFromClaude,
    executeRestoreChinaLocale,
    handleClickRestoreChinaLocale,
    handleLaunchClaude,
    executeTerminateClaude,
    handleTerminateClaude,
    executeDisableClaudeCli,
    handleToggleClaudeCli,
    handleSelectAntigravityNode,
    handleSaveAgDedicatedPort,
    executeLaunchAntigravity,
    handleLaunchAntigravity,
    executeTerminateAntigravity,
    handleTerminateAntigravity,
    handleToggleDedicatedCliCommand,
    handleAddCustomDedicatedCli,
    handleCheckForUpdates,
    handleDownloadUpdate,
    executeApplyUpdate,
    handleClickApplyUpdate,
    handleOpenReleasePage,
    closeUpdateModal,
    handleSwitchMainTab,
  };
}
