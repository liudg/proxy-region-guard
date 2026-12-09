import { useEffect, useRef, useState } from 'react';
import { isValidIsoCountryCode } from '../../shared/countries';
import { getTargetServiceVerificationError } from '../../shared/probeValidation';
import { DEFAULT_CHINA_REGION_CODE, DEFAULT_CHINA_TIMEZONE_ID, isWindowsLocaleReadable } from '../../shared/timezones';
import { AppConfig, AppStateSnapshot, PrivateChannelId, ThemeMode } from '../../shared/types';
import { ActiveTab, extractErrorMessage, FeedbackMessage, FeedbackScope, PendingAgConfirm, PendingClaudeConfirm, SettingsSubTab } from './dashboardTypes';

function resolveEffectiveTheme(mode: ThemeMode, systemDark: boolean): 'light' | 'dark' {
  if (mode === 'light' || mode === 'dark') return mode;
  return systemDark ? 'dark' : 'light';
}

export function useDashboardController() {
  const [state, setState] = useState<AppStateSnapshot | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('claude');
  const lastToolTabRef = useRef<Exclude<ActiveTab, 'settings'>>('claude');
  const [settingsSubTab, setSettingsSubTab] = useState<SettingsSubTab>('general');
  const [nodePickerChannel, setNodePickerChannel] = useState<PrivateChannelId | null>(null);
  const [systemDark, setSystemDark] = useState<boolean>(() => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false);
  const [copiedAgIp, setCopiedAgIp] = useState(false);
  const [copiedAgProxy, setCopiedAgProxy] = useState(false);
  const [dedicatedPortInput, setDedicatedPortInput] = useState('27897');
  const [agDedicatedPortInput, setAgDedicatedPortInput] = useState('27898');
  const [isRefreshingCli, setIsRefreshingCli] = useState(false);
  const [isLaunchingClaude, setIsLaunchingClaude] = useState(false);
  const [isSwitchingNode, setIsSwitchingNode] = useState(false);
  const [isLaunchingAg, setIsLaunchingAg] = useState(false);
  const [isSwitchingAgNode, setIsSwitchingAgNode] = useState(false);
  const [isUpdatingCli, setIsUpdatingCli] = useState(false);
  const [isActionBusy, setIsActionBusy] = useState(false);
  const [pendingAgConfirm, setPendingAgConfirm] = useState<PendingAgConfirm>(null);
  const [pendingClaudeConfirm, setPendingClaudeConfirm] = useState<PendingClaudeConfirm>(null);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [pendingUpdateConfirm, setPendingUpdateConfirm] = useState(false);
  const [isApplyingUpdate, setIsApplyingUpdate] = useState(false);
  const [feedbacks, setFeedbacks] = useState<Record<FeedbackScope, FeedbackMessage | null>>({ claude: null, ag: null, global: null, update: null });

  const showFeedback = (scope: FeedbackScope, ok: boolean, text: string, ttl = 4000) => {
    setFeedbacks((prev) => ({ ...prev, [scope]: { ok, text } }));
    if (text) setTimeout(() => setFeedbacks((prev) => (prev[scope]?.text === text ? { ...prev, [scope]: null } : prev)), ttl);
  };
  const clearFeedback = (scope: FeedbackScope) => setFeedbacks((prev) => ({ ...prev, [scope]: null }));
  const notifyError = (err: unknown, target: FeedbackScope = 'global') => showFeedback(target, false, extractErrorMessage(err), 5500);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const resolvedTheme = resolveEffectiveTheme(state?.config.themeMode ?? 'system', systemDark);
  useEffect(() => {
    document.documentElement.dataset.theme = resolvedTheme;
  }, [resolvedTheme]);

  useEffect(() => {
    const initialHash = window.location.hash.replace(/^#/, '');
    if (initialHash === 'update-modal' || initialHash === 'update-confirm') {
      setUpdateModalOpen(true);
      if (initialHash === 'update-confirm') setPendingUpdateConfirm(true);
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    void window.guardAPI.getState().then((init) => {
      setState(init);
      setDedicatedPortInput(String(init.config.dedicatedProxyPort));
      setAgDedicatedPortInput(String(init.config.antigravityDedicatedPort));
    }).catch(() => {});
    const unsubState = window.guardAPI.onStateChanged((next) => {
      setState(next);
      if (next.updateState.status !== 'applying') setIsApplyingUpdate(false);
    });
    const unsubModal = window.guardAPI.onOpenUpdateModal(({ confirmClaude }) => {
      setPendingUpdateConfirm(Boolean(confirmClaude));
      setUpdateModalOpen(true);
    });
    return () => { unsubState(); unsubModal(); };
  }, []);

  useEffect(() => {
    if (!updateModalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isApplyingUpdate && state?.updateState.status !== 'applying') {
        setUpdateModalOpen(false);
        setPendingUpdateConfirm(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [updateModalOpen, isApplyingUpdate, state?.updateState.status]);

  useEffect(() => {
    if (!state) return;
    setDedicatedPortInput(String(state.config.dedicatedProxyPort));
    setAgDedicatedPortInput(String(state.config.antigravityDedicatedPort));
  }, [state?.config.dedicatedProxyPort, state?.config.antigravityDedicatedPort]);

  useEffect(() => {
    if (!state?.antigravityState.running && pendingAgConfirm) setPendingAgConfirm(null);
  }, [state?.antigravityState.running, pendingAgConfirm]);

  useEffect(() => {
    if (!state) return;
    const claudeActive = Boolean(state.claudeState.running || state.claudeState.authorizedSession);
    const isChinaDefault =
      isWindowsLocaleReadable(state.winLocale) &&
      state.winLocale.regionCode.toUpperCase() === DEFAULT_CHINA_REGION_CODE &&
      state.winLocale.timeZoneId.toLowerCase() === DEFAULT_CHINA_TIMEZONE_ID.toLowerCase();
    if (!claudeActive && pendingClaudeConfirm && pendingClaudeConfirm.type !== 'restore-locale') setPendingClaudeConfirm(null);
    if (isChinaDefault && pendingClaudeConfirm?.type === 'restore-locale') setPendingClaudeConfirm(null);
    if (!claudeActive && pendingUpdateConfirm) setPendingUpdateConfirm(false);
  }, [state, pendingClaudeConfirm, pendingUpdateConfirm]);

  const updateConfigSafe = async (partial: Partial<AppConfig>, target: FeedbackScope = 'global', options?: { confirmTerminateClaude?: boolean }): Promise<AppStateSnapshot | null> => {
    const touchesCli = partial.claudeCliEnabled !== undefined || partial.antigravityCliEnabled !== undefined;
    if (touchesCli) setIsUpdatingCli(true);
    try {
      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          const next = await window.guardAPI.updateConfig(partial, options);
          setState(next);
          return next;
        } catch (err) {
          const msg = extractErrorMessage(err);
          if (attempt < 4 && msg.includes('正在进行')) { await new Promise((r) => setTimeout(r, 450)); continue; }
          if (msg.includes('CLAUDE_RUNNING_CONFIRM_REQUIRED:') && typeof partial.claudeForceIpv4 === 'boolean') {
            const fresh = await window.guardAPI.getState().catch(() => null);
            if (fresh) setState(fresh);
            setPendingClaudeConfirm({ type: 'toggle-ipv4', enabled: partial.claudeForceIpv4 });
            return null;
          }
          notifyError(err, target);
          return null;
        }
      }
      return null;
    } finally {
      if (touchesCli) setIsUpdatingCli(false);
    }
  };

  const runActionResult = async (
    scope: FeedbackScope,
    setBusy: (b: boolean) => void,
    fn: () => Promise<{ ok: boolean; message: string; state: AppStateSnapshot }>
  ) => {
    setBusy(true);
    try {
      const res = await fn();
      setState(res.state);
      showFeedback(scope, res.ok, res.message, scope === 'update' ? 5000 : 4200);
    } catch (err) {
      notifyError(err, scope);
    } finally {
      setBusy(false);
    }
  };

  const handleCopyAgIp = () => {
    if (!state?.antigravityState.nodeProbe?.ip) return;
    void navigator.clipboard.writeText(state.antigravityState.nodeProbe.ip);
    setCopiedAgIp(true); setTimeout(() => setCopiedAgIp(false), 1800);
  };
  const handleCopyAgProxyUrl = () => {
    if (!state) return;
    void navigator.clipboard.writeText(`http://127.0.0.1:${state.config.antigravityDedicatedPort}`);
    setCopiedAgProxy(true); setTimeout(() => setCopiedAgProxy(false), 1800);
  };

  const handleRefreshCliState = async (target: FeedbackScope = 'ag') => {
    setIsRefreshingCli(true);
    try {
      setState(await window.guardAPI.refreshCliState());
      showFeedback(target, true, '已重新检测终端命令状态');
    } catch (err) { notifyError(err, target); }
    finally { setIsRefreshingCli(false); }
  };

  const executeSelectClaudeNode = async (nodeName: string | null, profileUid: string | null) => {
    setPendingClaudeConfirm(null); setIsSwitchingNode(true);
    try { setState(await window.guardAPI.selectClashNode(nodeName, profileUid)); }
    catch (err) { notifyError(err, 'claude'); }
    finally { setIsSwitchingNode(false); }
  };

  const handleSelectClaudeNode = async (nodeName: string | null, profileUid: string | null = null) => {
    setNodePickerChannel(null);
    if (!state || (nodeName === state.config.selectedClashNode && profileUid === state.config.selectedClashProfileUid)) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) return void setPendingClaudeConfirm({ type: 'switch-node', nodeName, profileUid });
    await executeSelectClaudeNode(nodeName, profileUid);
  };

  const executeSaveDedicatedPort = async (p: number) => {
    setPendingClaudeConfirm(null); setIsSwitchingNode(true);
    try { if (await updateConfigSafe({ dedicatedProxyPort: p }, 'claude')) showFeedback('claude', true, `已将 Claude 本地端口更新为 127.0.0.1:${p}`); }
    finally { setIsSwitchingNode(false); }
  };

  const handleSaveDedicatedPort = async () => {
    if (!state) return;
    const p = Number(dedicatedPortInput);
    if (!Number.isInteger(p) || p < 1024 || p > 65535) return showFeedback('claude', false, '端口号需在 1024 - 65535 之间');
    if (p === state.config.antigravityDedicatedPort) return showFeedback('claude', false, `端口 ${p} 已被 Antigravity 占用，请换一个端口`);
    if (p === state.config.dedicatedProxyPort) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) return void setPendingClaudeConfirm({ type: 'change-port', port: p });
    await executeSaveDedicatedPort(p);
  };

  const executeToggleClaudeForceIpv4 = async (enabled: boolean, confirmed = false) => {
    setPendingClaudeConfirm(null); setIsSwitchingNode(true);
    try {
      if (await updateConfigSafe({ claudeForceIpv4: enabled }, 'claude', confirmed ? { confirmTerminateClaude: true } : undefined)) {
        showFeedback('claude', true, enabled ? '已开启仅使用 IPv4 连接' : '已允许同时使用 IPv4 与 IPv6 连接');
      }
    } finally { setIsSwitchingNode(false); }
  };

  const handleToggleClaudeForceIpv4 = (enabled: boolean) => {
    if (!state || enabled === state.config.claudeForceIpv4) return;
    if ((state.claudeState.running || state.claudeState.authorizedSession) && state.config.selectedClashNode) return void setPendingClaudeConfirm({ type: 'toggle-ipv4', enabled });
    void executeToggleClaudeForceIpv4(enabled);
  };

  const handleSyncLocaleFromClaude = () => !isActionBusy && runActionResult('claude', setIsActionBusy, () => window.guardAPI.syncSystemLocaleToClaude());
  const executeRestoreChinaLocale = () => {
    if (isActionBusy) return Promise.resolve();
    setPendingClaudeConfirm(null);
    const scope: FeedbackScope = activeTab === 'claude' ? 'claude' : 'global';
    return runActionResult(scope, setIsActionBusy, () => window.guardAPI.restoreDefaultChinaLocale());
  };
  const handleClickRestoreChinaLocale = () => {
    if (!state || state.isSyncingLocale || isActionBusy) return;
    setPendingClaudeConfirm({ type: 'restore-locale' });
  };

  const handleLaunchClaude = async () => {
    setPendingClaudeConfirm(null); clearFeedback('claude');
    await runActionResult('claude', setIsLaunchingClaude, () => window.guardAPI.launchClaude());
  };
  const executeTerminateClaude = () => {
    if (isActionBusy) return Promise.resolve();
    setPendingClaudeConfirm(null);
    return runActionResult('claude', setIsActionBusy, () => window.guardAPI.terminateClaudeNow());
  };
  const handleTerminateClaude = () => {
    if (!state) return;
    if (state.claudeState.running) return void setPendingClaudeConfirm({ type: 'kill' });
    void executeTerminateClaude();
  };
  const executeDisableClaudeCli = async () => {
    setPendingClaudeConfirm(null);
    if (await updateConfigSafe({ claudeCliEnabled: false }, 'claude')) {
      showFeedback('claude', true, '已关闭终端 claude 命令保护');
    }
  };
  const handleToggleClaudeCli = async (enabled: boolean) => {
    if (!state || isUpdatingCli) return;
    if (!enabled && state.claudeState.cliSessionCount > 0) return void setPendingClaudeConfirm({ type: 'disable-claude-cli' });
    if (await updateConfigSafe({ claudeCliEnabled: enabled }, 'claude')) {
      showFeedback('claude', true, enabled ? '已开启：新开终端输入 claude 将受保护运行' : '已关闭终端 claude 命令保护');
    }
  };

  const handleSelectAntigravityNode = async (nodeName: string | null, profileUid: string | null = null) => {
    setNodePickerChannel(null);
    setIsSwitchingAgNode(true);
    try { setState(await window.guardAPI.selectAntigravityClashNode(nodeName, profileUid)); }
    catch (err) { notifyError(err, 'ag'); }
    finally { setIsSwitchingAgNode(false); }
  };

  const handleSaveAgDedicatedPort = async () => {
    if (!state) return;
    const p = Number(agDedicatedPortInput);
    if (!Number.isInteger(p) || p < 1024 || p > 65535) return showFeedback('ag', false, '端口号需在 1024 - 65535 之间');
    if (p === state.config.dedicatedProxyPort) return showFeedback('ag', false, `端口 ${p} 已被 Claude 占用，请换一个端口`);
    if (p === state.config.antigravityDedicatedPort) return;
    setIsSwitchingAgNode(true);
    try { if (await updateConfigSafe({ antigravityDedicatedPort: p }, 'ag')) showFeedback('ag', true, `已将 Antigravity 本地端口更新为 127.0.0.1:${p}`); }
    finally { setIsSwitchingAgNode(false); }
  };

  const executeLaunchAntigravity = async () => {
    setPendingAgConfirm(null); clearFeedback('ag');
    await runActionResult('ag', setIsLaunchingAg, () => window.guardAPI.launchAntigravity());
  };
  const handleLaunchAntigravity = () => state && (state.antigravityState.running ? setPendingAgConfirm('restart') : void executeLaunchAntigravity());
  const executeTerminateAntigravity = () => {
    if (isActionBusy) return Promise.resolve();
    setPendingAgConfirm(null);
    return runActionResult('ag', setIsActionBusy, () => window.guardAPI.terminateAntigravityNow());
  };
  const handleTerminateAntigravity = () => state && (state.antigravityState.running ? setPendingAgConfirm('kill') : void executeTerminateAntigravity());

  const handleToggleAntigravityCli = async (enabled: boolean) => {
    if (!state || isUpdatingCli) return;
    if (await updateConfigSafe({ antigravityCliEnabled: enabled }, 'ag')) {
      showFeedback(
        'ag',
        true,
        enabled
          ? '已开启：新开终端输入 agy 将自动走固定线路'
          : state.antigravityState.cliSessionCount > 0
          ? '已关闭接管（不影响当前运行中的 agy 终端）'
          : '已关闭终端 agy 命令接管'
      );
    }
  };

  const handleCheckForUpdates = async () => {
    setPendingUpdateConfirm(false); clearFeedback('update');
    await runActionResult('update', () => {}, () => window.guardAPI.checkForUpdates());
  };
  const handleDownloadUpdate = async () => {
    setPendingUpdateConfirm(false); clearFeedback('update');
    await runActionResult('update', () => {}, () => window.guardAPI.downloadUpdate());
  };

  const executeApplyUpdate = async (allowTerminateClaude: boolean) => {
    if (isApplyingUpdate) return;
    setIsApplyingUpdate(true); setPendingUpdateConfirm(false); clearFeedback('update');
    try {
      const res = await window.guardAPI.applyUpdateNow(allowTerminateClaude);
      setState(res.state);
      if (!res.ok) {
        setIsApplyingUpdate(false);
        if (!allowTerminateClaude && (res.state.claudeState.running || res.state.claudeState.authorizedSession)) setPendingUpdateConfirm(true);
        showFeedback('update', false, res.message, 5500);
      }
    } catch (err) {
      setIsApplyingUpdate(false);
      notifyError(err, 'update');
    }
  };

  const handleClickApplyUpdate = () => {
    if (!state || isApplyingUpdate) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) return setPendingUpdateConfirm(true);
    void executeApplyUpdate(false);
  };

  const handleOpenReleasePage = () => void window.guardAPI.openReleasePage();
  const closeUpdateModal = () => {
    if (isApplyingUpdate || state?.updateState.status === 'applying') return;
    setUpdateModalOpen(false); setPendingUpdateConfirm(false);
  };

  const handleSwitchMainTab = (nextTab: ActiveTab) => {
    if (nextTab !== 'settings') lastToolTabRef.current = nextTab;
    setNodePickerChannel(null);
    setPendingAgConfirm(null); setPendingClaudeConfirm(null); setPendingUpdateConfirm(false); setActiveTab(nextTab);
  };

  const handleToggleSettingsFromTitlebar = () => {
    if (activeTab === 'settings') handleSwitchMainTab(lastToolTabRef.current);
    else handleSwitchMainTab('settings');
  };

  const openSettingsSection = (sub: SettingsSubTab) => {
    setSettingsSubTab(sub);
    handleSwitchMainTab('settings');
  };

  if (!state) return { ready: false as const, resolvedTheme };

  const { config, winLocale, claudeState, antigravityState, updateState } = state;
  const isAlreadyChinaDefaultLocale = isWindowsLocaleReadable(winLocale) && winLocale.regionCode.toUpperCase() === DEFAULT_CHINA_REGION_CODE && winLocale.timeZoneId.toLowerCase() === DEFAULT_CHINA_TIMEZONE_ID.toLowerCase();

  const claudeVerificationError = claudeState.nodeProbe ? getTargetServiceVerificationError(claudeState.nodeProbe) : null;
  const claudeFallbackDetectedCode = claudeState.nodeProbe
    ? [claudeState.nodeProbe.claudeTraceCountryCode, claudeState.nodeProbe.claudeTraceLoc, claudeState.nodeProbe.countryCode].find(isValidIsoCountryCode)?.toUpperCase() ?? null
    : null;

  const unexpectedIpv6 = Boolean(config.claudeForceIpv4 && claudeState.nodeProbe?.claudeTraceIp?.includes(':'));
  const claudeLineOk = Boolean(claudeState.proxyCountryCode && config.selectedClashNode && !claudeVerificationError && !unexpectedIpv6);
  const claudeNeedsTz = Boolean(claudeLineOk && (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched));

  const claudeDotClass = claudeState.verificationFailure
    ? 'warn'
    : claudeState.running
    ? 'ok'
    : claudeState.envReady
    ? 'ok'
    : claudeState.isProbingNode
    ? 'checking'
    : !config.selectedClashNode
    ? 'idle'
    : claudeNeedsTz
    ? 'warn'
    : 'err';

  const agHasRegionWarn = Boolean(antigravityState.nodeProbe && (antigravityState.nodeProbe.regionMismatchDetail || antigravityState.nodeProbe.googleAiSupported === false));
  const agDotClass = antigravityState.running && antigravityState.proxiedSession
    ? (agHasRegionWarn ? 'warn' : 'ok')
    : antigravityState.running
    ? 'warn'
    : antigravityState.isProbingNode
    ? 'checking'
    : !config.antigravityClashNode
    ? 'idle'
    : state.privateChannels.antigravity.phase === 'ready' && !antigravityState.nodeProbeError
    ? (agHasRegionWarn ? 'warn' : 'ok')
    : 'err';

  return {
    ready: true as const,
    resolvedTheme,
    state, setState, activeTab, settingsSubTab, setSettingsSubTab, openSettingsSection,
    nodePickerChannel, setNodePickerChannel,
    copiedAgIp, copiedAgProxy, dedicatedPortInput, setDedicatedPortInput, agDedicatedPortInput, setAgDedicatedPortInput,
    isRefreshingCli, isUpdatingCli, isActionBusy, isLaunchingClaude, isSwitchingNode,
    claudeFeedback: feedbacks.claude, agFeedback: feedbacks.ag, globalNotice: feedbacks.global, updateFeedback: feedbacks.update,
    isLaunchingAg, isSwitchingAgNode,
    pendingAgConfirm, setPendingAgConfirm, pendingClaudeConfirm, setPendingClaudeConfirm,
    updateModalOpen, setUpdateModalOpen, pendingUpdateConfirm, setPendingUpdateConfirm, isApplyingUpdate,
    isAlreadyChinaDefaultLocale, claudeVerificationError, claudeFallbackDetectedCode,
    isClaudeActiveForUpdate: claudeState.running || claudeState.authorizedSession,
    isUpdateBusy: isApplyingUpdate || updateState.status === 'checking' || updateState.status === 'downloading' || updateState.status === 'applying',
    hasNewUpdate: Boolean(updateState.hasUpdate && updateState.latestVersion),
    claudeDotClass, agDotClass,
    closeButtonTitle: config.closeToTray ? '隐藏到系统托盘（后台继续运行）' : '关闭窗口',
    notifyError, updateConfigSafe, handleCopyAgIp, handleCopyAgProxyUrl, handleRefreshCliState,
    executeSelectClaudeNode, handleSelectClaudeNode, executeSaveDedicatedPort, handleSaveDedicatedPort,
    executeToggleClaudeForceIpv4, handleToggleClaudeForceIpv4, handleSyncLocaleFromClaude,
    executeRestoreChinaLocale, handleClickRestoreChinaLocale, handleLaunchClaude, executeTerminateClaude, handleTerminateClaude,
    executeDisableClaudeCli, handleToggleClaudeCli, handleSelectAntigravityNode, handleSaveAgDedicatedPort,
    executeLaunchAntigravity, handleLaunchAntigravity, executeTerminateAntigravity, handleTerminateAntigravity,
    handleToggleAntigravityCli, handleCheckForUpdates, handleDownloadUpdate,
    executeApplyUpdate, handleClickApplyUpdate, handleOpenReleasePage, closeUpdateModal, handleSwitchMainTab,
    handleToggleSettingsFromTitlebar,
  };
}
