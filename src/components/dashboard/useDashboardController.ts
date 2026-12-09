import { useEffect, useRef, useState } from 'react';
import { validateDedicatedCliCommand } from '../../shared/cliCommands';
import { isValidIsoCountryCode } from '../../shared/countries';
import { getTargetServiceVerificationError } from '../../shared/probeValidation';
import { DEFAULT_CHINA_REGION_CODE, DEFAULT_CHINA_TIMEZONE_ID, isWindowsLocaleReadable } from '../../shared/timezones';
import { AppConfig, AppStateSnapshot } from '../../shared/types';
import { ActiveTab, extractErrorMessage, FeedbackMessage, FeedbackScope, PendingAgConfirm, PendingClaudeConfirm, SettingsSubTab } from './dashboardTypes';

export function useDashboardController() {
  const [state, setState] = useState<AppStateSnapshot | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('claude');
  const lastToolTabRef = useRef<Exclude<ActiveTab, 'settings'>>('claude');
  const [settingsSubTab, setSettingsSubTab] = useState<SettingsSubTab>('general');
  const [copiedAgIp, setCopiedAgIp] = useState(false);
  const [copiedAgProxy, setCopiedAgProxy] = useState(false);
  const [dedicatedPortInput, setDedicatedPortInput] = useState('27897');
  const [agDedicatedPortInput, setAgDedicatedPortInput] = useState('27898');
  const [customCliInput, setCustomCliInput] = useState('');
  const [customCliErr, setCustomCliErr] = useState<string | null>(null);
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

  const showFeedback = (scope: FeedbackScope, ok: boolean, text: string, ttl = 6000) => {
    setFeedbacks((prev) => ({ ...prev, [scope]: { ok, text } }));
    if (text) setTimeout(() => setFeedbacks((prev) => (prev[scope]?.text === text ? { ...prev, [scope]: null } : prev)), ttl);
  };
  const clearFeedback = (scope: FeedbackScope) => setFeedbacks((prev) => ({ ...prev, [scope]: null }));
  const notifyError = (err: unknown, target: FeedbackScope = 'global') => showFeedback(target, false, extractErrorMessage(err), target === 'global' ? 5000 : 6000);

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
    if (!claudeActive && pendingClaudeConfirm && pendingClaudeConfirm.type !== 'restore-locale') setPendingClaudeConfirm(null);
    if (!claudeActive && pendingUpdateConfirm) setPendingUpdateConfirm(false);
  }, [state, pendingClaudeConfirm, pendingUpdateConfirm]);

  const updateConfigSafe = async (partial: Partial<AppConfig>, target: FeedbackScope = 'global', options?: { confirmTerminateClaude?: boolean }): Promise<AppStateSnapshot | null> => {
    const touchesCli = partial.claudeCliEnabled !== undefined || partial.dedicatedCliCommands !== undefined;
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
      showFeedback(scope, res.ok, res.message, scope === 'update' ? 5500 : 6000);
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
      showFeedback(target, true, '已重新扫描本机命令行工具安装状态');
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
    if (p === state.config.antigravityDedicatedPort) return showFeedback('claude', false, `端口 ${p} 已被其他工具占用，请换一个端口`);
    if (p === state.config.dedicatedProxyPort) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) return void setPendingClaudeConfirm({ type: 'change-port', port: p });
    await executeSaveDedicatedPort(p);
  };

  const executeToggleClaudeForceIpv4 = async (enabled: boolean, confirmed = false) => {
    setPendingClaudeConfirm(null); setIsSwitchingNode(true);
    try {
      if (await updateConfigSafe({ claudeForceIpv4: enabled }, 'claude', confirmed ? { confirmTerminateClaude: true } : undefined)) {
        showFeedback('claude', true, enabled ? '已开启仅使用 IPv4 网络连接' : '已允许同时使用 IPv4 与 IPv6 网络连接');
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
    if (!state) return;
    if (state.claudeState.running || state.claudeState.authorizedSession) return void setPendingClaudeConfirm({ type: 'restore-locale' });
    void executeRestoreChinaLocale();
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
      showFeedback('claude', true, enabled ? '已开启，新打开的终端窗口直接输入 claude 即可受保护运行' : '已关闭终端 claude 命令保护');
    }
  };

  const handleSelectAntigravityNode = async (nodeName: string | null, profileUid: string | null = null) => {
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
    try { if (await updateConfigSafe({ antigravityDedicatedPort: p }, 'ag')) showFeedback('ag', true, `已将其他工具本地端口更新为 127.0.0.1:${p}`); }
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

  const handleToggleDedicatedCliCommand = async (command: string, enabled: boolean) => {
    if (!state) return;
    const cur = state.config.dedicatedCliCommands;
    const next = await updateConfigSafe({ dedicatedCliCommands: enabled ? (cur.includes(command) ? cur : [...cur, command]) : cur.filter((c) => c !== command) }, 'ag');
    if (next && enabled) {
      showFeedback('ag', true, `已开启，新开终端输入 ${command} 将自动走固定线路`);
    }
  };

  const handleAddCustomDedicatedCli = async () => {
    if (!state) return;
    const check = validateDedicatedCliCommand(customCliInput);
    if (!check.ok) return setCustomCliErr(check.error);
    if (state.config.dedicatedCliCommands.includes(check.command)) return setCustomCliErr(`命令 "${check.command}" 已在列表中`);
    setCustomCliErr(null);
    if (await updateConfigSafe({ dedicatedCliCommands: [...state.config.dedicatedCliCommands, check.command] }, 'ag')) {
      setCustomCliInput('');
      showFeedback('ag', true, `已添加 ${check.command}，新开终端即可自动走固定线路`);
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

  if (!state) return { ready: false as const };

  const { config, winLocale, claudeState, antigravityState, cliState, updateState } = state;
  const isAlreadyChinaDefaultLocale = isWindowsLocaleReadable(winLocale) && winLocale.regionCode.toUpperCase() === DEFAULT_CHINA_REGION_CODE && winLocale.timeZoneId.toLowerCase() === DEFAULT_CHINA_TIMEZONE_ID.toLowerCase();

  const claudeVerificationError = claudeState.nodeProbe ? getTargetServiceVerificationError(claudeState.nodeProbe) : null;
  const claudeFallbackDetectedCode = claudeState.nodeProbe
    ? [claudeState.nodeProbe.claudeTraceCountryCode, claudeState.nodeProbe.claudeTraceLoc, claudeState.nodeProbe.countryCode].find(isValidIsoCountryCode)?.toUpperCase() ?? null
    : null;

  const unexpectedIpv6 = Boolean(config.claudeForceIpv4 && claudeState.nodeProbe?.claudeTraceIp?.includes(':'));
  const claudeLineOk = Boolean(claudeState.proxyCountryCode && config.selectedClashNode && !claudeVerificationError && !unexpectedIpv6);
  const claudeNeedsTz = Boolean(claudeLineOk && (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched));

  const claudeSubtitle = claudeState.verificationFailure
    ? '网络波动重连中'
    : claudeState.running
    ? '保护运行中'
    : claudeState.envReady
    ? `${claudeState.proxyCountryName || '海外'} · 已就绪`
    : claudeState.isProbingNode
    ? '正在检测线路...'
    : !config.selectedClashNode
    ? '点击开始设置'
    : claudeNeedsTz
    ? '差一步：对齐时区'
    : '线路需调整';

  const claudeDotClass = claudeState.verificationFailure
    ? 'checking'
    : claudeState.running
    ? 'running'
    : claudeState.envReady
    ? 'ready'
    : claudeState.isProbingNode
    ? 'checking'
    : !config.selectedClashNode
    ? 'Idle'
    : claudeNeedsTz
    ? 'external'
    : 'locked';

  const agSubtitle = antigravityState.running && antigravityState.proxiedSession
    ? '固定线路运行中'
    : antigravityState.running
    ? '需重启生效'
    : antigravityState.isProbingNode
    ? '正在检测线路...'
    : config.antigravityClashNode && state.privateChannels.antigravity.phase === 'ready'
    ? `${antigravityState.nodeProbe?.countryName || '固定线路'} · 已就绪`
    : !config.antigravityClashNode
    ? '待选固定线路'
    : '线路连接异常';

  const agDotClass = antigravityState.running && antigravityState.proxiedSession
    ? 'running'
    : antigravityState.running
    ? 'external'
    : state.privateChannels.antigravity.phase === 'ready'
    ? 'ready'
    : !config.antigravityClashNode
    ? 'Idle'
    : 'locked';

  const enabledCliCount = config.dedicatedCliCommands.length;
  const cliSubtitle = cliState.totalDedicatedActiveSessions > 0
    ? `${cliState.totalDedicatedActiveSessions} 个终端在用`
    : enabledCliCount > 0
    ? `${config.dedicatedCliCommands.slice(0, 2).join(' / ')} · 开 ${enabledCliCount} 项`
    : 'codex / gemini 等';

  const cliDotClass = cliState.totalDedicatedActiveSessions > 0
    ? 'running'
    : config.antigravityClashNode && enabledCliCount > 0 && state.privateChannels.antigravity.phase === 'ready'
    ? 'ready'
    : 'Idle';

  const statusSummaryText = claudeState.running
    ? '保护运行中'
    : claudeState.envReady || state.privateChannels.antigravity.phase === 'ready'
    ? '后台守护中'
    : '';

  return {
    ready: true as const,
    state, setState, activeTab, settingsSubTab, setSettingsSubTab, openSettingsSection,
    copiedAgIp, copiedAgProxy, dedicatedPortInput, setDedicatedPortInput, agDedicatedPortInput, setAgDedicatedPortInput,
    customCliInput, setCustomCliInput, customCliErr, setCustomCliErr,
    isRefreshingCli, isUpdatingCli, isActionBusy, isLaunchingClaude, isSwitchingNode,
    claudeFeedback: feedbacks.claude, agFeedback: feedbacks.ag, globalNotice: feedbacks.global, updateFeedback: feedbacks.update,
    isLaunchingAg, isSwitchingAgNode,
    pendingAgConfirm, setPendingAgConfirm, pendingClaudeConfirm, setPendingClaudeConfirm,
    updateModalOpen, setUpdateModalOpen, pendingUpdateConfirm, setPendingUpdateConfirm, isApplyingUpdate,
    isAlreadyChinaDefaultLocale, claudeVerificationError, claudeFallbackDetectedCode,
    isClaudeActiveForUpdate: claudeState.running || claudeState.authorizedSession,
    isUpdateBusy: isApplyingUpdate || updateState.status === 'checking' || updateState.status === 'downloading' || updateState.status === 'applying',
    hasNewUpdate: Boolean(updateState.hasUpdate && updateState.latestVersion),
    claudeSubtitle, claudeDotClass, agSubtitle, agDotClass, cliSubtitle, cliDotClass, statusSummaryText,
    titlebarDotClass: state.status === 'ok' ? 'status-ok' : state.status === 'error' ? 'status-mismatch' : '',
    closeButtonTitle: config.closeToTray ? '隐藏到托盘（后台服务继续运行）' : '关闭主窗口（后台服务继续运行）',
    notifyError, updateConfigSafe, handleCopyAgIp, handleCopyAgProxyUrl, handleRefreshCliState,
    executeSelectClaudeNode, handleSelectClaudeNode, executeSaveDedicatedPort, handleSaveDedicatedPort,
    executeToggleClaudeForceIpv4, handleToggleClaudeForceIpv4, handleSyncLocaleFromClaude,
    executeRestoreChinaLocale, handleClickRestoreChinaLocale, handleLaunchClaude, executeTerminateClaude, handleTerminateClaude,
    executeDisableClaudeCli, handleToggleClaudeCli, handleSelectAntigravityNode, handleSaveAgDedicatedPort,
    executeLaunchAntigravity, handleLaunchAntigravity, executeTerminateAntigravity, handleTerminateAntigravity,
    handleToggleDedicatedCliCommand, handleAddCustomDedicatedCli, handleCheckForUpdates, handleDownloadUpdate,
    executeApplyUpdate, handleClickApplyUpdate, handleOpenReleasePage, closeUpdateModal, handleSwitchMainTab,
    handleToggleSettingsFromTitlebar,
  };
}
