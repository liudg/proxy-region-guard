import React from 'react';
import { RefreshCw } from 'lucide-react';
import { NodePickerSheet } from './ClashNodeSelector';
import { ActivityLogBar, ActivityLogSheet } from './dashboard/ActivityLogBar';
import { AntigravityLauncherPane } from './dashboard/AntigravityLauncherPane';
import { ClaudeLauncherPane } from './dashboard/ClaudeLauncherPane';
import { DashboardToolbar } from './dashboard/DashboardHeader';
import { ConfirmAlertDialog, FeedbackBanner } from './dashboard/LauncherShared';
import { describeAntigravityGoogleIssue } from './dashboard/launcherStatusModel';
import { SettingsPane } from './dashboard/SettingsPane';
import { UpdateModalDialog } from './dashboard/UpdateWidgets';
import { useDashboardController } from './dashboard/useDashboardController';
import '../styles/dashboard.css';

export const MainDashboard: React.FC = () => {
  const ctrl = useDashboardController();
  if (!ctrl.ready) {
    return (
      <div className="app-loading">
        <RefreshCw className="spin" size={20} />
        <span>正在启动 AI 专线…</span>
      </div>
    );
  }

  const { state } = ctrl;
  const { config, updateState, winLocale, claudeState, isSyncingLocale } = state;

  const isClaudeActive = Boolean(claudeState.running || claudeState.authorizedSession);
  const claudeConfirmInfo: { title: string; message: string; confirmLabel: string; destructive?: boolean } | null = ctrl.pendingClaudeConfirm
    ? ctrl.pendingClaudeConfirm.type === 'switch-node'
      ? {
          title: '更换线路将关闭当前 Claude',
          message: `切换至「${ctrl.pendingClaudeConfirm.nodeName || '未绑定'}」前，将先安全关闭当前运行中的 Claude（桌面版与终端）。`,
          confirmLabel: '关闭并切换',
        }
      : ctrl.pendingClaudeConfirm.type === 'change-port'
      ? {
          title: '修改端口将关闭当前 Claude',
          message: `修改端口为 ${ctrl.pendingClaudeConfirm.port} 前，将先安全关闭当前运行中的 Claude。`,
          confirmLabel: '关闭并修改',
        }
      : ctrl.pendingClaudeConfirm.type === 'toggle-ipv4'
      ? {
          title: `${ctrl.pendingClaudeConfirm.enabled ? '开启' : '关闭'}仅使用 IPv4？`,
          message: '切换该模式前将先安全关闭运行中的 Claude 并重连线路。',
          confirmLabel: '确认生效',
        }
      : ctrl.pendingClaudeConfirm.type === 'restore-locale'
      ? isClaudeActive
        ? {
            title: '切回北京时间前需关闭 Claude',
            message: '为避免暴露真实时区，将先安全关闭正在运行的 Claude 会话，并将电脑恢复为北京时间。',
            confirmLabel: '关闭并切回',
            destructive: true,
          }
        : {
            title: '确认切回北京时间？',
            message: `将把电脑系统时区与区域从「${winLocale.regionName || '海外'}」恢复为北京时间（中国）。`,
            confirmLabel: '确认切回',
            destructive: false,
          }
      : ctrl.pendingClaudeConfirm.type === 'disable-claude-cli'
      ? {
          title: '关闭终端 claude 保护？',
          message: `将同时结束当前正在运行的 ${claudeState.cliSessionCount} 个受保护终端会话。`,
          confirmLabel: '确认关闭',
        }
      : {
          title: '停止全部 Claude 会话？',
          message: '将关闭当前运行中的 Claude 桌面版与受保护终端会话。',
          confirmLabel: '停止',
        }
    : null;

  const agGoogleIssueForConfirm = describeAntigravityGoogleIssue(state.antigravityState.nodeProbe, {
    isRestart: ctrl.pendingAgConfirm === 'risky-restart',
  });
  const agConfirmInfo: { title: string; message: string; confirmLabel: string; confirmTone: 'danger' | 'warn' | 'primary' } | null = ctrl.pendingAgConfirm
    ? ctrl.pendingAgConfirm === 'restart'
      ? {
          title: '重启 Antigravity？',
          message: '将先关闭当前 Antigravity 窗口并以所选固定线路重新打开，请先保存未保存的内容。',
          confirmLabel: '重启',
          confirmTone: 'primary',
        }
      : ctrl.pendingAgConfirm === 'risky-launch' || ctrl.pendingAgConfirm === 'risky-restart'
      ? {
          title: agGoogleIssueForConfirm?.confirmTitle || (ctrl.pendingAgConfirm === 'risky-restart' ? '仍要使用受限线路重启？' : '仍要使用受限线路启动？'),
          message: agGoogleIssueForConfirm?.confirmMessage || '当前线路存在 Google 地区受限风险，建议更换线路后再启动。确认仍要继续吗？',
          confirmLabel: ctrl.pendingAgConfirm === 'risky-restart' ? '仍要重启' : '仍要启动',
          confirmTone: 'warn',
        }
      : {
          title: '关闭 Antigravity？',
          message: '将关闭当前运行中的 Antigravity，请先保存未保存的内容。',
          confirmLabel: '关闭',
          confirmTone: 'danger',
        }
    : null;

  const handleConfirmClaude = () => {
    const p = ctrl.pendingClaudeConfirm;
    if (!p) return;
    if (p.type === 'switch-node') void ctrl.executeSelectClaudeNode(p.nodeName, p.profileUid);
    else if (p.type === 'change-port') void ctrl.executeSaveDedicatedPort(p.port);
    else if (p.type === 'toggle-ipv4') void ctrl.executeToggleClaudeForceIpv4(p.enabled, true);
    else if (p.type === 'restore-locale') void ctrl.executeRestoreChinaLocale();
    else if (p.type === 'disable-claude-cli') void ctrl.executeDisableClaudeCli();
    else void ctrl.executeTerminateClaude();
  };

  const handleCancelClaudeConfirm = () => {
    if (ctrl.pendingClaudeConfirm?.type === 'change-port') ctrl.setDedicatedPortInput(String(config.dedicatedProxyPort));
    ctrl.setPendingClaudeConfirm(null);
  };

  // Show quiet Apple toast pill for success messages across scopes
  const activeToastText =
    (ctrl.globalNotice?.ok ? ctrl.globalNotice.text : null) ||
    (ctrl.activeTab === 'claude' && ctrl.claudeFeedback?.ok ? ctrl.claudeFeedback.text : null) ||
    (ctrl.activeTab === 'antigravity' && ctrl.agFeedback?.ok ? ctrl.agFeedback.text : null) ||
    (ctrl.activeTab === 'settings' && (ctrl.claudeFeedback?.ok ? ctrl.claudeFeedback.text : ctrl.agFeedback?.ok ? ctrl.agFeedback.text : null));

  const isClaudePicker = ctrl.nodePickerChannel === 'claude';

  return (
    <div className="mac-window">
      <DashboardToolbar
        activeTab={ctrl.activeTab}
        claudeDotClass={ctrl.claudeDotClass}
        agDotClass={ctrl.agDotClass}
        hasNewUpdate={ctrl.hasNewUpdate}
        updateState={updateState}
        updateModalOpen={ctrl.updateModalOpen}
        isAlreadyChinaDefaultLocale={ctrl.isAlreadyChinaDefaultLocale}
        isSyncingLocale={isSyncingLocale}
        winLocale={winLocale}
        closeButtonTitle={ctrl.closeButtonTitle}
        onSelectTab={ctrl.handleSwitchMainTab}
        onRestoreChinaLocale={ctrl.handleClickRestoreChinaLocale}
        onToggleSettings={ctrl.handleToggleSettingsFromTitlebar}
        onToggleUpdateModal={() => (ctrl.updateModalOpen ? ctrl.closeUpdateModal() : (ctrl.setPendingUpdateConfirm(false), ctrl.setUpdateModalOpen(true)))}
        onMinimize={() => window.guardAPI.minimizeMain()}
        onClose={() => window.guardAPI.closeMain()}
      />

      <main className="mac-stage">
        {ctrl.globalNotice && !ctrl.globalNotice.ok && <FeedbackBanner feedback={ctrl.globalNotice} className="mac-global-err" />}

        {ctrl.activeTab === 'claude' && (
          <ClaudeLauncherPane
            state={state}
            isSwitchingNode={ctrl.isSwitchingNode}
            isManualProbing={ctrl.isManualProbingClaude}
            isLaunchingClaude={ctrl.isLaunchingClaude}
            isRestartingKernel={ctrl.isRestartingKernel === 'claude'}
            isRefreshingCli={ctrl.isRefreshingCli}
            isUpdatingCli={ctrl.isUpdatingCli}
            isActionBusy={ctrl.isActionBusy}
            copiedClaudeIp={ctrl.copiedClaudeIp}
            claudeFeedback={ctrl.claudeFeedback}
            onState={ctrl.setState}
            onOpenNodePicker={() => { ctrl.setLogsSheetOpen(false); ctrl.setNodePickerChannel('claude'); }}
            onProbeNode={() => void ctrl.handleProbeClaudeNode()}
            onRestartKernel={() => void ctrl.handleRestartPrivateKernel('claude')}
            onCopyClaudeIp={ctrl.handleCopyClaudeIp}
            onSyncLocaleFromClaude={() => void ctrl.handleSyncLocaleFromClaude()}
            onLaunchClaude={() => void ctrl.handleLaunchClaude()}
            onTerminateClaude={ctrl.handleTerminateClaude}
            onRefreshCliState={() => void ctrl.handleRefreshCliState('claude')}
            onToggleClaudeCli={(en) => void ctrl.handleToggleClaudeCli(en)}
            onOpenPathSettings={() => ctrl.openSettingsSection('paths')}
          />
        )}

        {ctrl.activeTab === 'antigravity' && (
          <AntigravityLauncherPane
            state={state}
            isSwitchingAgNode={ctrl.isSwitchingAgNode}
            isManualProbing={ctrl.isManualProbingAg}
            isLaunchingAg={ctrl.isLaunchingAg}
            isRestartingKernel={ctrl.isRestartingKernel === 'antigravity'}
            isRefreshingCli={ctrl.isRefreshingCli}
            isUpdatingCli={ctrl.isUpdatingCli}
            copiedAgIp={ctrl.copiedAgIp}
            agFeedback={ctrl.agFeedback}
            onState={ctrl.setState}
            onOpenNodePicker={() => { ctrl.setLogsSheetOpen(false); ctrl.setNodePickerChannel('antigravity'); }}
            onProbeNode={() => void ctrl.handleProbeAntigravityNode()}
            onRestartKernel={() => void ctrl.handleRestartPrivateKernel('antigravity')}
            onCopyAgIp={ctrl.handleCopyAgIp}
            onLaunch={ctrl.handleLaunchAntigravity}
            onRiskyLaunch={ctrl.handleRiskyLaunchAntigravity}
            onTerminate={ctrl.handleTerminateAntigravity}
            onRefreshCliState={() => void ctrl.handleRefreshCliState('ag')}
            onToggleAntigravityCli={(en) => void ctrl.handleToggleAntigravityCli(en)}
            onOpenPathSettings={() => ctrl.openSettingsSection('paths')}
          />
        )}

        {ctrl.activeTab === 'settings' && (
          <SettingsPane
            state={state}
            subTab={ctrl.settingsSubTab}
            hasNewUpdate={ctrl.hasNewUpdate}
            isUpdateBusy={ctrl.isUpdateBusy}
            isApplyingUpdate={ctrl.isApplyingUpdate}
            pendingUpdateConfirm={ctrl.pendingUpdateConfirm}
            isClaudeActiveForUpdate={ctrl.isClaudeActiveForUpdate}
            isSwitchingNode={ctrl.isSwitchingNode}
            isSwitchingAgNode={ctrl.isSwitchingAgNode}
            dedicatedPortInput={ctrl.dedicatedPortInput}
            agDedicatedPortInput={ctrl.agDedicatedPortInput}
            copiedAgIp={ctrl.copiedAgIp}
            copiedAgProxy={ctrl.copiedAgProxy}
            updateFeedback={ctrl.updateFeedback}
            claudeFeedback={ctrl.claudeFeedback}
            agFeedback={ctrl.agFeedback}
            onBack={ctrl.handleToggleSettingsFromTitlebar}
            onSelectSubTab={ctrl.setSettingsSubTab}
            onUpdateConfig={(partial) => void ctrl.updateConfigSafe(partial, 'global')}
            onUpdateClaudeConfig={(partial) => void ctrl.updateConfigSafe(partial, 'claude')}
            onToggleForceIpv4={ctrl.handleToggleClaudeForceIpv4}
            onChangeDedicatedPortInput={ctrl.setDedicatedPortInput}
            onSaveDedicatedPort={() => void ctrl.handleSaveDedicatedPort()}
            onClearClaudeExePath={() => void ctrl.updateConfigSafe({ claudeExePath: '' }, 'claude')}
            onBrowseClaudeExePath={() => void window.guardAPI.browseClaudeExe().then(ctrl.setState).catch((e) => ctrl.notifyError(e, 'claude'))}
            onChangeAgDedicatedPortInput={ctrl.setAgDedicatedPortInput}
            onSaveAgDedicatedPort={() => void ctrl.handleSaveAgDedicatedPort()}
            onClearAgExePath={() => void ctrl.updateConfigSafe({ antigravityExePath: '' }, 'ag')}
            onBrowseAgExePath={() => void window.guardAPI.browseAntigravityExe().then(ctrl.setState).catch((e) => ctrl.notifyError(e, 'ag'))}
            onCopyAgIp={ctrl.handleCopyAgIp}
            onCopyAgProxyUrl={ctrl.handleCopyAgProxyUrl}
            onOpenReleasePage={ctrl.handleOpenReleasePage}
            onCheckForUpdates={() => void ctrl.handleCheckForUpdates()}
            onDownloadUpdate={() => void ctrl.handleDownloadUpdate()}
            onClickApplyUpdate={ctrl.handleClickApplyUpdate}
            onConfirmApplyUpdate={() => void ctrl.executeApplyUpdate(true)}
            onCancelUpdateConfirm={() => ctrl.setPendingUpdateConfirm(false)}
          />
        )}
      </main>

      <ActivityLogBar
        logs={state.logs}
        hasUnreadWarning={ctrl.hasUnreadWarningLog}
        isOpen={ctrl.logsSheetOpen}
        onToggleOpen={ctrl.handleToggleLogsSheet}
      />

      <ActivityLogSheet
        open={ctrl.logsSheetOpen}
        logs={state.logs}
        onClearLogs={() => void ctrl.handleClearLogs()}
        onClose={() => ctrl.setLogsSheetOpen(false)}
      />

      <NodePickerSheet
        open={ctrl.nodePickerChannel !== null}
        channel={isClaudePicker ? 'claude' : 'antigravity'}
        appLabel={isClaudePicker ? 'Claude' : 'Antigravity'}
        appMode={isClaudePicker ? 'claude' : 'other'}
        clashInfo={state.clashInfo}
        nodeQualityIndex={state.nodeQualityIndex}
        selectedNode={isClaudePicker ? config.selectedClashNode : config.antigravityClashNode}
        selectedProfileUid={isClaudePicker ? config.selectedClashProfileUid : config.antigravityClashProfileUid}
        boundProfileUid={isClaudePicker ? state.privateChannels.claude.profileUid : state.privateChannels.antigravity.profileUid}
        isSwitching={isClaudePicker ? ctrl.isSwitchingNode : ctrl.isSwitchingAgNode}
        onSelectNode={(node, uid) => void (isClaudePicker ? ctrl.handleSelectClaudeNode(node, uid) : ctrl.handleSelectAntigravityNode(node, uid))}
        onClose={() => ctrl.setNodePickerChannel(null)}
      />

      <ConfirmAlertDialog
        open={claudeConfirmInfo !== null}
        title={claudeConfirmInfo?.title || ''}
        message={claudeConfirmInfo?.message || ''}
        confirmLabel={claudeConfirmInfo?.confirmLabel || '确认'}
        destructive={claudeConfirmInfo?.destructive ?? true}
        disabled={ctrl.isSwitchingNode || isSyncingLocale || ctrl.isActionBusy || ctrl.isUpdatingCli}
        onConfirm={handleConfirmClaude}
        onCancel={handleCancelClaudeConfirm}
      />

      <ConfirmAlertDialog
        open={agConfirmInfo !== null}
        title={agConfirmInfo?.title || ''}
        message={agConfirmInfo?.message || ''}
        confirmLabel={agConfirmInfo?.confirmLabel || '确认'}
        confirmTone={agConfirmInfo?.confirmTone}
        disabled={ctrl.isLaunchingAg || ctrl.isActionBusy}
        onConfirm={() => void (ctrl.pendingAgConfirm === 'kill' ? ctrl.executeTerminateAntigravity() : ctrl.executeLaunchAntigravity())}
        onCancel={() => ctrl.setPendingAgConfirm(null)}
      />

      <UpdateModalDialog
        open={ctrl.updateModalOpen}
        hasNewUpdate={ctrl.hasNewUpdate}
        updateState={updateState}
        updateFeedback={ctrl.updateFeedback}
        isApplyingUpdate={ctrl.isApplyingUpdate}
        isUpdateBusy={ctrl.isUpdateBusy}
        pendingUpdateConfirm={ctrl.pendingUpdateConfirm}
        isClaudeActiveForUpdate={ctrl.isClaudeActiveForUpdate}
        onCloseModal={ctrl.closeUpdateModal}
        onOpenReleasePage={ctrl.handleOpenReleasePage}
        onCheckForUpdates={() => void ctrl.handleCheckForUpdates()}
        onDownloadUpdate={() => void ctrl.handleDownloadUpdate()}
        onClickApplyUpdate={ctrl.handleClickApplyUpdate}
        onConfirmApplyUpdate={() => void ctrl.executeApplyUpdate(true)}
        onCancelUpdateConfirm={() => ctrl.setPendingUpdateConfirm(false)}
      />

      {activeToastText && <div className="mac-toast-pill" role="status">{activeToastText}</div>}
    </div>
  );
};
