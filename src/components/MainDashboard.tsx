import React from 'react';
import { RefreshCw } from 'lucide-react';
import { AntigravityLauncherPane } from './dashboard/AntigravityLauncherPane';
import { ClaudeLauncherPane } from './dashboard/ClaudeLauncherPane';
import { CliToolsPane } from './dashboard/CliToolsPane';
import { DashboardSidebar, DashboardTitlebar } from './dashboard/DashboardHeader';
import { FeedbackBanner, InlineConfirmBar } from './dashboard/LauncherShared';
import { SettingsPane } from './dashboard/SettingsPane';
import { UpdateModalDialog } from './dashboard/UpdateWidgets';
import { useDashboardController } from './dashboard/useDashboardController';
import '../styles/dashboard.css';

export const MainDashboard: React.FC = () => {
  const ctrl = useDashboardController();
  if (!ctrl.ready) {
    return (
      <div className="app-loading">
        <RefreshCw className="spin" size={24} />
        <span>正在启动代理地区卫士...</span>
      </div>
    );
  }

  const { state } = ctrl;
  const { config, updateState, winLocale, claudeState, isSyncingLocale } = state;

  const claudeConfirmCopy = ctrl.pendingClaudeConfirm && (
    ctrl.pendingClaudeConfirm.type === 'switch-node'
      ? [`切换至「${ctrl.pendingClaudeConfirm.nodeName || '未绑定'}」前，将先安全关闭当前运行中的 Claude（桌面版与终端），确认继续？`, '确认切换']
      : ctrl.pendingClaudeConfirm.type === 'change-port'
      ? [`修改端口为 ${ctrl.pendingClaudeConfirm.port} 前，将先安全关闭当前运行中的 Claude，确认继续？`, '确认修改']
      : ctrl.pendingClaudeConfirm.type === 'toggle-ipv4'
      ? [`${ctrl.pendingClaudeConfirm.enabled ? '开启' : '关闭'}仅使用 IPv4 连接前，将先安全关闭当前运行中的 Claude 并重连线路，确认继续？`, '确认生效']
      : ctrl.pendingClaudeConfirm.type === 'restore-locale'
      ? ['切回北京时间前，将先安全关闭正在运行的 Claude，防止账号暴露真实时区，确认继续？', '关闭 Claude 并切回北京时间']
      : ctrl.pendingClaudeConfirm.type === 'disable-claude-cli'
      ? [`关闭终端命令保护将同时结束当前正在运行的 ${claudeState.cliSessionCount} 个受保护终端会话，确认关闭？`, '确认关闭']
      : ['确定立即关闭当前全部 Claude 会话（桌面版与终端）吗？', '确认关闭']
  );

  const agConfirmCopy = ctrl.pendingAgConfirm && (
    ctrl.pendingAgConfirm === 'restart'
      ? ['重启将先关闭当前 Antigravity 窗口并以固定线路重新打开，请先保存未保存的内容。', '确认重启']
      : ['将关闭当前运行中的 Antigravity，请先保存未保存的内容。', '确认关闭']
  );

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

  return (
    <div className="dashboard-window">
      <DashboardTitlebar
        titlebarDotClass={ctrl.titlebarDotClass}
        statusSummaryText={ctrl.statusSummaryText}
        hasNewUpdate={ctrl.hasNewUpdate}
        updateState={updateState}
        updateModalOpen={ctrl.updateModalOpen}
        isAlreadyChinaDefaultLocale={ctrl.isAlreadyChinaDefaultLocale}
        isSyncingLocale={isSyncingLocale}
        winLocale={winLocale}
        settingsActive={ctrl.activeTab === 'settings'}
        closeButtonTitle={ctrl.closeButtonTitle}
        onRestoreChinaLocale={ctrl.handleClickRestoreChinaLocale}
        onToggleSettings={ctrl.handleToggleSettingsFromTitlebar}
        onToggleUpdateModal={() => (ctrl.updateModalOpen ? ctrl.closeUpdateModal() : (ctrl.setPendingUpdateConfirm(false), ctrl.setUpdateModalOpen(true)))}
        onMinimize={() => window.guardAPI.minimizeMain()}
        onClose={() => window.guardAPI.closeMain()}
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

      <div className="workspace-shell">
        <DashboardSidebar
          activeTab={ctrl.activeTab}
          claudeSubtitle={ctrl.claudeSubtitle}
          claudeDotClass={ctrl.claudeDotClass}
          agSubtitle={ctrl.agSubtitle}
          agDotClass={ctrl.agDotClass}
          cliSubtitle={ctrl.cliSubtitle}
          cliDotClass={ctrl.cliDotClass}
          isAlreadyChinaDefaultLocale={ctrl.isAlreadyChinaDefaultLocale}
          winLocale={winLocale}
          hasNewUpdate={ctrl.hasNewUpdate}
          onSelectTab={ctrl.handleSwitchMainTab}
        />

        <main className="workspace-stage">
          {ctrl.globalNotice && <FeedbackBanner feedback={ctrl.globalNotice} className="global-top-notice" />}

          {claudeConfirmCopy && (
            <div className="global-top-notice">
              <InlineConfirmBar
                message={claudeConfirmCopy[0]}
                confirmLabel={claudeConfirmCopy[1]}
                disabled={ctrl.isSwitchingNode || isSyncingLocale || ctrl.isActionBusy || ctrl.isUpdatingCli}
                onConfirm={handleConfirmClaude}
                onCancel={handleCancelClaudeConfirm}
              />
            </div>
          )}

          {agConfirmCopy && (
            <div className="global-top-notice">
              <InlineConfirmBar
                message={agConfirmCopy[0]}
                confirmLabel={agConfirmCopy[1]}
                disabled={ctrl.isLaunchingAg || ctrl.isActionBusy}
                onConfirm={() => void (ctrl.pendingAgConfirm === 'restart' ? ctrl.executeLaunchAntigravity() : ctrl.executeTerminateAntigravity())}
                onCancel={() => ctrl.setPendingAgConfirm(null)}
              />
            </div>
          )}

          {ctrl.activeTab === 'claude' && (
            <ClaudeLauncherPane
              state={state}
              isSwitchingNode={ctrl.isSwitchingNode}
              isLaunchingClaude={ctrl.isLaunchingClaude}
              isRefreshingCli={ctrl.isRefreshingCli}
              isUpdatingCli={ctrl.isUpdatingCli}
              isActionBusy={ctrl.isActionBusy}
              isAlreadyChinaDefaultLocale={ctrl.isAlreadyChinaDefaultLocale}
              claudeVerificationError={ctrl.claudeVerificationError}
              claudeFallbackDetectedCode={ctrl.claudeFallbackDetectedCode}
              claudeFeedback={ctrl.claudeFeedback}
              onState={ctrl.setState}
              onSelectNode={(node, uid) => void ctrl.handleSelectClaudeNode(node, uid)}
              onProbeNode={() => void window.guardAPI.probeClaudeNode('手动重测线路').then(ctrl.setState).catch((e) => ctrl.notifyError(e, 'claude'))}
              onSyncLocaleFromClaude={() => void ctrl.handleSyncLocaleFromClaude()}
              onClickRestoreChinaLocale={ctrl.handleClickRestoreChinaLocale}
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
              isLaunchingAg={ctrl.isLaunchingAg}
              agFeedback={ctrl.agFeedback}
              onState={ctrl.setState}
              onSelectNode={(node, uid) => void ctrl.handleSelectAntigravityNode(node, uid)}
              onProbeNode={() => void window.guardAPI.probeAntigravityNode().then(ctrl.setState).catch((e) => ctrl.notifyError(e, 'ag'))}
              onLaunch={ctrl.handleLaunchAntigravity}
              onTerminate={ctrl.handleTerminateAntigravity}
              onOpenPathSettings={() => ctrl.openSettingsSection('paths')}
            />
          )}

          {ctrl.activeTab === 'cli' && (
            <CliToolsPane
              state={state}
              isSwitchingAgNode={ctrl.isSwitchingAgNode}
              isRefreshingCli={ctrl.isRefreshingCli}
              isUpdatingCli={ctrl.isUpdatingCli}
              customCliInput={ctrl.customCliInput}
              customCliErr={ctrl.customCliErr}
              agFeedback={ctrl.agFeedback}
              onState={ctrl.setState}
              onSelectNode={(node, uid) => void ctrl.handleSelectAntigravityNode(node, uid)}
              onToggleDedicatedCli={(cmd, en) => void ctrl.handleToggleDedicatedCliCommand(cmd, en)}
              onChangeCustomCliInput={(val) => { ctrl.setCustomCliInput(val); if (ctrl.customCliErr) ctrl.setCustomCliErr(null); }}
              onAddCustomCli={() => void ctrl.handleAddCustomDedicatedCli()}
              onRefreshCliState={() => void ctrl.handleRefreshCliState('ag')}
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
              onClearLogs={() => void window.guardAPI.clearLogs().then(ctrl.setState).catch((e) => ctrl.notifyError(e, 'global'))}
              onOpenReleasePage={ctrl.handleOpenReleasePage}
              onCheckForUpdates={() => void ctrl.handleCheckForUpdates()}
              onDownloadUpdate={() => void ctrl.handleDownloadUpdate()}
              onClickApplyUpdate={ctrl.handleClickApplyUpdate}
              onConfirmApplyUpdate={() => void ctrl.executeApplyUpdate(true)}
              onCancelUpdateConfirm={() => ctrl.setPendingUpdateConfirm(false)}
            />
          )}
        </main>
      </div>
    </div>
  );
};
