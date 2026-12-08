import React from 'react';
import { AlertTriangle, Check, RefreshCw } from 'lucide-react';
import { AntigravityLauncherPane } from './dashboard/AntigravityLauncherPane';
import { ClaudeLauncherPane } from './dashboard/ClaudeLauncherPane';
import { DashboardNavTabs } from './dashboard/DashboardNavTabs';
import { DashboardTitlebar } from './dashboard/DashboardTitlebar';
import { LogsPane } from './dashboard/LogsPane';
import { SettingsPane } from './dashboard/SettingsPane';
import { UpdateModalDialog } from './dashboard/UpdateModalDialog';
import { useDashboardController } from './dashboard/useDashboardController';

export const MainDashboard: React.FC = () => {
  const ctrl = useDashboardController();

  if (!ctrl.ready) {
    return (
      <div className="app-loading">
        <RefreshCw className="spin" size={24} />
        <span>正在初始化代理地区卫士...</span>
      </div>
    );
  }

  const { state } = ctrl;
  const { config, updateState, logs } = state;

  return (
    <div className="dashboard-window">
      <DashboardTitlebar
        titlebarDotClass={ctrl.titlebarDotClass}
        hasNewUpdate={ctrl.hasNewUpdate}
        updateState={updateState}
        updateModalOpen={ctrl.updateModalOpen}
        closeButtonTitle={ctrl.closeButtonTitle}
        onToggleUpdateModal={() => {
          if (ctrl.updateModalOpen) {
            ctrl.closeUpdateModal();
          } else {
            ctrl.setPendingUpdateConfirm(false);
            ctrl.setUpdateModalOpen(true);
          }
        }}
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

      <DashboardNavTabs
        activeTab={ctrl.activeTab}
        claudeDotClass={ctrl.claudeDotClass}
        claudeActiveCount={ctrl.claudeActiveCount}
        dedicatedDotClass={ctrl.dedicatedDotClass}
        dedicatedActiveCount={ctrl.dedicatedActiveCount}
        hasNewUpdate={ctrl.hasNewUpdate}
        updateStatus={updateState.status}
        logsCount={logs.length}
        onSelectTab={ctrl.handleSwitchMainTab}
      />

      <main className="dashboard-content">
        {ctrl.globalNotice &&
          ctrl.activeTab !== 'claude' &&
          ctrl.activeTab !== 'dedicated' && (
            <div
              className={`locale-feedback global-top-notice ${
                ctrl.globalNotice.ok ? 'ok' : 'err'
              }`}
            >
              {ctrl.globalNotice.ok ? <Check size={14} /> : <AlertTriangle size={14} />}
              <span>{ctrl.globalNotice.text}</span>
            </div>
          )}

        {ctrl.activeTab === 'claude' && (
          <ClaudeLauncherPane
            state={state}
            clashHeaderBadgeText={ctrl.clashHeaderBadgeText}
            isSwitchingNode={ctrl.isSwitchingNode}
            isLaunchingClaude={ctrl.isLaunchingClaude}
            isRefreshingCli={ctrl.isRefreshingCli}
            isUpdatingCli={ctrl.isUpdatingCli}
            isActionBusy={ctrl.isActionBusy}
            isAlreadyChinaDefaultLocale={ctrl.isAlreadyChinaDefaultLocale}
            claudeVerificationError={ctrl.claudeVerificationError}
            claudeFallbackDetectedCode={ctrl.claudeFallbackDetectedCode}
            claudeFeedback={ctrl.claudeFeedback}
            pendingClaudeConfirm={ctrl.pendingClaudeConfirm}
            isClaudeSettingsExpanded={ctrl.claudeSettingsOpen}
            installTypeLabel={ctrl.installTypeLabel}
            dedicatedPortInput={ctrl.dedicatedPortInput}
            onState={ctrl.setState}
            onSelectNode={(node, profUid) =>
              void ctrl.handleSelectClaudeNode(node, profUid)
            }
            onProbeNode={() =>
              void window.guardAPI
                .probeClaudeNode('Claude 守护页手动重测')
                .then(ctrl.setState)
                .catch((err) => ctrl.notifyError(err, 'claude'))
            }
            onSyncLocaleFromClaude={() => void ctrl.handleSyncLocaleFromClaude()}
            onClickRestoreChinaLocale={ctrl.handleClickRestoreChinaLocale}
            onConfirmClaudeAction={() => {
              const pending = ctrl.pendingClaudeConfirm;
              if (!pending) return;
              if (pending.type === 'switch-node') {
                void ctrl.executeSelectClaudeNode(
                  pending.nodeName,
                  pending.profileUid
                );
              } else if (pending.type === 'change-port') {
                void ctrl.executeSaveDedicatedPort(pending.port);
              } else if (pending.type === 'toggle-ipv4') {
                void ctrl.executeToggleClaudeForceIpv4(pending.enabled, true);
              } else if (pending.type === 'restore-locale') {
                void ctrl.executeRestoreChinaLocale();
              } else if (pending.type === 'disable-claude-cli') {
                void ctrl.executeDisableClaudeCli();
              } else {
                void ctrl.executeTerminateClaude();
              }
            }}
            onCancelClaudeConfirm={() => {
              if (ctrl.pendingClaudeConfirm?.type === 'change-port') {
                ctrl.setDedicatedPortInput(String(config.dedicatedProxyPort));
              }
              ctrl.setPendingClaudeConfirm(null);
            }}
            onLaunchClaude={() => void ctrl.handleLaunchClaude()}
            onTerminateClaude={ctrl.handleTerminateClaude}
            onRefreshCliState={() => void ctrl.handleRefreshCliState('claude')}
            onToggleSettings={() => ctrl.setClaudeSettingsOpen((prev) => !prev)}
            onToggleClaudeCli={ctrl.handleToggleClaudeCli}
            onUpdateClaudeConfig={(partial) =>
              void ctrl.updateConfigSafe(partial, 'claude')
            }
            onToggleForceIpv4={ctrl.handleToggleClaudeForceIpv4}
            onChangeDedicatedPortInput={ctrl.setDedicatedPortInput}
            onSaveDedicatedPort={() => void ctrl.handleSaveDedicatedPort()}
            onClearExePath={() =>
              void ctrl.updateConfigSafe({ claudeExePath: '' }, 'claude')
            }
            onBrowseExePath={() =>
              void window.guardAPI
                .browseClaudeExe()
                .then(ctrl.setState)
                .catch((err) => ctrl.notifyError(err, 'claude'))
            }
          />
        )}

        {ctrl.activeTab === 'dedicated' && (
          <AntigravityLauncherPane
            state={state}
            clashHeaderBadgeText={ctrl.clashHeaderBadgeText}
            isSwitchingAgNode={ctrl.isSwitchingAgNode}
            isLaunchingAg={ctrl.isLaunchingAg}
            isRefreshingCli={ctrl.isRefreshingCli}
            isUpdatingCli={ctrl.isUpdatingCli}
            copiedAgIp={ctrl.copiedAgIp}
            copiedAgProxy={ctrl.copiedAgProxy}
            customCliInput={ctrl.customCliInput}
            customCliErr={ctrl.customCliErr}
            agFeedback={ctrl.agFeedback}
            pendingAgConfirm={ctrl.pendingAgConfirm}
            isAgSettingsExpanded={ctrl.agSettingsOpen}
            agInstallTypeLabel={ctrl.agInstallTypeLabel}
            agDedicatedPortInput={ctrl.agDedicatedPortInput}
            onState={ctrl.setState}
            onSelectNode={(node, profUid) =>
              void ctrl.handleSelectAntigravityNode(node, profUid)
            }
            onProbeNode={() =>
              void window.guardAPI
                .probeAntigravityNode()
                .then(ctrl.setState)
                .catch((err) => ctrl.notifyError(err, 'ag'))
            }
            onCopyIp={ctrl.handleCopyAgIp}
            onCopyProxyUrl={ctrl.handleCopyAgProxyUrl}
            onLaunch={ctrl.handleLaunchAntigravity}
            onTerminate={ctrl.handleTerminateAntigravity}
            onConfirmAction={() =>
              void (ctrl.pendingAgConfirm === 'restart'
                ? ctrl.executeLaunchAntigravity()
                : ctrl.executeTerminateAntigravity())
            }
            onCancelConfirm={() => ctrl.setPendingAgConfirm(null)}
            onToggleDedicatedCli={(cmd, enabled) =>
              void ctrl.handleToggleDedicatedCliCommand(cmd, enabled)
            }
            onChangeCustomCliInput={(val) => {
              ctrl.setCustomCliInput(val);
              if (ctrl.customCliErr) ctrl.setCustomCliErr(null);
            }}
            onAddCustomCli={() => void ctrl.handleAddCustomDedicatedCli()}
            onRefreshCliState={() => void ctrl.handleRefreshCliState('ag')}
            onToggleSettings={() => ctrl.setAgSettingsOpen((prev) => !prev)}
            onChangeDedicatedPortInput={ctrl.setAgDedicatedPortInput}
            onSaveDedicatedPort={() => void ctrl.handleSaveAgDedicatedPort()}
            onClearExePath={() =>
              void ctrl.updateConfigSafe({ antigravityExePath: '' }, 'ag')
            }
            onBrowseExePath={() =>
              void window.guardAPI
                .browseAntigravityExe()
                .then(ctrl.setState)
                .catch((err) => ctrl.notifyError(err, 'ag'))
            }
          />
        )}

        {ctrl.activeTab === 'settings' && (
          <SettingsPane
            config={config}
            updateState={updateState}
            hasNewUpdate={ctrl.hasNewUpdate}
            isUpdateBusy={ctrl.isUpdateBusy}
            isApplyingUpdate={ctrl.isApplyingUpdate}
            pendingUpdateConfirm={ctrl.pendingUpdateConfirm}
            isClaudeActiveForUpdate={ctrl.isClaudeActiveForUpdate}
            updateFeedback={ctrl.updateFeedback}
            onUpdateConfig={(partial) => void ctrl.updateConfigSafe(partial, 'global')}
            onOpenReleasePage={ctrl.handleOpenReleasePage}
            onCheckForUpdates={() => void ctrl.handleCheckForUpdates()}
            onDownloadUpdate={() => void ctrl.handleDownloadUpdate()}
            onClickApplyUpdate={ctrl.handleClickApplyUpdate}
            onConfirmApplyUpdate={() => void ctrl.executeApplyUpdate(true)}
            onCancelUpdateConfirm={() => ctrl.setPendingUpdateConfirm(false)}
          />
        )}

        {ctrl.activeTab === 'logs' && (
          <LogsPane
            logs={logs}
            onClearLogs={() =>
              void window.guardAPI
                .clearLogs()
                .then(ctrl.setState)
                .catch((err) => ctrl.notifyError(err, 'global'))
            }
          />
        )}
      </main>
    </div>
  );
};
