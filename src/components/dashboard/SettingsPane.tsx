import React from 'react';
import { Check, Copy, ExternalLink, RefreshCw, Trash2 } from 'lucide-react';
import { AppConfig, AppStateSnapshot } from '../../shared/types';
import { FeedbackMessage, formatTime, SettingsSubTab } from './dashboardTypes';
import { FeedbackBanner, PortAndExeSettings, SettingToggleRow } from './LauncherShared';
import { UpdateReleaseCard } from './UpdateWidgets';

export interface SettingsPaneProps {
  state: AppStateSnapshot;
  subTab: SettingsSubTab;
  hasNewUpdate: boolean;
  isUpdateBusy: boolean;
  isApplyingUpdate: boolean;
  pendingUpdateConfirm: boolean;
  isClaudeActiveForUpdate: boolean;
  isSwitchingNode: boolean;
  isSwitchingAgNode: boolean;
  dedicatedPortInput: string;
  agDedicatedPortInput: string;
  copiedAgIp: boolean;
  copiedAgProxy: boolean;
  updateFeedback: FeedbackMessage | null;
  claudeFeedback: FeedbackMessage | null;
  agFeedback: FeedbackMessage | null;
  onSelectSubTab: (tab: SettingsSubTab) => void;
  onUpdateConfig: (partial: Partial<AppConfig>) => void;
  onUpdateClaudeConfig: (partial: Partial<AppConfig>) => void;
  onToggleForceIpv4: (enabled: boolean) => void;
  onChangeDedicatedPortInput: (val: string) => void;
  onSaveDedicatedPort: () => void;
  onClearClaudeExePath: () => void;
  onBrowseClaudeExePath: () => void;
  onChangeAgDedicatedPortInput: (val: string) => void;
  onSaveAgDedicatedPort: () => void;
  onClearAgExePath: () => void;
  onBrowseAgExePath: () => void;
  onCopyAgIp: () => void;
  onCopyAgProxyUrl: () => void;
  onClearLogs: () => void;
  onOpenReleasePage: () => void;
  onCheckForUpdates: () => void;
  onDownloadUpdate: () => void;
  onClickApplyUpdate: () => void;
  onConfirmApplyUpdate: () => void;
  onCancelUpdateConfirm: () => void;
}

export const SettingsPane: React.FC<SettingsPaneProps> = ({
  state, subTab, hasNewUpdate, isUpdateBusy, isApplyingUpdate, pendingUpdateConfirm,
  isClaudeActiveForUpdate, isSwitchingNode, isSwitchingAgNode, dedicatedPortInput, agDedicatedPortInput,
  copiedAgIp, copiedAgProxy, updateFeedback, claudeFeedback, agFeedback,
  onSelectSubTab, onUpdateConfig, onUpdateClaudeConfig, onToggleForceIpv4,
  onChangeDedicatedPortInput, onSaveDedicatedPort, onClearClaudeExePath, onBrowseClaudeExePath,
  onChangeAgDedicatedPortInput, onSaveAgDedicatedPort, onClearAgExePath, onBrowseAgExePath,
  onCopyAgIp, onCopyAgProxyUrl, onClearLogs, onOpenReleasePage, onCheckForUpdates,
  onDownloadUpdate, onClickApplyUpdate, onConfirmApplyUpdate, onCancelUpdateConfirm,
}) => {
  const { config, updateState, claudeState, antigravityState: ag, logs } = state;
  const claudeExitIp = claudeState.lockedSessionIp || claudeState.nodeProbe?.claudeTraceIp || claudeState.nodeProbe?.ip;
  const agExitIp = ag.nodeProbe?.ip;

  return (
    <div className="stage-pane">
      <div className="stage-header">
        <div>
          <h2 className="stage-title">设置与运行记录</h2>
          <p className="stage-subtitle">调整后台运行方式、保护策略、软件位置与查看历史活动。</p>
        </div>
      </div>

      <div className="settings-subnav" role="tablist">
        <button type="button" className={`settings-subtab ${subTab === 'general' ? 'active' : ''}`} onClick={() => onSelectSubTab('general')}>
          常规与更新{hasNewUpdate ? <span className="subtab-dot" /> : null}
        </button>
        <button type="button" className={`settings-subtab ${subTab === 'claude' ? 'active' : ''}`} onClick={() => onSelectSubTab('claude')}>
          Claude 保护规则
        </button>
        <button type="button" className={`settings-subtab ${subTab === 'paths' ? 'active' : ''}`} onClick={() => onSelectSubTab('paths')}>
          路径与高级网络
        </button>
        <button type="button" className={`settings-subtab ${subTab === 'logs' ? 'active' : ''}`} onClick={() => onSelectSubTab('logs')}>
          运行记录{logs.length > 0 ? ` (${logs.length})` : ''}
        </button>
      </div>

      {subTab === 'general' && (
        <div className="stage-stack">
          <section className="panel-card compact-card">
            <SettingToggleRow title="开机自动启动" desc="登录系统后自动在后台保持线路与安全保护" checked={config.autoLaunch} onChange={(v) => onUpdateConfig({ autoLaunch: v })} />
            <SettingToggleRow title="关闭窗口时最小化到托盘" desc="隐藏主窗口，不影响后台正在运行的线路与保护" checked={config.closeToTray} onChange={(v) => onUpdateConfig({ closeToTray: v })} />
            <SettingToggleRow title="保护提醒声音" desc="线路中断或自动暂停 Claude 时播放提示音" checked={config.alertSoundEnabled} noBorder onChange={(v) => onUpdateConfig({ alertSoundEnabled: v })} />
          </section>

          <section className={`panel-card compact-card update-card ${updateState.status === 'downloaded' || updateState.status === 'applying' ? 'has-ready-update' : hasNewUpdate ? 'has-available-update' : ''}`}>
            <div className="panel-card-header">
              <div className="update-meta-summary">
                <span>软件版本 <strong>v{updateState.currentVersion}</strong></span>
                {updateState.lastCheckedAt && <span className="update-last-checked">· 上次检查 {formatTime(updateState.lastCheckedAt)}</span>}
              </div>
              <div className="update-header-actions">
                <button type="button" className="btn-link-clear" onClick={onOpenReleasePage} title="在浏览器中查看版本发布页"><ExternalLink size={12} /><span>GitHub</span></button>
                <button type="button" className="btn-refresh btn-refresh-compact" disabled={isUpdateBusy} onClick={onCheckForUpdates}>
                  <RefreshCw size={12} className={updateState.status === 'checking' ? 'spin' : ''} />
                  <span>{updateState.status === 'checking' ? '检查中...' : '检查更新'}</span>
                </button>
              </div>
            </div>

            <FeedbackBanner feedback={updateFeedback || (updateState.error ? { ok: false, text: updateState.error } : null)} />

            <UpdateReleaseCard
              inModal={false} hasNewUpdate={hasNewUpdate} updateState={updateState}
              isApplyingUpdate={isApplyingUpdate} isUpdateBusy={isUpdateBusy}
              pendingUpdateConfirm={pendingUpdateConfirm} isClaudeActiveForUpdate={isClaudeActiveForUpdate}
              onConfirmApplyUpdate={onConfirmApplyUpdate} onCancelUpdateConfirm={onCancelUpdateConfirm}
              onOpenReleasePage={onOpenReleasePage} onClickApplyUpdate={onClickApplyUpdate} onDownloadUpdate={onDownloadUpdate}
            />

            <SettingToggleRow title="自动检查新版本" desc="打开软件时自动检测并准备新版本更新" checked={config.autoCheckUpdates} onChange={(v) => onUpdateConfig({ autoCheckUpdates: v })} />
            <SettingToggleRow title="更新下载加速" desc="连接缓慢时自动使用加速线路下载更新" checked={config.useUpdateMirrorFallback} noBorder onChange={(v) => onUpdateConfig({ useUpdateMirrorFallback: v })} />
          </section>
        </div>
      )}

      {subTab === 'claude' && (
        <div className="stage-stack">
          <div className="settings-calm-hint">以下保护规则默认已按最安全方式开启，日常使用无需更改。</div>
          <FeedbackBanner feedback={claudeFeedback} />
          <section className="panel-card compact-card">
            <SettingToggleRow
              title="阻止未受保护时直接打开 Claude"
              desc="防止忘记开线路或时区不一致时从外部误打开 Claude 暴露真实地区"
              checked={config.claudeExclusiveGuard}
              onChange={(v) => onUpdateClaudeConfig({ claudeExclusiveGuard: v })}
            />
            <SettingToggleRow
              title="使用期间网络地址变化时自动暂停"
              desc="若代理线路中途跳变 IP，立即关闭 Claude 防止异常风控（动态 IP 线路可关闭）"
              checked={config.claudeLockExitIp}
              onChange={(v) => onUpdateClaudeConfig({ claudeLockExitIp: v })}
            />
            <SettingToggleRow
              title="仅使用更稳定的 IPv4 网络连接"
              desc="避免部分线路在 IPv4 与 IPv6 之间来回切换触发风控"
              checked={config.claudeForceIpv4}
              disabled={isSwitchingNode}
              onChange={onToggleForceIpv4}
            />
            <div className="setting-row no-border-bottom">
              <div className="setting-row-copy">
                <strong>后台安全检查频率</strong>
                <p>Claude 运行期间自动复查线路与时区状态的时间间隔</p>
              </div>
              <select className="compact-select" value={config.heartbeatIntervalSec} onChange={(e) => onUpdateConfig({ heartbeatIntervalSec: Number(e.target.value) })}>
                <option value={5}>每 5 秒</option>
                <option value={10}>每 10 秒</option>
                <option value={15}>每 15 秒（推荐）</option>
                <option value={30}>每 30 秒</option>
                <option value={60}>每 60 秒</option>
              </select>
            </div>
          </section>
        </div>
      )}

      {subTab === 'paths' && (
        <div className="stage-stack">
          <FeedbackBanner feedback={claudeFeedback || agFeedback} />

          <section className="panel-card compact-card">
            <div className="settings-group-title">Claude 桌面版</div>
            <PortAndExeSettings
              exeLabel="软件安装位置（默认自动识别）："
              customExePath={config.claudeExePath}
              detectedExePath={claudeState.detectedExePath}
              missingTitle="未检测到 Claude 桌面版"
              missingHint="未检测到桌面版，如需可点击右侧手动选择"
              onClearExe={onClearClaudeExePath}
              onBrowseExe={onBrowseClaudeExePath}
              portLabel="本地代理端口："
              portInput={dedicatedPortInput}
              portBusy={isSwitchingNode}
              onPortChange={onChangeDedicatedPortInput}
              onSavePort={onSaveDedicatedPort}
              extraMeta={claudeExitIp ? <span className="adv-ip-meta">当前出口 IP：<code>{claudeExitIp}</code></span> : null}
            />
          </section>

          <section className="panel-card compact-card">
            <div className="settings-group-title">Antigravity 与其他命令行工具</div>
            <PortAndExeSettings
              exeLabel="Antigravity 安装位置（默认自动识别）："
              customExePath={config.antigravityExePath}
              detectedExePath={ag.detectedExePath}
              missingTitle="未检测到 Antigravity.exe"
              missingHint="未检测到桌面版，如需可点击右侧手动选择"
              onClearExe={onClearAgExePath}
              onBrowseExe={onBrowseAgExePath}
              portLabel="本地代理端口："
              portInput={agDedicatedPortInput}
              portBusy={isSwitchingAgNode}
              onPortChange={onChangeAgDedicatedPortInput}
              onSavePort={onSaveAgDedicatedPort}
              extraMeta={
                <span className="adv-copy-tools">
                  {agExitIp && (
                    <button type="button" className="proxy-copy-pill" onClick={onCopyAgIp} title="复制当前出口 IP">
                      {copiedAgIp ? <Check size={11} /> : <Copy size={11} />}
                      <span>IP: {agExitIp}</span>
                    </button>
                  )}
                  <button type="button" className="proxy-copy-pill" onClick={onCopyAgProxyUrl} title="复制本地 HTTP 代理地址给其他软件使用">
                    {copiedAgProxy ? <Check size={11} /> : <Copy size={11} />}
                    <span>复制 127.0.0.1:{config.antigravityDedicatedPort}</span>
                  </button>
                </span>
              }
            />
          </section>
        </div>
      )}

      {subTab === 'logs' && (
        <section className="panel-card compact-card logs-card">
          <div className="panel-card-header">
            <span className="settings-group-title">最近活动记录</span>
            {logs.length > 0 && (
              <button type="button" className="btn-link-clear" onClick={onClearLogs}>
                <Trash2 size={13} /><span>清空记录</span>
              </button>
            )}
          </div>
          {logs.length === 0 ? (
            <div className="logs-empty">暂无活动记录</div>
          ) : (
            <div className="logs-list">
              {logs.map((item) => (
                <div key={item.id} className={`log-item log-${item.level}`}>
                  <span className="log-time">{formatTime(item.timestamp)}</span>
                  <span className="log-msg">{item.message}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
};
