import React from 'react';
import { ExternalLink, RefreshCw, Settings, Sparkles } from 'lucide-react';
import { AppConfig, UpdateStateSnapshot } from '../../shared/types';
import { FeedbackMessage, formatTime } from './dashboardTypes';
import { FeedbackBanner, SettingToggleRow } from './LauncherShared';
import { UpdateReleaseCard } from './UpdateWidgets';

export const SettingsPane: React.FC<{
  config: AppConfig;
  updateState: UpdateStateSnapshot;
  hasNewUpdate: boolean;
  isUpdateBusy: boolean;
  isApplyingUpdate: boolean;
  pendingUpdateConfirm: boolean;
  isClaudeActiveForUpdate: boolean;
  updateFeedback: FeedbackMessage | null;
  onUpdateConfig: (partial: Partial<AppConfig>) => void;
  onOpenReleasePage: () => void;
  onCheckForUpdates: () => void;
  onDownloadUpdate: () => void;
  onClickApplyUpdate: () => void;
  onConfirmApplyUpdate: () => void;
  onCancelUpdateConfirm: () => void;
}> = ({
  config, updateState, hasNewUpdate, isUpdateBusy, isApplyingUpdate, pendingUpdateConfirm,
  isClaudeActiveForUpdate, updateFeedback, onUpdateConfig, onOpenReleasePage,
  onCheckForUpdates, onDownloadUpdate, onClickApplyUpdate, onConfirmApplyUpdate, onCancelUpdateConfirm,
}) => (
  <div className="tab-pane">
    <section className="panel-card">
      <div className="panel-card-header"><div className="panel-title"><Settings size={15} /><span>通用与后台运行</span></div></div>
      <div className="setting-row">
        <div><strong>Claude 运行期出口巡检间隔</strong><p>Claude 桌面或 CLI 运行期间定时复核出口 IP 与地区一致性</p></div>
        <select className="compact-select" value={config.heartbeatIntervalSec} onChange={(e) => onUpdateConfig({ heartbeatIntervalSec: Number(e.target.value) })}>
          <option value={5}>每 5 秒</option><option value={10}>每 10 秒</option><option value={15}>每 15 秒 (推荐)</option><option value={30}>每 30 秒</option><option value={60}>每 60 秒</option>
        </select>
      </div>
      <SettingToggleRow title="异常警告提示音" desc="触发安全保护熔断或系统警告弹窗时播放声音提醒" checked={config.alertSoundEnabled} onChange={(v) => onUpdateConfig({ alertSoundEnabled: v })} />
      <SettingToggleRow title="关闭窗口时最小化到托盘" desc="隐藏主面板后，后台专属代理、CLI 接管与安全守护持续运行" checked={config.closeToTray} onChange={(v) => onUpdateConfig({ closeToTray: v })} />
      <SettingToggleRow title="开机自动启动" desc="登录 Windows 时静默启动并驻留任务栏托盘" checked={config.autoLaunch} noBorder onChange={(v) => onUpdateConfig({ autoLaunch: v })} />
    </section>

    <section className={`panel-card update-card ${updateState.status === 'downloaded' || updateState.status === 'applying' ? 'has-ready-update' : hasNewUpdate ? 'has-available-update' : ''}`}>
      <div className="panel-card-header">
        <div className="panel-title"><Sparkles size={15} /><span>版本与自动更新</span><span className="mini-badge neutral">v{updateState.currentVersion}</span></div>
        <div className="update-header-actions">
          <button type="button" className="btn-link-clear" onClick={onOpenReleasePage} title="在浏览器中打开 GitHub Releases 页面"><ExternalLink size={12} /><span>GitHub</span></button>
          <button type="button" className="btn-refresh" disabled={isUpdateBusy} onClick={onCheckForUpdates}>
            <RefreshCw size={13} className={updateState.status === 'checking' ? 'spin' : ''} />
            <span>{updateState.status === 'checking' ? '正在检查...' : '检查更新'}</span>
          </button>
        </div>
      </div>

      <div className="update-meta-summary">
        <span>当前版本 <strong>v{updateState.currentVersion}</strong></span>
        {updateState.lastCheckedAt && <span className="update-last-checked">上次检查 {formatTime(updateState.lastCheckedAt)}</span>}
      </div>

      <FeedbackBanner feedback={updateFeedback || (updateState.error ? { ok: false, text: updateState.error } : null)} />

      <UpdateReleaseCard
        inModal={false} hasNewUpdate={hasNewUpdate} updateState={updateState}
        isApplyingUpdate={isApplyingUpdate} isUpdateBusy={isUpdateBusy}
        pendingUpdateConfirm={pendingUpdateConfirm} isClaudeActiveForUpdate={isClaudeActiveForUpdate}
        onConfirmApplyUpdate={onConfirmApplyUpdate} onCancelUpdateConfirm={onCancelUpdateConfirm}
        onOpenReleasePage={onOpenReleasePage} onClickApplyUpdate={onClickApplyUpdate} onDownloadUpdate={onDownloadUpdate}
      />

      <SettingToggleRow title="自动检查版本更新" desc="启动与打开面板时按需检测（30 分钟冷却），正式版自动预下载增量包" checked={config.autoCheckUpdates} onChange={(v) => onUpdateConfig({ autoCheckUpdates: v })} />
      <SettingToggleRow title="GitHub 下载加速镜像兜底" desc="连接超时时自动切换公开镜像，全程签名校验防篡改" checked={config.useUpdateMirrorFallback} noBorder onChange={(v) => onUpdateConfig({ useUpdateMirrorFallback: v })} />
    </section>
  </div>
);
