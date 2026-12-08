import React from 'react';
import {
  AlertTriangle,
  Check,
  ExternalLink,
  RefreshCw,
  Settings,
  Sparkles,
} from 'lucide-react';
import { AppConfig, UpdateStateSnapshot } from '../../shared/types';
import { FeedbackMessage, formatTime } from './dashboardTypes';
import { UpdateReleaseCard } from './UpdateReleaseCard';

export interface SettingsPaneProps {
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
}

export const SettingsPane: React.FC<SettingsPaneProps> = ({
  config,
  updateState,
  hasNewUpdate,
  isUpdateBusy,
  isApplyingUpdate,
  pendingUpdateConfirm,
  isClaudeActiveForUpdate,
  updateFeedback,
  onUpdateConfig,
  onOpenReleasePage,
  onCheckForUpdates,
  onDownloadUpdate,
  onClickApplyUpdate,
  onConfirmApplyUpdate,
  onCancelUpdateConfirm,
}) => {
  return (
    <div className="tab-pane">
      {/* 1. 软件全局通用设置 */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Settings size={15} />
            <span>通用与后台运行</span>
          </div>
        </div>

        <div className="setting-row">
          <div>
            <strong>Claude 运行期出口巡检间隔</strong>
            <p>Claude 桌面或 CLI 运行期间定时复核出口 IP 与地区一致性</p>
          </div>
          <select
            className="compact-select"
            value={config.heartbeatIntervalSec}
            onChange={(e) =>
              onUpdateConfig({ heartbeatIntervalSec: Number(e.target.value) })
            }
          >
            <option value={5}>每 5 秒</option>
            <option value={10}>每 10 秒</option>
            <option value={15}>每 15 秒 (推荐)</option>
            <option value={30}>每 30 秒</option>
            <option value={60}>每 60 秒</option>
          </select>
        </div>

        <div className="setting-row">
          <div>
            <strong>异常警告提示音</strong>
            <p>触发安全保护熔断或系统警告弹窗时播放声音提醒</p>
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            checked={config.alertSoundEnabled}
            onChange={(e) =>
              onUpdateConfig({ alertSoundEnabled: e.target.checked })
            }
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>关闭窗口时最小化到托盘</strong>
            <p>隐藏主面板后，后台专属代理、CLI 接管与安全守护持续运行</p>
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            checked={config.closeToTray}
            onChange={(e) => onUpdateConfig({ closeToTray: e.target.checked })}
          />
        </div>

        <div className="setting-row no-border-bottom">
          <div>
            <strong>开机自动启动</strong>
            <p>登录 Windows 时静默启动并驻留任务栏托盘</p>
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            checked={config.autoLaunch}
            onChange={(e) => onUpdateConfig({ autoLaunch: e.target.checked })}
          />
        </div>
      </section>

      {/* 2. 版本与自动更新设置 */}
      <section
        className={`panel-card update-card ${
          updateState.status === 'downloaded' || updateState.status === 'applying'
            ? 'has-ready-update'
            : hasNewUpdate
            ? 'has-available-update'
            : ''
        }`}
      >
        <div className="panel-card-header">
          <div className="panel-title">
            <Sparkles size={15} />
            <span>版本与自动更新</span>
            <span className="mini-badge neutral">v{updateState.currentVersion}</span>
          </div>
          <div className="update-header-actions">
            <button
              type="button"
              className="btn-link-clear"
              onClick={onOpenReleasePage}
              title="在浏览器中打开 GitHub Releases 页面"
            >
              <ExternalLink size={12} />
              <span>GitHub</span>
            </button>
            <button
              type="button"
              className="btn-refresh"
              disabled={isUpdateBusy}
              onClick={onCheckForUpdates}
            >
              <RefreshCw
                size={13}
                className={updateState.status === 'checking' ? 'spin' : ''}
              />
              <span>
                {updateState.status === 'checking' ? '正在检查...' : '检查更新'}
              </span>
            </button>
          </div>
        </div>

        <div className="update-meta-summary">
          <span>
            当前版本 <strong>v{updateState.currentVersion}</strong>
          </span>
          {updateState.lastCheckedAt && (
            <span className="update-last-checked">
              上次检查 {formatTime(updateState.lastCheckedAt)}
            </span>
          )}
        </div>

        {updateFeedback && (
          <div className={`locale-feedback ${updateFeedback.ok ? 'ok' : 'err'}`}>
            {updateFeedback.ok ? <Check size={14} /> : <AlertTriangle size={14} />}
            <span>{updateFeedback.text}</span>
          </div>
        )}

        {Boolean(updateState.error) && !updateFeedback && (
          <div className="locale-feedback err">
            <AlertTriangle size={14} />
            <span>{updateState.error}</span>
          </div>
        )}

        <UpdateReleaseCard
          inModal={false}
          hasNewUpdate={hasNewUpdate}
          updateState={updateState}
          isApplyingUpdate={isApplyingUpdate}
          isUpdateBusy={isUpdateBusy}
          pendingUpdateConfirm={pendingUpdateConfirm}
          isClaudeActiveForUpdate={isClaudeActiveForUpdate}
          onConfirmApplyUpdate={onConfirmApplyUpdate}
          onCancelUpdateConfirm={onCancelUpdateConfirm}
          onOpenReleasePage={onOpenReleasePage}
          onClickApplyUpdate={onClickApplyUpdate}
          onDownloadUpdate={onDownloadUpdate}
        />

        <div className="setting-row">
          <div>
            <strong>自动检查版本更新</strong>
            <p>启动与打开面板时按需检测（30 分钟冷却），正式版自动预下载增量包</p>
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            checked={config.autoCheckUpdates}
            onChange={(e) =>
              onUpdateConfig({ autoCheckUpdates: e.target.checked })
            }
          />
        </div>

        <div className="setting-row no-border-bottom">
          <div>
            <strong>GitHub 下载加速镜像兜底</strong>
            <p>连接超时时自动切换公开镜像，全程签名校验防篡改</p>
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            checked={config.useUpdateMirrorFallback}
            onChange={(e) =>
              onUpdateConfig({ useUpdateMirrorFallback: e.target.checked })
            }
          />
        </div>
      </section>
    </div>
  );
};
