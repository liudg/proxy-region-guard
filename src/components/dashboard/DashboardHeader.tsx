import React from 'react';
import { Download, Minus, RefreshCw, Rocket, Settings, ShieldCheck, Sparkles, Terminal, X } from 'lucide-react';
import { UpdateStateSnapshot, WindowsLocaleState } from '../../shared/types';
import { CountryFlag } from '../CountryFlag';
import { ActiveTab } from './dashboardTypes';

export const DashboardTitlebar: React.FC<{
  titlebarDotClass: string;
  statusSummaryText: string;
  hasNewUpdate: boolean;
  updateState: UpdateStateSnapshot;
  updateModalOpen: boolean;
  isAlreadyChinaDefaultLocale: boolean;
  isSyncingLocale: boolean;
  winLocale: WindowsLocaleState;
  settingsActive: boolean;
  closeButtonTitle: string;
  onRestoreChinaLocale: () => void;
  onToggleSettings: () => void;
  onToggleUpdateModal: () => void;
  onMinimize: () => void;
  onClose: () => void;
}> = ({
  titlebarDotClass, statusSummaryText, hasNewUpdate, updateState, updateModalOpen,
  isAlreadyChinaDefaultLocale, isSyncingLocale, winLocale, settingsActive, closeButtonTitle,
  onRestoreChinaLocale, onToggleSettings, onToggleUpdateModal, onMinimize, onClose,
}) => {
  const isReady = updateState.status === 'downloaded' || updateState.status === 'applying';
  const isDl = updateState.status === 'downloading';
  const foreignLabel = winLocale.regionName ? `${winLocale.regionName}时间` : '海外时间';

  return (
    <header className="titlebar drag-region">
      <div className="titlebar-brand">
        <span className={`brand-dot ${titlebarDotClass}`} />
        <span className="brand-name">代理地区卫士</span>
        <span className="brand-version">v{updateState.currentVersion}</span>
        {statusSummaryText && <span className="brand-status-text">{statusSummaryText}</span>}
      </div>

      <div className="titlebar-controls no-drag">
        {!isAlreadyChinaDefaultLocale && (
          <button
            type="button"
            className="titlebar-tz-pill"
            disabled={isSyncingLocale}
            onClick={onRestoreChinaLocale}
            title="安全关闭运行中的 Claude 并将电脑恢复为北京时间"
          >
            <CountryFlag code={winLocale.regionCode} size="sm" />
            <span className="tz-pill-current">电脑：{foreignLabel}</span>
            <span className="tz-pill-action">{isSyncingLocale ? '切换中...' : '切回北京'}</span>
          </button>
        )}

        {hasNewUpdate && updateState.latestVersion && (
          <button
            type="button"
            className={`titlebar-update-pill ${isReady ? 'ready' : isDl ? 'downloading' : 'available'} ${updateModalOpen ? 'active' : ''}`}
            onClick={onToggleUpdateModal}
            title={
              isReady
                ? `新版本 v${updateState.latestVersion} 已准备好安装`
                : isDl
                ? `正在下载新版本 v${updateState.latestVersion} (${updateState.progressPercent ?? 0}%)`
                : `发现新版本 v${updateState.latestVersion}，点击查看`
            }
          >
            {isReady ? (
              <><Sparkles size={11} /><span className="update-pill-label">新版 v{updateState.latestVersion} 可安装</span></>
            ) : isDl ? (
              <><RefreshCw className="spin" size={11} /><span className="update-pill-label">下载更新 {updateState.progressPercent ?? 0}%</span></>
            ) : (
              <><span className="update-pill-dot" /><Download size={11} /><span className="update-pill-label">发现 v{updateState.latestVersion}</span></>
            )}
          </button>
        )}

        <button
          type="button"
          className={`win-btn settings-gear-btn ${settingsActive ? 'active' : ''}`}
          onClick={onToggleSettings}
          title="设置与运行记录"
        >
          <Settings size={15} />
        </button>
        <button type="button" className="win-btn" onClick={onMinimize} title="最小化"><Minus size={15} /></button>
        <button type="button" className="win-btn win-close" onClick={onClose} title={closeButtonTitle}><X size={15} /></button>
      </div>
    </header>
  );
};

export const DashboardSidebar: React.FC<{
  activeTab: ActiveTab;
  claudeSubtitle: string;
  claudeDotClass: string;
  agSubtitle: string;
  agDotClass: string;
  cliSubtitle: string;
  cliDotClass: string;
  isAlreadyChinaDefaultLocale: boolean;
  winLocale: WindowsLocaleState;
  hasNewUpdate: boolean;
  onSelectTab: (tab: ActiveTab) => void;
}> = ({
  activeTab, claudeSubtitle, claudeDotClass, agSubtitle, agDotClass,
  cliSubtitle, cliDotClass, isAlreadyChinaDefaultLocale, winLocale, hasNewUpdate, onSelectTab,
}) => (
  <aside className="workspace-sidebar">
    <div className="sidebar-nav-group">
      <div className="sidebar-group-label">你要使用的工具</div>

      <button
        type="button"
        className={`sidebar-nav-item ${activeTab === 'claude' ? 'active' : ''}`}
        onClick={() => onSelectTab('claude')}
      >
        <div className="sidebar-item-icon"><ShieldCheck size={16} /></div>
        <div className="sidebar-item-copy">
          <span className="sidebar-item-title">Claude</span>
          <span className="sidebar-item-sub ellipsis">{claudeSubtitle}</span>
        </div>
        <span className={`tab-status-dot ${claudeDotClass}`} />
      </button>

      <button
        type="button"
        className={`sidebar-nav-item ${activeTab === 'antigravity' ? 'active' : ''}`}
        onClick={() => onSelectTab('antigravity')}
      >
        <div className="sidebar-item-icon"><Rocket size={16} /></div>
        <div className="sidebar-item-copy">
          <span className="sidebar-item-title">Antigravity</span>
          <span className="sidebar-item-sub ellipsis">{agSubtitle}</span>
        </div>
        <span className={`tab-status-dot ${agDotClass}`} />
      </button>

      <button
        type="button"
        className={`sidebar-nav-item ${activeTab === 'cli' ? 'active' : ''}`}
        onClick={() => onSelectTab('cli')}
      >
        <div className="sidebar-item-icon"><Terminal size={16} /></div>
        <div className="sidebar-item-copy">
          <span className="sidebar-item-title">命令行工具</span>
          <span className="sidebar-item-sub ellipsis">{cliSubtitle}</span>
        </div>
        <span className={`tab-status-dot ${cliDotClass}`} />
      </button>
    </div>

    <div className="sidebar-footer">
      <button
        type="button"
        className={`sidebar-settings-btn ${activeTab === 'settings' ? 'active' : ''}`}
        onClick={() => onSelectTab('settings')}
      >
        <Settings size={14} />
        <span>设置与运行记录</span>
        {hasNewUpdate && <span className="tab-status-dot running sidebar-upd-dot" />}
      </button>

      <div className="sidebar-tz-readout">
        <span className="tz-readout-k">电脑时区</span>
        <span className="tz-readout-v ellipsis">
          {isAlreadyChinaDefaultLocale ? '北京时间' : `${winLocale.regionName || '海外'}时间`}
        </span>
      </div>
    </div>
  </aside>
);
