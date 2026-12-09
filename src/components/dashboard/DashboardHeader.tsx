import React from 'react';
import { Download, History, Minus, RefreshCw, Rocket, Settings, ShieldCheck, Sparkles, X } from 'lucide-react';
import { UpdateStateSnapshot, UpdateStatus } from '../../shared/types';
import { ActiveTab } from './dashboardTypes';

export const DashboardTitlebar: React.FC<{
  titlebarDotClass: string;
  hasNewUpdate: boolean;
  updateState: UpdateStateSnapshot;
  updateModalOpen: boolean;
  closeButtonTitle: string;
  onToggleUpdateModal: () => void;
  onMinimize: () => void;
  onClose: () => void;
}> = ({ titlebarDotClass, hasNewUpdate, updateState, updateModalOpen, closeButtonTitle, onToggleUpdateModal, onMinimize, onClose }) => {
  const isReady = updateState.status === 'downloaded' || updateState.status === 'applying';
  const isDl = updateState.status === 'downloading';
  return (
    <header className="titlebar drag-region">
      <div className="titlebar-brand">
        <span className={`brand-dot ${titlebarDotClass}`} />
        <span className="brand-name">代理地区卫士</span>
        {!hasNewUpdate && <span className="brand-sub">Proxy Region Guard</span>}
        <span className="brand-version">v{updateState.currentVersion}</span>
      </div>
      <div className="titlebar-controls no-drag">
        {hasNewUpdate && updateState.latestVersion && (
          <button
            type="button"
            className={`titlebar-update-pill ${isReady ? 'ready' : isDl ? 'downloading' : 'available'} ${updateModalOpen ? 'active' : ''}`}
            onClick={onToggleUpdateModal}
            title={
              updateState.status === 'downloaded'
                ? `新版本 v${updateState.latestVersion} 已验签就绪，点击打开更新浮层`
                : isDl
                ? `正在后台下载新版本 v${updateState.latestVersion} (${updateState.progressPercent ?? 0}%)`
                : `发现新版本 v${updateState.latestVersion}，点击查看详情并更新`
            }
          >
            {isReady ? (
              <><Sparkles size={11} /><span className="update-pill-label">新版 v{updateState.latestVersion} 已就绪</span></>
            ) : isDl ? (
              <><RefreshCw className="spin" size={11} /><span className="update-pill-label">更新下载 {updateState.progressPercent ?? 0}%</span></>
            ) : (
              <><span className="update-pill-dot" /><Download size={11} /><span className="update-pill-label">发现 v{updateState.latestVersion}</span></>
            )}
          </button>
        )}
        <button className="win-btn" onClick={onMinimize} title="最小化"><Minus size={15} /></button>
        <button className="win-btn win-close" onClick={onClose} title={closeButtonTitle}><X size={15} /></button>
      </div>
    </header>
  );
};

export const DashboardNavTabs: React.FC<{
  activeTab: ActiveTab;
  claudeDotClass: string;
  claudeActiveCount: number;
  dedicatedDotClass: string;
  dedicatedActiveCount: number;
  hasNewUpdate: boolean;
  updateStatus: UpdateStatus;
  logsCount: number;
  onSelectTab: (tab: ActiveTab) => void;
}> = ({ activeTab, claudeDotClass, claudeActiveCount, dedicatedDotClass, dedicatedActiveCount, hasNewUpdate, updateStatus, logsCount, onSelectTab }) => (
  <nav className="nav-tabs">
    <button className={`nav-tab ${activeTab === 'claude' ? 'active' : ''}`} onClick={() => onSelectTab('claude')}>
      <ShieldCheck size={14} /><span>Claude 守护</span><span className={`tab-status-dot ${claudeDotClass}`} />
      {claudeActiveCount > 0 && <span className="tab-count">{claudeActiveCount}</span>}
    </button>
    <button className={`nav-tab ${activeTab === 'dedicated' ? 'active' : ''}`} onClick={() => onSelectTab('dedicated')}>
      <Rocket size={14} /><span>专属代理</span><span className={`tab-status-dot ${dedicatedDotClass}`} />
      {dedicatedActiveCount > 0 && <span className="tab-count">{dedicatedActiveCount}</span>}
    </button>
    <button className={`nav-tab ${activeTab === 'settings' ? 'active' : ''}`} onClick={() => onSelectTab('settings')}>
      <Settings size={14} /><span>设置</span>
      {hasNewUpdate && <span className={`tab-status-dot ${updateStatus === 'downloaded' ? 'running' : 'external'}`} />}
    </button>
    <button className={`nav-tab ${activeTab === 'logs' ? 'active' : ''}`} onClick={() => onSelectTab('logs')}>
      <History size={14} /><span>日志</span>
      {logsCount > 0 && <span className="tab-count">{logsCount}</span>}
    </button>
  </nav>
);
