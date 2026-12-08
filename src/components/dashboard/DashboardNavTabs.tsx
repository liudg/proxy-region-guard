import React from 'react';
import { History, Rocket, Settings, ShieldCheck } from 'lucide-react';
import { UpdateStatus } from '../../shared/types';
import { ActiveTab } from './dashboardTypes';

export interface DashboardNavTabsProps {
  activeTab: ActiveTab;
  claudeDotClass: string;
  claudeActiveCount: number;
  dedicatedDotClass: string;
  dedicatedActiveCount: number;
  hasNewUpdate: boolean;
  updateStatus: UpdateStatus;
  logsCount: number;
  onSelectTab: (tab: ActiveTab) => void;
}

export const DashboardNavTabs: React.FC<DashboardNavTabsProps> = ({
  activeTab,
  claudeDotClass,
  claudeActiveCount,
  dedicatedDotClass,
  dedicatedActiveCount,
  hasNewUpdate,
  updateStatus,
  logsCount,
  onSelectTab,
}) => {
  return (
    <nav className="nav-tabs">
      <button
        className={`nav-tab ${activeTab === 'claude' ? 'active' : ''}`}
        onClick={() => onSelectTab('claude')}
      >
        <ShieldCheck size={14} />
        <span>Claude 守护</span>
        <span className={`tab-status-dot ${claudeDotClass}`} />
        {claudeActiveCount > 0 && <span className="tab-count">{claudeActiveCount}</span>}
      </button>
      <button
        className={`nav-tab ${activeTab === 'dedicated' ? 'active' : ''}`}
        onClick={() => onSelectTab('dedicated')}
      >
        <Rocket size={14} />
        <span>专属代理</span>
        <span className={`tab-status-dot ${dedicatedDotClass}`} />
        {dedicatedActiveCount > 0 && (
          <span className="tab-count">{dedicatedActiveCount}</span>
        )}
      </button>
      <button
        className={`nav-tab ${activeTab === 'settings' ? 'active' : ''}`}
        onClick={() => onSelectTab('settings')}
      >
        <Settings size={14} />
        <span>设置</span>
        {hasNewUpdate && (
          <span
            className={`tab-status-dot ${
              updateStatus === 'downloaded' ? 'running' : 'external'
            }`}
          />
        )}
      </button>
      <button
        className={`nav-tab ${activeTab === 'logs' ? 'active' : ''}`}
        onClick={() => onSelectTab('logs')}
      >
        <History size={14} />
        <span>日志</span>
        {logsCount > 0 && <span className="tab-count">{logsCount}</span>}
      </button>
    </nav>
  );
};
