import React from 'react';
import { Download, Minus, RefreshCw, Settings, Sparkles, X } from 'lucide-react';
import { UpdateStateSnapshot, WindowsLocaleState } from '../../shared/types';
import { AntigravityBrandIcon, AppBrandIcon, ClaudeBrandIcon } from '../BrandIcons';
import { CountryFlag } from '../CountryFlag';
import { ActiveTab } from './dashboardTypes';

export const DashboardToolbar: React.FC<{
  activeTab: ActiveTab;
  claudeDotClass: string;
  agDotClass: string;
  hasNewUpdate: boolean;
  updateState: UpdateStateSnapshot;
  updateModalOpen: boolean;
  isAlreadyChinaDefaultLocale: boolean;
  isSyncingLocale: boolean;
  winLocale: WindowsLocaleState;
  closeButtonTitle: string;
  onSelectTab: (tab: Exclude<ActiveTab, 'settings'>) => void;
  onRestoreChinaLocale: () => void;
  onToggleSettings: () => void;
  onToggleUpdateModal: () => void;
  onMinimize: () => void;
  onClose: () => void;
}> = ({
  activeTab, claudeDotClass, agDotClass, hasNewUpdate, updateState, updateModalOpen,
  isAlreadyChinaDefaultLocale, isSyncingLocale, winLocale, closeButtonTitle,
  onSelectTab, onRestoreChinaLocale, onToggleSettings, onToggleUpdateModal, onMinimize, onClose,
}) => {
  const isReady = updateState.status === 'downloaded' || updateState.status === 'applying';
  const isDl = updateState.status === 'downloading';
  const foreignLabel = winLocale.regionName ? `${winLocale.regionName}时间` : '海外时间';

  return (
    <header className="mac-toolbar drag-region">
      <div className="toolbar-left">
        <div className="toolbar-brand">
          <AppBrandIcon size={22} />
          <span className="toolbar-brand-name">AI 专线</span>
        </div>

        <div className="mac-seg no-drag" role="tablist" aria-label="选择工具">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'claude'}
            className={`mac-seg-item ${activeTab === 'claude' ? 'active' : ''}`}
            onClick={() => onSelectTab('claude')}
          >
            <ClaudeBrandIcon size={13} />
            <span>Claude</span>
            <span className={`status-dot ${claudeDotClass}`} />
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'antigravity'}
            className={`mac-seg-item ${activeTab === 'antigravity' ? 'active' : ''}`}
            onClick={() => onSelectTab('antigravity')}
          >
            <AntigravityBrandIcon size={13} />
            <span>Antigravity</span>
            <span className={`status-dot ${agDotClass}`} />
          </button>
        </div>
      </div>

      <div className="toolbar-right no-drag">
        {!isAlreadyChinaDefaultLocale ? (
          <button
            type="button"
            className="toolbar-tz-btn"
            disabled={isSyncingLocale}
            onClick={onRestoreChinaLocale}
            title="安全关闭运行中的 Claude 并将电脑恢复为北京时间"
          >
            <CountryFlag code={winLocale.regionCode} size="sm" />
            <span className="toolbar-tz-name">{foreignLabel}</span>
            <span className="toolbar-tz-action">{isSyncingLocale ? '切换中…' : '切回北京'}</span>
          </button>
        ) : (
          <span className="toolbar-tz-quiet" title={winLocale.timeZoneDisplayName || '中国北京时间'}>
            <CountryFlag code="CN" size="sm" />
            <span>北京时间</span>
          </span>
        )}

        {hasNewUpdate && updateState.latestVersion && (
          <button
            type="button"
            className={`toolbar-update-btn ${isReady ? 'ready' : ''} ${updateModalOpen ? 'active' : ''}`}
            onClick={onToggleUpdateModal}
            title={
              isReady
                ? `新版本 v${updateState.latestVersion} 已准备好安装`
                : isDl
                ? `正在下载新版本 v${updateState.latestVersion} (${updateState.progressPercent ?? 0}%)`
                : `发现新版本 v${updateState.latestVersion}`
            }
          >
            {isReady ? (
              <><Sparkles size={11} /><span>可更新</span></>
            ) : isDl ? (
              <><RefreshCw className="spin" size={11} /><span>{updateState.progressPercent ?? 0}%</span></>
            ) : (
              <><Download size={11} /><span>v{updateState.latestVersion}</span></>
            )}
          </button>
        )}

        <button
          type="button"
          className={`mac-btn-icon ${activeTab === 'settings' ? 'active' : ''}`}
          onClick={onToggleSettings}
          title={activeTab === 'settings' ? '返回主界面' : '设置与运行记录'}
        >
          <Settings size={15} />
        </button>
        <button type="button" className="mac-btn-icon" onClick={onMinimize} title="最小化">
          <Minus size={14} />
        </button>
        <button type="button" className="mac-btn-icon win-close" onClick={onClose} title={closeButtonTitle}>
          <X size={14} />
        </button>
      </div>
    </header>
  );
};
