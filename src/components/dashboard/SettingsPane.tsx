import React from 'react';
import { Check, ChevronLeft, Copy, ExternalLink, RefreshCw, Trash2 } from 'lucide-react';
import { AppConfig, AppStateSnapshot, ThemeMode } from '../../shared/types';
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
  onBack: () => void;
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

const THEME_OPTIONS: ReadonlyArray<{ id: ThemeMode; label: string }> = [
  { id: 'system', label: '跟随系统' },
  { id: 'light', label: '浅色' },
  { id: 'dark', label: '深色' },
];

export const SettingsPane: React.FC<SettingsPaneProps> = ({
  state, subTab, hasNewUpdate, isUpdateBusy, isApplyingUpdate, pendingUpdateConfirm,
  isClaudeActiveForUpdate, isSwitchingNode, isSwitchingAgNode, dedicatedPortInput, agDedicatedPortInput,
  copiedAgIp, copiedAgProxy, updateFeedback, claudeFeedback, agFeedback,
  onBack, onSelectSubTab, onUpdateConfig, onUpdateClaudeConfig, onToggleForceIpv4,
  onChangeDedicatedPortInput, onSaveDedicatedPort, onClearClaudeExePath, onBrowseClaudeExePath,
  onChangeAgDedicatedPortInput, onSaveAgDedicatedPort, onClearAgExePath, onBrowseAgExePath,
  onCopyAgIp, onCopyAgProxyUrl, onClearLogs, onOpenReleasePage, onCheckForUpdates,
  onDownloadUpdate, onClickApplyUpdate, onConfirmApplyUpdate, onCancelUpdateConfirm,
}) => {
  const { config, updateState, claudeState, antigravityState: ag, logs } = state;
  const claudeExitIp = claudeState.lockedSessionIp || claudeState.nodeProbe?.claudeTraceIp || claudeState.nodeProbe?.ip;
  const agExitIp = ag.nodeProbe?.ip;

  return (
    <div className="mac-pane settings-pane">
      <div className="mac-settings-bar">
        <button type="button" className="mac-back-btn" onClick={onBack}>
          <ChevronLeft size={16} /><span>返回</span>
        </button>

        <div className="mac-seg" role="tablist">
          <button type="button" className={`mac-seg-item ${subTab === 'general' ? 'active' : ''}`} onClick={() => onSelectSubTab('general')}>
            <span>常规</span>{hasNewUpdate && <span className="status-dot ok" />}
          </button>
          <button type="button" className={`mac-seg-item ${subTab === 'claude' ? 'active' : ''}`} onClick={() => onSelectSubTab('claude')}>
            <span>保护规则</span>
          </button>
          <button type="button" className={`mac-seg-item ${subTab === 'paths' ? 'active' : ''}`} onClick={() => onSelectSubTab('paths')}>
            <span>路径与端口</span>
          </button>
          <button type="button" className={`mac-seg-item ${subTab === 'logs' ? 'active' : ''}`} onClick={() => onSelectSubTab('logs')}>
            <span>记录{logs.length > 0 ? ` (${logs.length})` : ''}</span>
          </button>
        </div>
      </div>

      {subTab === 'general' && (
        <div className="mac-stack">
          <section className="mac-group">
            <div className="mac-row">
              <div className="mac-row-copy">
                <div className="mac-row-label">外观</div>
              </div>
              <div className="mac-seg mac-seg-compact">
                {THEME_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    className={`mac-seg-item ${config.themeMode === opt.id ? 'active' : ''}`}
                    onClick={() => onUpdateConfig({ themeMode: opt.id })}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
            <SettingToggleRow title="开机自动启动" desc="登录系统后自动在后台保持线路与保护" checked={config.autoLaunch} onChange={(v) => onUpdateConfig({ autoLaunch: v })} />
            <SettingToggleRow title="关闭窗口时隐藏到系统托盘" desc="隐藏主窗口，不影响后台正在运行的线路" checked={config.closeToTray} onChange={(v) => onUpdateConfig({ closeToTray: v })} />
            <SettingToggleRow title="保护提醒声音" desc="线路中断或自动暂停 Claude 时播放提示音" checked={config.alertSoundEnabled} onChange={(v) => onUpdateConfig({ alertSoundEnabled: v })} />
          </section>

          <div className="mac-section">
            <div className="mac-section-label">软件更新</div>
            <section className="mac-group">
              <div className="mac-row">
                <div className="mac-row-copy">
                  <div className="mac-row-label">AI 专线 · v{updateState.currentVersion}</div>
                  <div className="mac-row-sub tnum">
                    {updateState.lastCheckedAt ? `上次检查 ${formatTime(updateState.lastCheckedAt)}` : '点击右侧检查新版本'}
                  </div>
                </div>
                <div className="mac-action-pair">
                  <button type="button" className="mac-btn mac-btn-secondary mac-btn-sm" onClick={onOpenReleasePage} title="在浏览器查看发布页">
                    <ExternalLink size={12} /><span>GitHub</span>
                  </button>
                  <button type="button" className="mac-btn mac-btn-secondary mac-btn-sm" disabled={isUpdateBusy} onClick={onCheckForUpdates}>
                    <RefreshCw size={12} className={updateState.status === 'checking' ? 'spin' : ''} />
                    <span>{updateState.status === 'checking' ? '检查中…' : '检查更新'}</span>
                  </button>
                </div>
              </div>

              {(updateFeedback || updateState.error) && (
                <div className="mac-row-inset">
                  <FeedbackBanner feedback={updateFeedback || (updateState.error ? { ok: false, text: updateState.error } : null)} />
                </div>
              )}

              {hasNewUpdate && (
                <div className="mac-row-inset">
                  <UpdateReleaseCard
                    inModal={false} hasNewUpdate={hasNewUpdate} updateState={updateState}
                    isApplyingUpdate={isApplyingUpdate} isUpdateBusy={isUpdateBusy}
                    pendingUpdateConfirm={pendingUpdateConfirm} isClaudeActiveForUpdate={isClaudeActiveForUpdate}
                    onConfirmApplyUpdate={onConfirmApplyUpdate} onCancelUpdateConfirm={onCancelUpdateConfirm}
                    onOpenReleasePage={onOpenReleasePage} onClickApplyUpdate={onClickApplyUpdate} onDownloadUpdate={onDownloadUpdate}
                  />
                </div>
              )}

              <SettingToggleRow title="自动检查新版本" desc="打开软件时自动检测并准备更新" checked={config.autoCheckUpdates} onChange={(v) => onUpdateConfig({ autoCheckUpdates: v })} />
              <SettingToggleRow title="更新下载加速" desc="直连缓慢时自动使用加速线路下载" checked={config.useUpdateMirrorFallback} onChange={(v) => onUpdateConfig({ useUpdateMirrorFallback: v })} />
            </section>
          </div>
        </div>
      )}

      {subTab === 'claude' && (
        <div className="mac-stack">
          {claudeFeedback && !claudeFeedback.ok && <FeedbackBanner feedback={claudeFeedback} />}
          <section className="mac-group">
            <SettingToggleRow
              title="阻止未受保护时打开 Claude"
              desc="防止忘记开线路或时区不一致时从外部误开 Claude 暴露真实地区"
              checked={config.claudeExclusiveGuard}
              onChange={(v) => onUpdateClaudeConfig({ claudeExclusiveGuard: v })}
            />
            <SettingToggleRow
              title="出口 IP 变化时自动暂停"
              desc="若线路中途跳变 IP 立即关闭 Claude 防止风控（动态 IP 线路可关闭）"
              checked={config.claudeLockExitIp}
              onChange={(v) => onUpdateClaudeConfig({ claudeLockExitIp: v })}
            />
            <SettingToggleRow
              title="仅使用 IPv4 连接"
              desc="避免部分线路在 IPv4 与 IPv6 之间来回切换触发风控"
              checked={config.claudeForceIpv4}
              disabled={isSwitchingNode}
              onChange={onToggleForceIpv4}
            />
            <div className="mac-row">
              <div className="mac-row-copy">
                <div className="mac-row-label">后台安全检查频率</div>
                <div className="mac-row-sub">Claude 运行期间自动复查线路与时区的间隔</div>
              </div>
              <select
                className="mac-select"
                value={config.heartbeatIntervalSec}
                onChange={(e) => onUpdateConfig({ heartbeatIntervalSec: Number(e.target.value) })}
              >
                <option value={5}>每 5 秒</option>
                <option value={10}>每 10 秒</option>
                <option value={15}>每 15 秒（推荐）</option>
                <option value={30}>每 30 秒</option>
                <option value={60}>每 60 秒</option>
              </select>
            </div>
          </section>
          <div className="mac-footnote">以上保护规则默认已按最安全方式开启，日常使用无需更改。</div>
        </div>
      )}

      {subTab === 'paths' && (
        <div className="mac-stack">
          {(claudeFeedback && !claudeFeedback.ok) || (agFeedback && !agFeedback.ok) ? (
            <FeedbackBanner feedback={claudeFeedback && !claudeFeedback.ok ? claudeFeedback : agFeedback} />
          ) : null}

          <div className="mac-section">
            <div className="mac-section-label">Claude</div>
            <section className="mac-group">
              <PortAndExeSettings
                exeLabel="桌面版安装位置"
                customExePath={config.claudeExePath}
                detectedExePath={claudeState.detectedExePath}
                missingTitle="未检测到 Claude 桌面版"
                missingHint="未检测到桌面版，可点击右侧手动指定"
                onClearExe={onClearClaudeExePath}
                onBrowseExe={onBrowseClaudeExePath}
                portLabel="本地代理端口"
                portInput={dedicatedPortInput}
                portBusy={isSwitchingNode}
                onPortChange={onChangeDedicatedPortInput}
                onSavePort={onSaveDedicatedPort}
                extraMeta={claudeExitIp ? <span className="tnum">当前出口 IP：<code>{claudeExitIp}</code></span> : null}
              />
            </section>
          </div>

          <div className="mac-section">
            <div className="mac-section-label">Antigravity</div>
            <section className="mac-group">
              <PortAndExeSettings
                exeLabel="桌面版安装位置"
                customExePath={config.antigravityExePath}
                detectedExePath={ag.detectedExePath}
                missingTitle="未检测到 Antigravity.exe"
                missingHint="未检测到桌面版，可点击右侧手动指定"
                onClearExe={onClearAgExePath}
                onBrowseExe={onBrowseAgExePath}
                portLabel="本地代理端口"
                portInput={agDedicatedPortInput}
                portBusy={isSwitchingAgNode}
                onPortChange={onChangeAgDedicatedPortInput}
                onSavePort={onSaveAgDedicatedPort}
                extraMeta={
                  <span className="mac-copy-pills">
                    {agExitIp && (
                      <button type="button" className="mac-copy-pill" onClick={onCopyAgIp} title="复制当前出口 IP">
                        {copiedAgIp ? <Check size={11} /> : <Copy size={11} />}
                        <span>IP: {agExitIp}</span>
                      </button>
                    )}
                    <button type="button" className="mac-copy-pill" onClick={onCopyAgProxyUrl} title="复制本地 HTTP 代理地址">
                      {copiedAgProxy ? <Check size={11} /> : <Copy size={11} />}
                      <span>127.0.0.1:{config.antigravityDedicatedPort}</span>
                    </button>
                  </span>
                }
              />
            </section>
          </div>
        </div>
      )}

      {subTab === 'logs' && (
        <div className="mac-section">
          <div className="mac-logs-hdr">
            <span className="mac-section-label">最近活动记录</span>
            {logs.length > 0 && (
              <button type="button" className="mac-link-btn danger" onClick={onClearLogs}>
                <Trash2 size={12} /><span>清空</span>
              </button>
            )}
          </div>
          <section className="mac-group mac-logs-group">
            {logs.length === 0 ? (
              <div className="mac-logs-empty">暂无活动记录</div>
            ) : (
              logs.map((item) => (
                <div key={item.id} className={`mac-row mac-log-row level-${item.level}`}>
                  <span className="mac-log-msg">{item.message}</span>
                  <span className="mac-log-time tnum">{formatTime(item.timestamp)}</span>
                </div>
              ))
            )}
          </section>
        </div>
      )}
    </div>
  );
};
