import React from 'react';
import { AlertTriangle, Check, ChevronDown, ChevronUp, FolderOpen } from 'lucide-react';
import { CliCommandStatusItem } from '../../shared/types';
import { FeedbackMessage } from './dashboardTypes';

export const FeedbackBanner: React.FC<{ feedback: FeedbackMessage | null; className?: string }> = ({ feedback, className = '' }) =>
  feedback ? (
    <div className={`locale-feedback ${feedback.ok ? 'ok' : 'err'} ${className}`.trim()}>
      {feedback.ok ? <Check size={14} /> : <AlertTriangle size={14} />}
      <span>{feedback.text}</span>
    </div>
  ) : null;

export const InlineConfirmBar: React.FC<{
  message: string;
  confirmLabel: string;
  disabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({ message, confirmLabel, disabled, onConfirm, onCancel }) => (
  <div className="inline-confirm-bar">
    <div className="confirm-bar-text"><AlertTriangle size={15} /><span>{message}</span></div>
    <div className="confirm-bar-actions">
      <button type="button" className="btn-confirm-danger" disabled={disabled} onClick={onConfirm}>{confirmLabel}</button>
      <button type="button" className="btn-confirm-cancel" disabled={disabled} onClick={onCancel}>取消</button>
    </div>
  </div>
);

export const SettingToggleRow: React.FC<{
  title: string;
  desc: string;
  checked: boolean;
  disabled?: boolean;
  noBorder?: boolean;
  onChange: (checked: boolean) => void;
}> = ({ title, desc, checked, disabled, noBorder, onChange }) => (
  <div className={`setting-row ${noBorder ? 'no-border-bottom' : ''}`.trim()}>
    <div><strong>{title}</strong><p>{desc}</p></div>
    <input type="checkbox" className="toggle-switch" disabled={disabled} checked={checked} onChange={(e) => onChange(e.target.checked)} />
  </div>
);

export const CollapsibleSettingsCard: React.FC<{
  icon: React.ReactNode;
  title: string;
  badgeText: string;
  expanded: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}> = ({ icon, title, badgeText, expanded, onToggle, children }) => (
  <section className={`panel-card collapsible-card ${expanded ? 'expanded' : 'collapsed'}`}>
    <div
      className="panel-card-header collapsible-header" role="button" tabIndex={0} onClick={onToggle}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onToggle(); } }}
    >
      <div className="panel-title">{icon}<span>{title}</span></div>
      <div className="collapsible-header-right">
        <span className="mini-badge neutral">{badgeText}</span>
        <span className="collapse-chevron">{expanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}</span>
      </div>
    </div>
    {expanded && <div className="collapsible-body">{children}</div>}
  </section>
);

export const PortAndExeSettings: React.FC<{
  portLabel: string;
  portInput: string;
  portBusy: boolean;
  onPortChange: (val: string) => void;
  onSavePort: () => void;
  exeLabel: string;
  customExePath: string;
  detectedExePath: string | null;
  missingTitle: string;
  missingHint: string;
  onClearExe: () => void;
  onBrowseExe: () => void;
}> = ({ portLabel, portInput, portBusy, onPortChange, onSavePort, exeLabel, customExePath, detectedExePath, missingTitle, missingHint, onClearExe, onBrowseExe }) => (
  <>
    <div className="claude-exe-path-box">
      <div className="exe-path-header"><span>{portLabel}</span></div>
      <div className="exe-path-row">
        <code className="exe-path-code">127.0.0.1 :</code>
        <input type="number" className="dedicated-port-input" min={1024} max={65535} value={portInput} onChange={(e) => onPortChange(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') onSavePort(); }} />
        <button className="btn-save-inline" disabled={portBusy} onClick={onSavePort}><span>保存端口</span></button>
      </div>
    </div>
    <div className="claude-exe-path-box">
      <div className="exe-path-header">
        <span>{exeLabel}</span>
        {customExePath && <button className="btn-link-clear" onClick={onClearExe}>恢复自动探测</button>}
      </div>
      <div className="exe-path-row">
        <code className="exe-path-code ellipsis" title={detectedExePath || missingTitle}>{detectedExePath || missingHint}</code>
        <button className="btn-save-inline" onClick={onBrowseExe}><FolderOpen size={13} /><span>浏览...</span></button>
      </div>
    </div>
  </>
);

export const CliStatusBadge: React.FC<{ item: CliCommandStatusItem; detectedLabel?: string; missingLabel?: string }> = ({
  item, detectedLabel = '已识别', missingLabel = '未安装',
}) => (
  <span
    className={`mini-badge ${item.shadowedByPath ? 'warn-badge' : item.detectedTargetPath ? 'neutral' : 'warn-badge'}`}
    title={item.shadowedByPath ? `被系统 PATH 中的 ${item.shadowedByPath} 优先遮蔽` : item.detectedTargetPath || `尚未在本机 PATH 中检测到 ${item.command}，安装后自动生效`}
  >
    {item.shadowedByPath ? '路径被遮蔽' : item.detectedTargetPath ? detectedLabel : missingLabel}
  </span>
);
