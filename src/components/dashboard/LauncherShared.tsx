import React from 'react';
import { AlertTriangle, Check, FolderOpen, ShieldAlert } from 'lucide-react';
import { ClashRuntimeInfo, CliCommandStatusItem } from '../../shared/types';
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
      <button type="button" className="btn-confirm-cancel" disabled={disabled} onClick={onCancel}>取消</button>
      <button type="button" className="btn-confirm-danger" disabled={disabled} onClick={onConfirm}>{confirmLabel}</button>
    </div>
  </div>
);

export const ClashPrerequisiteNotices: React.FC<{
  clashInfo: ClashRuntimeInfo;
  hasSelectedNode: boolean;
}> = ({ clashInfo, hasSelectedNode }) => (
  <>
    {clashInfo.tunEnabled === true && (
      <div className="prereq-warn-banner">
        <ShieldAlert size={15} />
        <span>检测到 Clash Verge 开启了<strong>虚拟网卡 (TUN)</strong>，请先在 Clash 中将其关闭，以免干扰固定线路。</span>
      </div>
    )}
    {clashInfo.availableNodes.length === 0 && !hasSelectedNode && (
      <div className="prereq-warn-banner">
        <AlertTriangle size={15} />
        <span>暂未读取到可用线路，请先打开 <strong>Clash Verge</strong> 导入订阅。</span>
      </div>
    )}
    {clashInfo.catalogErrors.map((err) => (
      <div className="prereq-warn-banner" key={err}>
        <AlertTriangle size={15} />
        <span>读取本地订阅失败：{err}</span>
      </div>
    ))}
  </>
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
    <div className="setting-row-copy"><strong>{title}</strong><p>{desc}</p></div>
    <input type="checkbox" className="toggle-switch" disabled={disabled} checked={checked} onChange={(e) => onChange(e.target.checked)} />
  </div>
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
  extraMeta?: React.ReactNode;
}> = ({
  portLabel, portInput, portBusy, onPortChange, onSavePort,
  exeLabel, customExePath, detectedExePath, missingTitle, missingHint, onClearExe, onBrowseExe, extraMeta,
}) => (
  <div className="path-port-group">
    <div className="claude-exe-path-box">
      <div className="exe-path-header">
        <span>{exeLabel}</span>
        {customExePath && <button type="button" className="btn-link-clear" onClick={onClearExe}>恢复自动识别</button>}
      </div>
      <div className="exe-path-row">
        <code className="exe-path-code ellipsis" title={detectedExePath || missingTitle}>{detectedExePath || missingHint}</code>
        <button type="button" className="btn-save-inline" onClick={onBrowseExe}><FolderOpen size={13} /><span>选择文件...</span></button>
      </div>
    </div>

    <div className="claude-exe-path-box">
      <div className="exe-path-header">
        <span>{portLabel}</span>
        {extraMeta}
      </div>
      <div className="exe-path-row">
        <code className="exe-path-code port-prefix-code">127.0.0.1 :</code>
        <input type="number" className="dedicated-port-input" min={1024} max={65535} value={portInput} onChange={(e) => onPortChange(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') onSavePort(); }} />
        <button type="button" className="btn-save-inline" disabled={portBusy} onClick={onSavePort}><span>保存</span></button>
      </div>
    </div>
  </div>
);

export const CliStatusBadge: React.FC<{ item: CliCommandStatusItem; showWhenDetected?: boolean }> = ({
  item, showWhenDetected = false,
}) => {
  if (item.shadowedByPath) {
    return (
      <span className="mini-badge warn-badge" title={`被系统其他目录中的 ${item.shadowedByPath} 遮挡，建议以管理员身份运行卫士自动修复`}>
        路径被遮挡
      </span>
    );
  }
  if (!item.detectedTargetPath) {
    return (
      <span className="mini-badge neutral" title={`本机尚未检测到安装 ${item.command}，安装后会自动生效`}>
        未安装
      </span>
    );
  }
  return showWhenDetected ? <span className="mini-badge neutral">已安装</span> : null;
};
