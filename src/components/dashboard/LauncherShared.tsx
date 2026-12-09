import React, { useEffect } from 'react';
import { AlertTriangle, Check, FolderOpen, ShieldAlert } from 'lucide-react';
import { ClashRuntimeInfo, CliCommandStatusItem } from '../../shared/types';
import { FeedbackMessage } from './dashboardTypes';

export const FeedbackBanner: React.FC<{ feedback: FeedbackMessage | null; className?: string }> = ({ feedback, className = '' }) =>
  feedback ? (
    <div className={`mac-notice ${feedback.ok ? 'is-ok' : 'is-err'} ${className}`.trim()}>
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
  <div className="mac-inline-confirm">
    <div className="mac-inline-confirm-text"><AlertTriangle size={14} /><span>{message}</span></div>
    <div className="mac-inline-confirm-actions">
      <button type="button" className="mac-btn mac-btn-secondary mac-btn-sm" disabled={disabled} onClick={onCancel}>取消</button>
      <button type="button" className="mac-btn mac-btn-danger mac-btn-sm" disabled={disabled} onClick={onConfirm}>{confirmLabel}</button>
    </div>
  </div>
);

export const ConfirmAlertDialog: React.FC<{
  open: boolean;
  title: string;
  message: string;
  confirmLabel: string;
  destructive?: boolean;
  disabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({ open, title, message, confirmLabel, destructive = true, disabled, onConfirm, onCancel }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !disabled) onCancel(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, disabled, onCancel]);

  if (!open) return null;
  return (
    <div className="mac-sheet-mask center" onMouseDown={(e) => { if (e.target === e.currentTarget && !disabled) onCancel(); }}>
      <div className="mac-alert-dialog" role="alertdialog" aria-modal="true">
        <div className="mac-alert-title">{title}</div>
        <p className="mac-alert-desc">{message}</p>
        <div className="mac-alert-actions">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={disabled} onClick={onCancel}>取消</button>
          <button
            type="button"
            className={`mac-btn ${destructive ? 'mac-btn-danger' : 'mac-btn-primary'}`}
            disabled={disabled}
            onClick={onConfirm}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};

export const ClashPrerequisiteNotices: React.FC<{
  clashInfo: ClashRuntimeInfo;
  hasSelectedNode: boolean;
}> = ({ clashInfo, hasSelectedNode }) => (
  <>
    {clashInfo.tunEnabled === true && (
      <div className="mac-notice is-warn">
        <ShieldAlert size={14} />
        <span>检测到 Clash Verge 开启了<strong>虚拟网卡 (TUN)</strong>，请先在 Clash 中关闭以免干扰专属线路。</span>
      </div>
    )}
    {clashInfo.availableNodes.length === 0 && !hasSelectedNode && (
      <div className="mac-notice is-warn">
        <AlertTriangle size={14} />
        <span>暂未读取到可用线路，请先在 <strong>Clash Verge</strong> 中导入订阅。</span>
      </div>
    )}
    {clashInfo.catalogErrors.map((err) => (
      <div className="mac-notice is-warn" key={err}>
        <AlertTriangle size={14} />
        <span>读取本地订阅失败：{err}</span>
      </div>
    ))}
  </>
);

export const SettingToggleRow: React.FC<{
  title: string;
  desc?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}> = ({ title, desc, checked, disabled, onChange }) => (
  <div className="mac-row">
    <div className="mac-row-copy">
      <div className="mac-row-label">{title}</div>
      {desc && <div className="mac-row-sub">{desc}</div>}
    </div>
    <input type="checkbox" className="mac-switch" disabled={disabled} checked={checked} onChange={(e) => onChange(e.target.checked)} />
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
  <>
    <div className="mac-row">
      <div className="mac-row-copy">
        <div className="mac-row-label-line">
          <span className="mac-row-label">{exeLabel}</span>
          {customExePath && (
            <button type="button" className="mac-link-btn" onClick={onClearExe}>恢复自动识别</button>
          )}
        </div>
        <div className="mac-row-sub ellipsis" title={detectedExePath || missingTitle}>
          {detectedExePath || missingHint}
        </div>
      </div>
      <button type="button" className="mac-btn mac-btn-secondary" onClick={onBrowseExe}>
        <FolderOpen size={13} /><span>更改…</span>
      </button>
    </div>

    <div className="mac-row">
      <div className="mac-row-copy">
        <div className="mac-row-label">{portLabel}</div>
        {extraMeta && <div className="mac-row-sub mac-row-extra">{extraMeta}</div>}
      </div>
      <div className="mac-port-editor">
        <span className="mac-port-prefix">127.0.0.1:</span>
        <input
          type="number"
          className="mac-port-input"
          min={1024}
          max={65535}
          value={portInput}
          onChange={(e) => onPortChange(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') onSavePort(); }}
        />
        <button type="button" className="mac-btn mac-btn-secondary" disabled={portBusy} onClick={onSavePort}>保存</button>
      </div>
    </div>
  </>
);

export const CliStatusBadge: React.FC<{ item: CliCommandStatusItem; showWhenDetected?: boolean }> = ({
  item, showWhenDetected = false,
}) => {
  if (item.shadowedByPath) {
    return (
      <span className="mac-pill-tag is-warn" title={`被系统其他目录中的 ${item.shadowedByPath} 遮挡，建议以管理员身份运行自动修复`}>
        路径被遮挡
      </span>
    );
  }
  if (!item.detectedTargetPath) {
    return (
      <span className="mac-pill-tag is-muted" title={`本机尚未检测到安装 ${item.command}，安装后会自动生效`}>
        未安装
      </span>
    );
  }
  return showWhenDetected ? <span className="mac-pill-tag is-muted">已安装</span> : null;
};
