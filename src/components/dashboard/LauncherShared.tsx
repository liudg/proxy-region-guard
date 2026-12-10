import React, { useEffect } from 'react';
import {
  AlertTriangle, Ban, Check, CheckCircle2, Clock, Copy, FolderOpen, Lock, RefreshCw, ShieldAlert, XCircle,
} from 'lucide-react';
import { ClashRuntimeInfo, CliCommandStatusItem } from '../../shared/types';
import { CountryFlag } from '../CountryFlag';
import { FeedbackMessage } from './dashboardTypes';
import { CheckItemState, HeroStatusModel, StatusTone } from './launcherStatusModel';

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
  confirmTone?: 'danger' | 'warn' | 'primary';
  disabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({ open, title, message, confirmLabel, destructive = true, confirmTone, disabled, onConfirm, onCancel }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !disabled) onCancel(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, disabled, onCancel]);

  if (!open) return null;
  const resolvedTone = confirmTone ?? (destructive ? 'danger' : 'primary');
  const confirmBtnClass = resolvedTone === 'danger' ? 'mac-btn-danger' : resolvedTone === 'warn' ? 'mac-btn-warn' : 'mac-btn-primary';
  return (
    <div className="mac-sheet-mask center" onMouseDown={(e) => { if (e.target === e.currentTarget && !disabled) onCancel(); }}>
      <div className="mac-alert-dialog" role="alertdialog" aria-modal="true">
        <div className="mac-alert-title">{title}</div>
        <p className="mac-alert-desc">{message}</p>
        <div className="mac-alert-actions">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={disabled} onClick={onCancel}>取消</button>
          <button
            type="button"
            className={`mac-btn ${confirmBtnClass}`}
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

function renderBadgeIcon(tone: StatusTone): React.ReactNode {
  if (tone === 'ok') return <CheckCircle2 size={12} />;
  if (tone === 'warn') return <AlertTriangle size={12} />;
  if (tone === 'err') return <Ban size={12} />;
  if (tone === 'checking') return <RefreshCw size={11} className="spin" />;
  return <Lock size={11} />;
}

function renderCheckIcon(state: CheckItemState): React.ReactNode {
  if (state === 'ok') return <CheckCircle2 size={13} className="mac-check-icon is-ok" />;
  if (state === 'warn') return <AlertTriangle size={13} className="mac-check-icon is-warn" />;
  if (state === 'err') return <XCircle size={13} className="mac-check-icon is-err" />;
  if (state === 'checking') return <RefreshCw size={12} className="mac-check-icon is-checking spin" />;
  return <span className="mac-check-dot-muted" aria-hidden="true" />;
}

export const StatusHeroCard: React.FC<{
  model: HeroStatusModel;
  brandIcon: React.ReactNode;
  copiedIp: boolean;
  onCopyIp?: () => void;
  action: React.ReactNode;
}> = ({ model, brandIcon, copiedIp, onCopyIp, action }) => (
  <section className={`mac-status-card tone-${model.tone}`}>
    <div className="mac-status-main">
      <div className="mac-status-left">
        <div className={`mac-hero-badge tone-${model.tone}`}>
          {model.iconKind === 'fluctuate' ? (
            <Clock size={18} />
          ) : model.iconKind === 'checking' ? (
            <RefreshCw size={17} className="spin" />
          ) : model.iconKind === 'error' ? (
            <AlertTriangle size={18} />
          ) : model.iconKind === 'flag' && model.flagCode ? (
            <CountryFlag code={model.flagCode} size="md" />
          ) : (
            brandIcon
          )}
        </div>
        <div className="mac-status-copy">
          <div className="mac-status-meta">
            <span className={`mac-status-badge tone-${model.tone}`}>
              {renderBadgeIcon(model.tone)}
              <span>{model.badgeText}</span>
            </span>
            {model.exitIp && (
              <button
                type="button"
                className={`mac-ip-pill tnum ${model.exitIpLocked ? 'is-locked' : ''}`}
                onClick={onCopyIp}
                title={copiedIp ? '已复制出口 IP' : `${model.exitIpLocked ? '已锁定出口 IP：' : '当前出口 IP：'}${model.exitIp}（点击复制）`}
              >
                {model.exitIpLocked && <Lock size={10} />}
                <span className="ellipsis">{model.exitIp}</span>
                {copiedIp ? <Check size={10} className="mac-ip-copied" /> : <Copy size={10} className="mac-ip-copy-icon" />}
              </button>
            )}
            {model.hoppingIpAlert && (
              <span
                className="mac-pill-tag is-err"
                title={`近 ${model.hoppingIpAlert.sampleCount} 次检测跳变 ${model.hoppingIpAlert.ipChangeCount} 次，共出现 ${model.hoppingIpAlert.distinctIpCount} 个不同出口 IP`}
              >
                反复跳 IP
              </span>
            )}
          </div>
          <div className="mac-status-title">{model.title}</div>
          <div className="mac-status-desc tnum">{model.description}</div>
        </div>
      </div>
      {action && <div className="mac-status-action">{action}</div>}
    </div>

    <div className="mac-check-strip">
      {model.checks.map((item) => (
        <div className={`mac-check-cell state-${item.state}`} key={item.key} title={item.title || `${item.key}：${item.value}`}>
          <div className="mac-check-label">
            {renderCheckIcon(item.state)}
            <span className="ellipsis">{item.key}</span>
          </div>
          <div className={`mac-check-value ellipsis tnum state-${item.state}`}>{item.value}</div>
        </div>
      ))}
    </div>
  </section>
);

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
