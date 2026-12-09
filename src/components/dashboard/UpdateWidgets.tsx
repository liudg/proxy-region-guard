import React from 'react';
import { AlertTriangle, CheckCircle2, Download, ExternalLink, Info, RefreshCw, Rocket, ShieldCheck, Sparkles, X } from 'lucide-react';
import { UpdateStateSnapshot } from '../../shared/types';
import { FeedbackMessage, formatBytes, formatReleaseDate, formatTime } from './dashboardTypes';
import { FeedbackBanner, InlineConfirmBar } from './LauncherShared';

export interface UpdateReleaseCardProps {
  inModal: boolean;
  hasNewUpdate: boolean;
  updateState: UpdateStateSnapshot;
  isApplyingUpdate: boolean;
  isUpdateBusy: boolean;
  pendingUpdateConfirm: boolean;
  isClaudeActiveForUpdate: boolean;
  onConfirmApplyUpdate: () => void;
  onCancelUpdateConfirm: () => void;
  onOpenReleasePage: () => void;
  onClickApplyUpdate: () => void;
  onDownloadUpdate: () => void;
  onCloseModal?: () => void;
}

export const UpdateReleaseCard: React.FC<UpdateReleaseCardProps> = ({
  inModal, hasNewUpdate, updateState, isApplyingUpdate, isUpdateBusy, pendingUpdateConfirm,
  isClaudeActiveForUpdate, onConfirmApplyUpdate, onCancelUpdateConfirm, onOpenReleasePage,
  onClickApplyUpdate, onDownloadUpdate, onCloseModal,
}) => {
  if (!hasNewUpdate || !updateState.latestVersion) return null;
  const applying = isApplyingUpdate || updateState.status === 'applying';
  const pubDate = updateState.publishedAt ? formatReleaseDate(updateState.publishedAt) : '';

  return (
    <div className={`update-release-box ${inModal ? 'in-modal' : ''}`}>
      <div className="update-release-top">
        <div className="update-version-jump">
          <span className="ver-old">v{updateState.currentVersion}</span><span className="ver-arrow">→</span><span className="ver-new">v{updateState.latestVersion}</span>
          {pubDate && <span className="update-pub-date">{pubDate}</span>}
        </div>
        <div className="update-badges-row">
          {updateState.downloadTotalBytes ? (
            <span className="update-tag mode">{formatBytes(updateState.downloadTotalBytes)}</span>
          ) : null}
          {updateState.signatureVerified && <span className="update-tag verified"><ShieldCheck size={11} /><span>官方验证</span></span>}
        </div>
      </div>

      <div className={`update-notes-box ${inModal ? 'in-modal' : ''}`}>{updateState.releaseNotes || '暂无版本更新说明'}</div>

      {updateState.status === 'downloading' && (
        <div className="update-progress-wrap">
          <div className="update-progress-track"><div className="update-progress-fill" style={{ width: `${Math.max(2, updateState.progressPercent ?? 0)}%` }} /></div>
          <div className="update-progress-meta">
            <span>正在下载新版本...</span>
            <span>{updateState.progressPercent ?? 0}% ({formatBytes(updateState.downloadedBytes)} / {formatBytes(updateState.downloadTotalBytes)})</span>
          </div>
        </div>
      )}

      {pendingUpdateConfirm && isClaudeActiveForUpdate && (
        <InlineConfirmBar
          message="Claude 正在运行中。重启安装新版本前将先安全关闭 Claude（不影响运行中的 Antigravity），并在更新完成后自动重开本软件。"
          confirmLabel="关闭 Claude 并立即更新"
          disabled={applying}
          onConfirm={onConfirmApplyUpdate}
          onCancel={onCancelUpdateConfirm}
        />
      )}

      <div className="update-action-row">
        {!updateState.isPackaged ? (
          <button type="button" className="btn-update-primary" onClick={onOpenReleasePage}><ExternalLink size={14} /><span>前往下载新版本</span></button>
        ) : updateState.status === 'downloaded' || updateState.status === 'applying' ? (
          <button type="button" className="btn-update-ready" disabled={applying} onClick={onClickApplyUpdate}>
            <Rocket size={14} /><span>{applying ? '正在重启完成更新...' : `立即重启更新至 v${updateState.latestVersion}`}</span>
          </button>
        ) : updateState.status === 'downloading' ? (
          <button type="button" className="btn-update-primary" disabled><RefreshCw className="spin" size={14} /><span>正在后台下载更新...</span></button>
        ) : updateState.status === 'checking' ? (
          <button type="button" className="btn-update-primary" disabled><RefreshCw className="spin" size={14} /><span>正在获取版本信息...</span></button>
        ) : (
          <button type="button" className="btn-update-primary" disabled={isUpdateBusy} onClick={onDownloadUpdate}>
            <Download size={14} /><span>{updateState.status === 'error' ? '重新下载更新' : '下载新版本'} ({formatBytes(updateState.downloadTotalBytes)})</span>
          </button>
        )}
        {inModal && onCloseModal && <button type="button" className="btn-update-secondary" disabled={applying} onClick={onCloseModal}>稍后</button>}
      </div>
    </div>
  );
};

export const UpdateModalDialog: React.FC<Omit<UpdateReleaseCardProps, 'inModal'> & { open: boolean; updateFeedback: FeedbackMessage | null; onCloseModal: () => void; onCheckForUpdates: () => void }> = ({
  open, updateFeedback, onCloseModal, onCheckForUpdates, ...cardProps
}) => {
  if (!open) return null;
  const { hasNewUpdate, updateState, isApplyingUpdate, isUpdateBusy, onOpenReleasePage } = cardProps;
  const applying = isApplyingUpdate || updateState.status === 'applying';
  return (
    <div className="update-modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onCloseModal(); }}>
      <div className="update-modal-dialog" role="dialog" aria-modal="true">
        <div className="update-modal-header">
          <div className="panel-title">
            <Sparkles size={15} />
            <span>{hasNewUpdate ? (updateState.status === 'downloaded' || updateState.status === 'applying' ? '新版本已准备好安装' : '发现新版本') : '检查软件更新'}</span>
          </div>
          <div className="update-header-actions">
            <button type="button" className="btn-link-clear" onClick={onOpenReleasePage} title="在浏览器中查看发布页"><ExternalLink size={12} /><span>GitHub</span></button>
            <button type="button" className="update-modal-close" disabled={applying} onClick={onCloseModal} title="关闭"><X size={15} /></button>
          </div>
        </div>

        <FeedbackBanner feedback={updateFeedback || (hasNewUpdate && updateState.error ? { ok: false, text: updateState.error } : null)} />

        {hasNewUpdate ? (
          <UpdateReleaseCard inModal={true} onCloseModal={onCloseModal} {...cardProps} />
        ) : (
          <div className="update-modal-empty">
            {updateState.status === 'checking' ? (
              <div className="update-modal-status-row"><RefreshCw className="spin" size={18} /><span>正在检查是否有新版本...</span></div>
            ) : updateState.status === 'error' ? (
              <div className="update-modal-status-row is-error"><AlertTriangle size={18} /><div><strong>检查更新未成功</strong><p>{updateState.error || '网络连接失败，请稍后重试'}</p></div></div>
            ) : updateState.lastSuccessfulCheckAt !== null ? (
              <div className="update-modal-status-row"><CheckCircle2 size={18} className="pulse-green" /><div><strong>当前已是最新版本 (v{updateState.currentVersion})</strong>{updateState.lastCheckedAt && <p>上次检查于 {formatTime(updateState.lastCheckedAt)}</p>}</div></div>
            ) : (
              <div className="update-modal-status-row"><Info size={18} /><div><strong>当前版本 v{updateState.currentVersion}</strong><p>点击下方按钮可立即检查新版本</p></div></div>
            )}
            <div className="update-action-row">
              <button type="button" className="btn-refresh" disabled={isUpdateBusy} onClick={onCheckForUpdates}>
                <RefreshCw size={13} className={updateState.status === 'checking' ? 'spin' : ''} />
                <span>{updateState.status === 'checking' ? '正在检查...' : updateState.lastCheckedAt ? '重新检查' : '立即检查'}</span>
              </button>
              <button type="button" className="btn-update-secondary" onClick={onCloseModal}>关闭</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
