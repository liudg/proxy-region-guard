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
    <div className={`mac-update-box ${inModal ? 'in-modal' : ''}`}>
      <div className="mac-update-top">
        <div className="mac-update-ver tnum">
          <span className="ver-old">v{updateState.currentVersion}</span>
          <span className="ver-arrow">→</span>
          <span className="ver-new">v{updateState.latestVersion}</span>
          {pubDate && <span className="ver-date">{pubDate}</span>}
        </div>
        <div className="mac-update-tags">
          {updateState.downloadTotalBytes ? (
            <span className="mac-pill-tag is-muted tnum">{formatBytes(updateState.downloadTotalBytes)}</span>
          ) : null}
          {updateState.signatureVerified && (
            <span className="mac-pill-tag is-ok"><ShieldCheck size={11} /><span>官方验证</span></span>
          )}
        </div>
      </div>

      <div className="mac-update-notes">{updateState.releaseNotes || '暂无版本更新说明'}</div>

      {updateState.status === 'downloading' && (
        <div className="mac-update-progress">
          <div className="mac-progress-track">
            <div className="mac-progress-fill" style={{ width: `${Math.max(2, updateState.progressPercent ?? 0)}%` }} />
          </div>
          <div className="mac-progress-meta tnum">
            <span>正在下载新版本…</span>
            <span>{updateState.progressPercent ?? 0}% ({formatBytes(updateState.downloadedBytes)} / {formatBytes(updateState.downloadTotalBytes)})</span>
          </div>
        </div>
      )}

      {pendingUpdateConfirm && isClaudeActiveForUpdate && (
        <InlineConfirmBar
          message="Claude 正在运行中。重启安装新版本前将先安全关闭 Claude（不影响运行中的 Antigravity），更新完成后自动重开 AI 专线。"
          confirmLabel="关闭 Claude 并更新"
          disabled={applying}
          onConfirm={onConfirmApplyUpdate}
          onCancel={onCancelUpdateConfirm}
        />
      )}

      <div className="mac-update-actions">
        {!updateState.isPackaged ? (
          <button type="button" className="mac-btn mac-btn-primary" onClick={onOpenReleasePage}>
            <ExternalLink size={13} /><span>前往下载新版本</span>
          </button>
        ) : updateState.status === 'downloaded' || updateState.status === 'applying' ? (
          <button type="button" className="mac-btn mac-btn-primary" disabled={applying} onClick={onClickApplyUpdate}>
            <Rocket size={13} /><span>{applying ? '正在重启更新…' : `立即重启更新至 v${updateState.latestVersion}`}</span>
          </button>
        ) : updateState.status === 'downloading' ? (
          <button type="button" className="mac-btn mac-btn-primary" disabled>
            <RefreshCw className="spin" size={13} /><span>正在下载更新…</span>
          </button>
        ) : updateState.status === 'checking' ? (
          <button type="button" className="mac-btn mac-btn-primary" disabled>
            <RefreshCw className="spin" size={13} /><span>正在获取版本信息…</span>
          </button>
        ) : (
          <button type="button" className="mac-btn mac-btn-primary" disabled={isUpdateBusy} onClick={onDownloadUpdate}>
            <Download size={13} /><span>{updateState.status === 'error' ? '重新下载' : '下载新版本'} ({formatBytes(updateState.downloadTotalBytes)})</span>
          </button>
        )}
        {inModal && onCloseModal && (
          <button type="button" className="mac-btn mac-btn-secondary" disabled={applying} onClick={onCloseModal}>稍后</button>
        )}
      </div>
    </div>
  );
};

export const UpdateModalDialog: React.FC<Omit<UpdateReleaseCardProps, 'inModal'> & {
  open: boolean;
  updateFeedback: FeedbackMessage | null;
  onCloseModal: () => void;
  onCheckForUpdates: () => void;
}> = ({
  open, updateFeedback, onCloseModal, onCheckForUpdates, ...cardProps
}) => {
  if (!open) return null;
  const { hasNewUpdate, updateState, isApplyingUpdate, isUpdateBusy, onOpenReleasePage } = cardProps;
  const applying = isApplyingUpdate || updateState.status === 'applying';
  return (
    <div className="mac-sheet-mask" onMouseDown={(e) => { if (e.target === e.currentTarget && !applying) onCloseModal(); }}>
      <div className="mac-node-sheet mac-update-sheet" role="dialog" aria-modal="true">
        <div className="mac-sheet-header">
          <div className="mac-update-modal-title">
            <Sparkles size={14} />
            <strong>{hasNewUpdate ? (updateState.status === 'downloaded' || updateState.status === 'applying' ? '新版本已就绪' : '发现新版本') : '软件更新'}</strong>
          </div>
          <div className="mac-sheet-header-actions">
            <button type="button" className="mac-link-btn" onClick={onOpenReleasePage} title="查看 GitHub 发布页">
              <ExternalLink size={12} /><span>GitHub</span>
            </button>
            <button type="button" className="mac-btn-icon mac-btn-icon-sm" disabled={applying} onClick={onCloseModal} title="关闭">
              <X size={14} />
            </button>
          </div>
        </div>

        <div className="mac-update-sheet-body">
          <FeedbackBanner feedback={updateFeedback || (hasNewUpdate && updateState.error ? { ok: false, text: updateState.error } : null)} />

          {hasNewUpdate ? (
            <UpdateReleaseCard inModal={true} onCloseModal={onCloseModal} {...cardProps} />
          ) : (
            <div className="mac-update-empty">
              {updateState.status === 'checking' ? (
                <div className="mac-update-status-row"><RefreshCw className="spin" size={16} /><span>正在检查是否有新版本…</span></div>
              ) : updateState.status === 'error' ? (
                <div className="mac-update-status-row is-err"><AlertTriangle size={16} /><div><strong>检查更新未成功</strong><p>{updateState.error || '网络连接失败，请稍后重试'}</p></div></div>
              ) : updateState.lastSuccessfulCheckAt !== null ? (
                <div className="mac-update-status-row is-ok"><CheckCircle2 size={16} /><div><strong>当前已是最新版本 (v{updateState.currentVersion})</strong>{updateState.lastCheckedAt && <p className="tnum">上次检查于 {formatTime(updateState.lastCheckedAt)}</p>}</div></div>
              ) : (
                <div className="mac-update-status-row"><Info size={16} /><div><strong>AI 专线 v{updateState.currentVersion}</strong><p>点击下方按钮立即检查新版本</p></div></div>
              )}
              <div className="mac-update-actions">
                <button type="button" className="mac-btn mac-btn-primary" disabled={isUpdateBusy} onClick={onCheckForUpdates}>
                  <RefreshCw size={12} className={updateState.status === 'checking' ? 'spin' : ''} />
                  <span>{updateState.status === 'checking' ? '检查中…' : updateState.lastCheckedAt ? '重新检查' : '立即检查'}</span>
                </button>
                <button type="button" className="mac-btn mac-btn-secondary" onClick={onCloseModal}>关闭</button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
