import React, { useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { AppStateSnapshot, PrivateChannelId, PrivateChannelState } from '../shared/types';
import { InlineConfirmBar } from './dashboard/LauncherShared';

export const PrivateKernelStatus: React.FC<{
  channel: PrivateChannelId;
  state: PrivateChannelState;
  hasActiveSessions?: boolean;
  hidePhaseNotices?: boolean;
  onState: (snapshot: AppStateSnapshot) => void;
}> = React.memo(({ channel, state, hasActiveSessions = false, hidePhaseNotices = false, onState }) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingUpdate, setPendingUpdate] = useState<boolean | null>(null);
  const btnDisabled = busy || state.phase === 'starting' || state.phase === 'recovering';

  const execute = async (update: boolean) => {
    setPendingUpdate(null);
    setBusy(true);
    setError(null);
    try {
      onState(await (update ? window.guardAPI.applyNodeUpdate(channel) : window.guardAPI.restartPrivateKernel(channel)));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const trigger = (update: boolean) => (channel === 'claude' && hasActiveSessions ? setPendingUpdate(update) : void execute(update));

  const showTransition = !hidePhaseNotices && (state.phase === 'starting' || state.phase === 'recovering');
  const combinedErr = hidePhaseNotices ? error : (error || state.error || state.verificationError);
  const showError = Boolean(combinedErr) || (!hidePhaseNotices && state.phase === 'error');
  const needsNotice =
    showTransition ||
    showError ||
    state.sourceStatus === 'changed' ||
    (state.sourceStatus === 'missing' && Boolean(state.nodeName)) ||
    (state.sourceStatus === 'unknown' && Boolean(state.sourceError)) ||
    pendingUpdate !== null;

  if (!needsNotice) return null;

  return (
    <div className={`mac-kernel-notice ${showError ? 'is-err' : ''}`}>
      {showTransition && (
        <div className="mac-kernel-row">
          <RefreshCw size={13} className="spin" />
          <span>{state.phase === 'starting' ? '正在连接所选线路…' : `线路短暂断开，正在自动重连（${state.restartAttempts}/3）…`}</span>
        </div>
      )}

      {showError && (
        <div className="mac-kernel-row">
          <AlertTriangle size={13} className="mac-kernel-err-icon" />
          <span className="mac-kernel-err-text">{combinedErr || '线路服务未能正常连接'}</span>
          {state.nodeName && (
            <button type="button" className="mac-btn mac-btn-secondary mac-btn-sm" disabled={btnDisabled} onClick={() => trigger(false)}>
              重新连接
            </button>
          )}
        </div>
      )}

      {state.sourceStatus === 'changed' && (
        <div className="mac-kernel-row">
          <span>Clash 订阅中的该线路配置有更新（当前保持原稳定连接）</span>
          <button type="button" className="mac-btn mac-btn-secondary mac-btn-sm" disabled={btnDisabled} onClick={() => trigger(true)}>
            同步最新配置
          </button>
        </div>
      )}

      {state.sourceStatus === 'missing' && state.nodeName && (
        <div className="mac-kernel-row muted">
          <span>原订阅已移除该线路，当前继续使用已保存的线路配置</span>
        </div>
      )}

      {state.sourceStatus === 'unknown' && state.sourceError && (
        <div className="mac-kernel-row muted">
          <span>订阅状态检查未完成：{state.sourceError}</span>
        </div>
      )}

      {pendingUpdate !== null && (
        <InlineConfirmBar
          message={`${pendingUpdate ? '同步最新线路配置' : '重新连接线路'}前，将先安全关闭当前运行中的 Claude，是否继续？`}
          confirmLabel="确认继续"
          disabled={busy}
          onConfirm={() => void execute(pendingUpdate)}
          onCancel={() => setPendingUpdate(null)}
        />
      )}
    </div>
  );
});
