import React, { useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { AppStateSnapshot, PrivateChannelId, PrivateChannelState } from '../shared/types';

export const PrivateKernelStatus: React.FC<{
  channel: PrivateChannelId;
  state: PrivateChannelState;
  hasActiveSessions?: boolean;
  onState: (snapshot: AppStateSnapshot) => void;
}> = React.memo(({ channel, state, hasActiveSessions = false, onState }) => {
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

  const combinedErr = error || state.error || state.verificationError;
  const needsNotice =
    state.phase === 'starting' ||
    state.phase === 'recovering' ||
    state.phase === 'error' ||
    state.sourceStatus === 'changed' ||
    (state.sourceStatus === 'missing' && Boolean(state.nodeName)) ||
    (state.sourceStatus === 'unknown' && Boolean(state.sourceError)) ||
    Boolean(combinedErr) ||
    pendingUpdate !== null;

  if (!needsNotice) return null;

  return (
    <div className={`channel-notice-box ${combinedErr || state.phase === 'error' ? 'is-error' : ''}`}>
      {(state.phase === 'starting' || state.phase === 'recovering') && (
        <div className="channel-notice-row">
          <RefreshCw size={13} className="spin" />
          <span>{state.phase === 'starting' ? '正在连接所选线路...' : `线路短暂断开，正在自动重连（${state.restartAttempts}/3）...`}</span>
        </div>
      )}

      {(state.phase === 'error' || combinedErr) && (
        <div className="channel-notice-row">
          <AlertTriangle size={14} className="notice-err-icon" />
          <span className="channel-notice-err-text">{combinedErr || '线路服务未能正常连接'}</span>
          {state.nodeName && (
            <button type="button" className="btn-secondary btn-compact" disabled={btnDisabled} onClick={() => trigger(false)}>
              重新连接
            </button>
          )}
        </div>
      )}

      {state.sourceStatus === 'changed' && (
        <div className="channel-notice-row">
          <span>Clash 订阅中的该线路配置有更新（当前仍保持原有稳定连接）</span>
          <button type="button" className="btn-secondary btn-compact" disabled={btnDisabled} onClick={() => trigger(true)}>
            同步最新配置
          </button>
        </div>
      )}

      {state.sourceStatus === 'missing' && state.nodeName && (
        <div className="channel-notice-row muted">
          <span>原订阅已移除该线路，当前继续使用已保存的线路配置</span>
        </div>
      )}

      {state.sourceStatus === 'unknown' && state.sourceError && (
        <div className="channel-notice-row muted">
          <span>订阅状态检查未完成：{state.sourceError}</span>
        </div>
      )}

      {pendingUpdate !== null && (
        <div className="channel-notice-confirm">
          <span>{pendingUpdate ? '同步最新线路配置' : '重新连接线路'}前，将先安全关闭当前运行中的 Claude，是否继续？</span>
          <div className="channel-notice-confirm-btns">
            <button type="button" className="btn-confirm-cancel" disabled={busy} onClick={() => setPendingUpdate(null)}>取消</button>
            <button type="button" className="btn-confirm-danger" disabled={busy} onClick={() => void execute(pendingUpdate)}>确认继续</button>
          </div>
        </div>
      )}
    </div>
  );
});
