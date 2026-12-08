import React, { useState } from 'react';
import { AppStateSnapshot, PrivateChannelId, PrivateChannelState } from '../shared/types';

const phases: Record<PrivateChannelState['phase'], string> = {
  idle: '尚未选择节点',
  starting: '正在启动',
  ready: '专属通道就绪',
  recovering: '正在自动恢复',
  error: '通道异常',
};

export const PrivateKernelStatus: React.FC<{
  channel: PrivateChannelId;
  state: PrivateChannelState;
  hasActiveSessions?: boolean;
  onState: (snapshot: AppStateSnapshot) => void;
}> = ({ channel, state, hasActiveSessions = false, onState }) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingUpdateAction, setPendingUpdateAction] = useState<boolean | null>(null);

  const executeAction = async (update: boolean) => {
    setPendingUpdateAction(null);
    setBusy(true);
    setError(null);
    try {
      onState(
        await (update
          ? window.guardAPI.applyNodeUpdate(channel)
          : window.guardAPI.restartPrivateKernel(channel))
      );
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };

  const handleClickAction = (update: boolean) => {
    if (channel === 'claude' && hasActiveSessions) {
      setPendingUpdateAction(update);
      return;
    }
    void executeAction(update);
  };

  return (
    <div className="private-kernel-status">
      <div className="private-kernel-status-row">
        <strong>{phases[state.phase]}</strong>
        {state.port && <span>本地监听 127.0.0.1:{state.port}</span>}
        {state.nodeName && (
          <button
            className="btn-secondary"
            disabled={busy || state.phase === 'starting' || state.phase === 'recovering'}
            onClick={() => handleClickAction(false)}
          >
            重新启动通道
          </button>
        )}
      </div>
      {state.phase === 'recovering' && <p>自动恢复中（{state.restartAttempts}/3）</p>}
      {state.sourceStatus === 'changed' && (
        <div className="private-kernel-status-row">
          <span>订阅节点已更新，当前仍用已保存副本</span>
          <button
            className="btn-secondary"
            disabled={busy || state.phase === 'starting' || state.phase === 'recovering'}
            onClick={() => handleClickAction(true)}
          >
            应用节点更新
          </button>
        </div>
      )}
      {pendingUpdateAction !== null && (
        <div className="private-kernel-status-row">
          <span>
            {pendingUpdateAction
              ? '应用节点更新将先安全关闭当前运行中的全部 Claude 会话，确认继续？'
              : '重新启动通道将先安全关闭当前运行中的全部 Claude 会话，确认继续？'}
          </span>
          <button
            className="btn-confirm-danger"
            disabled={busy}
            onClick={() => void executeAction(pendingUpdateAction)}
          >
            确认继续
          </button>
          <button
            className="btn-confirm-cancel"
            disabled={busy}
            onClick={() => setPendingUpdateAction(null)}
          >
            取消
          </button>
        </div>
      )}
      {state.sourceStatus === 'missing' && state.nodeName && (
        <p>原订阅节点已移除，当前仍用已保存副本</p>
      )}
      {state.sourceStatus === 'unknown' && state.sourceError && (
        <p>订阅检查失败：{state.sourceError}</p>
      )}
      {(error || state.error || state.verificationError) && (
        <p role="alert" className="private-kernel-error">
          {error || state.error || state.verificationError}
        </p>
      )}
    </div>
  );
};
