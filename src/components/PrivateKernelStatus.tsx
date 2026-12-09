import React, { useState } from 'react';
import { AppStateSnapshot, PrivateChannelId, PrivateChannelState } from '../shared/types';

const PHASES: Record<PrivateChannelState['phase'], string> = {
  idle: '尚未选择节点', starting: '正在启动', ready: '专属通道就绪', recovering: '正在自动恢复', error: '通道异常',
};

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
    setPendingUpdate(null); setBusy(true); setError(null);
    try { onState(await (update ? window.guardAPI.applyNodeUpdate(channel) : window.guardAPI.restartPrivateKernel(channel))); }
    catch (err) { setError(err instanceof Error ? err.message : String(err)); }
    finally { setBusy(false); }
  };

  const trigger = (update: boolean) => (channel === 'claude' && hasActiveSessions ? setPendingUpdate(update) : void execute(update));

  return (
    <div className="private-kernel-status">
      <div className="private-kernel-status-row">
        <strong>{PHASES[state.phase]}</strong>
        {state.port && <span>本地监听 127.0.0.1:{state.port}</span>}
        {state.nodeName && <button className="btn-secondary" disabled={btnDisabled} onClick={() => trigger(false)}>重新启动通道</button>}
      </div>
      {state.phase === 'recovering' && <p>自动恢复中（{state.restartAttempts}/3）</p>}
      {state.sourceStatus === 'changed' && (
        <div className="private-kernel-status-row">
          <span>订阅节点已更新，当前仍用已保存副本</span>
          <button className="btn-secondary" disabled={btnDisabled} onClick={() => trigger(true)}>应用节点更新</button>
        </div>
      )}
      {pendingUpdate !== null && (
        <div className="private-kernel-status-row">
          <span>{pendingUpdate ? '应用节点更新' : '重新启动通道'}将先安全关闭当前运行中的全部 Claude 会话，确认继续？</span>
          <button className="btn-confirm-danger" disabled={busy} onClick={() => void execute(pendingUpdate)}>确认继续</button>
          <button className="btn-confirm-cancel" disabled={busy} onClick={() => setPendingUpdate(null)}>取消</button>
        </div>
      )}
      {state.sourceStatus === 'missing' && state.nodeName && <p>原订阅节点已移除，当前仍用已保存副本</p>}
      {state.sourceStatus === 'unknown' && state.sourceError && <p>订阅检查失败：{state.sourceError}</p>}
      {(error || state.error || state.verificationError) && <p role="alert" className="private-kernel-error">{error || state.error || state.verificationError}</p>}
    </div>
  );
});
