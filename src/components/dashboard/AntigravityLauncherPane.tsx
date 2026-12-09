import React from 'react';
import { AlertTriangle, Info, Monitor, Play, RefreshCw, Square } from 'lucide-react';
import { AppStateSnapshot } from '../../shared/types';
import { ClashNodeSelector } from '../ClashNodeSelector';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage } from './dashboardTypes';
import { ClashPrerequisiteNotices, FeedbackBanner } from './LauncherShared';

export interface AntigravityLauncherPaneProps {
  state: AppStateSnapshot;
  isSwitchingAgNode: boolean;
  isLaunchingAg: boolean;
  agFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onSelectNode: (node: string | null, profileUid: string | null) => void;
  onProbeNode: () => void;
  onLaunch: () => void;
  onTerminate: () => void;
  onOpenPathSettings: () => void;
}

export const AntigravityLauncherPane: React.FC<AntigravityLauncherPaneProps> = ({
  state, isSwitchingAgNode, isLaunchingAg, agFeedback,
  onState, onSelectNode, onProbeNode, onLaunch, onTerminate, onOpenPathSettings,
}) => {
  const { config, clashInfo, antigravityState: ag } = state;
  const probe = ag.nodeProbe;
  const hasGoogleIssue = Boolean(probe && (probe.regionMismatchDetail || probe.googleAiSupported === false));
  const installed = Boolean(ag.detectedExePath || ag.running);

  return (
    <div className="stage-pane">
      <div className="stage-header">
        <div>
          <h2 className="stage-title">Antigravity 桌面版</h2>
          <p className="stage-subtitle">为其绑定一条稳定的海外固定线路，无需修改电脑时区（与命令行工具共用此线路）。</p>
        </div>
      </div>

      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.antigravityClashNode)} />
      <FeedbackBanner feedback={agFeedback} />

      <div className="stage-stack">
        <section className="panel-card compact-card">
          <div className="line-picker-label-row">
            <span className="line-picker-label">{config.antigravityClashNode ? '当前固定线路（与命令行工具共用）' : '第 1 步：选择固定线路'}</span>
            {config.antigravityClashNode && (
              <button type="button" className="btn-refresh btn-refresh-compact" disabled={ag.isProbingNode || isSwitchingAgNode} onClick={onProbeNode}>
                <RefreshCw className={ag.isProbingNode ? 'spin' : ''} size={12} />
                <span>{ag.isProbingNode ? '检测中...' : '重测'}</span>
              </button>
            )}
          </div>

          <ClashNodeSelector
            appLabel="固定线路"
            appMode="other"
            placeholder="选择一条海外固定线路..."
            clashInfo={clashInfo}
            selectedNode={config.antigravityClashNode}
            selectedProfileUid={config.antigravityClashProfileUid}
            selectedProfileName={config.antigravityClashProfileName}
            boundProfileUid={state.privateChannels.antigravity.profileUid}
            boundProfileName={state.privateChannels.antigravity.profileName}
            isSwitching={isSwitchingAgNode}
            onSelectNode={onSelectNode}
          />
          <PrivateKernelStatus channel="antigravity" state={state.privateChannels.antigravity} onState={onState} />

          {config.antigravityClashNode && (
            <div className={`line-probe-strip ${hasGoogleIssue || ag.nodeProbeError ? 'is-warn' : ''}`}>
              {probe ? (
                <>
                  <CountryFlag code={probe.countryCode} size="sm" />
                  <strong>{probe.countryName}</strong>
                  {hasGoogleIssue ? (
                    <span className="probe-warn-text">Google 服务可能不支持该地区，建议换美国、日本或新加坡线路</span>
                  ) : (
                    <span className="probe-ok-text">线路连通正常</span>
                  )}
                  <span className="latency-tag">{probe.latencyMs} ms</span>
                </>
              ) : ag.isProbingNode ? (
                <>
                  <RefreshCw size={13} className="spin" />
                  <span className="probe-muted-text">正在检测该线路连通性...</span>
                </>
              ) : ag.nodeProbeError ? (
                <>
                  <AlertTriangle size={13} className="warn-icon" />
                  <span className="probe-warn-text">当前线路连接失败，请点击重测或更换其他线路</span>
                </>
              ) : null}
            </div>
          )}
        </section>

        {installed ? (
          <section className="tool-rows-card">
            {ag.running && !ag.proxiedSession && (
              <div className="external-launch-tip">
                <Info size={14} />
                <span>当前 Antigravity 是从外部直接打开的，尚未走上方固定线路，点击右侧重启即可生效。</span>
              </div>
            )}

            <div className="tool-row">
              <div className="tool-row-meta">
                <div className="entry-title-line">
                  <Monitor size={15} className="entry-icon" />
                  <strong>Antigravity 桌面版</strong>
                  {ag.running && ag.proxiedSession && <span className="mini-badge connected">使用固定线路中</span>}
                  {ag.running && !ag.proxiedSession && <span className="mini-badge warn-badge">未走固定线路</span>}
                </div>
                <p>
                  {!config.antigravityClashNode
                    ? '请先在上方选择一条固定线路后启动'
                    : ag.running && ag.proxiedSession
                    ? '正在通过所选固定线路运行，退出卫士后依然保持可用'
                    : ag.running
                    ? '重启后将自动绑定上方所选线路'
                    : '点击右侧按钮即可通过固定线路启动'}
                </p>
              </div>

              <div className="tool-row-actions">
                <button
                  type="button"
                  className={`btn-entry-launch ${ag.canLaunch ? 'ready' : 'disabled'}`}
                  disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
                  onClick={onLaunch}
                >
                  {isLaunchingAg ? (
                    <><RefreshCw className="spin" size={13} /><span>正在启动...</span></>
                  ) : (
                    <><Play size={13} /><span>{ag.running && ag.proxiedSession ? '重启' : ag.running ? '重启以生效' : '启动'}</span></>
                  )}
                </button>
                {ag.running && (
                  <button type="button" className="btn-inline-danger" onClick={onTerminate} title="关闭 Antigravity">
                    <Square size={12} /><span>关闭</span>
                  </button>
                )}
              </div>
            </div>
          </section>
        ) : (
          <section className="step-guide-card">
            <h3 className="step-heading">本机暂未检测到 Antigravity 桌面版</h3>
            <p className="step-desc">如果你安装在自定义目录，可以在设置中手动指定程序位置。</p>
            <div>
              <button type="button" className="btn-secondary" onClick={onOpenPathSettings}>去指定安装位置</button>
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
