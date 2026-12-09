import React from 'react';
import { ChevronRight, RefreshCw } from 'lucide-react';
import { inferNodeCountryCode } from '../../shared/countries';
import { AppStateSnapshot } from '../../shared/types';
import { AntigravityBrandIcon } from '../BrandIcons';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage } from './dashboardTypes';
import { ClashPrerequisiteNotices, CliStatusBadge, FeedbackBanner } from './LauncherShared';

export interface AntigravityLauncherPaneProps {
  state: AppStateSnapshot;
  isSwitchingAgNode: boolean;
  isLaunchingAg: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  agFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onOpenNodePicker: () => void;
  onProbeNode: () => void;
  onLaunch: () => void;
  onTerminate: () => void;
  onRefreshCliState: () => void;
  onToggleAntigravityCli: (enabled: boolean) => void;
  onOpenPathSettings: () => void;
}

export const AntigravityLauncherPane: React.FC<AntigravityLauncherPaneProps> = ({
  state, isSwitchingAgNode, isLaunchingAg, isRefreshingCli, isUpdatingCli, agFeedback,
  onState, onOpenNodePicker, onProbeNode, onLaunch, onTerminate,
  onRefreshCliState, onToggleAntigravityCli, onOpenPathSettings,
}) => {
  const { config, clashInfo, antigravityState: ag, cliState } = state;
  const agCliInfo = cliState.antigravityCli;
  const probe = ag.nodeProbe;
  const hasGoogleIssue = Boolean(probe && (probe.regionMismatchDetail || probe.googleAiSupported === false));
  const installed = Boolean(ag.detectedExePath || ag.running);
  const nodeFlagCode = probe?.countryCode || (config.antigravityClashNode ? inferNodeCountryCode(config.antigravityClashNode) : null);

  let tone: 'idle' | 'ok' | 'warn' | 'err' | 'checking' = 'idle';
  let statusTitle = '未选择固定线路';
  let statusSub = '无需修改电脑时区，退出 AI 专线后依然保持可用';
  let heroAction: React.ReactNode = null;

  if (!config.antigravityClashNode) {
    tone = 'idle';
    heroAction = (
      <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
        选择线路
      </button>
    );
  } else if ((ag.isProbingNode || isSwitchingAgNode) && !probe && !ag.nodeProbeError) {
    tone = 'checking';
    statusTitle = '正在检测线路…';
    statusSub = '核验固定线路连通性与服务地区';
  } else if (ag.nodeProbeError) {
    tone = 'err';
    statusTitle = '当前线路连接失败';
    statusSub = '请点击重测或更换其他可用海外线路';
    heroAction = (
      <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
        更换线路
      </button>
    );
  } else {
    const latencySuffix = probe ? ` · ${probe.latencyMs} ms` : '';
    const regionName = probe?.countryName || '固定';

    if (ag.running && !ag.proxiedSession) {
      tone = 'warn';
      statusTitle = '未走固定线路';
      statusSub = `由外部直接打开，重启即可生效${latencySuffix}`;
    } else if (hasGoogleIssue) {
      tone = 'warn';
      statusTitle = `${regionName}地区可能受限`;
      statusSub = `Google 服务可能不支持该地区，建议换美/日/新线路${latencySuffix}`;
    } else if (ag.running && ag.proxiedSession) {
      tone = 'ok';
      statusTitle = `${regionName}固定线路运行中`;
      statusSub = `退出 AI 专线后依然可用${latencySuffix}`;
    } else {
      tone = 'ok';
      statusTitle = `${regionName}线路已就绪`;
      statusSub = `无需修改电脑时区${latencySuffix}`;
    }

    if (installed) {
      heroAction = ag.running ? (
        <div className="mac-action-pair">
          <button
            type="button"
            className={`mac-btn ${ag.proxiedSession ? 'mac-btn-secondary' : 'mac-btn-primary'}`}
            disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
            onClick={onLaunch}
          >
            {isLaunchingAg ? '启动中…' : ag.proxiedSession ? '重启' : '重启生效'}
          </button>
          <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
        </div>
      ) : (
        <button
          type="button"
          className="mac-btn mac-btn-primary"
          disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
          onClick={onLaunch}
        >
          {isLaunchingAg ? '启动中…' : '启动'}
        </button>
      );
    } else {
      heroAction = <span className="mac-muted-label">仅终端可用</span>;
    }
  }

  return (
    <div className="mac-pane">
      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.antigravityClashNode)} />
      {agFeedback && !agFeedback.ok && <FeedbackBanner feedback={agFeedback} />}

      {/* Group 1: Status & Primary Action */}
      <section className="mac-group">
        <div className="mac-row mac-hero-row">
          <div className="mac-hero-left">
            <div className={`mac-hero-badge tone-${tone}`}>
              {tone === 'checking' ? (
                <RefreshCw size={17} className="spin" />
              ) : probe?.countryCode ? (
                <CountryFlag code={probe.countryCode} size="md" />
              ) : (
                <AntigravityBrandIcon size={20} />
              )}
            </div>
            <div className="mac-hero-copy">
              <div className="mac-hero-title-line">
                <span className="mac-hero-title">{statusTitle}</span>
                <span className={`status-dot ${tone}`} />
              </div>
              <div className="mac-hero-sub tnum">{statusSub}</div>
            </div>
          </div>
          {heroAction && <div className="mac-hero-action">{heroAction}</div>}
        </div>
      </section>

      {/* Group 2: Line & Terminal agy Controls */}
      <div className="mac-section">
        <div className="mac-section-label">线路与终端</div>
        <section className="mac-group">
          <div
            className="mac-row clickable"
            role="button"
            tabIndex={0}
            onClick={onOpenNodePicker}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onOpenNodePicker(); } }}
          >
            <span className="mac-row-label mac-row-key">专属线路</span>
            <div className="mac-line-value">
              {config.antigravityClashNode ? (
                <>
                  {nodeFlagCode && <CountryFlag code={nodeFlagCode} size="sm" />}
                  <span className="mac-line-name ellipsis" title={config.antigravityClashNode}>{config.antigravityClashNode}</span>
                  <button
                    type="button"
                    className="mac-btn-icon mac-btn-icon-sm"
                    disabled={ag.isProbingNode || isSwitchingAgNode}
                    title="重新检测线路"
                    onClick={(e) => { e.stopPropagation(); onProbeNode(); }}
                  >
                    <RefreshCw size={12} className={ag.isProbingNode ? 'spin' : ''} />
                  </button>
                </>
              ) : (
                <span className="mac-link-text">选择线路</span>
              )}
              <ChevronRight size={14} className="mac-chevron" />
            </div>
          </div>

          <div className="mac-row">
            <div className="mac-row-copy">
              <div className="mac-row-label-line">
                <span className="mac-row-label">
                  终端 <code className="mac-cmd-inline">agy</code> 命令
                </span>
                {ag.cliSessionCount > 0 && (
                  <span className="mac-green-count">{ag.cliSessionCount} 个在用</span>
                )}
                {config.antigravityCliEnabled && <CliStatusBadge item={agCliInfo} />}
                {config.antigravityCliEnabled && agCliInfo.shadowedByPath && (
                  <button
                    type="button"
                    className="mac-btn-icon mac-btn-icon-sm"
                    disabled={isRefreshingCli || isUpdatingCli}
                    onClick={onRefreshCliState}
                    title="重新检测命令优先级"
                  >
                    <RefreshCw size={11} className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} />
                  </button>
                )}
              </div>
              <div className="mac-row-sub">
                {config.antigravityCliEnabled && agCliInfo.shadowedByPath
                  ? '被系统其他路径遮挡，请以管理员身份运行 AI 专线以自动修复'
                  : config.antigravityCliEnabled
                  ? '新开终端输入 agy 共用此固定线路'
                  : '开启后让终端 agy 命令共用此固定线路'}
              </div>
              {config.antigravityCliEnabled && cliState.pathSyncError && (
                <div className="mac-row-err">{cliState.pathSyncError}</div>
              )}
            </div>
            <div className="mac-row-right">
              <input
                type="checkbox"
                className="mac-switch"
                disabled={isUpdatingCli}
                checked={config.antigravityCliEnabled}
                onChange={(e) => onToggleAntigravityCli(e.target.checked)}
              />
            </div>
          </div>
        </section>

        <PrivateKernelStatus channel="antigravity" state={state.privateChannels.antigravity} onState={onState} />

        <div className="mac-footnote">
          {!installed ? (
            <>
              未检测到本机安装 Antigravity 桌面版（仅使用终端命令无需安装）。
              <button type="button" className="mac-link-btn" onClick={onOpenPathSettings}>手动指定位置…</button>
            </>
          ) : (
            'Antigravity 与 agy 共用上方固定线路，退出 AI 专线后依然保持可用。'
          )}
        </div>
      </div>
    </div>
  );
};
