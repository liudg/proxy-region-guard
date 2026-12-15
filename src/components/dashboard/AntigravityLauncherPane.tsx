import React from 'react';
import { ChevronRight, FolderOpen, Play, RefreshCw } from 'lucide-react';
import { inferNodeCountryCode, isValidIsoCountryCode } from '../../shared/countries';
import { AppStateSnapshot } from '../../shared/types';
import { AntigravityBrandIcon } from '../BrandIcons';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage } from './dashboardTypes';
import { ClashPrerequisiteNotices, CliStatusBadge, FeedbackBanner, StatusHeroCard } from './LauncherShared';
import { buildAntigravityHeroModel, describeAntigravityGoogleIssue } from './launcherStatusModel';
import { NodeQualityRow } from './NodeQualityRow';

export interface AntigravityLauncherPaneProps {
  state: AppStateSnapshot;
  isSwitchingAgNode: boolean;
  isManualProbing: boolean;
  isLaunchingAg: boolean;
  isRestartingKernel: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  copiedAgIp: boolean;
  agFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onOpenNodePicker: () => void;
  onProbeNode: () => void;
  onRestartKernel: () => void;
  onCopyAgIp: () => void;
  onLaunch: () => void;
  onRiskyLaunch: () => void;
  onTerminate: () => void;
  onRefreshCliState: () => void;
  onToggleAntigravityCli: (enabled: boolean) => void;
  onOpenPathSettings: () => void;
}

export const AntigravityLauncherPane: React.FC<AntigravityLauncherPaneProps> = ({
  state, isSwitchingAgNode, isManualProbing, isLaunchingAg, isRestartingKernel, isRefreshingCli, isUpdatingCli,
  copiedAgIp, agFeedback, onState, onOpenNodePicker, onProbeNode, onRestartKernel, onCopyAgIp,
  onLaunch, onRiskyLaunch, onTerminate, onRefreshCliState, onToggleAntigravityCli, onOpenPathSettings,
}) => {
  const { config, clashInfo, antigravityState: ag, cliState, privateChannels } = state;
  const agCliInfo = cliState.antigravityCli;
  const kernel = privateChannels.antigravity;
  const probe = ag.nodeProbe;
  const googleIssue = describeAntigravityGoogleIssue(probe, { runningProxied: ag.running && ag.proxiedSession });
  const installed = Boolean(ag.detectedExePath || ag.running);
  const nodeFlagCode = (isValidIsoCountryCode(probe?.countryCode) ? probe!.countryCode : null) || (config.antigravityClashNode ? inferNodeCountryCode(config.antigravityClashNode) : null);
  const heroModel = buildAntigravityHeroModel(state, { isSwitchingNode: isSwitchingAgNode });
  const showLineRefreshing = isManualProbing || (!probe && ag.isProbingNode);

  let heroAction: React.ReactNode = null;
  switch (heroModel.actionKind) {
    case 'select-node':
      heroAction = (
        <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
          选择线路
        </button>
      );
      break;
    case 'checking':
      heroAction = (
        <button type="button" className="mac-btn mac-btn-secondary" disabled>
          <RefreshCw size={12} className="spin" />
          <span>检测中</span>
        </button>
      );
      break;
    case 'reconnect-kernel':
      heroAction = (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
            更换线路
          </button>
          <button type="button" className="mac-btn mac-btn-primary" disabled={isRestartingKernel || isSwitchingAgNode} onClick={onRestartKernel}>
            {isRestartingKernel ? '重连中…' : '重新连接'}
          </button>
        </div>
      );
      break;
    case 'replace-or-reprobe':
      heroAction = (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={ag.isProbingNode || isSwitchingAgNode} onClick={onProbeNode}>
            {ag.isProbingNode ? '检测中…' : '重测'}
          </button>
          <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
            更换线路
          </button>
        </div>
      );
      break;
    case 'running-unproxied':
      heroAction = installed ? (
        <div className="mac-action-pair">
          <button
            type="button"
            className="mac-btn mac-btn-primary"
            disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
            onClick={onLaunch}
          >
            {isLaunchingAg ? '启动中…' : '重启生效'}
          </button>
          <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
        </div>
      ) : (
        <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
      );
      break;
    case 'running-unproxied-risky':
      heroAction = (
        <div className="mac-action-stack">
          <div className="mac-action-pair">
            <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
              更换线路
            </button>
            <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
          </div>
          {installed && ag.canLaunch && (
            <button
              type="button"
              className="mac-risky-link"
              disabled={isLaunchingAg || isSwitchingAgNode}
              onClick={onRiskyLaunch}
            >
              {isLaunchingAg ? '重启中…' : '仍要重启 →'}
            </button>
          )}
        </div>
      );
      break;
    case 'risky-launch':
      heroAction = (
        <div className="mac-action-stack">
          {ag.running ? (
            <div className="mac-action-pair">
              <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
                更换线路
              </button>
              <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
            </div>
          ) : (
            <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
              更换线路
            </button>
          )}
          <button
            type="button"
            className="mac-risky-link"
            disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
            onClick={onRiskyLaunch}
          >
            {isLaunchingAg ? (ag.running ? '重启中…' : '启动中…') : ag.running ? '仍要重启 →' : '仍要启动 →'}
          </button>
        </div>
      );
      break;
    case 'running':
      heroAction = (
        <div className="mac-action-pair">
          <button
            type="button"
            className="mac-btn mac-btn-secondary"
            disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
            onClick={onLaunch}
          >
            {isLaunchingAg ? '启动中…' : '重启'}
          </button>
          <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminate}>关闭</button>
        </div>
      );
      break;
    case 'no-desktop':
      heroAction = googleIssue ? (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" onClick={onOpenPathSettings}>
            <FolderOpen size={13} />
            <span>指定位置</span>
          </button>
          <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingAgNode} onClick={onOpenNodePicker}>
            更换线路
          </button>
        </div>
      ) : (
        <button type="button" className="mac-btn mac-btn-secondary" onClick={onOpenPathSettings}>
          <FolderOpen size={13} />
          <span>指定位置</span>
        </button>
      );
      break;
    case 'launch-ready':
      heroAction = (
        <button
          type="button"
          className="mac-btn mac-btn-success"
          disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode}
          onClick={onLaunch}
        >
          <Play size={11} fill="currentColor" />
          <span>{isLaunchingAg ? '启动中…' : '启动'}</span>
        </button>
      );
      break;
  }

  const cliChannelBlocked = Boolean(
    config.antigravityCliEnabled && (!config.antigravityClashNode || kernel.phase === 'error' || Boolean(kernel.verificationError))
  );
  const cliLineFailed = Boolean(config.antigravityCliEnabled && !cliChannelBlocked && ag.nodeProbeError);
  const cliRegionIssue = config.antigravityCliEnabled && !cliChannelBlocked && !cliLineFailed ? googleIssue : null;

  const cliSubText = config.antigravityCliEnabled && agCliInfo.shadowedByPath
    ? '被系统其他路径遮挡，请以管理员身份运行 AI 专线以自动修复'
    : cliChannelBlocked
    ? '专属通道未就绪前，终端 agy 启动将被拦截'
    : cliLineFailed
    ? '当前线路连接失败，终端 agy 暂无法正常访问'
    : cliRegionIssue?.severity === 'restricted'
    ? '共用此固定线路（当前出口存在 Google 地区受限风险）'
    : cliRegionIssue?.severity === 'unconfirmed'
    ? '共用此固定线路（暂未确认出口与 Google 地区，建议重测）'
    : cliRegionIssue
    ? '共用此固定线路（出口与 Google 识别地区有差异，如遇异常可换线）'
    : config.antigravityCliEnabled
    ? '新开终端输入 agy 共用此固定线路'
    : '开启后让终端 agy 命令共用此固定线路';

  return (
    <div className="mac-pane">
      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.antigravityClashNode)} />
      {agFeedback && !agFeedback.ok && <FeedbackBanner feedback={agFeedback} />}

      {/* Group 1: Scheme A Status Card + Embedded Verification Strip */}
      <StatusHeroCard
        model={heroModel}
        brandIcon={<AntigravityBrandIcon size={20} />}
        copiedIp={copiedAgIp}
        onCopyIp={onCopyAgIp}
        action={heroAction}
      />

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
                  {showLineRefreshing ? (
                    <span className="mac-line-latency is-probing">检测中…</span>
                  ) : probe ? (
                    <span className="mac-line-latency tnum">{probe.latencyMs} ms</span>
                  ) : null}
                  <button
                    type="button"
                    className={`mac-btn-icon mac-btn-icon-sm ${showLineRefreshing ? 'is-probing' : ''}`}
                    disabled={isManualProbing || isSwitchingAgNode}
                    title={showLineRefreshing ? '正在检测线路…' : '重新检测线路'}
                    onClick={(e) => { e.stopPropagation(); onProbeNode(); }}
                  >
                    <RefreshCw size={12} className={showLineRefreshing ? 'spin' : ''} />
                  </button>
                </>
              ) : (
                <span className="mac-link-text">选择线路</span>
              )}
              <ChevronRight size={14} className="mac-chevron" />
            </div>
          </div>

          {config.antigravityClashNode && (
            <NodeQualityRow
              channel="antigravity"
              quality={ag.nodeQuality}
              heartbeatIntervalSec={config.heartbeatIntervalSec}
            />
          )}

          <div className="mac-row">
            <div className="mac-row-copy">
              <div className="mac-row-label-line">
                <span className="mac-row-label">
                  终端 <code className="mac-cmd-inline">agy</code> 命令
                </span>
                {ag.cliSessionCount > 0 && (
                  <span className="mac-pill-tag is-ok">{ag.cliSessionCount} 个在用</span>
                )}
                {config.antigravityCliEnabled && <CliStatusBadge item={agCliInfo} />}
                {config.antigravityCliEnabled && !agCliInfo.shadowedByPath && agCliInfo.detectedTargetPath && (
                  cliChannelBlocked ? (
                    <span className="mac-pill-tag is-err">当前不可用</span>
                  ) : cliLineFailed ? (
                    <span className="mac-pill-tag is-err">线路异常</span>
                  ) : cliRegionIssue ? (
                    <span className="mac-pill-tag is-warn">
                      {cliRegionIssue.severity === 'restricted' ? '地区受限' : cliRegionIssue.severity === 'unconfirmed' ? '地区未确认' : '地区有差异'}
                    </span>
                  ) : ag.cliSessionCount === 0 && kernel.phase === 'ready' ? (
                    <span className="mac-pill-tag is-ok">可直接使用</span>
                  ) : null
                )}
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
              <div className={`mac-row-sub ${cliChannelBlocked || cliLineFailed ? 'is-err-text' : cliRegionIssue ? 'is-warn-text' : ''}`}>
                {cliSubText}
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

        <PrivateKernelStatus channel="antigravity" state={state.privateChannels.antigravity} hidePhaseNotices onState={onState} />

        <div className="mac-footnote">
          {!installed && heroModel.actionKind !== 'no-desktop' ? (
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
