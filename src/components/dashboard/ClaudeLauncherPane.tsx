import React from 'react';
import { ChevronRight, FolderOpen, Play, RefreshCw } from 'lucide-react';
import { inferNodeCountryCode } from '../../shared/countries';
import { AppStateSnapshot } from '../../shared/types';
import { ClaudeBrandIcon } from '../BrandIcons';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage } from './dashboardTypes';
import { ClashPrerequisiteNotices, CliStatusBadge, FeedbackBanner, StatusHeroCard } from './LauncherShared';
import { buildClaudeHeroModel } from './launcherStatusModel';
import { NodeQualityRow } from './NodeQualityRow';

export interface ClaudeLauncherPaneProps {
  state: AppStateSnapshot;
  isSwitchingNode: boolean;
  isManualProbing: boolean;
  isLaunchingClaude: boolean;
  isRestartingKernel: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  isActionBusy: boolean;
  copiedClaudeIp: boolean;
  claudeFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onOpenNodePicker: () => void;
  onProbeNode: () => void;
  onRestartKernel: () => void;
  onCopyClaudeIp: () => void;
  onSyncLocaleFromClaude: () => void;
  onLaunchClaude: () => void;
  onTerminateClaude: () => void;
  onRefreshCliState: () => void;
  onToggleClaudeCli: (enabled: boolean) => void;
  onOpenPathSettings: () => void;
}

export const ClaudeLauncherPane: React.FC<ClaudeLauncherPaneProps> = ({
  state, isSwitchingNode, isManualProbing, isLaunchingClaude, isRestartingKernel, isRefreshingCli, isUpdatingCli,
  isActionBusy, copiedClaudeIp, claudeFeedback, onState, onOpenNodePicker, onProbeNode,
  onRestartKernel, onCopyClaudeIp, onSyncLocaleFromClaude, onLaunchClaude, onTerminateClaude,
  onRefreshCliState, onToggleClaudeCli, onOpenPathSettings,
}) => {
  const { config, clashInfo, claudeState, cliState } = state;
  const claudeCliInfo = cliState.claudeCli;
  const desktopInstalled = Boolean(claudeState.detectedExePath || claudeState.desktopRunning);
  const nodeFlagCode = claudeState.proxyCountryCode || (config.selectedClashNode ? inferNodeCountryCode(config.selectedClashNode) : null);
  const heroModel = buildClaudeHeroModel(state, { isSwitchingNode });
  const showLineRefreshing = isManualProbing || (!claudeState.nodeProbe && claudeState.isProbingNode);

  let heroAction: React.ReactNode = null;
  switch (heroModel.actionKind) {
    case 'select-node':
      heroAction = (
        <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingNode} onClick={onOpenNodePicker}>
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
    case 'align-tz':
      heroAction = (
        <button type="button" className="mac-btn mac-btn-primary" disabled={state.isSyncingLocale || isActionBusy} onClick={onSyncLocaleFromClaude}>
          {state.isSyncingLocale ? '对齐中…' : '一键对齐'}
        </button>
      );
      break;
    case 'reconnect-kernel':
      heroAction = (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={isSwitchingNode} onClick={onOpenNodePicker}>
            更换线路
          </button>
          <button type="button" className="mac-btn mac-btn-primary" disabled={isRestartingKernel || isSwitchingNode} onClick={onRestartKernel}>
            {isRestartingKernel ? '重连中…' : '重新连接'}
          </button>
        </div>
      );
      break;
    case 'reprobe-only':
      heroAction = (
        <button type="button" className="mac-btn mac-btn-primary" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode}>
          {claudeState.isProbingNode ? '检测中…' : '重新检测'}
        </button>
      );
      break;
    case 'replace-or-reprobe':
      heroAction = (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode}>
            {claudeState.isProbingNode ? '检测中…' : '重测'}
          </button>
          <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingNode} onClick={onOpenNodePicker}>
            更换线路
          </button>
        </div>
      );
      break;
    case 'running-fluctuate':
      heroAction = (
        <div className="mac-action-pair">
          <button type="button" className="mac-btn mac-btn-secondary" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode}>
            {claudeState.isProbingNode ? '检测中…' : '立即重测'}
          </button>
          {claudeState.running && (
            <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminateClaude}>停止</button>
          )}
        </div>
      );
      break;
    case 'running':
      if (claudeState.desktopRunning) {
        heroAction = (
          <div className="mac-action-pair">
            <button
              type="button"
              className="mac-btn mac-btn-secondary"
              disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
              onClick={onLaunchClaude}
            >
              {isLaunchingClaude ? '打开中…' : '打开'}
            </button>
            <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminateClaude}>停止</button>
          </div>
        );
      } else if (desktopInstalled) {
        heroAction = (
          <div className="mac-action-pair">
            <button
              type="button"
              className="mac-btn mac-btn-success"
              disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
              onClick={onLaunchClaude}
            >
              <Play size={11} fill="currentColor" />
              <span>{isLaunchingClaude ? '启动中…' : '启动'}</span>
            </button>
            <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminateClaude}>停止终端</button>
          </div>
        );
      } else {
        heroAction = (
          <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminateClaude}>停止终端</button>
        );
      }
      break;
    case 'no-desktop':
      heroAction = (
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
          disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
          onClick={onLaunchClaude}
        >
          <Play size={11} fill="currentColor" />
          <span>{isLaunchingClaude ? '启动中…' : '启动'}</span>
        </button>
      );
      break;
  }

  const cliBlocked = Boolean(config.claudeCliEnabled && !claudeState.envReady && !claudeState.running);
  const cliSubText = config.claudeCliEnabled && claudeCliInfo.shadowedByPath
    ? '被系统其他路径遮挡，请以管理员身份运行 AI 专线以自动修复'
    : cliBlocked
    ? '安全核验未通过期间，终端执行 claude 会被自动拦截以防泄露'
    : config.claudeCliEnabled && claudeState.verificationFailure
    ? '现有终端会话已保留，线路复核恢复前暂停新建终端会话'
    : config.claudeCliEnabled
    ? '新开终端输入 claude 自动受保护运行'
    : '开启后保护终端内的 Claude Code 命令';

  return (
    <div className="mac-pane">
      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.selectedClashNode)} />
      {claudeFeedback && !claudeFeedback.ok && <FeedbackBanner feedback={claudeFeedback} />}

      {/* Group 1: Scheme A Status Card + Embedded Verification Strip */}
      <StatusHeroCard
        model={heroModel}
        brandIcon={<ClaudeBrandIcon size={20} />}
        copiedIp={copiedClaudeIp}
        onCopyIp={onCopyClaudeIp}
        action={heroAction}
      />

      {/* Group 2: Line & Terminal Controls */}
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
              {config.selectedClashNode ? (
                <>
                  {nodeFlagCode && <CountryFlag code={nodeFlagCode} size="sm" />}
                  <span className="mac-line-name ellipsis" title={config.selectedClashNode}>{config.selectedClashNode}</span>
                  {showLineRefreshing ? (
                    <span className="mac-line-latency is-probing">检测中…</span>
                  ) : claudeState.nodeProbe ? (
                    <span className="mac-line-latency tnum">{claudeState.nodeProbe.latencyMs} ms</span>
                  ) : null}
                  <button
                    type="button"
                    className={`mac-btn-icon mac-btn-icon-sm ${showLineRefreshing ? 'is-probing' : ''}`}
                    disabled={isManualProbing || isSwitchingNode}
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

          {config.selectedClashNode && (
            <NodeQualityRow
              channel="claude"
              quality={claudeState.nodeQuality}
              heartbeatIntervalSec={config.heartbeatIntervalSec}
              lockExitIpEnabled={config.claudeLockExitIp}
            />
          )}

          <div className="mac-row">
            <div className="mac-row-copy">
              <div className="mac-row-label-line">
                <span className="mac-row-label">
                  终端 <code className="mac-cmd-inline">claude</code> 命令
                </span>
                {claudeState.cliSessionCount > 0 && (
                  <span className="mac-pill-tag is-ok">{claudeState.cliSessionCount} 个在用</span>
                )}
                {config.claudeCliEnabled && <CliStatusBadge item={claudeCliInfo} />}
                {config.claudeCliEnabled && !claudeCliInfo.shadowedByPath && claudeCliInfo.detectedTargetPath && (
                  cliBlocked ? (
                    <span className="mac-pill-tag is-err">当前已拦截</span>
                  ) : claudeState.verificationFailure ? (
                    <span className="mac-pill-tag is-warn">复核中</span>
                  ) : claudeState.envReady && claudeState.cliSessionCount === 0 ? (
                    <span className="mac-pill-tag is-ok">已放行</span>
                  ) : null
                )}
                {config.claudeCliEnabled && claudeCliInfo.shadowedByPath && (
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
              <div className={`mac-row-sub ${cliBlocked && !claudeCliInfo.shadowedByPath ? 'is-err-text' : ''}`}>
                {cliSubText}
              </div>
              {config.claudeCliEnabled && cliState.pathSyncError && (
                <div className="mac-row-err">{cliState.pathSyncError}</div>
              )}
            </div>
            <div className="mac-row-right">
              {!claudeState.desktopRunning && claudeState.cliSessionCount > 0 && (
                <button type="button" className="mac-btn mac-btn-danger-soft mac-btn-sm" onClick={onTerminateClaude}>停止会话</button>
              )}
              <input
                type="checkbox"
                className="mac-switch"
                disabled={isUpdatingCli}
                checked={config.claudeCliEnabled}
                onChange={(e) => onToggleClaudeCli(e.target.checked)}
              />
            </div>
          </div>
        </section>

        <PrivateKernelStatus
          channel="claude"
          state={state.privateChannels.claude}
          hasActiveSessions={claudeState.running || claudeState.authorizedSession}
          hidePhaseNotices={!claudeState.running}
          onState={onState}
        />

        <div className="mac-footnote">
          {!desktopInstalled && heroModel.actionKind !== 'no-desktop' ? (
            <>
              未检测到本机安装 Claude 桌面版（仅使用终端命令无需安装）。
              <button type="button" className="mac-link-btn" onClick={onOpenPathSettings}>手动指定位置…</button>
            </>
          ) : (
            '切换线路或切回北京时间前，AI 专线会先安全关闭运行中的 Claude。'
          )}
        </div>
      </div>
    </div>
  );
};
