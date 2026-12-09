import React from 'react';
import { ChevronRight, Clock, RefreshCw } from 'lucide-react';
import { getCountryNameZh, inferNodeCountryCode } from '../../shared/countries';
import { AppStateSnapshot } from '../../shared/types';
import { ClaudeBrandIcon } from '../BrandIcons';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage, humanizeClaudeLineIssue } from './dashboardTypes';
import { ClashPrerequisiteNotices, CliStatusBadge, FeedbackBanner } from './LauncherShared';

export interface ClaudeLauncherPaneProps {
  state: AppStateSnapshot;
  isSwitchingNode: boolean;
  isLaunchingClaude: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  isActionBusy: boolean;
  claudeVerificationError: string | null;
  claudeFallbackDetectedCode: string | null;
  claudeFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onOpenNodePicker: () => void;
  onProbeNode: () => void;
  onSyncLocaleFromClaude: () => void;
  onLaunchClaude: () => void;
  onTerminateClaude: () => void;
  onRefreshCliState: () => void;
  onToggleClaudeCli: (enabled: boolean) => void;
  onOpenPathSettings: () => void;
}

export const ClaudeLauncherPane: React.FC<ClaudeLauncherPaneProps> = ({
  state, isSwitchingNode, isLaunchingClaude, isRefreshingCli, isUpdatingCli,
  isActionBusy, claudeVerificationError, claudeFallbackDetectedCode, claudeFeedback,
  onState, onOpenNodePicker, onProbeNode, onSyncLocaleFromClaude,
  onLaunchClaude, onTerminateClaude, onRefreshCliState, onToggleClaudeCli, onOpenPathSettings,
}) => {
  const { config, winLocale, isSyncingLocale, clashInfo, claudeState, cliState } = state;
  const claudeCliInfo = cliState.claudeCli;
  const unexpectedIpv6 = Boolean(config.claudeForceIpv4 && claudeState.nodeProbe?.claudeTraceIp?.includes(':'));
  const lineVerified = Boolean(claudeState.proxyCountryCode && config.selectedClashNode && !claudeVerificationError && !unexpectedIpv6);
  const needsTimezoneAlign = Boolean(lineVerified && (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched));
  const isProbingInitial = Boolean(config.selectedClashNode && (claudeState.isProbingNode || isSwitchingNode) && !claudeState.nodeProbe && !claudeState.nodeProbeError);
  const desktopInstalled = Boolean(claudeState.detectedExePath || claudeState.desktopRunning);
  const nodeFlagCode = claudeState.proxyCountryCode || (config.selectedClashNode ? inferNodeCountryCode(config.selectedClashNode) : null);

  const detectedName = claudeState.proxyCountryName || (claudeFallbackDetectedCode ? getCountryNameZh(claudeFallbackDetectedCode) : null);
  const lineIssueText = humanizeClaudeLineIssue({
    rawError: claudeVerificationError || claudeState.nodeProbeError || claudeState.guardBlockReason,
    detectedCode: claudeFallbackDetectedCode,
    detectedName,
    unexpectedIpv6,
  });

  // Compute unified Pattern 1 Hero status & right-aligned Apple action controls
  let tone: 'idle' | 'ok' | 'warn' | 'err' | 'checking' = 'idle';
  let statusTitle = '未选择线路';
  let statusSub = '请先选择一条海外线路';
  let heroAction: React.ReactNode = null;

  if (!config.selectedClashNode) {
    tone = 'idle';
    statusTitle = '未选择线路';
    statusSub = '选择美国、日本、新加坡或英国线路后自动对齐时区';
    heroAction = (
      <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingNode} onClick={onOpenNodePicker}>
        选择线路
      </button>
    );
  } else if (claudeState.verificationFailure) {
    tone = 'warn';
    statusTitle = '线路短暂波动';
    statusSub = '后台每 5 秒自动复核 · 当前 Claude 会话已保留';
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
  } else if (isProbingInitial) {
    tone = 'checking';
    statusTitle = '正在检测线路…';
    statusSub = '核验线路连通性与所在地区';
  } else if (needsTimezoneAlign) {
    tone = 'warn';
    statusTitle = `需对齐至${claudeState.proxyCountryName || '目标'}时区`;
    statusSub = `当前为${winLocale.regionName || '本地'}（${winLocale.timeZoneDisplayName}），对齐后即可启动`;
    heroAction = (
      <button type="button" className="mac-btn mac-btn-primary" disabled={isSyncingLocale || isActionBusy} onClick={onSyncLocaleFromClaude}>
        {isSyncingLocale ? '对齐中…' : '对齐时区'}
      </button>
    );
  } else if (!claudeState.envReady && !claudeState.running) {
    tone = 'err';
    statusTitle = '当前线路暂不可用';
    statusSub = lineIssueText;
    heroAction = (
      <button type="button" className="mac-btn mac-btn-primary" disabled={isSwitchingNode} onClick={onOpenNodePicker}>
        更换线路
      </button>
    );
  } else {
    tone = 'ok';
    const latencySuffix = claudeState.nodeProbe ? ` · ${claudeState.nodeProbe.latencyMs} ms` : '';
    statusTitle = `${claudeState.proxyCountryName || '海外'}${claudeState.running ? '保护运行中' : '环境已就绪'}`;
    statusSub = `时区已对齐${latencySuffix}`;

    if (desktopInstalled) {
      heroAction = claudeState.desktopRunning ? (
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
      ) : (
        <button
          type="button"
          className="mac-btn mac-btn-primary"
          disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
          onClick={onLaunchClaude}
        >
          {isLaunchingClaude ? '启动中…' : '启动'}
        </button>
      );
    } else if (claudeState.cliSessionCount > 0) {
      heroAction = (
        <button type="button" className="mac-btn mac-btn-danger-soft" onClick={onTerminateClaude}>停止终端</button>
      );
    } else {
      heroAction = <span className="mac-muted-label">仅终端可用</span>;
    }
  }

  return (
    <div className="mac-pane">
      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.selectedClashNode)} />
      {claudeFeedback && !claudeFeedback.ok && <FeedbackBanner feedback={claudeFeedback} />}

      {/* Group 1: Status & Primary Action */}
      <section className="mac-group">
        <div className="mac-row mac-hero-row">
          <div className="mac-hero-left">
            <div className={`mac-hero-badge tone-${tone}`}>
              {claudeState.verificationFailure ? (
                <Clock size={18} />
              ) : isProbingInitial ? (
                <RefreshCw size={17} className="spin" />
              ) : claudeState.proxyCountryCode ? (
                <CountryFlag code={claudeState.proxyCountryCode} size="md" />
              ) : (
                <ClaudeBrandIcon size={20} />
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
                  <button
                    type="button"
                    className="mac-btn-icon mac-btn-icon-sm"
                    disabled={claudeState.isProbingNode || isSwitchingNode}
                    title="重新检测线路"
                    onClick={(e) => { e.stopPropagation(); onProbeNode(); }}
                  >
                    <RefreshCw size={12} className={claudeState.isProbingNode ? 'spin' : ''} />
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
                  终端 <code className="mac-cmd-inline">claude</code> 命令
                </span>
                {claudeState.cliSessionCount > 0 && (
                  <span className="mac-green-count">{claudeState.cliSessionCount} 个在用</span>
                )}
                {config.claudeCliEnabled && <CliStatusBadge item={claudeCliInfo} />}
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
              <div className="mac-row-sub">
                {config.claudeCliEnabled && claudeCliInfo.shadowedByPath
                  ? '被系统其他路径遮挡，请以管理员身份运行 AI 专线以自动修复'
                  : config.claudeCliEnabled
                  ? '新开终端输入 claude 自动受保护运行'
                  : '开启后保护终端内的 Claude Code 命令'}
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
          onState={onState}
        />

        <div className="mac-footnote">
          {!desktopInstalled ? (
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
