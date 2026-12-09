import React from 'react';
import { AlertTriangle, Clock, Globe, Monitor, Play, RefreshCw, RotateCcw, Square, Terminal } from 'lucide-react';
import { getCountryNameZh } from '../../shared/countries';
import { AppStateSnapshot } from '../../shared/types';
import { ClashNodeSelector } from '../ClashNodeSelector';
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
  isAlreadyChinaDefaultLocale: boolean;
  claudeVerificationError: string | null;
  claudeFallbackDetectedCode: string | null;
  claudeFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onSelectNode: (node: string | null, profileUid: string | null) => void;
  onProbeNode: () => void;
  onSyncLocaleFromClaude: () => void;
  onClickRestoreChinaLocale: () => void;
  onLaunchClaude: () => void;
  onTerminateClaude: () => void;
  onRefreshCliState: () => void;
  onToggleClaudeCli: (enabled: boolean) => void;
  onOpenPathSettings: () => void;
}

export const ClaudeLauncherPane: React.FC<ClaudeLauncherPaneProps> = ({
  state, isSwitchingNode, isLaunchingClaude, isRefreshingCli, isUpdatingCli,
  isActionBusy, isAlreadyChinaDefaultLocale, claudeVerificationError, claudeFallbackDetectedCode,
  claudeFeedback, onState, onSelectNode, onProbeNode, onSyncLocaleFromClaude, onClickRestoreChinaLocale,
  onLaunchClaude, onTerminateClaude, onRefreshCliState, onToggleClaudeCli, onOpenPathSettings,
}) => {
  const { config, winLocale, isSyncingLocale, clashInfo, claudeState, cliState } = state;
  const claudeCliInfo = cliState.claudeCli;
  const unexpectedIpv6 = Boolean(config.claudeForceIpv4 && claudeState.nodeProbe?.claudeTraceIp?.includes(':'));
  const lineVerified = Boolean(claudeState.proxyCountryCode && config.selectedClashNode && !claudeVerificationError && !unexpectedIpv6);
  const needsTimezoneAlign = Boolean(lineVerified && (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched));
  const isProbingInitial = Boolean(config.selectedClashNode && (claudeState.isProbingNode || isSwitchingNode) && !claudeState.nodeProbe && !claudeState.nodeProbeError);
  const isStageReadyOrRunning = Boolean(claudeState.envReady || claudeState.running || claudeState.verificationFailure);

  const detectedName = claudeState.proxyCountryName || (claudeFallbackDetectedCode ? getCountryNameZh(claudeFallbackDetectedCode) : null);
  const lineIssueText = humanizeClaudeLineIssue({
    rawError: claudeVerificationError || claudeState.nodeProbeError || claudeState.guardBlockReason,
    detectedCode: claudeFallbackDetectedCode,
    detectedName,
    unexpectedIpv6,
  });

  const desktopInstalled = Boolean(claudeState.detectedExePath || claudeState.desktopRunning);

  return (
    <div className="stage-pane">
      <div className="stage-header">
        <div>
          <h2 className="stage-title">Claude 桌面版与终端</h2>
          <p className="stage-subtitle">绑定专属海外线路并保持电脑时区一致，防止跨区风控封号。</p>
        </div>
      </div>

      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.selectedClashNode)} />
      <FeedbackBanner feedback={claudeFeedback} />

      {/* Stage 1: First-time / Unconfigured -> Calm Step 1 Card, Zero Red Errors */}
      {!config.selectedClashNode ? (
        <section className="step-guide-card">
          <div className="step-kicker">第 1 步（共 2 步）</div>
          <h3 className="step-heading">为 Claude 选择一条专用海外线路</h3>
          <p className="step-desc">建议选择美国、日本、新加坡或英国等稳定地区；选好后下一步将引导一键对齐电脑时区。</p>
          <ClashNodeSelector
            appLabel="Claude"
            appMode="claude"
            placeholder="选择 Claude 使用的海外线路..."
            clashInfo={clashInfo}
            selectedNode={config.selectedClashNode}
            selectedProfileUid={config.selectedClashProfileUid}
            selectedProfileName={config.selectedClashProfileName}
            boundProfileUid={state.privateChannels.claude.profileUid}
            boundProfileName={state.privateChannels.claude.profileName}
            isSwitching={isSwitchingNode}
            onSelectNode={onSelectNode}
          />
        </section>
      ) : !isStageReadyOrRunning ? (
        /* Stage 2: Node selected, checking or waiting for 1-click Timezone alignment */
        <div className="stage-stack">
          <section className="panel-card compact-card">
            <div className="line-picker-label-row">
              <span className="line-picker-label">已选海外线路</span>
              <button type="button" className="btn-refresh btn-refresh-compact" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode}>
                <RefreshCw className={claudeState.isProbingNode ? 'spin' : ''} size={12} />
                <span>{claudeState.isProbingNode ? '检测中...' : '重新检测'}</span>
              </button>
            </div>
            <ClashNodeSelector
              appLabel="Claude"
              appMode="claude"
              clashInfo={clashInfo}
              selectedNode={config.selectedClashNode}
              selectedProfileUid={config.selectedClashProfileUid}
              selectedProfileName={config.selectedClashProfileName}
              boundProfileUid={state.privateChannels.claude.profileUid}
              boundProfileName={state.privateChannels.claude.profileName}
              isSwitching={isSwitchingNode}
              onSelectNode={onSelectNode}
            />
            <PrivateKernelStatus channel="claude" state={state.privateChannels.claude} hasActiveSessions={claudeState.running || claudeState.authorizedSession} onState={onState} />
          </section>

          {isProbingInitial ? (
            <section className="step-guide-card checking-tone">
              <div className="checking-inline-row">
                <RefreshCw size={17} className="spin" />
                <div>
                  <h3 className="step-heading">正在检测线路连通性与所在地区...</h3>
                  <p className="step-desc">确认线路可用后将自动提示下一步操作。</p>
                </div>
              </div>
            </section>
          ) : needsTimezoneAlign ? (
            <section className="step-guide-card primary-tone">
              <div className="step-kicker">第 2 步 · 还差最后一步</div>
              <h3 className="step-heading">将电脑时区对齐到{claudeState.proxyCountryName}</h3>
              <p className="step-desc">
                当前电脑为{winLocale.regionName || '本地'}（{winLocale.timeZoneDisplayName}），对齐后即可解锁安全使用；用完随时可一键切回北京时间。
              </p>
              <button
                type="button"
                className="btn-primary-full"
                disabled={isSyncingLocale || isActionBusy}
                onClick={onSyncLocaleFromClaude}
              >
                <Globe className={isSyncingLocale ? 'spin' : ''} size={15} />
                <span>{isSyncingLocale ? '正在对齐电脑时区...' : `一键对齐电脑时区至${claudeState.proxyCountryName}`}</span>
              </button>
            </section>
          ) : (
            <section className="step-guide-card warn-tone">
              <div className="warn-inline-row">
                <AlertTriangle size={17} className="warn-icon" />
                <div className="warn-copy">
                  <h3 className="step-heading">当前线路暂不可用于 Claude</h3>
                  <p className="step-desc">{lineIssueText}</p>
                </div>
              </div>
            </section>
          )}
        </div>
      ) : (
        /* Stage 3: Ready or Running -> Calm Green Status + Clean Installed Launchers */
        <div className="stage-stack">
          {claudeState.verificationFailure ? (
            <section className="ready-banner-card warn-banner">
              <div className="ready-banner-left">
                <Clock size={18} className="warn-icon" />
                <div>
                  <strong className="ready-banner-title">线路短暂波动，后台正每 5 秒自动重连</strong>
                  <p className="ready-banner-sub">当前正在使用的 Claude 会话已保留，无需手动关闭</p>
                </div>
              </div>
              <button type="button" className="btn-refresh btn-refresh-compact" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode}>
                <RefreshCw className={claudeState.isProbingNode ? 'spin' : ''} size={12} />
                <span>立即重测</span>
              </button>
            </section>
          ) : (
            <section className={`ready-banner-card ${claudeState.running ? 'active-running' : ''}`}>
              <div className="ready-banner-left">
                <CountryFlag code={claudeState.proxyCountryCode} size="md" />
                <div className="ready-banner-copy">
                  <div className="ready-title-line">
                    <strong className="ready-banner-title">
                      {claudeState.proxyCountryName || '海外'}{claudeState.running ? '保护运行中' : '环境已就绪'}
                    </strong>
                    {claudeState.nodeProbe && <span className="latency-tag">{claudeState.nodeProbe.latencyMs} ms</span>}
                  </div>
                  <p className="ready-banner-sub">线路连通正常 · 电脑时区已对齐</p>
                </div>
              </div>
              <button type="button" className="btn-refresh btn-refresh-compact" disabled={claudeState.isProbingNode || isSwitchingNode} onClick={onProbeNode} title="重新检测线路状态">
                <RefreshCw className={claudeState.isProbingNode ? 'spin' : ''} size={12} />
                <span>{claudeState.isProbingNode ? '检测中' : '重测'}</span>
              </button>
            </section>
          )}

          <div className="compact-selector-block">
            <ClashNodeSelector
              appLabel="Claude"
              appMode="claude"
              clashInfo={clashInfo}
              selectedNode={config.selectedClashNode}
              selectedProfileUid={config.selectedClashProfileUid}
              selectedProfileName={config.selectedClashProfileName}
              boundProfileUid={state.privateChannels.claude.profileUid}
              boundProfileName={state.privateChannels.claude.profileName}
              isSwitching={isSwitchingNode}
              onSelectNode={onSelectNode}
            />
            <PrivateKernelStatus channel="claude" state={state.privateChannels.claude} hasActiveSessions={claudeState.running || claudeState.authorizedSession} onState={onState} />
          </div>

          <section className="tool-rows-card">
            {desktopInstalled && (
              <div className="tool-row">
                <div className="tool-row-meta">
                  <div className="entry-title-line">
                    <Monitor size={15} className="entry-icon" />
                    <strong>Claude 桌面版</strong>
                    {claudeState.desktopRunning && <span className="mini-badge connected">运行中</span>}
                  </div>
                  <p>{claudeState.desktopRunning ? '网络异常波动时将自动暂停保护账号' : '点击从受保护环境启动桌面客户端'}</p>
                </div>
                <div className="tool-row-actions">
                  <button
                    type="button"
                    className={`btn-entry-launch ${claudeState.canLaunch ? 'ready' : 'disabled'}`}
                    disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
                    onClick={onLaunchClaude}
                  >
                    {isLaunchingClaude ? (
                      <><RefreshCw className="spin" size={13} /><span>启动中...</span></>
                    ) : (
                      <><Play size={13} /><span>{claudeState.desktopRunning ? '重新唤起' : '启动'}</span></>
                    )}
                  </button>
                  {claudeState.desktopRunning && (
                    <button type="button" className="btn-inline-danger" onClick={onTerminateClaude} title="关闭当前运行中的 Claude">
                      <Square size={12} /><span>停止</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            <div className="tool-row">
              <div className="tool-row-meta">
                <div className="entry-title-line">
                  <Terminal size={15} className="entry-icon" />
                  <strong>终端</strong>
                  <code className="cli-cmd-pill">claude</code>
                  <strong>命令</strong>
                  {claudeState.cliSessionCount > 0 && <span className="mini-badge connected">{claudeState.cliSessionCount} 个终端在用</span>}
                  {config.claudeCliEnabled && <CliStatusBadge item={claudeCliInfo} />}
                  {config.claudeCliEnabled && claudeCliInfo.shadowedByPath && (
                    <button type="button" className="btn-icon-tiny" disabled={isRefreshingCli || isUpdatingCli} onClick={onRefreshCliState} title="重新检测命令优先级">
                      <RefreshCw className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} size={11} />
                    </button>
                  )}
                </div>
                <p>
                  {config.claudeCliEnabled && claudeCliInfo.shadowedByPath
                    ? '被系统其他路径遮挡，请以管理员身份重新运行卫士以自动修复'
                    : config.claudeCliEnabled
                    ? '直接在终端输入 claude 即可受保护运行'
                    : '开启后保护终端内的 Claude Code 命令'}
                </p>
                {config.claudeCliEnabled && cliState.pathSyncError && <small className="cli-path-err">{cliState.pathSyncError}</small>}
              </div>
              <div className="tool-row-actions">
                {!claudeState.desktopRunning && claudeState.cliSessionCount > 0 && (
                  <button type="button" className="btn-inline-danger" onClick={onTerminateClaude}>
                    <Square size={12} /><span>停止会话</span>
                  </button>
                )}
                <input
                  type="checkbox"
                  className="toggle-switch"
                  disabled={isUpdatingCli}
                  checked={config.claudeCliEnabled}
                  onChange={(e) => onToggleClaudeCli(e.target.checked)}
                />
              </div>
            </div>
          </section>

          <div className="stage-footer-bar">
            {!desktopInstalled ? (
              <span className="uninstalled-note">
                未检测到安装 Claude 桌面版（仅用终端命令无需安装） ·{' '}
                <button type="button" className="inline-text-btn" onClick={onOpenPathSettings}>手动指定位置</button>
              </span>
            ) : <span />}

            {!isAlreadyChinaDefaultLocale && (
              <button
                type="button"
                className="inline-restore-link"
                disabled={isSyncingLocale || isActionBusy}
                onClick={onClickRestoreChinaLocale}
              >
                <RotateCcw size={12} />
                <span>{claudeState.running ? '用完了？停止 Claude 并切回北京时间' : '切回北京时间'}</span>
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
