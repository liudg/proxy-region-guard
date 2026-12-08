import React from 'react';
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  FolderOpen,
  Globe,
  Lock,
  Monitor,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Square,
  Terminal,
  XCircle,
} from 'lucide-react';
import { AppConfig, AppStateSnapshot } from '../../shared/types';
import { getCountryNameZh } from '../../shared/countries';
import { ClashNodeSelector } from '../ClashNodeSelector';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage, formatTime, PendingClaudeConfirm } from './dashboardTypes';

export interface ClaudeLauncherPaneProps {
  state: AppStateSnapshot;
  clashHeaderBadgeText: string;
  isSwitchingNode: boolean;
  isLaunchingClaude: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  isActionBusy: boolean;
  isAlreadyChinaDefaultLocale: boolean;
  claudeVerificationError: string | null;
  claudeFallbackDetectedCode: string | null;
  claudeFeedback: FeedbackMessage | null;
  pendingClaudeConfirm: PendingClaudeConfirm;
  isClaudeSettingsExpanded: boolean;
  installTypeLabel: string;
  dedicatedPortInput: string;
  onState: (next: AppStateSnapshot) => void;
  onSelectNode: (node: string | null, profileUid: string | null) => void;
  onProbeNode: () => void;
  onSyncLocaleFromClaude: () => void;
  onClickRestoreChinaLocale: () => void;
  onConfirmClaudeAction: () => void;
  onCancelClaudeConfirm: () => void;
  onLaunchClaude: () => void;
  onTerminateClaude: () => void;
  onRefreshCliState: () => void;
  onToggleClaudeCli: (enabled: boolean) => void;
  onToggleSettings: () => void;
  onUpdateClaudeConfig: (partial: Partial<AppConfig>) => void;
  onToggleForceIpv4: (enabled: boolean) => void;
  onChangeDedicatedPortInput: (val: string) => void;
  onSaveDedicatedPort: () => void;
  onClearExePath: () => void;
  onBrowseExePath: () => void;
}

export const ClaudeLauncherPane: React.FC<ClaudeLauncherPaneProps> = ({
  state,
  clashHeaderBadgeText,
  isSwitchingNode,
  isLaunchingClaude,
  isRefreshingCli,
  isUpdatingCli,
  isActionBusy,
  isAlreadyChinaDefaultLocale,
  claudeVerificationError,
  claudeFallbackDetectedCode,
  claudeFeedback,
  pendingClaudeConfirm,
  isClaudeSettingsExpanded,
  installTypeLabel,
  dedicatedPortInput,
  onState,
  onSelectNode,
  onProbeNode,
  onSyncLocaleFromClaude,
  onClickRestoreChinaLocale,
  onConfirmClaudeAction,
  onCancelClaudeConfirm,
  onLaunchClaude,
  onTerminateClaude,
  onRefreshCliState,
  onToggleClaudeCli,
  onToggleSettings,
  onUpdateClaudeConfig,
  onToggleForceIpv4,
  onChangeDedicatedPortInput,
  onSaveDedicatedPort,
  onClearExePath,
  onBrowseExePath,
}) => {
  const { config, winLocale, isSyncingLocale, clashInfo, claudeState, cliState } = state;
  const claudeCliInfo = cliState.claudeCli;

  const runningSummaryParts: string[] = [];
  if (claudeState.desktopRunning) runningSummaryParts.push('桌面端');
  if (claudeState.cliSessionCount > 0) {
    runningSummaryParts.push(`终端 CLI ×${claudeState.cliSessionCount}`);
  }
  const runningSummary =
    runningSummaryParts.length > 0
      ? runningSummaryParts.join(' + ')
      : `${claudeState.processCount} 个进程`;

  const canQuickSyncLocale = Boolean(
    claudeState.proxyCountryCode &&
      !claudeVerificationError &&
      (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched)
  );

  return (
    <div className="tab-pane">
      {/* 1. 专属节点选择卡 */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Radio
              size={15}
              className={
                state.privateChannels.claude.phase === 'ready' ? 'pulse-green' : ''
              }
            />
            <span>Claude 专属节点</span>
          </div>
          <span
            className={`mini-badge ${
              clashInfo.availableNodes.length ? 'connected' : 'warn-badge'
            }`}
          >
            {clashHeaderBadgeText}
          </span>
        </div>

        <ClashNodeSelector
          appLabel="Claude"
          clashInfo={clashInfo}
          selectedNode={config.selectedClashNode}
          selectedProfileUid={config.selectedClashProfileUid}
          selectedProfileName={config.selectedClashProfileName}
          boundProfileUid={state.privateChannels.claude.profileUid}
          boundProfileName={state.privateChannels.claude.profileName}
          dedicatedPort={config.dedicatedProxyPort}
          portListening={state.privateChannels.claude.phase === 'ready'}
          isSwitching={isSwitchingNode}
          onSelectNode={onSelectNode}
        />
        <PrivateKernelStatus
          channel="claude"
          state={state.privateChannels.claude}
          hasActiveSessions={claudeState.running || claudeState.authorizedSession}
          onState={onState}
        />
        {clashInfo.catalogErrors.map((error) => (
          <p className="private-kernel-error" key={error}>
            订阅读取失败：{error}
          </p>
        ))}
      </section>

      {/* 2. 三重一致性校验与时区快捷控制卡 */}
      <section
        className={`hero-card claude-hero-card ${
          claudeState.verificationFailure
            ? 'status-checking'
            : claudeState.running || claudeState.envReady
            ? 'status-ok'
            : claudeState.isProbingNode &&
              !claudeState.nodeProbe &&
              !claudeState.nodeProbeError
            ? 'status-checking'
            : 'status-mismatch'
        }`}
      >
        <div className="hero-top-row">
          <div
            className={`status-pill ${
              claudeState.verificationFailure
                ? 'status-checking'
                : claudeState.running || claudeState.envReady
                ? 'status-ok'
                : claudeState.isProbingNode &&
                  !claudeState.nodeProbe &&
                  !claudeState.nodeProbeError
                ? 'status-checking'
                : 'status-mismatch'
            }`}
          >
            {claudeState.verificationFailure ? (
              <>
                <Clock size={17} />
                <span>校验暂时中断 · 后台每 5 秒自动复核</span>
              </>
            ) : claudeState.running ? (
              <>
                <ShieldCheck size={17} />
                <span>Claude 受控运行中（{runningSummary}）</span>
              </>
            ) : claudeState.envReady ? (
              <>
                <CheckCircle2 size={17} />
                <span>三重校验通过 · 允许安全运行 Claude</span>
              </>
            ) : claudeState.isProbingNode &&
              !claudeState.nodeProbe &&
              !claudeState.nodeProbeError ? (
              <>
                <RefreshCw className="spin" size={17} />
                <span>正在校验节点与系统环境...</span>
              </>
            ) : (
              <>
                <Lock size={17} />
                <span>环境未就绪 · 已锁定防泄露保护</span>
              </>
            )}
          </div>

          <button
            className="btn-refresh"
            disabled={claudeState.isProbingNode || isSwitchingNode}
            onClick={onProbeNode}
          >
            <RefreshCw
              className={claudeState.isProbingNode ? 'spin' : ''}
              size={14}
            />
            <span>{claudeState.isProbingNode ? '校验中...' : '重新校验'}</span>
          </button>
        </div>

        {claudeState.verificationFailure && (
          <div className="claude-verification-notice">
            <Clock size={15} className="verification-notice-icon" />
            <div className="verification-notice-body">
              <strong className="verification-notice-reason">
                {claudeState.verificationFailure.reason}
              </strong>
              <p>
                {formatTime(claudeState.verificationFailure.startedAt)} 起网络暂不可达 ·{' '}
                每隔 5 秒自动复核，期间保留当前会话不中断
              </p>
              <small>
                {claudeState.lockedSessionIp
                  ? `🔒 ${claudeState.lockedSessionIp} · `
                  : ''}
                上次通过：
                {claudeState.lastVerificationSuccessAt
                  ? formatTime(claudeState.lastVerificationSuccessAt)
                  : '无'}
              </small>
            </div>
          </div>
        )}

        {/* 三重一致性对比矩阵：代理出口 vs 系统区域 vs 系统时区 */}
        <div className="three-way-check-grid">
          <div
            className={`check-step-card ${
              claudeState.proxyCountryCode &&
              config.selectedClashNode &&
              !claudeVerificationError
                ? 'matched'
                : 'unmatched'
            }`}
          >
            <div className="check-step-header">
              <span className="step-num">代理出口</span>
              {claudeState.proxyCountryCode &&
              config.selectedClashNode &&
              !claudeVerificationError ? (
                <CheckCircle2 size={14} className="step-icon-ok" />
              ) : (
                <XCircle size={14} className="step-icon-err" />
              )}
            </div>
            <div className="check-step-body">
              {claudeState.proxyCountryCode && claudeState.nodeProbe ? (
                <>
                  <div className="step-main-line">
                    <CountryFlag code={claudeState.proxyCountryCode} size="sm" />
                    <strong>
                      {claudeState.proxyCountryName} ({claudeState.proxyCountryCode})
                    </strong>
                  </div>
                  {claudeState.nodeProbe.regionMismatchDetail ? (
                    <small
                      className="ellipsis text-danger"
                      title={claudeState.nodeProbe.regionMismatchDetail}
                    >
                      ⚠️ Claude 识别: {claudeState.nodeProbe.claudeTraceLoc}
                    </small>
                  ) : claudeVerificationError ? (
                    <small
                      className="ellipsis text-danger"
                      title={claudeVerificationError}
                    >
                      {claudeVerificationError}
                    </small>
                  ) : claudeState.running && claudeState.lockedSessionIp ? (
                    <small
                      className="ellipsis"
                      title={`会话锁定 IP: ${claudeState.lockedSessionIp} (${claudeState.nodeProbe.latencyMs}ms)`}
                    >
                      🔒 {claudeState.lockedSessionIp} ·{' '}
                      {claudeState.nodeProbe.latencyMs}ms
                    </small>
                  ) : (
                    <small
                      className="ellipsis"
                      title={`Claude 出口 IP: ${
                        claudeState.nodeProbe.claudeTraceIp ||
                        claudeState.nodeProbe.ip
                      } (${claudeState.nodeProbe.latencyMs}ms)`}
                    >
                      {claudeState.nodeProbe.claudeTraceIp ||
                        claudeState.nodeProbe.ip}{' '}
                      · {claudeState.nodeProbe.latencyMs}ms
                    </small>
                  )}
                </>
              ) : claudeState.nodeProbe ? (
                <>
                  <div className="step-main-line">
                    {claudeFallbackDetectedCode && (
                      <CountryFlag code={claudeFallbackDetectedCode} size="sm" />
                    )}
                    <strong className="ellipsis">
                      {claudeFallbackDetectedCode
                        ? `${getCountryNameZh(claudeFallbackDetectedCode)} (${claudeFallbackDetectedCode})`
                        : '出口待确认'}
                    </strong>
                  </div>
                  <small
                    className="ellipsis text-danger"
                    title={claudeVerificationError || undefined}
                  >
                    {claudeVerificationError}
                  </small>
                </>
              ) : (
                <>
                  <strong className="text-warn">
                    {!config.selectedClashNode
                      ? '未选节点'
                      : claudeState.isProbingNode
                      ? '探测中...'
                      : '节点未连通'}
                  </strong>
                  <small
                    className="ellipsis"
                    title={claudeState.nodeProbeError || undefined}
                  >
                    {config.selectedClashNode
                      ? claudeState.nodeProbeError || '请检查连通性'
                      : '请先在上方选择节点'}
                  </small>
                </>
              )}
            </div>
          </div>

          <div
            className={`check-step-card ${
              claudeState.winRegionMatched ? 'matched' : 'unmatched'
            }`}
          >
            <div className="check-step-header">
              <span className="step-num">系统区域</span>
              {claudeState.winRegionMatched ? (
                <CheckCircle2 size={14} className="step-icon-ok" />
              ) : (
                <XCircle size={14} className="step-icon-err" />
              )}
            </div>
            <div className="check-step-body">
              <div className="step-main-line">
                <CountryFlag code={winLocale.regionCode} size="sm" />
                <strong>
                  {winLocale.regionCode
                    ? `${winLocale.regionName} (${winLocale.regionCode})`
                    : winLocale.regionName}
                </strong>
              </div>
              <small>
                {winLocale.readError
                  ? '读取异常，正在复核'
                  : claudeState.winRegionMatched
                  ? '与节点一致'
                  : '与节点不符'}
              </small>
            </div>
          </div>

          <div
            className={`check-step-card ${
              claudeState.winTimeZoneMatched ? 'matched' : 'unmatched'
            }`}
          >
            <div className="check-step-header">
              <span className="step-num">系统时区</span>
              {claudeState.winTimeZoneMatched ? (
                <CheckCircle2 size={14} className="step-icon-ok" />
              ) : (
                <XCircle size={14} className="step-icon-err" />
              )}
            </div>
            <div className="check-step-body">
              <strong className="ellipsis" title={winLocale.timeZoneDisplayName}>
                {winLocale.timeZoneDisplayName}
              </strong>
              <small>
                {winLocale.readError
                  ? '读取异常，正在复核'
                  : claudeState.winTimeZoneMatched
                  ? '与节点一致'
                  : '与节点不符'}
              </small>
            </div>
          </div>
        </div>

        {/* 阻断原因或时区快捷同步/还原栏 */}
        {claudeState.guardBlockReason && (
          <div className="claude-block-banner">
            <div className="block-banner-text">
              <AlertTriangle size={15} />
              <span>{claudeState.guardBlockReason}</span>
            </div>
          </div>
        )}

        {(canQuickSyncLocale || !isAlreadyChinaDefaultLocale) && (
          <div className="locale-quick-toolbar">
            {canQuickSyncLocale && (
              <button
                type="button"
                className="btn-sync-locale"
                disabled={isSyncingLocale || isActionBusy}
                onClick={onSyncLocaleFromClaude}
              >
                <Globe className={isSyncingLocale ? 'spin' : ''} size={14} />
                <span>
                  {isSyncingLocale
                    ? '正在同步系统时区与区域...'
                    : `一键同步系统时区与区域至 [${claudeState.proxyCountryName}]`}
                </span>
              </button>
            )}
            {!isAlreadyChinaDefaultLocale && (
              <button
                type="button"
                className="btn-restore-locale"
                disabled={isSyncingLocale || isActionBusy}
                onClick={onClickRestoreChinaLocale}
                title="切换回 UTC+08:00 北京时间与中国区域（若 Claude 运行中会先安全关闭）"
              >
                <RotateCcw size={13} />
                <span>还原中国时区</span>
              </button>
            )}
          </div>
        )}

        {/* 运行中破坏性操作二次确认栏 */}
        {pendingClaudeConfirm && (
          <div className="inline-confirm-bar">
            <div className="confirm-bar-text">
              <AlertTriangle size={15} />
              <span>
                {pendingClaudeConfirm.type === 'switch-node'
                  ? `切换至 [${
                      pendingClaudeConfirm.nodeName || '未绑定'
                    }] 将先终止当前全部 Claude 会话（含桌面端与终端 CLI）。`
                  : pendingClaudeConfirm.type === 'change-port'
                  ? `修改端口为 ${pendingClaudeConfirm.port} 将先终止当前全部 Claude 会话。`
                  : pendingClaudeConfirm.type === 'toggle-ipv4'
                  ? `${
                      pendingClaudeConfirm.enabled
                        ? '开启强制仅走 IPv4 出站'
                        : '关闭强制仅走 IPv4 出站'
                    }将先终止当前全部 Claude 会话并重建通道。`
                  : pendingClaudeConfirm.type === 'restore-locale'
                  ? '还原中国时区前将先安全关闭当前运行中的全部 Claude 会话，防止时区切换暴露，确认继续？'
                  : pendingClaudeConfirm.type === 'disable-claude-cli'
                  ? `关闭终端 claude 命令守护将同步结束当前运行中的 ${claudeState.cliSessionCount} 个受保护终端会话，确认关闭？`
                  : '确定立即终止全部 Claude 会话（含桌面端与终端 CLI）？'}
              </span>
            </div>
            <div className="confirm-bar-actions">
              <button
                type="button"
                className="btn-confirm-danger"
                disabled={isSwitchingNode || isSyncingLocale || isActionBusy || isUpdatingCli}
                onClick={onConfirmClaudeAction}
              >
                {pendingClaudeConfirm.type === 'switch-node'
                  ? '确认切换'
                  : pendingClaudeConfirm.type === 'change-port'
                  ? '确认修改'
                  : pendingClaudeConfirm.type === 'toggle-ipv4'
                  ? '确认生效'
                  : pendingClaudeConfirm.type === 'restore-locale'
                  ? '关闭会话并还原'
                  : pendingClaudeConfirm.type === 'disable-claude-cli'
                  ? '关闭守护并结束会话'
                  : '确认终止'}
              </button>
              <button
                type="button"
                className="btn-confirm-cancel"
                onClick={onCancelClaudeConfirm}
              >
                取消
              </button>
            </div>
          </div>
        )}

        {claudeFeedback && (
          <div className={`locale-feedback ${claudeFeedback.ok ? 'ok' : 'err'}`}>
            {claudeFeedback.ok ? <Check size={14} /> : <AlertTriangle size={14} />}
            <span>{claudeFeedback.text}</span>
          </div>
        )}

        {claudeState.nodeProbe && (
          <div className="hero-footer-meta">
            <span className="ellipsis" title={claudeState.nodeProbe.viaChannel}>
              专属端口：127.0.0.1:{config.dedicatedProxyPort}
              {config.claudeForceIpv4 ? ' · 强制 IPv4' : ''}
              {config.selectedClashNode ? ` · ${config.selectedClashNode}` : ''}
            </span>
            <span>{formatTime(claudeState.nodeProbe.checkedAt)} 更新</span>
          </div>
        )}
      </section>

      {/* 3. 桌面应用与终端 CLI 双入口工作区卡 */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <ShieldCheck size={15} />
            <span>运行入口（桌面应用 & 终端 CLI）</span>
          </div>
          {claudeState.running && (
            <button
              type="button"
              className="btn-inline-danger"
              onClick={onTerminateClaude}
              title="立即掐断连接并关闭全部 Claude 桌面与 CLI 会话"
            >
              <Square size={12} />
              <span>终止全部会话</span>
            </button>
          )}
        </div>

        {/* 入口 A：Claude Desktop 桌面端 */}
        <div className="entry-control-row">
          <div className="entry-control-meta">
            <div className="entry-title-line">
              <Monitor size={14} className="entry-icon" />
              <strong>Claude Desktop</strong>
              <span
                className={`mini-badge ${
                  claudeState.desktopRunning
                    ? 'connected'
                    : claudeState.detectedExePath
                    ? 'neutral'
                    : 'warn-badge'
                }`}
              >
                {claudeState.desktopRunning
                  ? '运行中'
                  : claudeState.detectedExePath
                  ? installTypeLabel
                  : '未安装桌面版'}
              </span>
            </div>
            <p>
              {claudeState.desktopRunning
                ? '已绑定专属节点与出口 IP 锁定保护'
                : !claudeState.detectedExePath
                ? '未检测到桌面客户端（不影响下方终端 claude CLI 使用）'
                : claudeState.envReady
                ? '环境已就绪，点击右侧按钮安全启动桌面客户端'
                : '待上方三重环境校验通过后解锁启动'}
            </p>
          </div>
          <button
            type="button"
            className={`btn-entry-launch ${claudeState.canLaunch ? 'ready' : 'disabled'}`}
            disabled={!claudeState.canLaunch || isLaunchingClaude || isSwitchingNode}
            onClick={onLaunchClaude}
          >
            {isLaunchingClaude ? (
              <>
                <RefreshCw className="spin" size={14} />
                <span>启动中...</span>
              </>
            ) : (
              <>
                <Play size={14} />
                <span>{claudeState.desktopRunning ? '重新唤起' : '安全启动'}</span>
              </>
            )}
          </button>
        </div>

        {/* 入口 B：终端原生 claude CLI (Claude Code) */}
        <div className="entry-control-row cli-entry-row">
          <div className="entry-control-meta">
            <div className="entry-title-line">
              <Terminal size={14} className="entry-icon" />
              <strong>终端 claude 命令守护</strong>
              <code className="cli-cmd-pill">claude</code>
              {claudeState.cliSessionCount > 0 && (
                <span className="mini-badge connected">
                  守护中 ×{claudeState.cliSessionCount}
                </span>
              )}
              {config.claudeCliEnabled && (
                <span
                  className={`mini-badge ${
                    claudeCliInfo.shadowedByPath
                      ? 'warn-badge'
                      : claudeCliInfo.detectedTargetPath
                      ? 'neutral'
                      : 'warn-badge'
                  }`}
                  title={
                    claudeCliInfo.shadowedByPath
                      ? `被系统 PATH 中的 ${claudeCliInfo.shadowedByPath} 优先遮蔽`
                      : claudeCliInfo.detectedTargetPath ||
                        '尚未在本机 PATH 中检测到 claude CLI，安装后自动生效'
                  }
                >
                  {claudeCliInfo.shadowedByPath
                    ? '路径被遮蔽'
                    : claudeCliInfo.detectedTargetPath
                    ? '已识别 CLI'
                    : '未检出 CLI'}
                </span>
              )}
              {config.claudeCliEnabled && (
                <button
                  type="button"
                  className="btn-icon-tiny"
                  disabled={isRefreshingCli || isUpdatingCli}
                  onClick={onRefreshCliState}
                  title="重新检测本机 claude CLI 安装路径并修复命令垫片"
                >
                  <RefreshCw className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} size={11} />
                </button>
              )}
            </div>
            <p>
              {config.claudeCliEnabled
                ? claudeCliInfo.shadowedByPath
                  ? `注意：系统 PATH 中的 "${claudeCliInfo.shadowedByPath}" 排在卫士目录之前，请以管理员身份运行卫士以自动提升接管优先级`
                  : claudeState.envReady
                  ? '已就绪：在任意新开终端直接执行 claude 即自动通过三重校验并走专属通道（已打开的旧终端窗口需重新打开一次）'
                  : '已开启接管：当前三重校验未通过期间，终端执行 claude 将自动拦截阻断以防泄露'
                : '开启后自动接管终端 claude 命令（Claude Code），不影响同终端 git / npm 等常规命令'}
            </p>
            {config.claudeCliEnabled && cliState.pathSyncError && (
              <small className="cli-path-err">{cliState.pathSyncError}</small>
            )}
          </div>
          <input
            type="checkbox"
            className="toggle-switch"
            disabled={isUpdatingCli}
            checked={config.claudeCliEnabled}
            onChange={(e) => onToggleClaudeCli(e.target.checked)}
          />
        </div>
      </section>

      {/* 4. 守护策略与客户端设置（默认折叠） */}
      <section
        className={`panel-card collapsible-card ${
          isClaudeSettingsExpanded ? 'expanded' : 'collapsed'
        }`}
      >
        <div
          className="panel-card-header collapsible-header"
          role="button"
          tabIndex={0}
          onClick={onToggleSettings}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              onToggleSettings();
            }
          }}
        >
          <div className="panel-title">
            <Ban size={15} />
            <span>守护策略与端口路径</span>
          </div>
          <div className="collapsible-header-right">
            <span className="mini-badge neutral">
              {config.claudeExclusiveGuard ? '拦截裸奔' : '允许外启'} ·{' '}
              {config.claudeLockExitIp ? '锁IP' : '不锁IP'} ·{' '}
              {config.claudeForceIpv4 ? '仅IPv4' : '双栈'} · 127.0.0.1:
              {config.dedicatedProxyPort}
            </span>
            <span className="collapse-chevron">
              {isClaudeSettingsExpanded ? (
                <ChevronUp size={15} />
              ) : (
                <ChevronDown size={15} />
              )}
            </span>
          </div>
        </div>

        {isClaudeSettingsExpanded && (
          <div className="collapsible-body">
            <div className="setting-row">
              <div>
                <strong>拦截未受管的外部裸奔启动</strong>
                <p>自动阻断绕过卫士面板或命令垫片直接启动的 Claude 桌面端与 CLI</p>
              </div>
              <input
                type="checkbox"
                className="toggle-switch"
                checked={config.claudeExclusiveGuard}
                onChange={(e) =>
                  onUpdateClaudeConfig({ claudeExclusiveGuard: e.target.checked })
                }
              />
            </div>

            <div className="setting-row">
              <div>
                <strong>锁定会话出口 IP</strong>
                <p>运行期出口 IP 变动立即断流并终止会话；动态住宅代理可关闭</p>
              </div>
              <input
                type="checkbox"
                className="toggle-switch"
                checked={config.claudeLockExitIp}
                onChange={(e) =>
                  onUpdateClaudeConfig({ claudeLockExitIp: e.target.checked })
                }
              />
            </div>

            <div className="setting-row">
              <div>
                <strong>强制通道仅走 IPv4 出站</strong>
                <p>经代理内 DoH 锁定 IPv4 并拦截 IPv6，防止双栈节点切栈风控</p>
              </div>
              <input
                type="checkbox"
                className="toggle-switch"
                disabled={isSwitchingNode}
                checked={config.claudeForceIpv4}
                onChange={(e) => onToggleForceIpv4(e.target.checked)}
              />
            </div>

            <div className="claude-exe-path-box">
              <div className="exe-path-header">
                <span>Claude 专属监听端口：</span>
              </div>
              <div className="exe-path-row">
                <code className="exe-path-code">127.0.0.1 :</code>
                <input
                  type="number"
                  className="dedicated-port-input"
                  min={1024}
                  max={65535}
                  value={dedicatedPortInput}
                  onChange={(e) => onChangeDedicatedPortInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') onSaveDedicatedPort();
                  }}
                />
                <button
                  className="btn-save-inline"
                  disabled={isSwitchingNode}
                  onClick={onSaveDedicatedPort}
                >
                  <span>保存端口</span>
                </button>
              </div>
            </div>

            <div className="claude-exe-path-box">
              <div className="exe-path-header">
                <span>Claude Desktop 路径（可选）：</span>
                {config.claudeExePath && (
                  <button className="btn-link-clear" onClick={onClearExePath}>
                    恢复自动探测
                  </button>
                )}
              </div>
              <div className="exe-path-row">
                <code
                  className="exe-path-code ellipsis"
                  title={claudeState.detectedExePath || '未检测到 Claude.exe'}
                >
                  {claudeState.detectedExePath || '未检测到桌面客户端，如需可点击右侧选择'}
                </code>
                <button className="btn-save-inline" onClick={onBrowseExePath}>
                  <FolderOpen size={13} />
                  <span>浏览...</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
