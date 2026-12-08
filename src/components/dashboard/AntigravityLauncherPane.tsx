import React from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  FolderOpen,
  Info,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Rocket,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { PRESET_DEDICATED_CLI_COMMANDS } from '../../shared/cliCommands';
import { AppStateSnapshot } from '../../shared/types';
import { ClashNodeSelector } from '../ClashNodeSelector';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage, PendingAgConfirm } from './dashboardTypes';

const PRESET_CLI_DESCRIPTIONS: Record<string, string> = {
  codex: 'OpenAI Codex CLI',
  gemini: 'Google Gemini CLI',
  agy: 'Antigravity CLI',
};

export interface AntigravityLauncherPaneProps {
  state: AppStateSnapshot;
  clashHeaderBadgeText: string;
  isSwitchingAgNode: boolean;
  isLaunchingAg: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  copiedAgIp: boolean;
  copiedAgProxy: boolean;
  customCliInput: string;
  customCliErr: string | null;
  agFeedback: FeedbackMessage | null;
  pendingAgConfirm: PendingAgConfirm;
  isAgSettingsExpanded: boolean;
  agInstallTypeLabel: string;
  agDedicatedPortInput: string;
  onState: (next: AppStateSnapshot) => void;
  onSelectNode: (node: string | null, profileUid: string | null) => void;
  onProbeNode: () => void;
  onCopyIp: () => void;
  onCopyProxyUrl: () => void;
  onLaunch: () => void;
  onTerminate: () => void;
  onConfirmAction: () => void;
  onCancelConfirm: () => void;
  onToggleDedicatedCli: (command: string, enabled: boolean) => void;
  onChangeCustomCliInput: (val: string) => void;
  onAddCustomCli: () => void;
  onRefreshCliState: () => void;
  onToggleSettings: () => void;
  onChangeDedicatedPortInput: (val: string) => void;
  onSaveDedicatedPort: () => void;
  onClearExePath: () => void;
  onBrowseExePath: () => void;
}

export const AntigravityLauncherPane: React.FC<AntigravityLauncherPaneProps> = ({
  state,
  clashHeaderBadgeText,
  isSwitchingAgNode,
  isLaunchingAg,
  isRefreshingCli,
  isUpdatingCli,
  copiedAgIp,
  copiedAgProxy,
  customCliInput,
  customCliErr,
  agFeedback,
  pendingAgConfirm,
  isAgSettingsExpanded,
  agInstallTypeLabel,
  agDedicatedPortInput,
  onState,
  onSelectNode,
  onProbeNode,
  onCopyIp,
  onCopyProxyUrl,
  onLaunch,
  onTerminate,
  onConfirmAction,
  onCancelConfirm,
  onToggleDedicatedCli,
  onChangeCustomCliInput,
  onAddCustomCli,
  onRefreshCliState,
  onToggleSettings,
  onChangeDedicatedPortInput,
  onSaveDedicatedPort,
  onClearExePath,
  onBrowseExePath,
}) => {
  const { config, clashInfo, antigravityState, cliState } = state;

  const cliStatusByCmd = new Map(
    cliState.dedicatedClis.map((item) => [item.command, item])
  );
  const presetSet = new Set<string>(PRESET_DEDICATED_CLI_COMMANDS);
  const customEnabledClis = cliState.dedicatedClis.filter(
    (item) => !presetSet.has(item.command)
  );

  return (
    <div className="tab-pane">
      {/* 1. 共用专属节点与出口状态卡 */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Radio
              size={15}
              className={
                state.privateChannels.antigravity.phase === 'ready' ? 'pulse-green' : ''
              }
            />
            <span>专属代理节点（Antigravity & 通用 CLI 共用）</span>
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
          appLabel="专属代理"
          clashInfo={clashInfo}
          selectedNode={config.antigravityClashNode}
          selectedProfileUid={config.antigravityClashProfileUid}
          selectedProfileName={config.antigravityClashProfileName}
          boundProfileUid={state.privateChannels.antigravity.profileUid}
          boundProfileName={state.privateChannels.antigravity.profileName}
          dedicatedPort={config.antigravityDedicatedPort}
          portListening={state.privateChannels.antigravity.phase === 'ready'}
          isSwitching={isSwitchingAgNode}
          onSelectNode={onSelectNode}
        />
        <PrivateKernelStatus
          channel="antigravity"
          state={state.privateChannels.antigravity}
          onState={onState}
        />
        {clashInfo.catalogErrors.map((error) => (
          <p className="private-kernel-error" key={error}>
            订阅读取失败：{error}
          </p>
        ))}

        {/* 节点出口概览条 */}
        <div
          className={`ag-node-exit-card ${
            antigravityState.nodeProbe?.regionMismatchDetail ||
            antigravityState.nodeProbe?.googleAiSupported === false
              ? 'mismatch-card'
              : ''
          }`}
        >
          {config.antigravityClashNode ? (
            antigravityState.nodeProbe ? (
              <div className="ag-exit-main">
                <CountryFlag
                  code={antigravityState.nodeProbe.countryCode}
                  size="md"
                />
                <div className="ag-exit-text">
                  <div className="ag-exit-title-row">
                    <strong>{antigravityState.nodeProbe.countryName}</strong>
                    <span className="iso-pill">
                      {antigravityState.nodeProbe.countryCode}
                    </span>
                    {antigravityState.nodeProbe.regionMismatchDetail &&
                    antigravityState.nodeProbe.googleCountryCode &&
                    antigravityState.nodeProbe.googleCountryCode.toUpperCase() !==
                      antigravityState.nodeProbe.countryCode.toUpperCase() ? (
                      <span
                        className="target-verify-pill mismatch"
                        title={antigravityState.nodeProbe.regionMismatchDetail}
                      >
                        ⚠️ Google识别: {antigravityState.nodeProbe.googleCountryName} (
                        {antigravityState.nodeProbe.googleCountryCode})
                      </span>
                    ) : antigravityState.nodeProbe.googleAiSupported === false ? (
                      <span
                        className="target-verify-pill mismatch"
                        title={
                          antigravityState.nodeProbe.regionMismatchDetail ||
                          'NotebookLM 判定当前节点地区不受支持'
                        }
                      >
                        ⚠️ NotebookLM 不支持
                        {antigravityState.nodeProbe.googleCountryCode
                          ? ` (${antigravityState.nodeProbe.googleCountryCode})`
                          : ''}
                      </span>
                    ) : antigravityState.nodeProbe.googleCountryCode ? (
                      <span className="target-verify-pill verified">
                        ✓ Google验证: {antigravityState.nodeProbe.googleCountryCode}
                      </span>
                    ) : null}
                    <button
                      type="button"
                      className="btn-refresh btn-refresh-compact"
                      disabled={antigravityState.isProbingNode || isSwitchingAgNode}
                      onClick={onProbeNode}
                    >
                      <RefreshCw
                        className={antigravityState.isProbingNode ? 'spin' : ''}
                        size={12}
                      />
                      <span>{antigravityState.isProbingNode ? '测速中' : '刷新出口'}</span>
                    </button>
                  </div>
                  <div className="ag-exit-ip-row">
                    <span className="ip-label">出口 IP:</span>
                    <code className="ip-code">{antigravityState.nodeProbe.ip}</code>
                    <button
                      className="btn-icon-tiny"
                      onClick={onCopyIp}
                      title="复制节点出口 IP"
                    >
                      {copiedAgIp ? <Check size={12} /> : <Copy size={12} />}
                    </button>
                    <button
                      type="button"
                      className="proxy-copy-pill"
                      onClick={onCopyProxyUrl}
                      title="点击复制本地 HTTP 代理地址"
                    >
                      {copiedAgProxy ? <Check size={11} /> : <Copy size={11} />}
                      <span>127.0.0.1:{config.antigravityDedicatedPort}</span>
                    </button>
                    <span className="latency-tag">
                      {antigravityState.nodeProbe.latencyMs} ms
                    </span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="ag-exit-placeholder-row">
                <div className="ag-exit-placeholder">
                  {antigravityState.isProbingNode ? (
                    <>
                      <RefreshCw className="spin" size={15} />
                      <span>
                        正在通过 127.0.0.1:{config.antigravityDedicatedPort} 检测节点出口...
                      </span>
                    </>
                  ) : (
                    <>
                      <Info size={15} />
                      <span>
                        {antigravityState.nodeProbeError ||
                          `已选定 [${config.antigravityClashNode}]，可点击右侧刷新出口`}
                      </span>
                    </>
                  )}
                </div>
                <button
                  type="button"
                  className="btn-refresh btn-refresh-compact"
                  disabled={antigravityState.isProbingNode || isSwitchingAgNode}
                  onClick={onProbeNode}
                >
                  <RefreshCw
                    className={antigravityState.isProbingNode ? 'spin' : ''}
                    size={12}
                  />
                  <span>刷新出口</span>
                </button>
              </div>
            )
          ) : (
            <div className="ag-exit-placeholder">
              <Radio size={15} />
              <span>请先在上方选择要为 Antigravity 与通用 Agent CLI 绑定的代理节点</span>
            </div>
          )}
        </div>

        {agFeedback && (
          <div className={`locale-feedback ${agFeedback.ok ? 'ok' : 'err'}`}>
            {agFeedback.ok ? <Check size={14} /> : <AlertTriangle size={14} />}
            <span>{agFeedback.text}</span>
          </div>
        )}
      </section>

      {/* 2. 桌面应用：Antigravity 启动卡 */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Rocket size={15} />
            <span>Antigravity 桌面应用</span>
          </div>
          <span
            className={`mini-badge ${
              antigravityState.running && antigravityState.proxiedSession
                ? 'connected'
                : antigravityState.running
                ? 'warn-badge'
                : 'neutral'
            }`}
          >
            {antigravityState.running && antigravityState.proxiedSession
              ? `代理运行中 (${antigravityState.totalProcessCount} 进程)`
              : antigravityState.running
              ? '外部启动（未注入代理）'
              : antigravityState.detectedExePath
              ? '未运行'
              : '未安装'}
          </span>
        </div>

        {antigravityState.running && !antigravityState.proxiedSession && (
          <div className="ag-info-banner">
            <Info size={14} />
            <span>
              当前 Antigravity 由外部直接启动，点击下方按钮重启即可注入上方专属代理节点。
            </span>
          </div>
        )}

        {pendingAgConfirm && (
          <div className="inline-confirm-bar">
            <div className="confirm-bar-text">
              <AlertTriangle size={15} />
              <span>
                {pendingAgConfirm === 'restart'
                  ? '重启将关闭当前 Antigravity 与 language_server 进程并重新注入代理启动，请确认已保存代码更改。'
                  : '将关闭全部 Antigravity 与 language_server 进程，请确认已保存工作内容。'}
              </span>
            </div>
            <div className="confirm-bar-actions">
              <button
                type="button"
                className="btn-confirm-danger"
                disabled={isLaunchingAg}
                onClick={onConfirmAction}
              >
                {pendingAgConfirm === 'restart' ? '确认重启' : '确认关闭'}
              </button>
              <button
                type="button"
                className="btn-confirm-cancel"
                onClick={onCancelConfirm}
              >
                取消
              </button>
            </div>
          </div>
        )}

        <div className="claude-launch-actions">
          <button
            className={`btn-launch-claude ${
              antigravityState.canLaunch ? 'ready' : 'disabled'
            }`}
            disabled={
              !antigravityState.canLaunch || isLaunchingAg || isSwitchingAgNode
            }
            onClick={onLaunch}
          >
            {isLaunchingAg ? (
              <>
                <RefreshCw className="spin" size={16} />
                <span>正在注入代理并拉起 Antigravity...</span>
              </>
            ) : (
              <>
                <Play size={16} />
                <span>
                  {antigravityState.running && antigravityState.proxiedSession
                    ? '重启 Antigravity'
                    : antigravityState.running
                    ? '重启并注入专属代理'
                    : '通过专属节点启动 Antigravity'}
                </span>
              </>
            )}
          </button>

          {antigravityState.running && (
            <button
              className="btn-kill-claude"
              onClick={onTerminate}
              title="关闭 Antigravity.exe 及 language_server.exe 进程"
            >
              <Square size={14} />
              <span>关闭应用</span>
            </button>
          )}
        </div>
      </section>

      {/* 3. 终端 Agent CLI 接管卡（内置预设 + 自定义命令） */}
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Terminal size={15} />
            <span>终端 Agent CLI 接管</span>
            {cliState.totalDedicatedActiveSessions > 0 && (
              <span className="mini-badge connected">
                运行中 ×{cliState.totalDedicatedActiveSessions}
              </span>
            )}
          </div>
          <button
            type="button"
            className="btn-refresh btn-refresh-compact"
            disabled={isRefreshingCli || isUpdatingCli}
            onClick={onRefreshCliState}
            title="重新扫描本机 CLI 安装状态并同步用户 PATH 垫片"
          >
            <RefreshCw className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} size={12} />
            <span>刷新检测</span>
          </button>
        </div>

        <p className="cli-section-desc">
          开启后，在任意新开终端执行对应命令会自动绑定上方专属节点（保留本地回环直连，不锁时区，退出卫士后依然保持可用；已打开的旧终端需重新打开一次）。
        </p>

        {cliState.pathSyncError && (
          <div className="locale-feedback err">
            <AlertTriangle size={14} />
            <span>{cliState.pathSyncError}</span>
          </div>
        )}

        {/* 预设常用 CLI 快捷开关 */}
        <div className="cli-preset-list">
          {PRESET_DEDICATED_CLI_COMMANDS.map((cmd) => {
            const enabled = config.dedicatedCliCommands.includes(cmd);
            const itemStatus = cliStatusByCmd.get(cmd);
            return (
              <div className="cli-command-row" key={cmd}>
                <div className="cli-command-left">
                  <code className="cli-cmd-pill">{cmd}</code>
                  <span className="cli-cmd-desc">
                    {PRESET_CLI_DESCRIPTIONS[cmd] || cmd}
                  </span>
                  {enabled && itemStatus && (
                    <span
                      className={`mini-badge ${
                        itemStatus.shadowedByPath
                          ? 'warn-badge'
                          : itemStatus.detectedTargetPath
                          ? 'neutral'
                          : 'warn-badge'
                      }`}
                      title={
                        itemStatus.shadowedByPath
                          ? `被系统 PATH 中的 ${itemStatus.shadowedByPath} 优先遮蔽`
                          : itemStatus.detectedTargetPath ||
                            `尚未在本机 PATH 中检测到 ${cmd}，安装后自动生效`
                      }
                    >
                      {itemStatus.shadowedByPath
                        ? '路径被遮蔽'
                        : itemStatus.detectedTargetPath
                        ? '已识别'
                        : '未安装'}
                    </span>
                  )}
                  {itemStatus && itemStatus.activeSessions > 0 && (
                    <span className="mini-badge connected">
                      运行中 ×{itemStatus.activeSessions}
                    </span>
                  )}
                </div>
                <input
                  type="checkbox"
                  className="toggle-switch"
                  disabled={isUpdatingCli}
                  checked={enabled}
                  onChange={(e) => onToggleDedicatedCli(cmd, e.target.checked)}
                />
              </div>
            );
          })}

          {/* 用户添加的自定义 CLI 命令 */}
          {customEnabledClis.map((item) => (
            <div className="cli-command-row" key={item.command}>
              <div className="cli-command-left">
                <code className="cli-cmd-pill">{item.command}</code>
                <span className="cli-cmd-desc">自定义 Agent CLI</span>
                <span
                  className={`mini-badge ${
                    item.shadowedByPath
                      ? 'warn-badge'
                      : item.detectedTargetPath
                      ? 'neutral'
                      : 'warn-badge'
                  }`}
                  title={
                    item.shadowedByPath
                      ? `被系统 PATH 中的 ${item.shadowedByPath} 优先遮蔽`
                      : item.detectedTargetPath ||
                        `尚未在本机 PATH 中检测到 ${item.command}，安装后自动生效`
                  }
                >
                  {item.shadowedByPath
                    ? '路径被遮蔽'
                    : item.detectedTargetPath
                    ? '已识别'
                    : '未安装'}
                </span>
                {item.activeSessions > 0 && (
                  <span className="mini-badge connected">
                    运行中 ×{item.activeSessions}
                  </span>
                )}
              </div>
              <button
                type="button"
                className="btn-remove-pattern"
                disabled={isUpdatingCli}
                onClick={() => onToggleDedicatedCli(item.command, false)}
                title={`移除 "${item.command}" 命令接管`}
              >
                <Trash2 size={14} />
              </button>
            </div>
          ))}
        </div>

        {/* 添加自定义 CLI 命令输入框 */}
        <div className="custom-cli-add-group">
          <div className="custom-cli-input-row">
            <input
              type="text"
              value={customCliInput}
              onChange={(e) => onChangeCustomCliInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') onAddCustomCli();
              }}
              placeholder="添加其它 CLI 命令名（例如 aider、opencode）"
            />
            <button
              type="button"
              className="btn-save-inline"
              disabled={isUpdatingCli}
              onClick={onAddCustomCli}
            >
              <Plus size={13} />
              <span>添加接管</span>
            </button>
          </div>
          {customCliErr && (
            <div className="pattern-hint err">
              <AlertTriangle size={12} />
              <span>{customCliErr}</span>
            </div>
          )}
        </div>
      </section>

      {/* 4. 端口与客户端路径设置卡（默认折叠） */}
      <section
        className={`panel-card collapsible-card ${
          isAgSettingsExpanded ? 'expanded' : 'collapsed'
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
            <Cpu size={15} />
            <span>监听端口与客户端路径</span>
          </div>
          <div className="collapsible-header-right">
            <span className="mini-badge neutral">
              127.0.0.1:{config.antigravityDedicatedPort} · {agInstallTypeLabel}
            </span>
            <span className="collapse-chevron">
              {isAgSettingsExpanded ? (
                <ChevronUp size={15} />
              ) : (
                <ChevronDown size={15} />
              )}
            </span>
          </div>
        </div>

        {isAgSettingsExpanded && (
          <div className="collapsible-body">
            <div className="claude-exe-path-box">
              <div className="exe-path-header">
                <span>专属代理监听端口（与 Claude 端口独立）：</span>
              </div>
              <div className="exe-path-row">
                <code className="exe-path-code">127.0.0.1 :</code>
                <input
                  type="number"
                  className="dedicated-port-input"
                  min={1024}
                  max={65535}
                  value={agDedicatedPortInput}
                  onChange={(e) => onChangeDedicatedPortInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') onSaveDedicatedPort();
                  }}
                />
                <button
                  className="btn-save-inline"
                  disabled={isSwitchingAgNode}
                  onClick={onSaveDedicatedPort}
                >
                  <span>保存端口</span>
                </button>
              </div>
            </div>

            <div className="claude-exe-path-box">
              <div className="exe-path-header">
                <span>Antigravity.exe 路径（可选）：</span>
                {config.antigravityExePath && (
                  <button className="btn-link-clear" onClick={onClearExePath}>
                    恢复自动探测
                  </button>
                )}
              </div>
              <div className="exe-path-row">
                <code
                  className="exe-path-code ellipsis"
                  title={
                    antigravityState.detectedExePath || '未检测到 Antigravity.exe'
                  }
                >
                  {antigravityState.detectedExePath ||
                    '未检测到 Antigravity.exe，如需可点击右侧手动选择'}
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
