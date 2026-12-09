import React from 'react';
import { AlertTriangle, Check, Copy, Cpu, Info, Play, Plus, Radio, RefreshCw, Rocket, Square, Terminal, Trash2 } from 'lucide-react';
import { PRESET_DEDICATED_CLI_COMMANDS } from '../../shared/cliCommands';
import { AppStateSnapshot } from '../../shared/types';
import { ClashNodeSelector } from '../ClashNodeSelector';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage, PendingAgConfirm } from './dashboardTypes';
import { CliStatusBadge, CollapsibleSettingsCard, FeedbackBanner, InlineConfirmBar, PortAndExeSettings } from './LauncherShared';

const PRESET_CLI_DESC: Record<string, string> = { codex: 'OpenAI Codex CLI', gemini: 'Google Gemini CLI', agy: 'Antigravity CLI' };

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
  state, clashHeaderBadgeText, isSwitchingAgNode, isLaunchingAg, isRefreshingCli, isUpdatingCli,
  copiedAgIp, copiedAgProxy, customCliInput, customCliErr, agFeedback, pendingAgConfirm,
  isAgSettingsExpanded, agInstallTypeLabel, agDedicatedPortInput, onState, onSelectNode, onProbeNode,
  onCopyIp, onCopyProxyUrl, onLaunch, onTerminate, onConfirmAction, onCancelConfirm,
  onToggleDedicatedCli, onChangeCustomCliInput, onAddCustomCli, onRefreshCliState, onToggleSettings,
  onChangeDedicatedPortInput, onSaveDedicatedPort, onClearExePath, onBrowseExePath,
}) => {
  const { config, clashInfo, antigravityState: ag, cliState } = state;
  const cliStatusByCmd = new Map(cliState.dedicatedClis.map((it) => [it.command, it]));
  const presetSet = new Set<string>(PRESET_DEDICATED_CLI_COMMANDS);
  const customEnabledClis = cliState.dedicatedClis.filter((it) => !presetSet.has(it.command));
  const probe = ag.nodeProbe;

  return (
    <div className="tab-pane">
      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title"><Radio size={15} className={state.privateChannels.antigravity.phase === 'ready' ? 'pulse-green' : ''} /><span>专属代理节点（Antigravity & 通用 CLI 共用）</span></div>
          <span className={`mini-badge ${clashInfo.availableNodes.length ? 'connected' : 'warn-badge'}`}>{clashHeaderBadgeText}</span>
        </div>
        <ClashNodeSelector
          appLabel="专属代理" clashInfo={clashInfo} selectedNode={config.antigravityClashNode}
          selectedProfileUid={config.antigravityClashProfileUid} selectedProfileName={config.antigravityClashProfileName}
          boundProfileUid={state.privateChannels.antigravity.profileUid} boundProfileName={state.privateChannels.antigravity.profileName}
          dedicatedPort={config.antigravityDedicatedPort} portListening={state.privateChannels.antigravity.phase === 'ready'}
          isSwitching={isSwitchingAgNode} onSelectNode={onSelectNode}
        />
        <PrivateKernelStatus channel="antigravity" state={state.privateChannels.antigravity} onState={onState} />
        {clashInfo.catalogErrors.map((err) => <p className="private-kernel-error" key={err}>订阅读取失败：{err}</p>)}

        <div className={`ag-node-exit-card ${probe?.regionMismatchDetail || probe?.googleAiSupported === false ? 'mismatch-card' : ''}`}>
          {config.antigravityClashNode ? (
            probe ? (
              <div className="ag-exit-main">
                <CountryFlag code={probe.countryCode} size="md" />
                <div className="ag-exit-text">
                  <div className="ag-exit-title-row">
                    <strong>{probe.countryName}</strong>
                    <span className="iso-pill">{probe.countryCode}</span>
                    {probe.regionMismatchDetail && probe.googleCountryCode && probe.googleCountryCode.toUpperCase() !== probe.countryCode.toUpperCase() ? (
                      <span className="target-verify-pill mismatch" title={probe.regionMismatchDetail}>⚠️ Google识别: {probe.googleCountryName} ({probe.googleCountryCode})</span>
                    ) : probe.googleAiSupported === false ? (
                      <span className="target-verify-pill mismatch" title={probe.regionMismatchDetail || 'NotebookLM 判定当前节点地区不受支持'}>⚠️ NotebookLM 不支持{probe.googleCountryCode ? ` (${probe.googleCountryCode})` : ''}</span>
                    ) : probe.googleCountryCode ? (
                      <span className="target-verify-pill verified">✓ Google验证: {probe.googleCountryCode}</span>
                    ) : null}
                    <button type="button" className="btn-refresh btn-refresh-compact" disabled={ag.isProbingNode || isSwitchingAgNode} onClick={onProbeNode}>
                      <RefreshCw className={ag.isProbingNode ? 'spin' : ''} size={12} />
                      <span>{ag.isProbingNode ? '测速中' : '刷新出口'}</span>
                    </button>
                  </div>
                  <div className="ag-exit-ip-row">
                    <span className="ip-label">出口 IP:</span>
                    <code className="ip-code">{probe.ip}</code>
                    <button className="btn-icon-tiny" onClick={onCopyIp} title="复制节点出口 IP">{copiedAgIp ? <Check size={12} /> : <Copy size={12} />}</button>
                    <button type="button" className="proxy-copy-pill" onClick={onCopyProxyUrl} title="点击复制本地 HTTP 代理地址">
                      {copiedAgProxy ? <Check size={11} /> : <Copy size={11} />}
                      <span>127.0.0.1:{config.antigravityDedicatedPort}</span>
                    </button>
                    <span className="latency-tag">{probe.latencyMs} ms</span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="ag-exit-placeholder-row">
                <div className="ag-exit-placeholder">
                  {ag.isProbingNode ? (<><RefreshCw className="spin" size={15} /><span>正在通过 127.0.0.1:{config.antigravityDedicatedPort} 检测节点出口...</span></>)
                    : (<><Info size={15} /><span>{ag.nodeProbeError || `已选定 [${config.antigravityClashNode}]，可点击右侧刷新出口`}</span></>)}
                </div>
                <button type="button" className="btn-refresh btn-refresh-compact" disabled={ag.isProbingNode || isSwitchingAgNode} onClick={onProbeNode}>
                  <RefreshCw className={ag.isProbingNode ? 'spin' : ''} size={12} /><span>刷新出口</span>
                </button>
              </div>
            )
          ) : (
            <div className="ag-exit-placeholder"><Radio size={15} /><span>请先在上方选择要为 Antigravity 与通用 Agent CLI 绑定的代理节点</span></div>
          )}
        </div>

        <FeedbackBanner feedback={agFeedback} />
      </section>

      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title"><Rocket size={15} /><span>Antigravity 桌面应用</span></div>
          <span className={`mini-badge ${ag.running && ag.proxiedSession ? 'connected' : ag.running ? 'warn-badge' : 'neutral'}`}>
            {ag.running && ag.proxiedSession ? `代理运行中 (${ag.totalProcessCount} 进程)` : ag.running ? '外部启动（未注入代理）' : ag.detectedExePath ? '未运行' : '未安装'}
          </span>
        </div>

        {ag.running && !ag.proxiedSession && (
          <div className="ag-info-banner"><Info size={14} /><span>当前 Antigravity 由外部直接启动，点击下方按钮重启即可注入上方专属代理节点。</span></div>
        )}

        {pendingAgConfirm && (
          <InlineConfirmBar
            message={pendingAgConfirm === 'restart' ? '重启将关闭当前 Antigravity 与 language_server 进程并重新注入代理启动，请确认已保存代码更改。' : '将关闭全部 Antigravity 与 language_server 进程，请确认已保存工作内容。'}
            confirmLabel={pendingAgConfirm === 'restart' ? '确认重启' : '确认关闭'}
            disabled={isLaunchingAg} onConfirm={onConfirmAction} onCancel={onCancelConfirm}
          />
        )}

        <div className="claude-launch-actions">
          <button className={`btn-launch-claude ${ag.canLaunch ? 'ready' : 'disabled'}`} disabled={!ag.canLaunch || isLaunchingAg || isSwitchingAgNode} onClick={onLaunch}>
            {isLaunchingAg ? (<><RefreshCw className="spin" size={16} /><span>正在注入代理并拉起 Antigravity...</span></>)
              : (<><Play size={16} /><span>{ag.running && ag.proxiedSession ? '重启 Antigravity' : ag.running ? '重启并注入专属代理' : '通过专属节点启动 Antigravity'}</span></>)}
          </button>
          {ag.running && (
            <button className="btn-kill-claude" onClick={onTerminate} title="关闭 Antigravity.exe 及 language_server.exe 进程">
              <Square size={14} /><span>关闭应用</span>
            </button>
          )}
        </div>
      </section>

      <section className="panel-card">
        <div className="panel-card-header">
          <div className="panel-title">
            <Terminal size={15} /><span>终端 Agent CLI 接管</span>
            {cliState.totalDedicatedActiveSessions > 0 && <span className="mini-badge connected">运行中 ×{cliState.totalDedicatedActiveSessions}</span>}
          </div>
          <button type="button" className="btn-refresh btn-refresh-compact" disabled={isRefreshingCli || isUpdatingCli} onClick={onRefreshCliState} title="重新扫描本机 CLI 安装状态并同步用户 PATH 垫片">
            <RefreshCw className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} size={12} /><span>刷新检测</span>
          </button>
        </div>

        <p className="cli-section-desc">开启后，在任意新开终端执行对应命令会自动绑定上方专属节点（保留本地回环直连，不锁时区，退出卫士后依然保持可用；已打开的旧终端需重新打开一次）。</p>
        <FeedbackBanner feedback={cliState.pathSyncError ? { ok: false, text: cliState.pathSyncError } : null} />

        <div className="cli-preset-list">
          {PRESET_DEDICATED_CLI_COMMANDS.map((cmd) => {
            const enabled = config.dedicatedCliCommands.includes(cmd), st = cliStatusByCmd.get(cmd);
            return (
              <div className="cli-command-row" key={cmd}>
                <div className="cli-command-left">
                  <code className="cli-cmd-pill">{cmd}</code>
                  <span className="cli-cmd-desc">{PRESET_CLI_DESC[cmd] || cmd}</span>
                  {enabled && st && <CliStatusBadge item={st} />}
                  {st && st.activeSessions > 0 && <span className="mini-badge connected">运行中 ×{st.activeSessions}</span>}
                </div>
                <input type="checkbox" className="toggle-switch" disabled={isUpdatingCli} checked={enabled} onChange={(e) => onToggleDedicatedCli(cmd, e.target.checked)} />
              </div>
            );
          })}

          {customEnabledClis.map((item) => (
            <div className="cli-command-row" key={item.command}>
              <div className="cli-command-left">
                <code className="cli-cmd-pill">{item.command}</code>
                <span className="cli-cmd-desc">自定义 Agent CLI</span>
                <CliStatusBadge item={item} />
                {item.activeSessions > 0 && <span className="mini-badge connected">运行中 ×{item.activeSessions}</span>}
              </div>
              <button type="button" className="btn-remove-pattern" disabled={isUpdatingCli} onClick={() => onToggleDedicatedCli(item.command, false)} title={`移除 "${item.command}" 命令接管`}>
                <Trash2 size={14} />
              </button>
            </div>
          ))}
        </div>

        <div className="custom-cli-add-group">
          <div className="custom-cli-input-row">
            <input type="text" value={customCliInput} onChange={(e) => onChangeCustomCliInput(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') onAddCustomCli(); }} placeholder="添加其它 CLI 命令名（例如 aider、opencode）" />
            <button type="button" className="btn-save-inline" disabled={isUpdatingCli} onClick={onAddCustomCli}><Plus size={13} /><span>添加接管</span></button>
          </div>
          {customCliErr && <div className="pattern-hint err"><AlertTriangle size={12} /><span>{customCliErr}</span></div>}
        </div>
      </section>

      <CollapsibleSettingsCard
        icon={<Cpu size={15} />} title="监听端口与客户端路径" expanded={isAgSettingsExpanded} onToggle={onToggleSettings}
        badgeText={`127.0.0.1:${config.antigravityDedicatedPort} · ${agInstallTypeLabel}`}
      >
        <PortAndExeSettings
          portLabel="专属代理监听端口（与 Claude 端口独立）：" portInput={agDedicatedPortInput} portBusy={isSwitchingAgNode}
          onPortChange={onChangeDedicatedPortInput} onSavePort={onSaveDedicatedPort}
          exeLabel="Antigravity.exe 路径（可选）：" customExePath={config.antigravityExePath}
          detectedExePath={ag.detectedExePath} missingTitle="未检测到 Antigravity.exe" missingHint="未检测到 Antigravity.exe，如需可点击右侧手动选择"
          onClearExe={onClearExePath} onBrowseExe={onBrowseExePath}
        />
      </CollapsibleSettingsCard>
    </div>
  );
};
