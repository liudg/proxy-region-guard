import React, { useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronUp, Plus, RefreshCw, Terminal, Trash2 } from 'lucide-react';
import { PRESET_DEDICATED_CLI_COMMANDS } from '../../shared/cliCommands';
import { AppStateSnapshot } from '../../shared/types';
import { ClashNodeSelector } from '../ClashNodeSelector';
import { CountryFlag } from '../CountryFlag';
import { PrivateKernelStatus } from '../PrivateKernelStatus';
import { FeedbackMessage } from './dashboardTypes';
import { ClashPrerequisiteNotices, CliStatusBadge, FeedbackBanner } from './LauncherShared';

const PRESET_CLI_DESC: Record<string, string> = {
  codex: 'OpenAI Codex',
  gemini: 'Google Gemini CLI',
  agy: 'Antigravity CLI',
};

export interface CliToolsPaneProps {
  state: AppStateSnapshot;
  isSwitchingAgNode: boolean;
  isRefreshingCli: boolean;
  isUpdatingCli: boolean;
  customCliInput: string;
  customCliErr: string | null;
  agFeedback: FeedbackMessage | null;
  onState: (next: AppStateSnapshot) => void;
  onSelectNode: (node: string | null, profileUid: string | null) => void;
  onToggleDedicatedCli: (command: string, enabled: boolean) => void;
  onChangeCustomCliInput: (val: string) => void;
  onAddCustomCli: () => void;
  onRefreshCliState: () => void;
}

export const CliToolsPane: React.FC<CliToolsPaneProps> = ({
  state, isSwitchingAgNode, isRefreshingCli, isUpdatingCli,
  customCliInput, customCliErr, agFeedback, onState, onSelectNode,
  onToggleDedicatedCli, onChangeCustomCliInput, onAddCustomCli, onRefreshCliState,
}) => {
  const [showUninstalled, setShowUninstalled] = useState(false);
  const [showAddInput, setShowAddInput] = useState(false);

  const { config, clashInfo, antigravityState: ag, cliState } = state;
  const cliStatusByCmd = new Map(cliState.dedicatedClis.map((it) => [it.command, it]));
  const presetSet = new Set<string>(PRESET_DEDICATED_CLI_COMMANDS);
  const customEnabledClis = cliState.dedicatedClis.filter((it) => !presetSet.has(it.command));

  const primaryPresets = PRESET_DEDICATED_CLI_COMMANDS.filter((cmd) => {
    const st = cliStatusByCmd.get(cmd);
    return config.dedicatedCliCommands.includes(cmd) || Boolean(st?.detectedTargetPath);
  });
  const foldedPresets = PRESET_DEDICATED_CLI_COMMANDS.filter((cmd) => !primaryPresets.includes(cmd));
  const visibleMainPresets = primaryPresets.length > 0 ? primaryPresets : PRESET_DEDICATED_CLI_COMMANDS;
  const hiddenPresets = primaryPresets.length > 0 ? foldedPresets : [];

  const renderPresetRow = (cmd: string) => {
    const enabled = config.dedicatedCliCommands.includes(cmd);
    const st = cliStatusByCmd.get(cmd);
    return (
      <div className="tool-row compact-tool-row" key={cmd}>
        <div className="cli-command-left">
          <Terminal size={14} className="entry-icon" />
          <code className="cli-cmd-pill">{cmd}</code>
          <span className="cli-cmd-desc">{PRESET_CLI_DESC[cmd] || cmd}</span>
          {st && <CliStatusBadge item={st} />}
          {st && st.activeSessions > 0 && <span className="mini-badge connected">{st.activeSessions} 个终端在用</span>}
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
  };

  return (
    <div className="stage-pane">
      <div className="stage-header">
        <div>
          <h2 className="stage-title">终端命令行工具</h2>
          <p className="stage-subtitle">打开开关后，在新开的终端运行对应命令自动走下方固定线路，不影响浏览器与普通命令。</p>
        </div>
        <button
          type="button"
          className="btn-refresh btn-refresh-compact"
          disabled={isRefreshingCli || isUpdatingCli}
          onClick={onRefreshCliState}
          title="重新扫描本机已安装的命令行工具"
        >
          <RefreshCw className={isRefreshingCli || isUpdatingCli ? 'spin' : ''} size={12} />
          <span>重新扫描</span>
        </button>
      </div>

      <ClashPrerequisiteNotices clashInfo={clashInfo} hasSelectedNode={Boolean(config.antigravityClashNode)} />
      <FeedbackBanner feedback={agFeedback || (cliState.pathSyncError ? { ok: false, text: cliState.pathSyncError } : null)} />

      <div className="stage-stack">
        <section className="panel-card compact-card">
          <div className="line-picker-label-row">
            <span className="line-picker-label">固定线路（与 Antigravity 共用）</span>
            {ag.nodeProbe && (
              <span className="inline-probe-mini">
                <CountryFlag code={ag.nodeProbe.countryCode} size="sm" />
                <span>{ag.nodeProbe.countryName} · {ag.nodeProbe.latencyMs} ms</span>
              </span>
            )}
          </div>
          <ClashNodeSelector
            appLabel="命令行工具"
            appMode="other"
            placeholder="选择命令行工具使用的固定线路..."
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
        </section>

        <section className="tool-rows-card">
          {visibleMainPresets.map(renderPresetRow)}

          {customEnabledClis.map((item) => (
            <div className="tool-row compact-tool-row" key={item.command}>
              <div className="cli-command-left">
                <Terminal size={14} className="entry-icon" />
                <code className="cli-cmd-pill">{item.command}</code>
                <span className="cli-cmd-desc">自定义命令</span>
                <CliStatusBadge item={item} />
                {item.activeSessions > 0 && <span className="mini-badge connected">{item.activeSessions} 个终端在用</span>}
              </div>
              <button
                type="button"
                className="btn-remove-pattern"
                disabled={isUpdatingCli}
                onClick={() => onToggleDedicatedCli(item.command, false)}
                title={`移除 ${item.command}`}
              >
                <Trash2 size={14} />
              </button>
            </div>
          ))}

          <div className="cli-card-footer">
            {showAddInput || customCliErr ? (
              <div className="custom-cli-add-group">
                <div className="custom-cli-input-row">
                  <input
                    type="text"
                    value={customCliInput}
                    onChange={(e) => onChangeCustomCliInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onAddCustomCli();
                      if (e.key === 'Escape') { onChangeCustomCliInput(''); setShowAddInput(false); }
                    }}
                    placeholder="输入命令名，例如 aider 或 opencode"
                    autoFocus
                  />
                  <button type="button" className="btn-save-inline" disabled={isUpdatingCli} onClick={onAddCustomCli}>
                    <span>添加</span>
                  </button>
                  <button type="button" className="btn-confirm-cancel" onClick={() => { onChangeCustomCliInput(''); setShowAddInput(false); }}>
                    取消
                  </button>
                </div>
                {customCliErr && <div className="pattern-hint err"><AlertTriangle size={12} /><span>{customCliErr}</span></div>}
              </div>
            ) : (
              <div className="cli-footer-links">
                <button type="button" className="inline-text-btn" onClick={() => setShowAddInput(true)}>
                  <Plus size={13} /><span>添加其他终端命令</span>
                </button>
                {hiddenPresets.length > 0 && (
                  <button type="button" className="inline-muted-btn" onClick={() => setShowUninstalled((v) => !v)}>
                    <span>{showUninstalled ? '收起未安装工具' : `未检测到安装 (${hiddenPresets.length})`}</span>
                    {showUninstalled ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                  </button>
                )}
              </div>
            )}
          </div>

          {showUninstalled && hiddenPresets.length > 0 && (
            <div className="uninstalled-cli-drawer">
              {hiddenPresets.map(renderPresetRow)}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
