import { app } from 'electron';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { sanitizeDedicatedCliCommandList, validateDedicatedCliCommand } from '../../src/shared/cliCommands';
import { AppConfig } from '../../src/shared/types';
import { atomicWriteJsonSync } from './winShell';

export const DEFAULT_CONFIG: AppConfig = {
  heartbeatIntervalSec: 15, alertSoundEnabled: true, closeToTray: true, autoLaunch: false,
  selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null, dedicatedProxyPort: 27897,
  claudeExePath: '', claudeCliEnabled: false, claudeExclusiveGuard: true, claudeLockExitIp: true, claudeForceIpv4: true,
  antigravityClashNode: null, antigravityClashProfileUid: null, antigravityClashProfileName: null, antigravityDedicatedPort: 27898,
  antigravityExePath: '', dedicatedCliCommands: [], autoCheckUpdates: true, useUpdateMirrorFallback: true,
};

function parseDedicatedCliCommands(raw: unknown, strict: boolean): string[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) { if (strict) throw new Error('CLI 命令列表格式无效'); return []; }
  if (!strict) return sanitizeDedicatedCliCommandList(raw);
  const seen = new Set<string>(), out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') throw new Error('CLI 命令名称必须为字符串');
    const res = validateDedicatedCliCommand(item);
    if (!res.ok) throw new Error(res.error);
    if (!seen.has(res.command)) { seen.add(res.command); out.push(res.command); }
  }
  return out;
}

const boolOr = (v: unknown, def: boolean): boolean => (typeof v === 'boolean' ? v : def);
const strTrim = (v: unknown): string => (typeof v === 'string' ? v.trim() : '');
const optStr = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
const portOr = (v: unknown, def: number): number => { const n = Number(v); return Number.isFinite(n) && n >= 1024 && n <= 65535 ? Math.round(n) : def; };

function normalizeConfig(raw: Partial<AppConfig>, strictValidation = false): AppConfig {
  const hb = Number(raw.heartbeatIntervalSec);
  const selectedClashNode = optStr(raw.selectedClashNode), antigravityClashNode = optStr(raw.antigravityClashNode);
  const dedicatedProxyPort = portOr(raw.dedicatedProxyPort, DEFAULT_CONFIG.dedicatedProxyPort);
  const antigravityDedicatedPort = portOr(raw.antigravityDedicatedPort, DEFAULT_CONFIG.antigravityDedicatedPort);
  if (antigravityDedicatedPort === dedicatedProxyPort) throw new Error('Claude 与专属代理通道必须使用不同的本地端口');
  return {
    heartbeatIntervalSec: Number.isFinite(hb) && hb >= 0 ? Math.round(hb) : DEFAULT_CONFIG.heartbeatIntervalSec,
    alertSoundEnabled: boolOr(raw.alertSoundEnabled, DEFAULT_CONFIG.alertSoundEnabled),
    closeToTray: boolOr(raw.closeToTray, DEFAULT_CONFIG.closeToTray),
    autoLaunch: boolOr(raw.autoLaunch, DEFAULT_CONFIG.autoLaunch),
    selectedClashNode,
    selectedClashProfileUid: selectedClashNode ? optStr(raw.selectedClashProfileUid) : null,
    selectedClashProfileName: selectedClashNode ? optStr(raw.selectedClashProfileName) : null,
    dedicatedProxyPort,
    claudeExePath: strTrim(raw.claudeExePath),
    claudeCliEnabled: boolOr(raw.claudeCliEnabled, DEFAULT_CONFIG.claudeCliEnabled),
    claudeExclusiveGuard: boolOr(raw.claudeExclusiveGuard, DEFAULT_CONFIG.claudeExclusiveGuard),
    claudeLockExitIp: boolOr(raw.claudeLockExitIp, DEFAULT_CONFIG.claudeLockExitIp),
    claudeForceIpv4: boolOr(raw.claudeForceIpv4, DEFAULT_CONFIG.claudeForceIpv4),
    antigravityClashNode,
    antigravityClashProfileUid: antigravityClashNode ? optStr(raw.antigravityClashProfileUid) : null,
    antigravityClashProfileName: antigravityClashNode ? optStr(raw.antigravityClashProfileName) : null,
    antigravityDedicatedPort,
    antigravityExePath: strTrim(raw.antigravityExePath),
    dedicatedCliCommands: parseDedicatedCliCommands(raw.dedicatedCliCommands, strictValidation),
    autoCheckUpdates: boolOr(raw.autoCheckUpdates, DEFAULT_CONFIG.autoCheckUpdates),
    useUpdateMirrorFallback: boolOr(raw.useUpdateMirrorFallback, DEFAULT_CONFIG.useUpdateMirrorFallback),
  };
}

export class ConfigStore {
  private readonly filePath = path.join(app.getPath('userData'), 'guard-config.json');
  private config: AppConfig = this.load();

  private load(): AppConfig {
    if (!fs.existsSync(this.filePath)) return { ...DEFAULT_CONFIG, dedicatedCliCommands: [] };
    const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('配置文件必须包含配置对象');
    return normalizeConfig(parsed, false);
  }

  public get(): AppConfig { return { ...this.config, dedicatedCliCommands: [...this.config.dedicatedCliCommands] }; }

  public update(partial: Partial<AppConfig>): AppConfig {
    const next = this.preview(partial);
    atomicWriteJsonSync(this.filePath, next, true);
    this.config = next;
    return this.get();
  }

  public preview(partial: Partial<AppConfig>): AppConfig {
    if (partial.dedicatedCliCommands !== undefined) parseDedicatedCliCommands(partial.dedicatedCliCommands, true);
    return normalizeConfig({ ...this.config, ...partial, dedicatedCliCommands: partial.dedicatedCliCommands !== undefined ? partial.dedicatedCliCommands : this.config.dedicatedCliCommands }, true);
  }
}
