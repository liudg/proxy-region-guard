import { app } from 'electron';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomUUID } from 'node:crypto';
import {
  sanitizeDedicatedCliCommandList,
  validateDedicatedCliCommand,
} from '../../src/shared/cliCommands';
import { AppConfig } from '../../src/shared/types';

export const DEFAULT_CONFIG: AppConfig = {
  heartbeatIntervalSec: 15,
  alertSoundEnabled: true,
  closeToTray: true,
  autoLaunch: false,
  selectedClashNode: null,
  selectedClashProfileUid: null,
  selectedClashProfileName: null,
  dedicatedProxyPort: 27897,
  claudeExePath: '',
  claudeCliEnabled: false,
  claudeExclusiveGuard: true,
  claudeLockExitIp: true,
  claudeForceIpv4: true,
  antigravityClashNode: null,
  antigravityClashProfileUid: null,
  antigravityClashProfileName: null,
  antigravityDedicatedPort: 27898,
  antigravityExePath: '',
  dedicatedCliCommands: [],
  autoCheckUpdates: true,
  useUpdateMirrorFallback: true,
};

function parseDedicatedCliCommands(raw: unknown, strictValidation: boolean): string[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    if (strictValidation) {
      throw new Error('CLI 命令列表格式无效');
    }
    return [];
  }
  if (strictValidation) {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of raw) {
      if (typeof item !== 'string') {
        throw new Error('CLI 命令名称必须为字符串');
      }
      const res = validateDedicatedCliCommand(item);
      if (!res.ok) {
        throw new Error(res.error);
      }
      if (!seen.has(res.command)) {
        seen.add(res.command);
        out.push(res.command);
      }
    }
    return out;
  }
  return sanitizeDedicatedCliCommandList(raw);
}

function normalizeConfig(raw: Partial<AppConfig>, strictValidation = false): AppConfig {
  const hbNum = Number(raw.heartbeatIntervalSec);
  const heartbeatIntervalSec =
    Number.isFinite(hbNum) && hbNum >= 0
      ? Math.round(hbNum)
      : DEFAULT_CONFIG.heartbeatIntervalSec;

  const selectedClashNode =
    typeof raw.selectedClashNode === 'string' && raw.selectedClashNode.trim()
      ? raw.selectedClashNode.trim()
      : null;

  const selectedClashProfileUid =
    selectedClashNode &&
    typeof raw.selectedClashProfileUid === 'string' &&
    raw.selectedClashProfileUid.trim()
      ? raw.selectedClashProfileUid.trim()
      : null;

  const selectedClashProfileName =
    selectedClashNode &&
    typeof raw.selectedClashProfileName === 'string' &&
    raw.selectedClashProfileName.trim()
      ? raw.selectedClashProfileName.trim()
      : null;

  const dedPortNum = Number(raw.dedicatedProxyPort);
  const dedicatedProxyPort =
    Number.isFinite(dedPortNum) && dedPortNum >= 1024 && dedPortNum <= 65535
      ? Math.round(dedPortNum)
      : DEFAULT_CONFIG.dedicatedProxyPort;

  const claudeExePath =
    typeof raw.claudeExePath === 'string' ? raw.claudeExePath.trim() : '';

  const claudeCliEnabled =
    typeof raw.claudeCliEnabled === 'boolean'
      ? raw.claudeCliEnabled
      : DEFAULT_CONFIG.claudeCliEnabled;

  const claudeExclusiveGuard =
    typeof raw.claudeExclusiveGuard === 'boolean'
      ? raw.claudeExclusiveGuard
      : DEFAULT_CONFIG.claudeExclusiveGuard;

  const claudeLockExitIp =
    typeof raw.claudeLockExitIp === 'boolean'
      ? raw.claudeLockExitIp
      : DEFAULT_CONFIG.claudeLockExitIp;

  const claudeForceIpv4 =
    typeof raw.claudeForceIpv4 === 'boolean'
      ? raw.claudeForceIpv4
      : DEFAULT_CONFIG.claudeForceIpv4;

  const antigravityClashNode =
    typeof raw.antigravityClashNode === 'string' && raw.antigravityClashNode.trim()
      ? raw.antigravityClashNode.trim()
      : null;

  const antigravityClashProfileUid =
    antigravityClashNode &&
    typeof raw.antigravityClashProfileUid === 'string' &&
    raw.antigravityClashProfileUid.trim()
      ? raw.antigravityClashProfileUid.trim()
      : null;

  const antigravityClashProfileName =
    antigravityClashNode &&
    typeof raw.antigravityClashProfileName === 'string' &&
    raw.antigravityClashProfileName.trim()
      ? raw.antigravityClashProfileName.trim()
      : null;

  const agPortNum = Number(raw.antigravityDedicatedPort);
  const antigravityDedicatedPort =
    Number.isFinite(agPortNum) && agPortNum >= 1024 && agPortNum <= 65535
      ? Math.round(agPortNum)
      : DEFAULT_CONFIG.antigravityDedicatedPort;

  if (antigravityDedicatedPort === dedicatedProxyPort) {
    throw new Error('Claude 与专属代理通道必须使用不同的本地端口');
  }

  const antigravityExePath =
    typeof raw.antigravityExePath === 'string' ? raw.antigravityExePath.trim() : '';

  const dedicatedCliCommands = parseDedicatedCliCommands(
    raw.dedicatedCliCommands,
    strictValidation
  );

  const autoCheckUpdates =
    typeof raw.autoCheckUpdates === 'boolean'
      ? raw.autoCheckUpdates
      : DEFAULT_CONFIG.autoCheckUpdates;

  const useUpdateMirrorFallback =
    typeof raw.useUpdateMirrorFallback === 'boolean'
      ? raw.useUpdateMirrorFallback
      : DEFAULT_CONFIG.useUpdateMirrorFallback;

  return {
    heartbeatIntervalSec,
    alertSoundEnabled:
      typeof raw.alertSoundEnabled === 'boolean'
        ? raw.alertSoundEnabled
        : DEFAULT_CONFIG.alertSoundEnabled,
    closeToTray:
      typeof raw.closeToTray === 'boolean' ? raw.closeToTray : DEFAULT_CONFIG.closeToTray,
    autoLaunch:
      typeof raw.autoLaunch === 'boolean' ? raw.autoLaunch : DEFAULT_CONFIG.autoLaunch,
    selectedClashNode,
    selectedClashProfileUid,
    selectedClashProfileName,
    dedicatedProxyPort,
    claudeExePath,
    claudeCliEnabled,
    claudeExclusiveGuard,
    claudeLockExitIp,
    claudeForceIpv4,
    antigravityClashNode,
    antigravityClashProfileUid,
    antigravityClashProfileName,
    antigravityDedicatedPort,
    antigravityExePath,
    dedicatedCliCommands,
    autoCheckUpdates,
    useUpdateMirrorFallback,
  };
}

export class ConfigStore {
  private filePath: string;
  private config: AppConfig;

  constructor() {
    const userDataDir = app.getPath('userData');
    this.filePath = path.join(userDataDir, 'guard-config.json');
    this.config = this.load();
  }

  private load(): AppConfig {
    if (!fs.existsSync(this.filePath)) return structuredClone(DEFAULT_CONFIG);
    const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('配置文件必须包含配置对象');
    }
    return normalizeConfig(parsed, false);
  }

  public get(): AppConfig {
    return structuredClone(this.config);
  }

  public update(partial: Partial<AppConfig>): AppConfig {
    const next = this.preview(partial);
    this.save(next);
    this.config = next;
    return this.get();
  }

  public preview(partial: Partial<AppConfig>): AppConfig {
    if (partial.dedicatedCliCommands !== undefined) {
      parseDedicatedCliCommands(partial.dedicatedCliCommands, true);
    }
    return normalizeConfig(
      {
        ...this.config,
        ...partial,
        dedicatedCliCommands:
          partial.dedicatedCliCommands !== undefined
            ? partial.dedicatedCliCommands
            : this.config.dedicatedCliCommands,
      },
      true
    );
  }

  private save(config: AppConfig): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const temporaryPath = `${this.filePath}.${randomUUID()}.tmp`;
    try {
      fs.writeFileSync(temporaryPath, JSON.stringify(config, null, 2), {
        encoding: 'utf-8',
        flag: 'wx',
      });
      fs.renameSync(temporaryPath, this.filePath);
    } finally {
      fs.rmSync(temporaryPath, { force: true });
    }
  }
}
