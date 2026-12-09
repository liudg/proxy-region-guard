import { app } from 'electron';
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ANTIGRAVITY_CLI_COMMAND, CLAUDE_CLI_COMMANDS, normalizeCliCommandName } from '../../src/shared/cliCommands';
import { CliCommandStatusItem, PrivateChannelId } from '../../src/shared/types';
import { callWin32Helper, resolveBundledShimTemplatePath } from '../system';

export { resolveBundledShimTemplatePath };

export interface ShimPolicyMetadata {
  schema: 1;
  command: string;
  channel: PrivateChannelId;
  strict: boolean;
  dedicatedPort: number;
  customDesktopExePath?: string;
}

export interface SyncCliShimsOptions {
  userDataDir?: string;
  shimTemplateExePath?: string;
  claudeCliEnabled: boolean;
  claudeDedicatedPort: number;
  customClaudeDesktopExePath?: string;
  antigravityCliEnabled: boolean;
  antigravityDedicatedPort: number;
  registrySubKeyOverride?: string;
  simulatedSystemPath?: string;
  skipBroadcastSettingChange?: boolean;
}

export interface SyncCliShimsResult {
  shimsDir: string;
  userPathRegistered: boolean;
  activeCommands: string[];
  pathSyncError: string | null;
}

const CLI_EXTS = ['.exe', '.com', '.cmd', '.bat', '.ps1'] as const;

function expandWindowsEnvVars(input: string): string {
  if (!input.includes('%')) return input;
  const envLookup = new Map<string, string>();
  for (const [k, v] of Object.entries(process.env)) if (typeof v === 'string') envLookup.set(k.toLowerCase(), v);
  return input.replace(/%([^%]+)%/g, (full, varName: string) => envLookup.get(varName.toLowerCase()) ?? full);
}

export function normalizeCanonicalWinDir(rawDir: string): string {
  const trimmed = rawDir.trim().replace(/^"+|"+$/g, '').trim();
  if (!trimmed) return '';
  const expanded = expandWindowsEnvVars(trimmed);
  if (expanded.includes('%')) return '';
  if (process.platform === 'win32') {
    if (!(expanded.startsWith('\\\\') ? expanded.length > 3 : /^[A-Za-z]:[\\/]/.test(expanded))) return '';
  } else if (!path.isAbsolute(expanded)) return '';
  try {
    const resolved = path.resolve(expanded).replace(/[\\/]+$/, '');
    try {
      if (fs.existsSync(resolved)) return fs.realpathSync.native(resolved).replace(/[\\/]+$/, '');
      const tail: string[] = [];
      let cur = resolved;
      while (true) {
        const parent = path.dirname(cur);
        if (parent === cur) break;
        tail.unshift(path.basename(cur));
        cur = parent;
        if (fs.existsSync(cur)) return path.join(fs.realpathSync.native(cur), ...tail).replace(/[\\/]+$/, '');
      }
    } catch { /* lexical fallback */ }
    return resolved;
  } catch { return ''; }
}

function isClaudeDesktopGuiCandidate(candidatePath: string, customDesktopExePath?: string): boolean {
  if (customDesktopExePath?.trim()) {
    try {
      const custom = customDesktopExePath.trim();
      const customResolved = fs.existsSync(custom) ? fs.realpathSync.native(custom) : path.resolve(custom);
      const candResolved = fs.existsSync(candidatePath) ? fs.realpathSync.native(candidatePath) : path.resolve(candidatePath);
      if (customResolved.toLowerCase() === candResolved.toLowerCase()) return true;
    } catch { /* fall through */ }
  }
  const lower = candidatePath.replace(/\//g, '\\').toLowerCase();
  return path.basename(lower) === 'claude-desktop.exe' || lower.includes('\\anthropicclaude\\') || lower.includes('\\windowsapps\\claude_') || (lower.includes('\\programs\\claude\\') && !lower.includes('claude-code'));
}

export function resolveRealCliExecutableOnHost(
  commandRaw: string, shimsDir: string, isClaudeStrict: boolean, pathEnvOverride?: string, customDesktopExePath?: string
): string | null {
  const cmd = normalizeCliCommandName(commandRaw);
  if (!cmd) return null;
  const normShims = normalizeCanonicalWinDir(shimsDir).toLowerCase();
  const pathEnv = pathEnvOverride ?? process.env.PATH ?? process.env.Path ?? '';

  for (const rawDir of pathEnv.split(';')) {
    const normDir = normalizeCanonicalWinDir(rawDir);
    if (!normDir || (normShims && normDir.toLowerCase() === normShims)) continue;
    for (const ext of CLI_EXTS) {
      const candidate = path.join(normDir, `${cmd}${ext}`);
      try {
        const stat = fs.lstatSync(candidate, { throwIfNoEntry: false });
        if (!stat || stat.isDirectory()) continue;
        let canonical = candidate;
        try { canonical = fs.realpathSync.native(candidate); } catch { canonical = path.resolve(candidate); }
        if (normShims && canonical.replace(/\//g, '\\').toLowerCase().startsWith(`${normShims}\\`)) continue;
        if (isClaudeStrict && isClaudeDesktopGuiCandidate(canonical, customDesktopExePath)) continue;
        return canonical;
      } catch { /* ignore */ }
    }
  }
  return null;
}

export function findShadowingExecutableInMergedPath(commandRaw: string, shimsDir: string, mergedPathEnv: string): string | null {
  const cmd = normalizeCliCommandName(commandRaw);
  if (!cmd || !mergedPathEnv.trim()) return null;
  const normShims = normalizeCanonicalWinDir(shimsDir).toLowerCase();
  if (!normShims) return null;

  for (const rawDir of mergedPathEnv.split(';')) {
    const normDir = normalizeCanonicalWinDir(rawDir);
    if (!normDir) continue;
    if (normDir.toLowerCase() === normShims) {
      if (fs.existsSync(path.join(shimsDir, `${cmd}.exe`))) return null;
      continue;
    }
    for (const ext of CLI_EXTS) {
      const candidate = path.join(normDir, `${cmd}${ext}`);
      try {
        const stat = fs.lstatSync(candidate, { throwIfNoEntry: false });
        if (stat && !stat.isDirectory()) return candidate;
      } catch { /* ignore */ }
    }
  }
  return null;
}

function writeTextIfChangedAtomicSync(filePath: string, content: string, mode = 0o600): void {
  try { if (fs.existsSync(filePath) && fs.readFileSync(filePath, 'utf-8') === content) return; } catch { /* rewrite */ }
  const tmp = `${filePath}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tmp, content, { encoding: 'utf-8', mode });
    fs.renameSync(tmp, filePath);
  } finally { if (fs.existsSync(tmp)) { try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ } } }
}

function ensureShimBinarySynced(destExePath: string, templateBuffer: Buffer, templateSha256: string): void {
  if (fs.existsSync(destExePath)) {
    try { if (createHash('sha256').update(fs.readFileSync(destExePath)).digest('hex') === templateSha256) return; } catch { /* fall through */ }
  }
  const tmpExe = `${destExePath}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(tmpExe, templateBuffer, { mode: 0o700 });
    if (!fs.existsSync(destExePath)) return void fs.renameSync(tmpExe, destExePath);
    try { fs.rmSync(destExePath, { force: true }); return void fs.renameSync(tmpExe, destExePath); } catch { /* locked .exe */ }
    if (fs.existsSync(destExePath)) {
      const retiredExe = `${destExePath}.${randomUUID()}.old`;
      fs.renameSync(destExePath, retiredExe);
      try { fs.renameSync(tmpExe, destExePath); }
      catch (swapErr) {
        try { if (!fs.existsSync(destExePath) && fs.existsSync(retiredExe)) fs.renameSync(retiredExe, destExePath); } catch { /* ignore */ }
        throw swapErr;
      }
      try { fs.rmSync(retiredExe, { force: true }); } catch { /* cleaned on next sync */ }
      return;
    }
    fs.renameSync(tmpExe, destExePath);
  } finally { if (fs.existsSync(tmpExe)) { try { fs.rmSync(tmpExe, { force: true }); } catch { /* ignore */ } } }
}

export async function readIsShimsInUserPath(shimsDir: string, registrySubKey = 'Environment'): Promise<boolean> {
  if (process.platform !== 'win32') return false;
  try { return Boolean((await callWin32Helper('regPathCheck', { shimsDir, regSubKey: registrySubKey }, { timeoutMs: 5000 })).userRegistered); }
  catch { return false; }
}

interface CachedInspectBase {
  key: string;
  at: number;
  claudeBase: Omit<CliCommandStatusItem, 'activeSessions'>;
  agBase: Omit<CliCommandStatusItem, 'activeSessions'>;
}

export class CliShimManager {
  private userPathRegistered = false;
  private pathSyncError: string | null = null;
  private lastMergedRegistryPath: string | null = null;
  private inspectCache: CachedInspectBase | null = null;
  private defaultSyncOverrides: Partial<Pick<SyncCliShimsOptions, 'userDataDir' | 'registrySubKeyOverride' | 'skipBroadcastSettingChange'>> | null = null;
  private syncQueue: Promise<SyncCliShimsResult> = Promise.resolve({ shimsDir: '', userPathRegistered: false, activeCommands: [], pathSyncError: null });

  public setDefaultSyncOverrides(overrides: Partial<Pick<SyncCliShimsOptions, 'userDataDir' | 'registrySubKeyOverride' | 'skipBroadcastSettingChange'>> | null): void {
    this.defaultSyncOverrides = overrides;
    this.inspectCache = null;
  }

  public getShimsDir(userDataDir = app.getPath('userData')): string { return path.join(userDataDir, 'shims'); }
  public isUserPathRegistered(): boolean { return this.userPathRegistered; }
  public getPathSyncError(): string | null { return this.pathSyncError; }
  public recordSyncFailure(message: string): void { this.pathSyncError = message; this.inspectCache = null; }

  public inspectCommandsStatus(options: {
    userDataDir?: string;
    claudeCliEnabled: boolean;
    customClaudeDesktopExePath?: string;
    antigravityCliEnabled: boolean;
    activeClaudeCommands: Map<string, number>;
    activeDedicatedCommands: Map<string, number>;
    pathEnvOverride?: string;
  }): { claudeCli: CliCommandStatusItem; antigravityCli: CliCommandStatusItem } {
    const shimsDir = this.getShimsDir(options.userDataDir);
    const claudeActiveCount = (options.activeClaudeCommands.get('claude') || 0) + (options.activeClaudeCommands.get('claude-code') || 0);
    const agActiveCount = options.activeDedicatedCommands.get(ANTIGRAVITY_CLI_COMMAND) || 0;
    const useCache = options.pathEnvOverride === undefined;
    let cacheKey = '';
    if (useCache) {
      let shimsMtime = -1;
      try { shimsMtime = fs.statSync(shimsDir, { throwIfNoEntry: false })?.mtimeMs ?? -1; } catch { shimsMtime = -1; }
      cacheKey = [
        shimsDir, shimsMtime, options.claudeCliEnabled ? '1' : '0', options.customClaudeDesktopExePath || '',
        options.antigravityCliEnabled ? '1' : '0', this.userPathRegistered ? '1' : '0', this.pathSyncError || '',
        this.lastMergedRegistryPath ?? '', process.env.PATH ?? process.env.Path ?? '',
      ].join('\0');
      const hit = this.inspectCache;
      if (hit && hit.key === cacheKey && Date.now() - hit.at < 5000) {
        return {
          claudeCli: { ...hit.claudeBase, activeSessions: claudeActiveCount },
          antigravityCli: { ...hit.agBase, activeSessions: agActiveCount },
        };
      }
    }

    const effectiveLookupPath = options.pathEnvOverride ?? this.lastMergedRegistryPath ?? process.env.PATH ?? process.env.Path ?? '';
    const shadowLookupPath = options.pathEnvOverride ?? this.lastMergedRegistryPath;
    const claudeTarget = resolveRealCliExecutableOnHost('claude', shimsDir, true, effectiveLookupPath, options.customClaudeDesktopExePath);
    const claudeShimExists = fs.existsSync(path.join(shimsDir, 'claude.exe')) && fs.existsSync(path.join(shimsDir, 'claude-code.exe'));
    const claudeShadowedBy = options.claudeCliEnabled && claudeShimExists && shadowLookupPath !== null
      ? findShadowingExecutableInMergedPath('claude', shimsDir, shadowLookupPath) ?? findShadowingExecutableInMergedPath('claude-code', shimsDir, shadowLookupPath)
      : null;

    const claudeBase: Omit<CliCommandStatusItem, 'activeSessions'> = {
      command: 'claude', channel: 'claude', enabled: options.claudeCliEnabled,
      shimReady: options.claudeCliEnabled && claudeShimExists && this.userPathRegistered && !this.pathSyncError && claudeShadowedBy === null,
      detectedTargetPath: claudeTarget, shadowedByPath: claudeShadowedBy,
    };

    const agTarget = resolveRealCliExecutableOnHost(ANTIGRAVITY_CLI_COMMAND, shimsDir, false, effectiveLookupPath);
    const agShimExists = fs.existsSync(path.join(shimsDir, `${ANTIGRAVITY_CLI_COMMAND}.exe`));
    const agShadowedBy = options.antigravityCliEnabled && agShimExists && shadowLookupPath !== null
      ? findShadowingExecutableInMergedPath(ANTIGRAVITY_CLI_COMMAND, shimsDir, shadowLookupPath)
      : null;

    const agBase: Omit<CliCommandStatusItem, 'activeSessions'> = {
      command: ANTIGRAVITY_CLI_COMMAND, channel: 'antigravity', enabled: options.antigravityCliEnabled,
      shimReady: options.antigravityCliEnabled && agShimExists && this.userPathRegistered && !this.pathSyncError && agShadowedBy === null,
      detectedTargetPath: agTarget, shadowedByPath: agShadowedBy,
    };

    if (useCache) this.inspectCache = { key: cacheKey, at: Date.now(), claudeBase, agBase };
    return {
      claudeCli: { ...claudeBase, activeSessions: claudeActiveCount },
      antigravityCli: { ...agBase, activeSessions: agActiveCount },
    };
  }

  public sync(options: SyncCliShimsOptions): Promise<SyncCliShimsResult> {
    const merged: SyncCliShimsOptions = this.defaultSyncOverrides ? { ...this.defaultSyncOverrides, ...options } : options;
    const next = this.syncQueue.then(() => this.syncInternal(merged), () => this.syncInternal(merged));
    this.syncQueue = next;
    return next;
  }

  private async syncInternal(options: SyncCliShimsOptions): Promise<SyncCliShimsResult> {
    this.inspectCache = null;
    const shimsDir = this.getShimsDir(options.userDataDir || app.getPath('userData'));
    fs.mkdirSync(shimsDir, { recursive: true });

    try {
      for (const entry of fs.readdirSync(shimsDir)) {
        const lower = entry.toLowerCase();
        if (lower.endsWith('.old') || lower.endsWith('.tmp')) { try { fs.rmSync(path.join(shimsDir, entry), { force: true }); } catch { /* locked */ } }
      }
    } catch { /* ignore */ }

    const templatePath = options.shimTemplateExePath || resolveBundledShimTemplatePath();
    const templateBuffer = fs.readFileSync(templatePath), templateSha256 = createHash('sha256').update(templateBuffer).digest('hex');

    const desiredPolicies = new Map<string, ShimPolicyMetadata>();
    if (options.claudeCliEnabled) {
      for (const claudeCmd of CLAUDE_CLI_COMMANDS) {
        desiredPolicies.set(claudeCmd, {
          schema: 1, command: claudeCmd, channel: 'claude', strict: true, dedicatedPort: options.claudeDedicatedPort,
          ...(options.customClaudeDesktopExePath?.trim() ? { customDesktopExePath: options.customClaudeDesktopExePath.trim() } : {}),
        });
      }
    }
    if (options.antigravityCliEnabled) {
      desiredPolicies.set(ANTIGRAVITY_CLI_COMMAND, {
        schema: 1, command: ANTIGRAVITY_CLI_COMMAND, channel: 'antigravity', strict: false, dedicatedPort: options.antigravityDedicatedPort,
      });
    }

    for (const suffix of ['.policy.json', '.cmd', '.ps1', '.exe'] as const) {
      for (const entry of fs.readdirSync(shimsDir)) {
        if (entry.startsWith('.')) continue;
        const lower = entry.toLowerCase();
        if (!lower.endsWith(suffix)) continue;
        if (!desiredPolicies.has(lower.slice(0, -suffix.length))) {
          const full = path.join(shimsDir, entry);
          try { fs.rmSync(full, { force: true }); }
          catch { if (suffix === '.exe') { try { fs.renameSync(full, `${full}.${randomUUID()}.old`); } catch { /* ignore */ } } }
        }
      }
    }

    const syncErrors: string[] = [];
    for (const [cmd, policy] of desiredPolicies.entries()) {
      try {
        ensureShimBinarySynced(path.join(shimsDir, `${cmd}.exe`), templateBuffer, templateSha256);
        writeTextIfChangedAtomicSync(path.join(shimsDir, `${cmd}.policy.json`), JSON.stringify(policy, null, 2) + '\n', 0o600);
        writeTextIfChangedAtomicSync(path.join(shimsDir, `${cmd}.cmd`), `@echo off\r\n"%~dp0${cmd}.exe" %*\r\nexit /b %ERRORLEVEL%\r\n`, 0o700);
      } catch (err) { syncErrors.push(`${cmd}: ${err instanceof Error ? err.message : String(err)}`); }
    }

    const activeCommands = Array.from(desiredPolicies.keys()), wantInPath = activeCommands.length > 0;
    const isIsolatedTestRun = Boolean(process.env.GUARD_TEST_DATA) && !options.registrySubKeyOverride;
    const collectShadowErrors = (mergedPath: string | null, suffixHint: string): string | null => {
      if (syncErrors.length > 0) return `同步命令垫片文件失败：${syncErrors.join('；')}`;
      if (!wantInPath || !mergedPath) return null;
      const shadows: string[] = [];
      for (const cmd of activeCommands) {
        const shadow = findShadowingExecutableInMergedPath(cmd, shimsDir, mergedPath);
        if (shadow) shadows.push(`${cmd} 被系统 PATH 中的 "${shadow}" 优先遮蔽`);
      }
      return shadows.length > 0 ? `${shadows.join('；')}（${suffixHint}）` : null;
    };

    if (isIsolatedTestRun) {
      this.userPathRegistered = wantInPath;
      this.lastMergedRegistryPath = options.simulatedSystemPath !== undefined
        ? [options.simulatedSystemPath, wantInPath ? shimsDir : '', process.env.PATH || ''].filter((s) => s.trim().length > 0).join(';')
        : null;
      this.pathSyncError = collectShadowErrors(this.lastMergedRegistryPath, '请将该路径从系统 PATH 移至当前用户 PATH 以使卫士接管生效');
      this.inspectCache = null;
      return { shimsDir, userPathRegistered: this.userPathRegistered, activeCommands, pathSyncError: this.pathSyncError };
    }

    try {
      const regKey = options.registrySubKeyOverride || 'Environment';
      const cleanupSys = !options.registrySubKeyOverride && !process.env.GUARD_TEST_DATA;
      const skipBroadcast = options.skipBroadcastSettingChange ?? Boolean(options.registrySubKeyOverride);
      const regRes = process.platform === 'win32'
        ? await callWin32Helper('regPathSync', { shimsDir, wantUser: wantInPath, regSubKey: regKey, cleanupSys, skipBroadcast }, { timeoutMs: 8000 })
        : { userRegistered: false, mergedExpandedPath: process.env.PATH || '' };

      this.userPathRegistered = Boolean(regRes.userRegistered);
      this.lastMergedRegistryPath = options.simulatedSystemPath !== undefined
        ? [options.simulatedSystemPath, regRes.mergedExpandedPath || ''].filter((s) => s.trim().length > 0).join(';')
        : regRes.mergedExpandedPath || '';
      this.pathSyncError = collectShadowErrors(this.lastMergedRegistryPath, '请将该命令目录从系统 PATH 移至当前用户 PATH 以确保卫士接管生效');
    } catch (err) {
      this.pathSyncError = `同步 PATH 环境变量失败：${err instanceof Error ? err.message : String(err)}`;
    }

    this.inspectCache = null;
    return { shimsDir, userPathRegistered: this.userPathRegistered, activeCommands, pathSyncError: this.pathSyncError };
  }
}
