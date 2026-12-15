import { app, shell } from 'electron';
import * as path from 'node:path';
import {
  AppStateSnapshot, ClaudeLaunchResult, GuardEventLog, UpdateActionResult, UpdateDeliveryMode, UpdateStateSnapshot, UpdateStatus,
} from '../../src/shared/types';
import {
  BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64, compareSemver, DEFAULT_GITHUB_RELEASE_LATEST_JSON_URL, DEFAULT_GITHUB_RELEASES_PAGE_URL,
  normalizeSemverString, UpdateReleaseManifest,
} from '../../src/shared/updateManifest';
import { ConfigStore } from '../system/configStore';
import {
  buildUpdateDownloadAttempts, cleanupObsoleteStagingDirs, decideDeliveryAndMmdb, downloadAndStageVerifiedUpdate,
  fetchVerifiedUpdateManifest, getRawFs, isStagedUpdateAlreadyVerified, launchStagedWindowsUpdater, UpdateDownloadAttempt,
} from './updateArtifacts';
import { readUpdateFailureReason, recordUpdateBootEvent, writeUpdateReadyFile } from './windowsPowerShellUpdater';

const rawFs = getRawFs();

export interface UpdaterHostAdapter {
  setUpdateStateProvider(provider: () => UpdateStateSnapshot): void;
  getSnapshot(): AppStateSnapshot;
  recordExternalLog(level: GuardEventLog['level'], message: string, emitImmediately?: boolean): void;
  notifyExternalStateChanged(): void;
  resolveUpdateDownloadProxies(targetUrl: string): Promise<Array<{ proxyUrl: string | null; label: string }>>;
  isClaudeActiveForUpdateInterlock(): Promise<boolean>;
  terminateClaudeManually(): Promise<ClaudeLaunchResult>;
  prepareForUpdate(): Promise<void>;
  resumeAfterUpdateFailure(): Promise<void>;
  stop(): void;
}

export interface UpdaterServiceOptions {
  configStore: ConfigStore;
  probeEngine: UpdaterHostAdapter;
  onQuitForUpdate?: () => void;
  manifestUrlOverride?: string;
  releasePageUrlOverride?: string;
  publicKeyOverride?: string;
  isPackagedOverride?: boolean;
  currentVersionOverride?: string;
  electronVersionOverride?: string;
  nativeShellVersionOverride?: string;
  appDirOverride?: string;
  resourcesDirOverride?: string;
  exePathOverride?: string;
  stagingRootDirOverride?: string;
  allowLocalhostForTest?: boolean;
  targetPidOverride?: number;
  bootHandshakeTimeoutMsOverride?: number;
  waitExitAttemptsOverride?: number;
  startupCheckDelayMsOverride?: number;
  startupRetryDelayMsOverride?: number;
  windowShowCooldownMsOverride?: number;
  errorRetryCooldownMsOverride?: number;
}

interface VerifiedManifestState {
  manifest: UpdateReleaseManifest;
  deliveryMode: UpdateDeliveryMode | null;
  includeMmdbUpdate: boolean;
  downloadTotalBytes: number | null;
  viaChannel: string | null;
}

export class UpdaterService {
  private readonly configStore: ConfigStore;
  private readonly host: UpdaterHostAdapter;
  private readonly onQuitForUpdate?: () => void;
  private readonly manifestUrl: string;
  private readonly releasePageUrl: string;
  private readonly publicKey: string;
  private readonly isPackaged: boolean;
  private readonly currentVersion: string;
  private readonly electronVersion: string;
  private readonly nativeShellVersion: string;
  private readonly appDir: string;
  private readonly resourcesDir: string;
  private readonly exePath: string;
  private readonly stagingRootDir: string;
  private readonly allowLocalhostForTest: boolean;
  private readonly targetPidOverride?: number;
  private readonly bootHandshakeTimeoutMs: number;
  private readonly waitExitAttemptsOverride?: number;
  private readonly startupCheckDelayMs: number;
  private readonly startupRetryDelayMs: number;
  private readonly windowShowCooldownMs: number;
  private readonly errorRetryCooldownMs: number;

  private status: UpdateStatus = 'idle';
  private verified: VerifiedManifestState | null = null;
  private downloadedBytes = 0;
  private progressPercent: number | null = null;
  private lastCheckedAt: number | null = null;
  private lastSuccessfulCheckAt: number | null = null;
  private lastAttemptAt: number | null = null;
  private lastAttemptSucceeded = false;
  private lastError: string | null = null;

  private startupTimer: NodeJS.Timeout | null = null;
  private startupRetryTimer: NodeJS.Timeout | null = null;
  private initialized = false;
  private startupCheckFailedAt: number | null = null;
  private startupRetryUsed = false;
  private bakCleanupTimer: NodeJS.Timeout | null = null;
  private quitTimer: NodeJS.Timeout | null = null;
  private checkPromise: Promise<UpdateActionResult> | null = null;
  private downloadPromise: Promise<UpdateActionResult> | null = null;
  private applyingInProgress = false;
  private lastProgressEmitAt = 0;

  constructor(options: UpdaterServiceOptions) {
    this.configStore = options.configStore;
    this.host = options.probeEngine;
    this.onQuitForUpdate = options.onQuitForUpdate;
    this.manifestUrl = options.manifestUrlOverride || DEFAULT_GITHUB_RELEASE_LATEST_JSON_URL;
    this.releasePageUrl = options.releasePageUrlOverride || DEFAULT_GITHUB_RELEASES_PAGE_URL;
    this.publicKey = options.publicKeyOverride || BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64;
    this.isPackaged = options.isPackagedOverride ?? app.isPackaged;
    this.currentVersion = normalizeSemverString(options.currentVersionOverride || app.getVersion()) || '1.0.0';
    this.electronVersion = normalizeSemverString(options.electronVersionOverride || process.versions.electron) || '0.0.0';
    this.exePath = options.exePathOverride || process.execPath;
    this.appDir = options.appDirOverride || path.dirname(this.exePath);
    this.resourcesDir = options.resourcesDirOverride || process.resourcesPath || path.join(this.appDir, 'resources');
    this.stagingRootDir = options.stagingRootDirOverride || path.join(app.getPath('userData'), 'updates');
    this.allowLocalhostForTest = Boolean(options.allowLocalhostForTest);
    this.targetPidOverride = options.targetPidOverride;
    this.bootHandshakeTimeoutMs = options.bootHandshakeTimeoutMsOverride ?? 12000;
    this.waitExitAttemptsOverride = options.waitExitAttemptsOverride;
    this.startupCheckDelayMs = options.startupCheckDelayMsOverride ?? 4000;
    this.startupRetryDelayMs = options.startupRetryDelayMsOverride ?? 20000;
    this.windowShowCooldownMs = options.windowShowCooldownMsOverride ?? 30 * 60 * 1000;
    this.errorRetryCooldownMs = options.errorRetryCooldownMsOverride ?? 2 * 60 * 1000;
    this.nativeShellVersion = normalizeSemverString(options.nativeShellVersionOverride) || this.readNativeShellVersion();
    this.host.setUpdateStateProvider(() => this.getSnapshot());
  }

  private readNativeShellVersion(): string {
    try {
      const shellMetaPath = path.join(this.resourcesDir, 'shell-meta.json');
      if (rawFs.existsSync(shellMetaPath)) {
        const parsed = JSON.parse(rawFs.readFileSync(shellMetaPath, 'utf-8')) as { shellVersion?: unknown };
        if (typeof parsed.shellVersion === 'string') {
          const norm = normalizeSemverString(parsed.shellVersion);
          if (norm) return norm;
        }
      }
    } catch { /* fallback */ }
    return '1.0.0';
  }

  private hasVerifiedUpdate(): boolean {
    try { return Boolean(this.verified && compareSemver(this.verified.manifest.version, this.currentVersion) > 0); } catch { return false; }
  }

  public getSnapshot(): UpdateStateSnapshot {
    const v = this.verified;
    return {
      currentVersion: this.currentVersion, electronVersion: this.electronVersion, isPackaged: this.isPackaged,
      status: this.status, hasUpdate: this.hasVerifiedUpdate(),
      latestVersion: v?.manifest.version || null, publishedAt: v?.manifest.publishedAt || null, releaseNotes: v?.manifest.notes || null,
      deliveryMode: v?.deliveryMode ?? null, includeMmdbUpdate: v?.includeMmdbUpdate ?? false,
      downloadTotalBytes: v?.downloadTotalBytes ?? null, downloadedBytes: this.downloadedBytes, progressPercent: this.progressPercent,
      signatureVerified: v !== null, lastCheckedAt: this.lastCheckedAt, lastSuccessfulCheckAt: this.lastSuccessfulCheckAt,
      viaChannel: v?.viaChannel ?? null, error: this.lastError, releasePageUrl: this.releasePageUrl,
    };
  }

  private clearStartupTimers(): void {
    if (this.startupTimer) { clearTimeout(this.startupTimer); this.startupTimer = null; }
    if (this.startupRetryTimer) { clearTimeout(this.startupRetryTimer); this.startupRetryTimer = null; }
  }

  public initialize(argv: string[] = process.argv): void {
    this.initialized = true;
    this.handlePostUpdateStartupFlags(argv);
    this.clearStartupTimers();
    this.startupCheckFailedAt = null;
    this.startupRetryUsed = false;
    if (this.configStore.get().autoCheckUpdates) {
      this.startupTimer = setTimeout(() => void this.runStartupAutoCheck(), this.startupCheckDelayMs);
      this.startupTimer.unref?.();
    }
    if (argv.some((arg) => arg.startsWith('--updated-from='))) recordUpdateBootEvent('boot-check-complete', '启动检查完成，准备发布就绪标记', argv);
    writeUpdateReadyFile(argv);
  }

  private async runStartupAutoCheck(): Promise<void> {
    this.startupTimer = null;
    if (!this.configStore.get().autoCheckUpdates) return;
    const res = await this.checkForUpdates({ silent: true });
    if (!res.ok && this.lastSuccessfulCheckAt === null && !this.startupRetryUsed) {
      this.startupCheckFailedAt = Date.now();
      if (this.startupRetryTimer) clearTimeout(this.startupRetryTimer);
      this.startupRetryTimer = setTimeout(() => {
        this.startupRetryTimer = null;
        if (this.startupRetryUsed || this.lastSuccessfulCheckAt !== null || !this.configStore.get().autoCheckUpdates) return;
        this.startupRetryUsed = true;
        void this.checkForUpdates({ silent: true });
      }, this.startupRetryDelayMs);
      this.startupRetryTimer.unref?.();
    }
  }

  public notifyNetworkReady(readyTimestamp?: number): void {
    if (
      this.startupCheckFailedAt === null || this.startupRetryUsed || this.lastSuccessfulCheckAt !== null ||
      (readyTimestamp !== undefined && readyTimestamp <= this.startupCheckFailedAt) || !this.configStore.get().autoCheckUpdates
    ) return;
    if (this.startupRetryTimer) { clearTimeout(this.startupRetryTimer); this.startupRetryTimer = null; }
    this.startupRetryUsed = true;
    void this.checkForUpdates({ silent: true });
  }

  public async notifyWindowShown(): Promise<UpdateActionResult | null> {
    if (
      !this.initialized || !this.configStore.get().autoCheckUpdates || this.startupTimer !== null ||
      this.applyingInProgress || this.status === 'applying' || this.checkPromise || this.downloadPromise
    ) return null;
    const now = Date.now();
    if (!this.lastAttemptSucceeded) {
      return this.lastAttemptAt !== null && now - this.lastAttemptAt < this.errorRetryCooldownMs ? null : this.checkForUpdates({ silent: true });
    }
    return this.lastSuccessfulCheckAt !== null && now - this.lastSuccessfulCheckAt < this.windowShowCooldownMs ? null : this.checkForUpdates({ silent: true });
  }

  public handleAutoCheckConfigChanged(enabled: boolean): void {
    if (!enabled) this.clearStartupTimers();
    else void this.notifyWindowShown();
  }

  public stop(): void {
    this.clearStartupTimers();
    if (this.bakCleanupTimer) { clearTimeout(this.bakCleanupTimer); this.bakCleanupTimer = null; }
    if (this.quitTimer) { clearTimeout(this.quitTimer); this.quitTimer = null; }
  }

  private handlePostUpdateStartupFlags(argv: string[]): void {
    let completedUpdate = false;
    for (const arg of argv) {
      if (arg.startsWith('--updated-from=')) {
        completedUpdate = true;
        const fromVer = arg.slice('--updated-from='.length).trim();
        if (fromVer && fromVer !== this.currentVersion) this.host.recordExternalLog('success', `🎉 已成功完成版本更新：v${fromVer} → v${this.currentVersion}`);
      } else if (arg.startsWith('--update-rolled-back=')) {
        const failedVer = arg.slice('--update-rolled-back='.length).trim();
        this.host.recordExternalLog('danger', `⚠️ 更新至 v${failedVer || '新版本'} 未完成，已回滚至 v${this.currentVersion}${readUpdateFailureReason(argv)}`);
      }
    }
    if (this.bakCleanupTimer) clearTimeout(this.bakCleanupTimer);
    this.bakCleanupTimer = setTimeout(() => {
      this.bakCleanupTimer = null;
      const cleanupPaths = [
        path.join(this.resourcesDir, 'app.asar.bak'),
        path.join(this.resourcesDir, 'geolite2-country.mmdb.bak'),
        `${this.exePath}.bak`,
        ...(this.isPackaged && completedUpdate ? [path.join(this.resourcesDir, 'geolite2-country.mmdb')] : []),
      ];
      for (const bakPath of cleanupPaths) {
        try { if (rawFs.existsSync(bakPath)) rawFs.rmSync(bakPath, { force: true }); } catch { /* ignore */ }
      }
      void cleanupObsoleteStagingDirs(this.stagingRootDir, this.currentVersion);
    }, 15000);
    this.bakCleanupTimer.unref?.();
  }

  private emitUpdateState(): void { this.host.notifyExternalStateChanged(); }
  private async buildDownloadAttempts(rawUrl: string, appendCacheBuster = false): Promise<UpdateDownloadAttempt[]> {
    return buildUpdateDownloadAttempts(rawUrl, await this.host.resolveUpdateDownloadProxies(rawUrl), this.configStore.get().useUpdateMirrorFallback, appendCacheBuster);
  }
  private getVersionStageDir(version: string): string { return path.join(this.stagingRootDir, `v-${version}`); }
  private decideDelivery(manifest: UpdateReleaseManifest) {
    return decideDeliveryAndMmdb({ manifest, isPackaged: this.isPackaged, electronVersion: this.electronVersion, nativeShellVersion: this.nativeShellVersion, resourcesDir: this.resourcesDir });
  }
  private isStagedVerified(manifest: UpdateReleaseManifest, mode: UpdateDeliveryMode, includeMmdb: boolean) {
    return isStagedUpdateAlreadyVerified(this.getVersionStageDir(manifest.version), manifest, mode, includeMmdb);
  }
  private reply(ok: boolean, message: string): UpdateActionResult { return { ok, message, state: this.host.getSnapshot() }; }
  private applyingReply(message = '正在准备重启应用更新...'): UpdateActionResult { return this.reply(false, message); }

  public async checkForUpdates(opts: { silent?: boolean } = {}): Promise<UpdateActionResult> {
    if (this.applyingInProgress || this.status === 'applying') return this.applyingReply();
    if (this.downloadPromise) return this.downloadPromise;
    if (this.checkPromise) return this.checkPromise;
    const task = this.executeCheckForUpdates(Boolean(opts.silent));
    this.checkPromise = task;
    try { return await task; } finally { if (this.checkPromise === task) this.checkPromise = null; }
  }

  private async executeCheckForUpdates(silent: boolean): Promise<UpdateActionResult> {
    if (this.applyingInProgress || this.status === 'applying') return this.applyingReply();
    const prevStatus = this.status, prevVerified = this.verified ? { ...this.verified } : null;
    const prevProgressPercent = this.progressPercent, prevLastError = this.lastError;
    const prevHadVerifiedUpdate = Boolean(prevVerified) && compareSemver(prevVerified!.manifest.version, this.currentVersion) > 0;

    if (!(silent && prevHadVerifiedUpdate && (prevStatus === 'downloaded' || prevStatus === 'available'))) {
      this.status = 'checking';
      this.lastError = null;
      this.emitUpdateState();
    }

    const attempts = await this.buildDownloadAttempts(this.manifestUrl, true);
    const outcome = await fetchVerifiedUpdateManifest({
      attempts, publicKey: this.publicKey, allowLocalhostForTest: this.allowLocalhostForTest,
      prevVerifiedManifest: prevVerified?.manifest ?? null,
      recordLog: (level, message, emitImmediately) => this.host.recordExternalLog(level, message, emitImmediately),
    });
    if (this.applyingInProgress || (this.status as UpdateStatus) === 'applying') return this.applyingReply();

    const checkedNow = Date.now();
    this.lastCheckedAt = checkedNow;
    this.lastAttemptAt = checkedNow;

    if (!outcome.manifest) {
      this.lastAttemptSucceeded = false;
      if (outcome.sawSecurityRejection) {
        this.verified = null;
        this.downloadedBytes = 0;
        this.progressPercent = null;
        this.status = 'error';
        this.lastError = outcome.securityRejectionText || '更新清单 Ed25519 数字签名校验失败，已拒绝加载以防篡改';
        this.host.recordExternalLog('danger', this.lastError, false);
        this.emitUpdateState();
        return this.reply(false, this.lastError);
      }

      if ((prevHadVerifiedUpdate || outcome.sawStaleMirrorOnly) && prevVerified) {
        const prevManifest = prevVerified.manifest;
        if (compareSemver(prevManifest.version, this.currentVersion) <= 0) {
          this.verified = { manifest: prevManifest, deliveryMode: null, includeMmdbUpdate: false, downloadTotalBytes: null, viaChannel: prevVerified.viaChannel };
          this.status = 'up-to-date';
          const msg = `检查更新失败：${outcome.lastErrText}`;
          this.lastError = silent ? null : msg;
          this.emitUpdateState();
          return this.reply(false, msg);
        }
        const stagedPrevValid = this.isPackaged && prevVerified.deliveryMode ? await this.isStagedVerified(prevManifest, prevVerified.deliveryMode, prevVerified.includeMmdbUpdate) : false;
        if (this.applyingInProgress || (this.status as UpdateStatus) === 'applying') return this.applyingReply();

        this.verified = prevVerified;
        if (stagedPrevValid) {
          this.downloadedBytes = prevVerified.downloadTotalBytes ?? 0;
          this.progressPercent = 100;
          this.status = 'downloaded';
          const msg = `联网刷新失败（${outcome.lastErrText}），本地已验签就绪的 v${prevManifest.version} 仍可直接重启更新`;
          this.lastError = silent ? null : msg;
          this.emitUpdateState();
          return this.reply(false, msg);
        }
        this.downloadedBytes = 0;
        this.progressPercent = prevStatus === 'available' ? prevProgressPercent : 0;
        this.status = prevStatus === 'error' ? 'error' : 'available';
        const msg = `联网刷新失败（${outcome.lastErrText}），已保留新版本 v${prevManifest.version} 更新提示`;
        this.lastError = silent ? (prevStatus === 'error' ? prevLastError : null) : msg;
        if (!silent && this.lastError) this.host.recordExternalLog('warn', this.lastError, false);
        this.emitUpdateState();
        return this.reply(false, msg);
      }

      this.verified = null;
      this.downloadedBytes = 0;
      this.progressPercent = null;
      this.status = 'error';
      this.lastError = `检查更新失败：${outcome.lastErrText}`;
      if (!silent) this.host.recordExternalLog('warn', this.lastError, false);
      this.emitUpdateState();
      return this.reply(false, this.lastError);
    }

    const verifiedManifest = outcome.manifest;
    this.lastAttemptSucceeded = true;
    this.lastSuccessfulCheckAt = checkedNow;
    this.startupCheckFailedAt = null;
    this.startupRetryUsed = true;
    if (this.startupRetryTimer) { clearTimeout(this.startupRetryTimer); this.startupRetryTimer = null; }

    if (compareSemver(verifiedManifest.version, this.currentVersion) <= 0) {
      this.verified = { manifest: verifiedManifest, deliveryMode: null, includeMmdbUpdate: false, downloadTotalBytes: null, viaChannel: outcome.usedChannel };
      this.status = 'up-to-date';
      this.downloadedBytes = 0;
      this.progressPercent = null;
      this.lastError = null;
      this.emitUpdateState();
      return this.reply(true, `当前已是最新版本 (v${this.currentVersion})`);
    }

    const decision = await this.decideDelivery(verifiedManifest);
    const stagedAlreadyValid = this.isPackaged ? await this.isStagedVerified(verifiedManifest, decision.deliveryMode, decision.includeMmdbUpdate) : false;
    if (this.applyingInProgress || (this.status as UpdateStatus) === 'applying') return this.applyingReply();

    this.verified = {
      manifest: verifiedManifest, deliveryMode: decision.deliveryMode, includeMmdbUpdate: decision.includeMmdbUpdate,
      downloadTotalBytes: decision.expectedBytes, viaChannel: outcome.usedChannel,
    };

    if (stagedAlreadyValid) {
      this.status = 'downloaded';
      this.downloadedBytes = decision.expectedBytes;
      this.progressPercent = 100;
      this.lastError = null;
      this.emitUpdateState();
      return this.reply(true, `新版本 v${verifiedManifest.version} 已验签就绪，可随时重启生效`);
    }

    this.status = 'available';
    this.downloadedBytes = 0;
    this.progressPercent = this.isPackaged ? 0 : null;
    this.lastError = null;
    this.emitUpdateState();

    if (this.isPackaged && decision.deliveryMode === 'asar') return this.runTrackedDownload(silent);
    if (!silent || prevVerified?.manifest.version !== verifiedManifest.version) {
      this.host.recordExternalLog(
        'info',
        this.isPackaged
          ? `发现新版本 v${verifiedManifest.version}（完整更新包），可点击右上角更新标志下载升级`
          : `发现新版本 v${verifiedManifest.version}（源码运行模式），可点击右上角更新标志查看详情`,
        false
      );
      this.emitUpdateState();
    }
    return this.reply(
      true,
      this.isPackaged
        ? `发现新版本 v${verifiedManifest.version}，请点击下载完整更新包`
        : `发现新版本 v${verifiedManifest.version}（当前为源码运行模式，仅正式打包版执行原地替换）`
    );
  }

  private async runTrackedDownload(silent: boolean): Promise<UpdateActionResult> {
    if (this.downloadPromise) return this.downloadPromise;
    const task = this.executeDownloadUpdate(silent);
    this.downloadPromise = task;
    try { return await task; } finally { if (this.downloadPromise === task) this.downloadPromise = null; }
  }

  public async downloadUpdate(): Promise<UpdateActionResult> {
    if (this.applyingInProgress || this.status === 'applying') return this.applyingReply();
    if (this.downloadPromise) return this.downloadPromise;
    if (this.checkPromise) {
      const checkRes = await this.checkPromise;
      if (this.downloadPromise) return this.downloadPromise;
      if (!this.verified || this.status === 'up-to-date' || this.status === 'downloaded') return checkRes;
    }
    return this.runTrackedDownload(false);
  }

  private async executeDownloadUpdate(silent: boolean): Promise<UpdateActionResult> {
    if (!this.verified) {
      const checkRes = await this.executeCheckForUpdates(silent);
      if (!checkRes.ok || this.status === 'up-to-date' || this.status === 'downloaded') return checkRes;
    }
    const v = this.verified!, manifest = v.manifest;
    if (compareSemver(manifest.version, this.currentVersion) <= 0) return this.reply(true, `当前已是最新版本 (v${this.currentVersion})`);
    if (!this.isPackaged) return this.reply(false, '当前处于源码开发模式，为保护工作区文件不执行原地覆盖，请前往 Release 页面查看');

    const decision = await this.decideDelivery(manifest);
    v.deliveryMode = decision.deliveryMode;
    v.includeMmdbUpdate = decision.includeMmdbUpdate;
    v.downloadTotalBytes = decision.expectedBytes;

    if (await this.isStagedVerified(manifest, decision.deliveryMode, decision.includeMmdbUpdate)) {
      this.status = 'downloaded';
      this.downloadedBytes = decision.expectedBytes;
      this.progressPercent = 100;
      this.lastError = null;
      this.emitUpdateState();
      return this.reply(true, `新版本 v${manifest.version} 已就绪，点击重启即可完成更新`);
    }

    this.status = 'downloading';
    this.downloadedBytes = 0;
    this.progressPercent = 0;
    this.lastError = null;
    this.emitUpdateState();

    const stageDir = this.getVersionStageDir(manifest.version);
    try {
      const { channelUsed } = await downloadAndStageVerifiedUpdate({
        manifest, deliveryMode: decision.deliveryMode, includeMmdbUpdate: decision.includeMmdbUpdate,
        expectedBytes: decision.expectedBytes, stageDir, initialChannel: v.viaChannel || '',
        allowLocalhostForTest: this.allowLocalhostForTest,
        buildDownloadAttempts: (rawUrl) => this.buildDownloadAttempts(rawUrl, false),
        onProgress: (downloadedBytes, progressPercent) => {
          const now = Date.now();
          this.downloadedBytes = downloadedBytes;
          this.progressPercent = progressPercent;
          if (now - this.lastProgressEmitAt >= 90) { this.lastProgressEmitAt = now; this.emitUpdateState(); }
        },
      });

      v.viaChannel = channelUsed;
      this.status = 'downloaded';
      this.downloadedBytes = decision.expectedBytes;
      this.progressPercent = 100;
      this.lastError = null;
      this.lastAttemptAt = Date.now();
      this.lastAttemptSucceeded = true;
      this.host.recordExternalLog('success', `✨ 新版本 v${manifest.version} 更新包已下载并通过 Ed25519 + SHA-256 验签，可点击右上角更新标志立即重启生效`, false);
      this.emitUpdateState();
      return this.reply(true, `新版本 v${manifest.version} 已验签就绪，点击「立即重启并更新」即可生效`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.status = 'error';
      this.downloadedBytes = 0;
      this.progressPercent = 0;
      this.lastAttemptAt = Date.now();
      this.lastAttemptSucceeded = false;
      this.lastError = `更新包下载或验签失败：${msg}`;
      await rawFs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => {});
      if (!silent) this.host.recordExternalLog('warn', this.lastError, false);
      this.emitUpdateState();
      return this.reply(false, this.lastError);
    }
  }

  public async applyDownloadedUpdate(allowTerminateClaude = false): Promise<UpdateActionResult> {
    if (this.applyingInProgress || this.status === 'applying') return this.applyingReply('正在启动更新助手，请勿重复点击');
    if (!this.isPackaged) return this.applyingReply('开发调试环境不支持执行原地热替换');
    if (this.status !== 'downloaded' || !this.verified || !this.verified.deliveryMode) {
      return this.applyingReply('更新包尚未准备就绪，请先下载并完成签名校验');
    }

    this.applyingInProgress = true;
    const { manifest, deliveryMode: mode, includeMmdbUpdate: includeMmdb } = this.verified;
    this.status = 'applying';
    this.lastError = null;
    this.emitUpdateState();

    try {
      if (!(await this.isStagedVerified(manifest, mode, includeMmdb))) {
        this.applyingInProgress = false;
        this.status = 'error';
        this.lastError = '本地暂存更新包完整性复核未通过，请重新下载更新';
        this.emitUpdateState();
        return this.reply(false, this.lastError);
      }

      const claudeActive = await this.host.isClaudeActiveForUpdateInterlock();
      if (claudeActive && !allowTerminateClaude) {
        this.applyingInProgress = false;
        this.status = 'downloaded';
        this.emitUpdateState();
        return this.reply(false, 'Claude 正在受控守护运行中，请先确认终止 Claude 会话后再执行重启更新');
      }
      if (claudeActive && allowTerminateClaude) {
        const termRes = await this.host.terminateClaudeManually();
        if (!termRes.ok) {
          this.applyingInProgress = false;
          this.status = 'downloaded';
          this.lastError = `安全终止 Claude 进程未完成，已取消本次重启更新：${termRes.message}`;
          this.emitUpdateState();
          return this.reply(false, this.lastError);
        }
      }

      await launchStagedWindowsUpdater({
        manifest, mode, includeMmdb, stageDir: this.getVersionStageDir(manifest.version), stagingRootDir: this.stagingRootDir,
        appDir: this.appDir, resourcesDir: this.resourcesDir, exePath: this.exePath, currentVersion: this.currentVersion,
        targetPid: this.targetPidOverride ?? process.pid, bootHandshakeTimeoutMs: this.bootHandshakeTimeoutMs,
        waitExitAttemptsOverride: this.waitExitAttemptsOverride,
        prepareForUpdate: () => this.host.prepareForUpdate(), resumeAfterUpdateFailure: () => this.host.resumeAfterUpdateFailure(),
      });

      const finalState = this.host.getSnapshot();
      if (this.quitTimer) clearTimeout(this.quitTimer);
      this.quitTimer = setTimeout(() => {
        this.quitTimer = null;
        if (this.onQuitForUpdate) this.onQuitForUpdate();
        else { this.host.stop(); app.quit(); }
      }, 120);
      return { ok: true, message: `正在重启并应用 v${manifest.version} 更新...`, state: finalState };
    } catch (err) {
      this.applyingInProgress = false;
      this.status = 'downloaded';
      this.lastError = `启动更新助手脚本失败：${err instanceof Error ? err.message : String(err)}`;
      this.emitUpdateState();
      return this.reply(false, this.lastError);
    }
  }

  public async openReleasePageInBrowser(): Promise<void> {
    const parsed = new URL(this.releasePageUrl);
    if (parsed.protocol !== 'https:' || parsed.hostname !== 'github.com') throw new Error('不受信任的外部链接');
    await shell.openExternal(this.releasePageUrl);
  }
}
