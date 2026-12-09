import { ChildProcess } from 'node:child_process';
import { CachedProcessSnapshot, callWin32Helper, getCachedRunningProcessesSnapshot, isPidAlive, RunningProcEntry } from '../system';

export const ELECTRON_FIRST_TRAY_UID = 3;
export const isPidAliveFast = isPidAlive;
const STARTUP_RETRY_DELAYS_MS = [800, 1500, 2500, 4000, 6000, 8000, 10000, 15000, 20000, 30000] as const;

export interface TrayWin32ProbeResult {
  probeOk: boolean;
  desktopInteractive: boolean;
  taskbarReady: boolean;
  explorerPid: number;
  shellTrayHwnd: string;
  hostFound: boolean;
  iconAlive: boolean;
  healed: boolean;
}

export type TrayProbeRunner = (targetPid: number, iconUid: number, tooltip: string, onSpawn?: (child: ChildProcess) => void) => Promise<TrayWin32ProbeResult>;

export interface TrayHealthManagerOptions {
  isAutoStart: boolean;
  getTooltip: () => string;
  onSyncTray: (healed: boolean) => void;
  onHealed?: (explorerPid: number) => void;
  onStartupRetriesExhausted?: (lastResult: TrayWin32ProbeResult) => void;
  targetPid?: number;
  iconUid?: number;
  probeRunner?: TrayProbeRunner;
  isPidAlive?: (pid: number) => boolean;
  getCachedProcessSnapshot?: () => CachedProcessSnapshot | null;
  initialDelayMs?: number;
  retryDelaysMs?: readonly number[];
  exhaustedPollIntervalMs?: number;
  continuityIntervalMs?: number;
  hideVerifyCooldownMs?: number;
}

const FALLBACK_PROBE_RESULT: TrayWin32ProbeResult = {
  probeOk: false, desktopInteractive: false, taskbarReady: false, explorerPid: 0, shellTrayHwnd: '0', hostFound: false, iconAlive: false, healed: false,
};

export function truncateTrayTooltipSafe(raw: string, maxUtf16Units = 127): string {
  if (!raw || maxUtf16Units <= 0) return '';
  const clean = String(raw).replace(/\0/g, '');
  if (!clean || clean.length <= maxUtf16Units) return clean;
  let end = maxUtf16Units;
  const lastCode = clean.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) end--;
  return clean.slice(0, end);
}

const TRAY_STDOUT_RE = /GUARD_TRAY_RESULT:(0|1)\|(0|1)\|(\d+)\|(-?\d+)\|(0|1)\|(0|1)\|(0|1)/;

export function parseTrayProbeStdout(stdout: string): TrayWin32ProbeResult | null {
  if (!stdout) return null;
  const m = TRAY_STDOUT_RE.exec(stdout);
  return m ? {
    probeOk: true, desktopInteractive: m[1] === '1', taskbarReady: m[2] === '1', explorerPid: Number(m[3]) || 0,
    shellTrayHwnd: m[4], hostFound: m[5] === '1', iconAlive: m[6] === '1', healed: m[7] === '1',
  } : null;
}

export const probeAndHealWindowsTray: TrayProbeRunner = async (targetPid, iconUid, tooltip) => {
  if (process.platform !== 'win32') {
    return { probeOk: true, desktopInteractive: true, taskbarReady: true, explorerPid: 1, shellTrayHwnd: '1', hostFound: true, iconAlive: true, healed: false };
  }
  try {
    const res = await callWin32Helper('trayProbe', { targetPid, iconUid, tip: truncateTrayTooltipSafe(tooltip) }, { timeoutMs: 5000 });
    return res.trayResult ? parseTrayProbeStdout(`GUARD_TRAY_RESULT:${res.trayResult}`) ?? { ...FALLBACK_PROBE_RESULT } : { ...FALLBACK_PROBE_RESULT };
  } catch { return { ...FALLBACK_PROBE_RESULT }; }
};

export class TrayHealthManager {
  private readonly getTooltip: () => string;
  private readonly onSyncTray: (healed: boolean) => void;
  private readonly onHealed?: (explorerPid: number) => void;
  private readonly onStartupRetriesExhausted?: (lastResult: TrayWin32ProbeResult) => void;
  private readonly targetPid: number;
  private readonly iconUid: number;
  private readonly probeRunner: TrayProbeRunner;
  private readonly checkPidAlive: (pid: number) => boolean;
  private readonly getCachedProcessSnapshot: () => CachedProcessSnapshot | null;
  private readonly initialDelayMs: number;
  private readonly retryDelaysMs: readonly number[];
  private readonly exhaustedPollIntervalMs: number;
  private readonly continuityIntervalMs: number;
  private readonly hideVerifyCooldownMs: number;

  private verifiedExplorerPid: number | null = null;
  private verifiedAtLeastSnapshotTime = 0;
  private lastVerifiedAt = 0;
  private hasEverVerified = false;
  private startupExhaustedNotified = false;
  private recoveringFromFailure = false;
  private inExhaustedSlowPoll = false;
  private lastSeenExplorerSignature = '';
  private retryAttempt = 0;
  private retryTimer: NodeJS.Timeout | null = null;
  private continuityTimer: NodeJS.Timeout | null = null;
  private checkInFlight: Promise<TrayWin32ProbeResult> | null = null;
  private pendingRecheck = false;
  private activeChild: ChildProcess | null = null;
  private stopped = false;

  constructor(opts: TrayHealthManagerOptions) {
    this.getTooltip = opts.getTooltip;
    this.onSyncTray = opts.onSyncTray;
    this.onHealed = opts.onHealed;
    this.onStartupRetriesExhausted = opts.onStartupRetriesExhausted;
    this.targetPid = opts.targetPid ?? process.pid;
    this.iconUid = opts.iconUid ?? ELECTRON_FIRST_TRAY_UID;
    this.probeRunner = opts.probeRunner ?? probeAndHealWindowsTray;
    this.checkPidAlive = opts.isPidAlive ?? isPidAliveFast;
    this.getCachedProcessSnapshot = opts.getCachedProcessSnapshot ?? getCachedRunningProcessesSnapshot;
    this.initialDelayMs = opts.initialDelayMs ?? (opts.isAutoStart ? 600 : 1200);
    this.retryDelaysMs = opts.retryDelaysMs ?? STARTUP_RETRY_DELAYS_MS;
    this.exhaustedPollIntervalMs = opts.exhaustedPollIntervalMs ?? 60000;
    this.continuityIntervalMs = opts.continuityIntervalMs ?? 5000;
    this.hideVerifyCooldownMs = opts.hideVerifyCooldownMs ?? 15000;
  }

  public start(): void {
    if (process.platform !== 'win32') return;
    this.stopped = false;
    this.retryAttempt = 0;
    this.inExhaustedSlowPoll = false;
    this.pendingRecheck = false;
    this.scheduleRetry(this.initialDelayMs);
    if (!this.continuityTimer && this.continuityIntervalMs > 0) {
      this.continuityTimer = setInterval(() => this.checkContinuityFast(), this.continuityIntervalMs);
      this.continuityTimer.unref?.();
    }
  }

  public stop(): void {
    this.stopped = true;
    this.pendingRecheck = false;
    this.inExhaustedSlowPoll = false;
    this.clearRetryTimer();
    if (this.continuityTimer) { clearInterval(this.continuityTimer); this.continuityTimer = null; }
    if (this.activeChild) { try { this.activeChild.kill(); } catch { /* ignore */ } this.activeChild = null; }
  }

  public getVerifiedExplorerPid(): number | null { return this.verifiedExplorerPid; }

  public checkContinuityFast(): void {
    if (this.stopped || process.platform !== 'win32') return;
    const snapshot = this.getCachedProcessSnapshot();
    if (this.verifiedExplorerPid !== null) {
      const pid = this.verifiedExplorerPid;
      let explorerGone = !this.checkPidAlive(pid);
      if (
        !explorerGone && snapshot && snapshot.entries.length > 0 && snapshot.readAt >= this.verifiedAtLeastSnapshotTime &&
        !snapshot.entries.some((p) => p.pid === pid && p.imageName.toLowerCase() === 'explorer.exe')
      ) explorerGone = true;
      if (explorerGone) {
        this.verifiedExplorerPid = null;
        this.recoveringFromFailure = true;
        this.retryAttempt = 0;
        this.inExhaustedSlowPoll = false;
        void this.triggerCheckNow();
      }
      return;
    }

    if (snapshot) {
      const sig = this.computeExplorerSignature(snapshot.entries), prevSig = this.lastSeenExplorerSignature;
      this.lastSeenExplorerSignature = sig;
      if (sig && sig !== prevSig && (this.inExhaustedSlowPoll || (!this.retryTimer && !this.checkInFlight))) {
        this.retryAttempt = 0;
        this.inExhaustedSlowPoll = false;
        void this.triggerCheckNow();
      }
    }
  }

  public ensureHealthyOnHideToTray(): void {
    if (this.stopped || process.platform !== 'win32') return;
    this.checkContinuityFast();
    if (this.verifiedExplorerPid === null) {
      this.retryAttempt = 0;
      this.inExhaustedSlowPoll = false;
      return void this.triggerCheckNow();
    }
    if (Date.now() - this.lastVerifiedAt >= this.hideVerifyCooldownMs) void this.triggerCheckNow();
  }

  public triggerCheckNow(): Promise<TrayWin32ProbeResult> {
    if (this.checkInFlight) { this.pendingRecheck = true; return this.checkInFlight; }
    this.clearRetryTimer();
    this.inExhaustedSlowPoll = false;
    const runLoop = async (): Promise<TrayWin32ProbeResult> => {
      let lastRes: TrayWin32ProbeResult = { ...FALLBACK_PROBE_RESULT };
      do {
        this.pendingRecheck = false;
        lastRes = await this.executeSingleCheckOnce();
      } while (!this.stopped && this.pendingRecheck);
      return lastRes;
    };
    const runPromise = runLoop().finally(() => { if (this.checkInFlight === runPromise) this.checkInFlight = null; });
    this.checkInFlight = runPromise;
    return runPromise;
  }

  private async executeSingleCheckOnce(): Promise<TrayWin32ProbeResult> {
    const probeStartedAt = Date.now();
    let res: TrayWin32ProbeResult;
    try { res = await this.probeRunner(this.targetPid, this.iconUid, this.getTooltip(), (child) => { this.activeChild = child; }); }
    catch { res = { ...FALLBACK_PROBE_RESULT }; }
    finally { this.activeChild = null; }

    if (this.stopped) return res;
    const snapNow = this.getCachedProcessSnapshot();
    if (snapNow) this.lastSeenExplorerSignature = this.computeExplorerSignature(snapNow.entries);

    if (this.pendingRecheck) {
      if (res.healed || (!res.iconAlive && res.probeOk)) this.recoveringFromFailure = true;
      return res;
    }

    if (res.iconAlive && res.explorerPid > 0) {
      const effectiveHealed = res.healed || this.recoveringFromFailure;
      this.verifiedExplorerPid = res.explorerPid;
      this.verifiedAtLeastSnapshotTime = probeStartedAt;
      this.lastVerifiedAt = Date.now();
      this.hasEverVerified = true;
      this.recoveringFromFailure = false;
      this.inExhaustedSlowPoll = false;
      this.retryAttempt = 0;
      this.clearRetryTimer();
      try {
        this.onSyncTray(effectiveHealed);
        if (effectiveHealed) this.onHealed?.(res.explorerPid);
      } catch (err) { console.warn('[TrayHealth] onSyncTray/onHealed callback error:', err); }
      return res;
    }

    this.verifiedExplorerPid = null;
    if (res.probeOk) this.recoveringFromFailure = true;
    if (this.retryAttempt < this.retryDelaysMs.length) {
      this.scheduleRetry(this.retryDelaysMs[this.retryAttempt++]);
      return res;
    }
    if (!this.hasEverVerified && !this.startupExhaustedNotified) {
      this.startupExhaustedNotified = true;
      try { this.onStartupRetriesExhausted?.(res); } catch (err) { console.warn('[TrayHealth] onStartupRetriesExhausted callback error:', err); }
    }
    if (this.exhaustedPollIntervalMs > 0 && res.probeOk) {
      this.inExhaustedSlowPoll = true;
      this.scheduleRetry(this.exhaustedPollIntervalMs);
    }
    return res;
  }

  private computeExplorerSignature(procs: RunningProcEntry[]): string {
    return procs.filter((p) => p.imageName.toLowerCase() === 'explorer.exe').map((p) => p.pid).sort((a, b) => a - b).join(',');
  }

  private scheduleRetry(delayMs: number): void {
    if (this.stopped) return;
    this.clearRetryTimer();
    this.retryTimer = setTimeout(() => { this.retryTimer = null; if (!this.stopped) void this.triggerCheckNow(); }, delayMs);
    this.retryTimer.unref?.();
  }

  private clearRetryTimer(): void { if (this.retryTimer) { clearTimeout(this.retryTimer); this.retryTimer = null; } }
}
