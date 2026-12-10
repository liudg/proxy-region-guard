import { BrowserWindow, nativeTheme, screen } from 'electron';
import * as path from 'node:path';
import { AlertPayload, AppStateSnapshot, GuardStatus } from '../../src/shared/types';
import { ConfigStore } from '../system';
import { createWindowAppIcon } from './trayController';

const MAIN_HIDDEN_DESTROY_DELAY_MS = 4000;
const ALERT_HIDDEN_DESTROY_DELAY_MS = 8000;

export function getPreloadPath(): string { return path.join(__dirname, 'preload.js'); }

export function loadRendererRoute(win: BrowserWindow, hash?: string): void {
  const handleLoadError = (err: unknown) => {
    const code = (err as { code?: string })?.code || '', msg = err instanceof Error ? err.message : String(err);
    if (code === 'ERR_ABORTED' || msg.includes('ERR_ABORTED') || msg.includes('(-3)')) return;
    console.error('[Renderer Load Error]', err);
  };
  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) void win.loadURL(hash ? `${devUrl}#${hash}` : devUrl).catch(handleLoadError);
  else void win.loadFile(path.join(__dirname, '../dist/index.html'), hash ? { hash } : undefined).catch(handleLoadError);
}

export function waitForPostUpdateRendererReady(win: BrowserWindow, timeoutMs = 4500): Promise<void> {
  if (win.isDestroyed()) return Promise.resolve();
  const wc = win.webContents;
  if (!wc.isLoading() && wc.getURL() !== '') return Promise.resolve();
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      if (!win.isDestroyed()) {
        win.removeListener('closed', onFinish);
        wc.removeListener('did-finish-load', onFinish);
        wc.removeListener('did-fail-load', onFail);
        wc.removeListener('render-process-gone', onGone);
      }
    };
    const onFinish = () => { if (!settled) { settled = true; cleanup(); resolve(); } };
    const onFail = (_e: Electron.Event, errorCode: number, errorDescription: string, _url: string, isMainFrame: boolean) => {
      if (!isMainFrame || errorCode === -3 || settled) return;
      settled = true; cleanup();
      reject(new Error(`主窗口页面加载失败 (${errorCode}): ${errorDescription}`));
    };
    const onGone = (_e: Electron.Event, details: Electron.RenderProcessGoneDetails) => {
      if (!settled) { settled = true; cleanup(); reject(new Error(`渲染进程启动异常退出 (${details.reason})`)); }
    };
    const timer = setTimeout(onFinish, timeoutMs);
    timer.unref?.();
    win.once('closed', onFinish);
    wc.once('did-finish-load', onFinish);
    wc.on('did-fail-load', onFail);
    wc.once('render-process-gone', onGone);
  });
}

export interface MainWindowManagerDeps {
  getConfigStore: () => ConfigStore | undefined;
  getSnapshot: () => AppStateSnapshot | undefined;
  isBootstrapped: () => boolean;
  isQuitting: () => boolean;
  onWindowShownForUpdater: () => void;
  onEnsureTrayHealthyOnHide: () => void;
  onVisibilityChanged?: (visible: boolean) => void;
}

export class MainWindowManager {
  private mainWindow: BrowserWindow | null = null;
  private mainDestroyTimer: NodeJS.Timeout | null = null;
  private mainWindowReadyToShow = false;
  private lastReportedVisible = false;
  private readonly suppressAutoCheckWindows = new WeakSet<BrowserWindow>();

  constructor(private readonly deps: MainWindowManagerDeps) {}

  private reportVisibility(visible: boolean): void {
    const next = Boolean(visible);
    if (this.lastReportedVisible === next) return;
    this.lastReportedVisible = next;
    this.deps.onVisibilityChanged?.(next);
  }

  private clearDestroyTimer(): void { if (this.mainDestroyTimer) { clearTimeout(this.mainDestroyTimer); this.mainDestroyTimer = null; } }
  public getWindow(): BrowserWindow | null { return this.mainWindow && !this.mainWindow.isDestroyed() ? this.mainWindow : null; }
  public isVisible(): boolean { const win = this.getWindow(); return Boolean(win && win.isVisible() && !win.isMinimized()); }
  public isFocusedVisible(): boolean { const win = this.getWindow(); return Boolean(win && win.isVisible() && win.isFocused()); }
  public minimize(): void { this.getWindow()?.minimize(); }
  public updateIcon(status: GuardStatus): void { this.getWindow()?.setIcon(createWindowAppIcon(status)); }
  public broadcastState(state: AppStateSnapshot): void { const win = this.getWindow(); if (win && win.isVisible()) win.webContents.send('guard:state-changed', state); }
  public async waitForPostUpdateReady(timeoutMs?: number): Promise<void> { const win = this.getWindow(); if (win) await waitForPostUpdateRendererReady(win, timeoutMs); }

  public hideToTray(): void {
    this.deps.onEnsureTrayHealthyOnHide();
    this.reportVisibility(false);
    const win = this.getWindow();
    if (!win) return;
    win.hide();
    this.clearDestroyTimer();
    this.mainDestroyTimer = setTimeout(() => {
      this.mainDestroyTimer = null;
      const cur = this.getWindow();
      if (cur && !cur.isVisible()) { cur.destroy(); this.mainWindow = null; }
    }, MAIN_HIDDEN_DESTROY_DELAY_MS);
    this.mainDestroyTimer.unref?.();
  }

  public closeFromTitlebar(): void {
    if (this.deps.getConfigStore()?.get().closeToTray) this.hideToTray();
    else { this.mainWindow?.destroy(); this.mainWindow = null; }
  }

  public createMainWindow(revealOnReady = true, initialHash?: string, skipInitialAutoCheck = false): BrowserWindow {
    this.clearDestroyTimer();
    this.mainWindowReadyToShow = !revealOnReady;
    let suppressFirstShowAutoCheck = skipInitialAutoCheck;

    const themeMode = this.deps.getConfigStore()?.get().themeMode ?? 'system';
    const isDark = themeMode === 'dark' || (themeMode === 'system' && nativeTheme.shouldUseDarkColors);

    const win = new BrowserWindow({
      width: 616, height: 536, minWidth: 580, minHeight: 472, center: true, frame: false, transparent: false,
      backgroundColor: isDark ? '#1E1E1F' : '#F5F5F7', show: false, icon: createWindowAppIcon(this.deps.getSnapshot()?.status ?? 'unset'), title: 'AI 专线',
      webPreferences: { preload: getPreloadPath(), contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false },
    });
    this.mainWindow = win;
    loadRendererRoute(win, initialHash);

    if (revealOnReady) {
      let revealed = false, fallbackTimer: NodeJS.Timeout | null = null;
      const reveal = () => {
        if (revealed) return;
        revealed = true;
        this.mainWindowReadyToShow = true;
        if (fallbackTimer) { clearTimeout(fallbackTimer); fallbackTimer = null; }
        if (!win.isDestroyed() && !win.isVisible()) { win.show(); win.focus(); }
      };
      win.once('ready-to-show', reveal);
      fallbackTimer = setTimeout(reveal, 600);
      fallbackTimer.unref?.();
    }

    win.on('show', () => {
      this.mainWindowReadyToShow = true;
      this.clearDestroyTimer();
      this.reportVisibility(true);
      const snap = this.deps.getSnapshot();
      if (snap && !win.isDestroyed()) win.webContents.send('guard:state-changed', snap);
      const skipAuto = suppressFirstShowAutoCheck || this.suppressAutoCheckWindows.has(win);
      suppressFirstShowAutoCheck = false;
      this.suppressAutoCheckWindows.delete(win);
      if (!skipAuto) this.deps.onWindowShownForUpdater();
    });
    win.on('hide', () => this.reportVisibility(false));
    win.on('minimize', () => this.reportVisibility(false));
    win.on('restore', () => {
      this.reportVisibility(true);
      if (!this.suppressAutoCheckWindows.has(win)) this.deps.onWindowShownForUpdater();
    });
    win.on('close', (e) => { if (!this.deps.isQuitting() && this.deps.getConfigStore()?.get().closeToTray) { e.preventDefault(); this.hideToTray(); } });
    win.on('closed', () => {
      this.clearDestroyTimer();
      if (this.mainWindow === win) {
        this.mainWindow = null;
        this.mainWindowReadyToShow = false;
        this.reportVisibility(false);
      }
    });
    return win;
  }

  private revealExistingWindow(win: BrowserWindow, skipAutoCheck: boolean): boolean {
    if (!this.mainWindowReadyToShow) {
      if (skipAutoCheck) this.suppressAutoCheckWindows.add(win);
      return false;
    }
    const wasHiddenOrMinimized = !win.isVisible() || win.isMinimized();
    if (skipAutoCheck) this.suppressAutoCheckWindows.add(win);
    try {
      if (win.isMinimized()) win.restore();
      win.show();
      win.focus();
    } finally { this.suppressAutoCheckWindows.delete(win); }
    if (!wasHiddenOrMinimized && !skipAutoCheck) this.deps.onWindowShownForUpdater();
    return true;
  }

  public showMainWindow(opts: { skipAutoUpdateCheck?: boolean } = {}): void {
    if (!this.deps.isBootstrapped()) return;
    this.clearDestroyTimer();
    const win = this.getWindow();
    if (!win) return void this.createMainWindow(true, undefined, Boolean(opts.skipAutoUpdateCheck));
    this.revealExistingWindow(win, Boolean(opts.skipAutoUpdateCheck));
  }

  public openUpdateModal(confirmClaude = false, skipAutoUpdateCheck = false): void {
    if (!this.deps.isBootstrapped()) return;
    this.clearDestroyTimer();
    const win = this.getWindow();
    if (!win) return void this.createMainWindow(true, confirmClaude ? 'update-confirm' : 'update-modal', skipAutoUpdateCheck);
    this.revealExistingWindow(win, skipAutoUpdateCheck);
    const dispatch = () => { if (!win.isDestroyed()) win.webContents.send('guard:open-update-modal', { confirmClaude }); };
    if (win.webContents.isLoading()) win.webContents.once('did-finish-load', dispatch);
    else dispatch();
  }
}

function estimateTextLines(text: string | undefined | null, cjkPerLine: number): number {
  if (!text) return 0;
  let units = 0;
  for (const ch of text) units += ch.charCodeAt(0) > 255 ? 1 : 0.55;
  return Math.max(1, Math.ceil(units / cjkPerLine));
}

function computeAlertWindowHeight(payload: AlertPayload): number {
  const hasKillErr = Boolean(payload.killError);
  const baseHeight = payload.alertType === 'recovered' ? 196 : 224;
  const killErrHeight = hasKillErr ? 46 + Math.max(0, estimateTextLines(payload.killError, 26) - 1) * 16 : 0;
  const detailLines = payload.source === 'system' ? Math.max(0, estimateTextLines(payload.errorDetail, 25) - 2) : 0;
  return Math.min(360, baseHeight + killErrHeight + detailLines * 17);
}

export class AlertWindowManager {
  private alertWindow: BrowserWindow | null = null;
  private latestAlertPayload: AlertPayload | null = null;
  private alertDestroyTimer: NodeJS.Timeout | null = null;
  private alertLoadHooked = false;
  private alertUserDragged = false;
  private suppressAlertMoveTrack = false;

  public getLatestPayload(): AlertPayload | null { return this.latestAlertPayload; }
  private clearDestroyTimer(): void { if (this.alertDestroyTimer) { clearTimeout(this.alertDestroyTimer); this.alertDestroyTimer = null; } }

  public hideAlertWindow(): void {
    this.alertUserDragged = false;
    if (this.alertWindow && !this.alertWindow.isDestroyed()) {
      this.alertWindow.hide();
      this.clearDestroyTimer();
      this.alertDestroyTimer = setTimeout(() => {
        this.alertDestroyTimer = null;
        if (this.alertWindow && !this.alertWindow.isDestroyed() && !this.alertWindow.isVisible()) {
          this.alertWindow.destroy();
          this.alertWindow = null;
        }
      }, ALERT_HIDDEN_DESTROY_DELAY_MS);
      this.alertDestroyTimer.unref?.();
    }
  }

  private resizeAlertWindow(win: BrowserWindow, width: number, height: number): void {
    const [curW, curH] = win.getSize();
    if (curW === width && curH === height) return;
    this.suppressAlertMoveTrack = true;
    win.setResizable(true);
    win.setSize(width, height, false);
    win.setResizable(false);
    this.suppressAlertMoveTrack = false;
  }

  private positionAlertWindow(win: BrowserWindow): void {
    const { workArea } = screen.getPrimaryDisplay(), [w, h] = win.getSize();
    this.suppressAlertMoveTrack = true;
    win.setPosition(Math.round(workArea.x + workArea.width - w - 18), Math.round(workArea.y + workArea.height - h - 18), false);
    this.suppressAlertMoveTrack = false;
  }

  private ensureAlertWindow(): BrowserWindow {
    this.clearDestroyTimer();
    if (this.alertWindow && !this.alertWindow.isDestroyed()) return this.alertWindow;
    this.alertLoadHooked = false;
    this.alertUserDragged = false;
    const win = new BrowserWindow({
      width: 420, height: 276, frame: false, transparent: true, resizable: false, movable: true,
      minimizable: false, maximizable: false, fullscreenable: false, alwaysOnTop: true, skipTaskbar: true, show: false, hasShadow: false,
      webPreferences: { preload: getPreloadPath(), contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false },
    });
    this.alertWindow = win;
    win.setAlwaysOnTop(true, 'screen-saver');
    this.positionAlertWindow(win);
    loadRendererRoute(win, 'alert');
    win.on('move', () => { if (!this.suppressAlertMoveTrack && this.alertWindow?.isVisible()) this.alertUserDragged = true; });
    win.on('closed', () => {
      this.clearDestroyTimer();
      if (this.alertWindow === win) { this.alertWindow = null; this.alertLoadHooked = false; this.alertUserDragged = false; }
    });
    return win;
  }

  public showAlertPopup(payload: AlertPayload): void {
    this.clearDestroyTimer();
    this.latestAlertPayload = payload;
    const win = this.ensureAlertWindow();
    const flush = () => {
      this.alertLoadHooked = false;
      if (win.isDestroyed() || !this.latestAlertPayload) return;
      const current = this.latestAlertPayload, wasVisible = win.isVisible();
      this.resizeAlertWindow(win, 420, computeAlertWindowHeight(current));
      if (!wasVisible || !this.alertUserDragged) this.positionAlertWindow(win);
      win.setAlwaysOnTop(true, 'screen-saver');
      win.webContents.send('guard:alert-data', current);
      if (!wasVisible) win.showInactive();
    };
    if (win.webContents.isLoading()) {
      if (!this.alertLoadHooked) { this.alertLoadHooked = true; win.webContents.once('did-finish-load', flush); }
    } else flush();
  }
}
