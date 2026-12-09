import { app } from 'electron';
import * as path from 'node:path';
import { AlertPayload, AppStateSnapshot } from '../src/shared/types';
import { ClashMonitor } from './clash';
import { GuardCoordinator } from './guard';
import { PrivateProxyService } from './kernel';
import {
  configureAppUserData, ConfigStore, GeoIpService, handoffFromLegacyExeIfNeeded, LEGACY_APP_EXE_NAME,
  MIGRATED_FROM_LEGACY_ARG, migrateLegacyInstallShortcutsAndExe, reconcileAutoLaunchOnStartup,
  shouldStartSilentlyInTray, tryRelaunchAsWindowsAdmin,
} from './system';
import { AlertWindowManager, MainWindowManager, registerGuardIpcHandlers, TrayController } from './ui';
import { recordUpdateBootEvent, UpdaterService } from './updater';
import { getRawFs } from './utils/rawFs';

configureAppUserData();
const IS_POST_UPDATE_BOOT = process.argv.some((a) => a.startsWith('--updated-from='));
let postUpdateHandshakeDone = false;

const handlePostUpdateBootFatal = (err: unknown) => {
  if (postUpdateHandshakeDone) return;
  console.error('[Updater Boot Fatal]', err);
  try { recordUpdateBootEvent('boot-failed', err instanceof Error ? err.stack || err.message : String(err)); }
  finally { app.exit(1); }
};
if (IS_POST_UPDATE_BOOT) {
  process.on('uncaughtException', handlePostUpdateBootFatal);
  process.on('unhandledRejection', handlePostUpdateBootFatal);
}
if (process.platform === 'win32') app.setAppUserModelId('com.antigravity.proxy-region-guard');

app.commandLine.appendSwitch('js-flags', '--max-old-space-size=256');
app.commandLine.appendSwitch('disable-features', 'SpareRendererForSitePerProcess,WinDelaySpellcheckServiceInit,WinRetrieveSuggestionsOnlyOnDemand,CalculateNativeWinOcclusion,HardwareMediaKeyHandling,MediaSessionService');
app.commandLine.appendSwitch('disable-spell-checking');
app.commandLine.appendSwitch('renderer-process-limit', '2');

let isQuitting = false, isBootstrapped = false;
let configStore: ConfigStore | undefined, geoIpService: GeoIpService | undefined, clashMonitor: ClashMonitor | undefined;
let coordinator: GuardCoordinator | undefined, privateProxies: PrivateProxyService | undefined;
let updaterService: UpdaterService | undefined, trayController: TrayController | undefined;

const alertWindows = new AlertWindowManager();
const mainWindows = new MainWindowManager({
  getConfigStore: () => configStore,
  getSnapshot: () => coordinator?.getSnapshot(),
  isBootstrapped: () => isBootstrapped,
  isQuitting: () => isQuitting,
  onWindowShownForUpdater: () => void updaterService?.notifyWindowShown(),
  onEnsureTrayHealthyOnHide: () => trayController?.ensureHealthyOnHideToTray(),
});

function broadcastState(state: AppStateSnapshot): void {
  trayController?.checkContinuityFast();
  trayController?.refreshFromState(state);
  mainWindows.broadcastState(state);
}

function stopBackgroundServices(): void {
  trayController?.stopHealth();
  updaterService?.stop();
  coordinator?.stop();
  privateProxies?.stopMonitoring();
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else if (tryRelaunchAsWindowsAdmin()) {
  app.exit(0);
} else {
  app.on('second-instance', () => mainWindows.showMainWindow());
  app.whenReady().then(async () => {
    if (IS_POST_UPDATE_BOOT) recordUpdateBootEvent('boot-start', '开始初始化主进程服务');
    const appRoot = app.getAppPath();
    configStore = new ConfigStore();
    geoIpService = new GeoIpService();
    await geoIpService.init(appRoot);

    clashMonitor = new ClashMonitor();
    privateProxies = new PrivateProxyService(
      path.join(app.getPath('userData'), 'private-proxies'),
      path.join(app.isPackaged ? process.resourcesPath : path.join(appRoot, 'resources'), 'mihomo')
    );
    coordinator = new GuardCoordinator(configStore, geoIpService, clashMonitor, privateProxies);
    updaterService = new UpdaterService({
      configStore,
      probeEngine: coordinator,
      onQuitForUpdate: () => { isQuitting = true; stopBackgroundServices(); app.quit(); },
    });
    trayController = new TrayController({ configStore, coordinator, updaterService, mainWindows, isQuitting: () => isQuitting });

    let wasNetworkReady = false;
    coordinator.on('state-changed', (state: AppStateSnapshot) => {
      broadcastState(state);
      const isReady = Boolean((state.clashInfo.connected && state.clashInfo.mixedPort && state.clashInfo.mode !== 'direct') || state.privateChannels.antigravity.phase === 'ready' || state.privateChannels.claude.phase === 'ready');
      if (!wasNetworkReady && isReady) updaterService?.notifyNetworkReady(Date.now());
      wasNetworkReady = isReady;
    });
    coordinator.on('trigger-alert', (payload: AlertPayload) => alertWindows.showAlertPopup(payload));

    registerGuardIpcHandlers({ configStore, coordinator, updaterService, mainWindows, alertWindows });
    isBootstrapped = true;
    if (!shouldStartSilentlyInTray(process.argv)) mainWindows.createMainWindow(true);
    trayController.setup();

    if (IS_POST_UPDATE_BOOT && mainWindows.getWindow()) {
      recordUpdateBootEvent('renderer-wait', '等待主窗口加载');
      await mainWindows.waitForPostUpdateReady();
    }
    updaterService.initialize(process.argv);
    if (IS_POST_UPDATE_BOOT) {
      postUpdateHandshakeDone = true;
      process.removeListener('uncaughtException', handlePostUpdateBootFatal);
      process.removeListener('unhandledRejection', handlePostUpdateBootFatal);
    }

    if (app.isPackaged && (await handoffFromLegacyExeIfNeeded(process.argv, () => {
      isQuitting = true;
      trayController?.destroy();
      trayController = undefined;
      stopBackgroundServices();
      app.releaseSingleInstanceLock();
    }))) {
      app.exit(0);
      return;
    }

    try { await coordinator.start(); }
    catch (err) {
      console.error('[GuardCoordinator Start Error]', err);
      coordinator.recordExternalLog('danger', `启动初期代理探测异常：${err instanceof Error ? err.message : String(err)}`);
    }

    setTimeout(() => {
      if (isQuitting || !configStore || !coordinator) return;
      if (app.isPackaged) {
        const appDir = path.dirname(process.execPath);
        const shouldRunBrandMigration =
          process.argv.includes(MIGRATED_FROM_LEGACY_ARG) ||
          IS_POST_UPDATE_BOOT ||
          getRawFs().existsSync(path.join(appDir, LEGACY_APP_EXE_NAME));
        if (shouldRunBrandMigration) {
          void migrateLegacyInstallShortcutsAndExe({
            appDir,
            currentExePath: process.execPath,
            waitForLegacyExit: process.argv.includes(MIGRATED_FROM_LEGACY_ARG),
          }).catch(() => undefined);
        }
      }
      void reconcileAutoLaunchOnStartup(configStore.get().autoLaunch).then((effectiveAutoLaunch) => {
        if (!isQuitting && configStore && coordinator && effectiveAutoLaunch !== configStore.get().autoLaunch) {
          configStore.update({ autoLaunch: effectiveAutoLaunch });
          broadcastState(coordinator.getSnapshot());
        }
      });
    }, 1500).unref?.();
  }).catch((err) => {
    console.error('[App Startup Fatal]', err);
    handlePostUpdateBootFatal(err);
  });
}

app.on('before-quit', () => { isQuitting = true; stopBackgroundServices(); });
app.on('will-quit', () => { trayController?.destroy(); trayController = undefined; stopBackgroundServices(); });
app.on('window-all-closed', () => { if (process.platform !== 'darwin' && isQuitting) app.quit(); });
