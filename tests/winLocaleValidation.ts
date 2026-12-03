import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { ClashMonitor } from '../electron/clash';
import {
  buildClaudeRuntimeStateSnapshot,
  evaluateClaudeFullSafety,
  evaluateClaudeLocalSafety,
  hasConfirmedClaudeProbeViolation,
  ProbeEngine,
} from '../electron/guard';
import { PrivateProxyService } from '../electron/kernel';
import {
  ConfigStore,
  createUnreadableWindowsLocaleState,
  GeoIpService,
  parseRegSzValue,
  parseWindowsGeoRegionCode,
  readWindowsLocaleState,
} from '../electron/system';
import { isWindowsLocaleReadable } from '../src/shared/timezones';
import type { ProbeResult, WindowsLocaleState } from '../src/shared/types';

function regAddSz(keyPath: string, valueName: string, data: string): void {
  execFileSync(
    'reg.exe',
    ['add', keyPath, '/v', valueName, '/t', 'REG_SZ', '/d', data, '/f'],
    { windowsHide: true, stdio: 'ignore', timeout: 5000 }
  );
}

function regDeleteTree(keyPath: string): void {
  try {
    execFileSync('reg.exe', ['delete', keyPath, '/f'], {
      windowsHide: true,
      stdio: 'ignore',
      timeout: 5000,
    });
  } catch {
    // Key may already be absent
  }
}

export async function validateWindowsLocaleHandling(
  root: string,
  coreDir: string
): Promise<void> {
  // 1. 纯解析边界：空 Name 不得跨行吞并 Nation，Nation GeoID 可回退解析，无有效值不得伪造 CN
  const emptyNameWithNation = [
    '',
    'HKEY_CURRENT_USER\\Control Panel\\International\\Geo',
    '    Name    REG_SZ    ',
    '    Nation    REG_SZ    122',
    '',
  ].join('\r\n');
  assert.equal(parseRegSzValue(emptyNameWithNation, 'Name'), null);
  assert.equal(parseRegSzValue(emptyNameWithNation, 'Nation'), '122');
  assert.equal(parseWindowsGeoRegionCode(emptyNameWithNation), 'JP');

  const invalidNameValidNation = [
    'HKEY_CURRENT_USER\\Control Panel\\International\\Geo',
    '    Name    REG_SZ    XX',
    '    Nation    REG_SZ    244',
  ].join('\r\n');
  assert.equal(parseWindowsGeoRegionCode(invalidNameValidNation), 'US');

  const emptyGeoOutput = [
    'HKEY_CURRENT_USER\\Control Panel\\International\\Geo',
    '    Name    REG_SZ    ',
    '    Nation    REG_SZ    9999999',
  ].join('\r\n');
  assert.equal(parseWindowsGeoRegionCode(emptyGeoOutput), null);

  if (process.platform !== 'win32') {
    return;
  }

  // 2. 真实宿主机注册表可正常读取，且绝不带 readError
  const hostLocale = await readWindowsLocaleState();
  assert.equal(isWindowsLocaleReadable(hostLocale), true);
  assert.ok(hostLocale.timeZoneId.trim().length > 0);
  assert.match(hostLocale.regionCode, /^[A-Z]{2}$/);

  // 3. 在隔离的临时 HKCU 测试键上用真实 reg.exe 校验缺失、回退、瞬时抖动与确认变更
  const testRegRoot = `HKCU\\Software\\ProxyRegionGuardTest-${process.pid}-${randomUUID().slice(0, 8)}`;
  const tzJpKey = `${testRegRoot}\\TzJp`;
  const tzCnKey = `${testRegRoot}\\TzCn`;
  const geoJpKey = `${testRegRoot}\\GeoJp`;
  const geoNationOnlyKey = `${testRegRoot}\\GeoNationOnly`;
  const geoBrokenKey = `${testRegRoot}\\GeoBroken`;
  const geoSwitchingKey = `${testRegRoot}\\GeoSwitching`;
  const geoCnKey = `${testRegRoot}\\GeoCn`;
  const missingKey = `${testRegRoot}\\DoesNotExist`;

  const geoIp = new GeoIpService();
  await geoIp.init(process.cwd());
  const store = new ConfigStore();
  const service = new PrivateProxyService(`${root}\\locale-test-kernels`, coreDir);
  const engine = new ProbeEngine(store, geoIp, new ClashMonitor(null), service);

  try {
    regAddSz(tzJpKey, 'TimeZoneKeyName', 'Tokyo Standard Time');
    regAddSz(tzCnKey, 'TimeZoneKeyName', 'China Standard Time');
    regAddSz(geoJpKey, 'Name', 'JP');
    regAddSz(geoJpKey, 'Nation', '122');
    regAddSz(geoNationOnlyKey, 'Nation', '122');
    regAddSz(geoBrokenKey, 'Name', '');
    regAddSz(geoBrokenKey, 'Nation', '9999999');
    regAddSz(geoCnKey, 'Name', 'CN');
    regAddSz(geoCnKey, 'Nation', '45');

    // (a) Geo 键缺失时必须显式报错，绝不静默伪造 CN + Tokyo
    await assert.rejects(
      readWindowsLocaleState({
        timeZoneKeyPath: tzJpKey,
        geoKeyPath: missingKey,
        retryAttempts: 1,
      }),
      /无法读取 Windows 系统区域/
    );

    // (b) 时区键缺失时必须显式报错，绝不静默伪造 China Standard Time
    await assert.rejects(
      readWindowsLocaleState({
        timeZoneKeyPath: missingKey,
        geoKeyPath: geoJpKey,
        retryAttempts: 1,
      }),
      /无法读取 Windows 系统时区/
    );

    // (c) Geo 键仅含 Nation=122（缺失 Name）时仍准确解析为 JP
    const nationOnlyLocale = await readWindowsLocaleState({
      timeZoneKeyPath: tzJpKey,
      geoKeyPath: geoNationOnlyKey,
      retryAttempts: 1,
    });
    assert.equal(nationOnlyLocale.regionCode, 'JP');
    assert.equal(nationOnlyLocale.regionName, '日本');
    assert.equal(nationOnlyLocale.timeZoneId, 'Tokyo Standard Time');
    assert.equal(isWindowsLocaleReadable(nationOnlyLocale), true);

    // (d) Geo 键同时缺少有效 Name 与 Nation 时必须显式报错
    await assert.rejects(
      readWindowsLocaleState({
        timeZoneKeyPath: tzJpKey,
        geoKeyPath: geoBrokenKey,
        retryAttempts: 1,
      }),
      /未返回有效系统区域/
    );

    // (e) AbortSignal 已取消时必须立即中止并抛出 AbortError
    const abortedCtrl = new AbortController();
    abortedCtrl.abort(Object.assign(new Error('测试取消'), { name: 'AbortError' }));
    await assert.rejects(
      readWindowsLocaleState({
        timeZoneKeyPath: tzJpKey,
        geoKeyPath: geoJpKey,
        signal: abortedCtrl.signal,
      }),
      (err: unknown) => err instanceof Error && err.name === 'AbortError'
    );

    // (f) 轮询读取失败时不得伪造 CN，且对运行中 Claude 走 verification-unavailable 而非误杀，
    //     但对新启动保持 Fail-Closed 阻断，且不得掩盖已确认的出口 IP 漂移
    const jpLocale: WindowsLocaleState = {
      timeZoneId: 'Tokyo Standard Time',
      timeZoneDisplayName: '(UTC+09:00) 大阪，札幌，东京',
      regionCode: 'JP',
      regionName: '日本',
    };
    engine.winLocale = { ...jpLocale };
    await engine.monitor.pollWindowsLocaleOnce({
      confirmDelayMs: 50,
      readOptions: {
        timeZoneKeyPath: tzJpKey,
        geoKeyPath: missingKey,
        retryAttempts: 1,
      },
    });
    assert.equal(engine.winLocale.regionCode, 'JP', '读取失败时不得覆盖伪造为 CN');
    assert.equal(engine.winLocale.timeZoneId, 'Tokyo Standard Time');
    assert.match(engine.winLocale.readError || '', /无法读取 Windows 系统区域/);
    assert.equal(isWindowsLocaleReadable(engine.winLocale), false);

    const jpProbe: ProbeResult = {
      ip: '203.0.113.20',
      countryCode: 'JP',
      countryName: '日本',
      viaChannel: '测试通道',
      latencyMs: 35,
      checkedAt: Date.now(),
      claudeTraceLoc: 'JP',
      claudeTraceIp: '203.0.113.20',
      claudeTraceCountryCode: 'JP',
      claudeTraceCheckedAt: Date.now(),
      regionMismatchDetail: null,
    };
    const unreadablePolicyInput = {
      cfg: {
        ...store.get(),
        selectedClashNode: '测试日本节点',
        selectedClashProfileUid: 'prof-jp',
        dedicatedProxyPort: 27897,
        claudeLockExitIp: true,
        claudeForceIpv4: true,
      },
      kernel: {
        phase: 'ready' as const,
        pid: process.pid,
        port: 27897,
        nodeName: '测试日本节点',
        profileUid: 'prof-jp',
        profileName: '测试订阅',
        generation: 1,
        error: null,
        verificationError: null,
        sourceStatus: 'current' as const,
        sourceError: null,
        restartAttempts: 0,
        nextRetryAt: null,
      },
      winLocale: engine.winLocale,
      detectedExe: 'C:\\Claude\\claude.exe',
      installType: 'custom' as const,
      running: true,
      processCount: 1,
      authorizedSession: false,
      sessionInitialIp: '203.0.113.20',
      externalBaselinePending: false,
      isProbing: false,
      nodeProbe: jpProbe,
      nodeProbeError: null,
      lastVerificationSuccessAt: Date.now(),
      lastVerifiedRegion: {
        node: '测试日本节点',
        profileUid: 'prof-jp',
        port: 27897,
        countryCode: 'JP',
        countryName: '日本',
      },
      verificationFailure: null,
      effectiveForceIpv4: true,
    };

    assert.equal(
      evaluateClaudeLocalSafety(true, unreadablePolicyInput),
      null,
      '系统区域读取失败时严禁按 locale-mismatch 立即强杀'
    );
    assert.equal(
      hasConfirmedClaudeProbeViolation(jpProbe, unreadablePolicyInput),
      false,
      '系统区域读取失败时不得将正常 JP 出口判为已确认违规'
    );
    const fullWhileUnreadable = evaluateClaudeFullSafety(true, unreadablePolicyInput);
    assert.equal(fullWhileUnreadable.safe, false);
    assert.equal(fullWhileUnreadable.alertType, 'verification-unavailable');
    assert.match(fullWhileUnreadable.reason, /系统时区\/区域校验暂不可用/);

    // 已确认的出口 IP 漂移即使在系统区域暂不可读时也必须立即拦截
    const driftedWhileUnreadable = evaluateClaudeFullSafety(true, {
      ...unreadablePolicyInput,
      sessionInitialIp: '198.51.100.99',
    });
    assert.equal(driftedWhileUnreadable.alertType, 'ip-change');

    // 新启动仍必须 Fail-Closed 阻断，并准确展示读取异常而非假报中国
    const launchStateWhileUnreadable = buildClaudeRuntimeStateSnapshot({
      ...unreadablePolicyInput,
      running: false,
    });
    assert.equal(launchStateWhileUnreadable.canLaunch, false);
    assert.match(launchStateWhileUnreadable.launchBlockReason || '', /无法读取系统时区或区域/);

    // (g) 注册表恢复可读后应自动清除 readError
    await engine.monitor.pollWindowsLocaleOnce({
      confirmDelayMs: 50,
      readOptions: {
        timeZoneKeyPath: tzJpKey,
        geoKeyPath: geoJpKey,
        retryAttempts: 1,
      },
    });
    assert.equal(engine.winLocale.readError, undefined);
    assert.equal(engine.winLocale.regionCode, 'JP');
    assert.equal(isWindowsLocaleReadable(engine.winLocale), true);

    // (h) 瞬时中间态/抖动（首读 CN · Tokyo，复读前恢复为 JP · Tokyo）必须被复读确认抑制，不误报
    regAddSz(geoSwitchingKey, 'Name', 'CN');
    regAddSz(geoSwitchingKey, 'Nation', '45');
    const restoreTask = (async () => {
      await delay(140);
      regAddSz(geoSwitchingKey, 'Name', 'JP');
      regAddSz(geoSwitchingKey, 'Nation', '122');
    })();
    await Promise.all([
      restoreTask,
      engine.monitor.pollWindowsLocaleOnce({
        confirmDelayMs: 360,
        readOptions: {
          timeZoneKeyPath: tzJpKey,
          geoKeyPath: geoSwitchingKey,
          retryAttempts: 1,
        },
      }),
    ]);
    assert.equal(
      engine.winLocale.regionCode,
      'JP',
      '外部两步切换或瞬时抖动在复读窗口内恢复为 JP 时不得误触发变更'
    );
    assert.equal(engine.winLocale.readError, undefined);

    // (i) 持续稳定变更为 CN 时，经二次确认后必须准确更新并触发 locale-mismatch 判定
    await engine.monitor.pollWindowsLocaleOnce({
      confirmDelayMs: 80,
      readOptions: {
        timeZoneKeyPath: tzCnKey,
        geoKeyPath: geoCnKey,
        retryAttempts: 1,
      },
    });
    assert.equal(engine.winLocale.regionCode, 'CN');
    assert.equal(engine.winLocale.timeZoneId, 'China Standard Time');
    assert.equal(isWindowsLocaleReadable(engine.winLocale), true);
    const confirmedMismatch = evaluateClaudeLocalSafety(true, {
      ...unreadablePolicyInput,
      winLocale: engine.winLocale,
    });
    assert.equal(confirmedMismatch?.alertType, 'locale-mismatch');
    assert.match(confirmedMismatch?.reason || '', /中国/);

    // (j) 无先前有效值时的不可读状态工厂不得伪造 CN
    const coldUnreadable = createUnreadableWindowsLocaleState('注册表暂不可访问', null);
    assert.equal(coldUnreadable.regionCode, '');
    assert.equal(coldUnreadable.timeZoneId, '');
    assert.equal(isWindowsLocaleReadable(coldUnreadable), false);

    console.log(
      '通过：真实 Windows 注册表时区/区域读取 Fail-Closed、Nation GeoID 回退、瞬时抖动复读抑制与确认变更熔断'
    );
  } finally {
    engine.stop();
    await service.shutdown();
    regDeleteTree(testRegRoot);
  }
}
