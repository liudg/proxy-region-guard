import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import * as http from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { ClashMonitor } from '../electron/clash';
import { buildClaudeRuntimeStateSnapshot, evaluateClaudeFullSafety, evaluateClaudeLocalSafety, hasConfirmedClaudeProbeViolation, ProbeEngine } from '../electron/guard';
import { PrivateProxyService } from '../electron/kernel';
import { ConfigStore, createUnreadableWindowsLocaleState, GeoIpService, OnlineTimeZoneApiSpec, parseRegSzValue, parseWindowsGeoRegionCode, queryExactExitIanaTimeZone, readWindowsLocaleState } from '../electron/system';
import { isWindowsLocaleReadable, resolveWindowsTimeZoneForCountry } from '../src/shared/timezones';
import type { AppStateSnapshot, ProbeResult, WindowsLocaleState } from '../src/shared/types';
import { closeServer, listen, regAddValue, regDeleteTree } from './consensus/testHarness';

export async function validateWindowsLocaleHandling(root: string, coreDir: string): Promise<void> {
  const emptyNameWithNation = ['', 'HKEY_CURRENT_USER\\Control Panel\\International\\Geo', '    Name    REG_SZ    ', '    Nation    REG_SZ    122', ''].join('\r\n');
  assert.equal(parseRegSzValue(emptyNameWithNation, 'Name'), null);
  assert.equal(parseRegSzValue(emptyNameWithNation, 'Nation'), '122');
  assert.equal(parseWindowsGeoRegionCode(emptyNameWithNation), 'JP');
  assert.equal(parseWindowsGeoRegionCode(['HKEY_CURRENT_USER\\Control Panel\\International\\Geo', '    Name    REG_SZ    XX', '    Nation    REG_SZ    244'].join('\r\n')), 'US');
  assert.equal(parseWindowsGeoRegionCode(['HKEY_CURRENT_USER\\Control Panel\\International\\Geo', '    Name    REG_SZ    ', '    Nation    REG_SZ    9999999'].join('\r\n')), null);
  if (process.platform !== 'win32') return;

  const hostLocale = await readWindowsLocaleState();
  assert.equal(isWindowsLocaleReadable(hostLocale), true);
  assert.ok(hostLocale.timeZoneId.trim().length > 0);
  assert.match(hostLocale.regionCode, /^[A-Z]{2}$/);

  const testRegRoot = `HKCU\\Software\\ProxyRegionGuardTest-${process.pid}-${randomUUID().slice(0, 8)}`;
  const tzJpKey = `${testRegRoot}\\TzJp`, tzCnKey = `${testRegRoot}\\TzCn`, geoJpKey = `${testRegRoot}\\GeoJp`;
  const geoNationOnlyKey = `${testRegRoot}\\GeoNationOnly`, geoBrokenKey = `${testRegRoot}\\GeoBroken`;
  const geoSwitchingKey = `${testRegRoot}\\GeoSwitching`, geoCnKey = `${testRegRoot}\\GeoCn`, missingKey = `${testRegRoot}\\DoesNotExist`;

  const geoIp = new GeoIpService();
  await geoIp.init(process.cwd());
  const store = new ConfigStore(), service = new PrivateProxyService(`${root}\\locale-test-kernels`, coreDir);
  const engine = new ProbeEngine(store, geoIp, new ClashMonitor(null), service);

  try {
    regAddValue(tzJpKey, 'TimeZoneKeyName', 'Tokyo Standard Time');
    regAddValue(tzCnKey, 'TimeZoneKeyName', 'China Standard Time');
    regAddValue(geoJpKey, 'Name', 'JP'); regAddValue(geoJpKey, 'Nation', '122');
    regAddValue(geoNationOnlyKey, 'Nation', '122');
    regAddValue(geoBrokenKey, 'Name', ''); regAddValue(geoBrokenKey, 'Nation', '9999999');
    regAddValue(geoCnKey, 'Name', 'CN'); regAddValue(geoCnKey, 'Nation', '45');

    await assert.rejects(readWindowsLocaleState({ timeZoneKeyPath: tzJpKey, geoKeyPath: missingKey, retryAttempts: 1 }), /无法读取 Windows 系统区域/);
    await assert.rejects(readWindowsLocaleState({ timeZoneKeyPath: missingKey, geoKeyPath: geoJpKey, retryAttempts: 1 }), /无法读取 Windows 系统时区/);

    const nationOnlyLocale = await readWindowsLocaleState({ timeZoneKeyPath: tzJpKey, geoKeyPath: geoNationOnlyKey, retryAttempts: 1 });
    assert.equal(nationOnlyLocale.regionCode, 'JP');
    assert.equal(nationOnlyLocale.regionName, '日本');
    assert.equal(nationOnlyLocale.timeZoneId, 'Tokyo Standard Time');
    assert.equal(isWindowsLocaleReadable(nationOnlyLocale), true);

    await assert.rejects(readWindowsLocaleState({ timeZoneKeyPath: tzJpKey, geoKeyPath: geoBrokenKey, retryAttempts: 1 }), /未返回有效系统区域/);

    const abortedCtrl = new AbortController();
    abortedCtrl.abort(Object.assign(new Error('测试取消'), { name: 'AbortError' }));
    await assert.rejects(readWindowsLocaleState({ timeZoneKeyPath: tzJpKey, geoKeyPath: geoJpKey, signal: abortedCtrl.signal }), (e: unknown) => e instanceof Error && e.name === 'AbortError');

    const jpLocale: WindowsLocaleState = { timeZoneId: 'Tokyo Standard Time', timeZoneDisplayName: '(UTC+09:00) 大阪，札幌，东京', regionCode: 'JP', regionName: '日本' };
    engine.winLocale = { ...jpLocale };
    await engine.pollWindowsLocaleOnce({ confirmDelayMs: 50, readOptions: { timeZoneKeyPath: tzJpKey, geoKeyPath: missingKey, retryAttempts: 1 } });
    assert.equal(engine.winLocale.regionCode, 'JP');
    assert.equal(engine.winLocale.timeZoneId, 'Tokyo Standard Time');
    assert.match(engine.winLocale.readError || '', /无法读取 Windows 系统区域/);
    assert.equal(isWindowsLocaleReadable(engine.winLocale), false);

    const jpProbe: ProbeResult = {
      ip: '203.0.113.20', countryCode: 'JP', countryName: '日本', viaChannel: '测试通道', latencyMs: 35, checkedAt: Date.now(),
      claudeTraceLoc: 'JP', claudeTraceIp: '203.0.113.20', claudeTraceCountryCode: 'JP', claudeTraceCheckedAt: Date.now(), regionMismatchDetail: null,
    };
    const unreadablePolicyInput = {
      cfg: { ...store.get(), selectedClashNode: '测试日本节点', selectedClashProfileUid: 'prof-jp', dedicatedProxyPort: 27897, claudeLockExitIp: true, claudeForceIpv4: true },
      kernel: {
        phase: 'ready' as const, pid: process.pid, port: 27897, nodeName: '测试日本节点', profileUid: 'prof-jp', profileName: '测试订阅',
        generation: 1, error: null, verificationError: null, sourceStatus: 'current' as const, sourceError: null, restartAttempts: 0, nextRetryAt: null,
      },
      winLocale: engine.winLocale, detectedExe: 'C:\\Claude\\claude.exe', installType: 'custom' as const, running: true, processCount: 1,
      authorizedSession: false, sessionInitialIp: '203.0.113.20', externalBaselinePending: false, isProbing: false, nodeProbe: jpProbe,
      nodeProbeError: null, lastVerificationSuccessAt: Date.now(),
      lastVerifiedRegion: { node: '测试日本节点', profileUid: 'prof-jp', port: 27897, countryCode: 'JP', countryName: '日本' },
      verificationFailure: null, effectiveForceIpv4: true,
    };

    assert.equal(evaluateClaudeLocalSafety(true, unreadablePolicyInput), null);
    assert.equal(hasConfirmedClaudeProbeViolation(jpProbe, unreadablePolicyInput), false);
    const fullWhileUnreadable = evaluateClaudeFullSafety(true, unreadablePolicyInput);
    assert.equal(fullWhileUnreadable.safe, false);
    assert.equal(fullWhileUnreadable.alertType, 'verification-unavailable');
    assert.match(fullWhileUnreadable.reason, /系统时区\/区域校验暂不可用/);
    assert.equal(evaluateClaudeFullSafety(true, { ...unreadablePolicyInput, sessionInitialIp: '198.51.100.99' }).alertType, 'ip-change');

    const launchStateWhileUnreadable = buildClaudeRuntimeStateSnapshot({ ...unreadablePolicyInput, running: false });
    assert.equal(launchStateWhileUnreadable.canLaunch, false);
    assert.match(launchStateWhileUnreadable.launchBlockReason || '', /无法读取系统时区或区域/);

    await engine.pollWindowsLocaleOnce({ confirmDelayMs: 50, readOptions: { timeZoneKeyPath: tzJpKey, geoKeyPath: geoJpKey, retryAttempts: 1 } });
    assert.equal(engine.winLocale.readError, undefined);
    assert.equal(engine.winLocale.regionCode, 'JP');
    assert.equal(isWindowsLocaleReadable(engine.winLocale), true);

    regAddValue(geoSwitchingKey, 'Name', 'CN'); regAddValue(geoSwitchingKey, 'Nation', '45');
    await Promise.all([
      (async () => { await delay(120); regAddValue(geoSwitchingKey, 'Name', 'JP'); regAddValue(geoSwitchingKey, 'Nation', '122'); })(),
      engine.pollWindowsLocaleOnce({ confirmDelayMs: 320, readOptions: { timeZoneKeyPath: tzJpKey, geoKeyPath: geoSwitchingKey, retryAttempts: 1 } }),
    ]);
    assert.equal(engine.winLocale.regionCode, 'JP');
    assert.equal(engine.winLocale.readError, undefined);

    await engine.pollWindowsLocaleOnce({ confirmDelayMs: 60, readOptions: { timeZoneKeyPath: tzCnKey, geoKeyPath: geoCnKey, retryAttempts: 1 } });
    assert.equal(engine.winLocale.regionCode, 'CN');
    assert.equal(engine.winLocale.timeZoneId, 'China Standard Time');
    assert.equal(isWindowsLocaleReadable(engine.winLocale), true);
    const confirmedMismatch = evaluateClaudeLocalSafety(true, { ...unreadablePolicyInput, winLocale: engine.winLocale });
    assert.equal(confirmedMismatch?.alertType, 'locale-mismatch');
    assert.match(confirmedMismatch?.reason || '', /中国/);

    const coldUnreadable = createUnreadableWindowsLocaleState('注册表暂不可访问', null);
    assert.equal(coldUnreadable.regionCode, '');
    assert.equal(coldUnreadable.timeZoneId, '');
    assert.equal(isWindowsLocaleReadable(coldUnreadable), false);

    // 验证 LocaleSyncController.runLocaleChange 返回快照时 isSyncingLocale 已复位，避免前端按钮卡在「切换中…」
    const observedSyncFlags: boolean[] = [];
    const onStateChanged = (snap: AppStateSnapshot) => { observedSyncFlags.push(snap.isSyncingLocale); };
    engine.on('state-changed', onStateChanged);
    try {
      const syncResult = await engine.syncSystemLocaleToClaude();
      assert.equal(syncResult.ok, false);
      assert.deepEqual(observedSyncFlags, [true, false]);
      assert.equal(syncResult.state.isSyncingLocale, false);
      assert.equal(engine.getSnapshot().isSyncingLocale, false);
    } finally {
      engine.off('state-changed', onStateChanged);
    }

    // 验证多时区国家查询参数顺序（expectedCountryCode, knownExitIp）、Fail-Closed 国家校验与 IANA 返回值
    const requestedUrls: string[] = [];
    const tzServer = http.createServer((req, res) => {
      requestedUrls.push(req.url || '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/ok/198.51.100.42') {
        res.end(JSON.stringify({ success: true, country_code: 'US', timezone: { id: 'America/New_York' } }));
      } else if (req.url === '/ok/') {
        res.end(JSON.stringify({ success: true, country_code: 'US', timezone: { id: 'America/Chicago' } }));
      } else if (req.url?.startsWith('/mismatch/')) {
        res.end(JSON.stringify({ success: true, country_code: 'CA', timezone: { id: 'America/Toronto' } }));
      } else if (req.url?.startsWith('/missing-country/')) {
        res.end(JSON.stringify({ success: true, timezone: { id: 'America/New_York' } }));
      } else {
        res.end(JSON.stringify({ success: false }));
      }
    });
    const tzPort = await listen(tzServer);
    const parseIpWho: OnlineTimeZoneApiSpec['parse'] = (d) =>
      d.success === false ? {} : {
        country: typeof d.country_code === 'string' ? d.country_code : undefined,
        ianaTz: typeof (d.timezone as Record<string, unknown>)?.id === 'string' ? String((d.timezone as Record<string, unknown>).id) : undefined,
      };
    try {
      const okSpec: OnlineTimeZoneApiSpec = { url: (ip) => `http://127.0.0.1:${tzPort}/ok/${ip ? encodeURIComponent(ip) : ''}`, parse: parseIpWho };
      const mismatchSpec: OnlineTimeZoneApiSpec = { url: (ip) => `http://127.0.0.1:${tzPort}/mismatch/${ip ? encodeURIComponent(ip) : ''}`, parse: parseIpWho };
      const missingCountrySpec: OnlineTimeZoneApiSpec = { url: (ip) => `http://127.0.0.1:${tzPort}/missing-country/${ip ? encodeURIComponent(ip) : ''}`, parse: parseIpWho };

      const exactUs = await queryExactExitIanaTimeZone(null, 'US', '198.51.100.42', [okSpec]);
      assert.equal(exactUs, 'America/New_York');
      assert.ok(requestedUrls.includes('/ok/198.51.100.42'));
      assert.deepEqual(resolveWindowsTimeZoneForCountry('US', exactUs), { windowsTimeZoneId: 'Eastern Standard Time', fromExactIp: true });

      const exactIpv6Fallback = await queryExactExitIanaTimeZone(null, 'US', '2001:db8::1', [okSpec]);
      assert.equal(exactIpv6Fallback, 'America/Chicago');
      assert.ok(requestedUrls.includes('/ok/'));

      const failClosed = await queryExactExitIanaTimeZone(null, 'US', '198.51.100.42', [mismatchSpec, missingCountrySpec]);
      assert.equal(failClosed, null);
    } finally {
      await closeServer(tzServer);
    }

    console.log('通过：真实 Windows 注册表时区/区域读取 Fail-Closed、Nation GeoID 回退、瞬时抖动复读抑制、同步状态复位与精确 IANA 时区查询');
  } finally {
    engine.stop();
    await service.shutdown();
    regDeleteTree(testRegRoot);
  }
}
