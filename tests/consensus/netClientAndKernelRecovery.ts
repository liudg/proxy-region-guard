import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import type { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { ClashMonitor, extractSnapshotTransportHosts, isLocalPortListening, MihomoEndpoint, mihomoRequest } from '../../electron/clash';
import { evaluateClaudeNodeProbeSafety, ProbeEngine, resolveAlertActualMismatchFields } from '../../electron/guard';
import { type KernelLease, PrivateProxyService, verifyCore } from '../../electron/kernel';
import { isLocalProxyRefusedCause, requestTextViaProxy } from '../../electron/net';
import { BUILTIN_TRACE_ENDPOINTS, interpretClaudeTracePayload, selectProbeEndpointsForTransportHosts } from '../../electron/probe';
import { ConfigStore, GeoIpService } from '../../electron/system';
import type { ProbeResult } from '../../src/shared/types';
import { closeServer, freePort, listen, parseHttpConnectAuthority, readLeaseEndpoint, root, trackService, until, untrackService, writeVergeProfile } from './testHarness';

async function mutePortAndWaitClosed(endpoint: MihomoEndpoint, port: number): Promise<void> {
  await mihomoRequest(endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
  await until(async () => !(await isLocalPortListening(port)), 3000, 35, `端口 ${port} 未在时限内关闭`);
}

function killAndWaitKernelRundownSync(pid: number, maxWaitMs = 400): void {
  try { process.kill(pid); } catch { return; }
  const sab = new Int32Array(new SharedArrayBuffer(4)), deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    try { process.kill(pid, 0); Atomics.wait(sab, 0, 0, 2); } catch { return; }
  }
}

export async function verifyLocalNetClientAndKernelRecovery(coreDir: string): Promise<void> {
  const closedPort = await freePort(), refusedStart = Date.now();
  await assert.rejects(requestTextViaProxy('https://example.com', `http://127.0.0.1:${closedPort}`, 5000), (err: unknown) => {
    assert.equal(isLocalProxyRefusedCause(err, `http://127.0.0.1:${closedPort}`), true);
    assert.equal(isLocalProxyRefusedCause(err, 'http://127.0.0.1:1'), false);
    return true;
  });
  assert.ok(Date.now() - refusedStart < 1500, '本地代理端口拒绝连接应立即外抛');

  const originServer = http.createServer((_req, res) => res.end('ok-body'));
  const originPort = await listen(originServer);
  const relayClients = new Set<net.Socket>(), forwardClients = new Set<net.Socket>(), localExitClients = new Set<Duplex>();
  let relayHits = 0, forwardHits = 0;
  let relayBehavior: 'drop-first-two' | 'hang' = 'drop-first-two';

  const relayServer = http.createServer((_req, res) => { res.writeHead(502); res.end(); });
  relayServer.on('connection', (s) => { relayClients.add(s); s.once('close', () => relayClients.delete(s)); });
  relayServer.on('connect', (_req, client) => {
    const hit = ++relayHits;
    client.on('error', () => client.destroy());
    if (relayBehavior === 'drop-first-two' && hit <= 2) { client.write('HTTP/1.1 200 Connection established\r\n\r\n'); return void client.destroy(); }
    if (relayBehavior === 'hang') { client.once('end', () => client.end()); return void client.resume(); }
    client.write('HTTP/1.1 200 Connection established\r\n\r\n');
    const up = net.connect(originPort, '127.0.0.1', () => { client.pipe(up); up.pipe(client); });
    up.on('error', () => client.destroy()); client.on('error', () => up.destroy());
  });

  const forwardRelay = http.createServer((req, res) => {
    const hit = ++forwardHits;
    if (relayBehavior === 'drop-first-two' && hit <= 2) return void req.socket.destroy();
    if (relayBehavior === 'hang') return;
    const t = new URL(req.url!);
    http.request({ host: t.hostname, port: t.port || 80, path: t.pathname }, (upRes) => { res.writeHead(upRes.statusCode || 200, upRes.headers); upRes.pipe(res); })
      .on('error', () => res.destroy()).end();
  });
  forwardRelay.on('connection', (s) => { forwardClients.add(s); s.once('close', () => forwardClients.delete(s)); });

  const localTlsCertPath = process.env.GUARD_TEST_TLS_CERT, localTlsKeyPath = process.env.GUARD_TEST_TLS_KEY;
  assert.ok(localTlsCertPath && localTlsKeyPath && fs.existsSync(localTlsCertPath) && fs.existsSync(localTlsKeyPath));
  let onlineGeoApiHits = 0;
  let onlineGeoBehavior: 'normal' | 'mismatch-until-ipapi' | 'all-mismatch' | 'delayed-il' = 'normal';
  const localGeoBook: Record<string, string> = {
    '1.0.16.1': 'JP', '79.176.52.68': 'JP', '8.8.8.8': 'US', '8.8.4.4': 'US', '9.9.9.9': 'CH',
    '2001:4860:4860::8888': 'US',
  };
  const localTlsOrigin = https.createServer({ key: fs.readFileSync(localTlsKeyPath, 'utf8'), cert: fs.readFileSync(localTlsCertPath, 'utf8') }, (req, res) => {
    const host = String(req.headers.host || '').split(':')[0].toLowerCase(), reqPath = req.url || '/';
    if (host === 'ipwho.is' || host === 'ipinfo.io' || host === 'api.country.is' || host === 'ipapi.co') {
      onlineGeoApiHits++;
      const rawIp = decodeURIComponent(reqPath.split('?')[0].replace(/^\/|\/json\/?$/g, ''));
      if (onlineGeoBehavior === 'delayed-il') {
        const timer = setTimeout(() => {
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify(host === 'ipwho.is' || host === 'ipapi.co' ? { success: true, ip: rawIp, country_code: 'IL' } : { ip: rawIp, country: 'IL' }));
        }, 250);
        req.once('close', () => clearTimeout(timer));
        return;
      }
      if (onlineGeoBehavior === 'mismatch-until-ipapi') {
        if (host === 'ipwho.is') return void (res.writeHead(200, { 'Content-Type': 'application/json' }), res.end(JSON.stringify({ success: true, ip: '1.1.1.1', country_code: 'IL' })));
        if (host === 'ipinfo.io') return void (res.writeHead(200, { 'Content-Type': 'application/json' }), res.end(JSON.stringify({ ip: '2.2.2.2', country: 'RU' })));
        if (host === 'api.country.is') return void (res.writeHead(500, { 'Content-Type': 'text/plain' }), res.end('error'));
      } else if (onlineGeoBehavior === 'all-mismatch') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        return void res.end(JSON.stringify(host === 'ipwho.is' || host === 'ipapi.co' ? { success: true, ip: '1.1.1.1', country_code: 'IL' } : { ip: '1.1.1.1', country: 'IL' }));
      }
      const cc = localGeoBook[rawIp];
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      if (!cc) return void res.end(JSON.stringify({ success: false, bogon: true, error: true }));
      const respIp = rawIp === '2001:4860:4860::8888' ? '2001:4860:4860:0000:0000:0000:0000:8888' : rawIp;
      return void res.end(JSON.stringify(host === 'ipwho.is' || host === 'ipapi.co' ? { success: true, ip: respIp, country_code: cc } : { ip: respIp, country: cc }));
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(reqPath.startsWith('/cdn-cgi/trace') ? `fl=29f1\nip=1.0.16.1\nts=${Math.floor(Date.now() / 1000)}\nloc=JP\n` : '1.0.16.1\n');
  });
  const [relayPort, forwardPort, localTlsOriginPort] = await Promise.all([listen(relayServer), listen(forwardRelay), listen(localTlsOrigin)]);

  const localExitProxy = http.createServer((req, res) => {
    const t = new URL(req.url || `http://127.0.0.1:${originPort}/`);
    http.request({ host: t.hostname, port: t.port || 80, path: t.pathname + t.search, method: req.method }, (upRes) => { res.writeHead(upRes.statusCode || 200, upRes.headers); upRes.pipe(res); })
      .on('error', () => res.destroy()).end();
  });
  localExitProxy.on('clientError', (_e, s) => s.destroy()).on('connect', (req, client, head) => {
    localExitClients.add(client);
    const parsed = parseHttpConnectAuthority(req.url);
    const targetPort = parsed && parsed.host === '127.0.0.1' && parsed.port === originPort ? originPort : localTlsOriginPort;
    const up = net.connect(targetPort, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      if (head.length) up.write(head);
      client.pipe(up); up.pipe(client);
    });
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy()).once('end', () => client.end()).once('close', () => { up.destroy(); localExitClients.delete(client); });
  });
  const localExitProxyPort = await listen(localExitProxy);

  const localRoot = path.join(root, 'local-kernel-recovery'), localSubDir = path.join(localRoot, 'verge');
  const allFiveDomains = BUILTIN_TRACE_ENDPOINTS.map((ep) => ep.registrableDomain);
  const dummyPort = await freePort();
  const localCatalog = writeVergeProfile(localSubDir, 'local-prof', '本地测试订阅', 'local-prof.yaml', {
    hosts: Object.fromEntries(allFiveDomains.map((d) => [`hop.${d}`, '127.0.0.1'])),
    proxies: [
      { name: '直连测试节点', type: 'http', server: '127.0.0.1', port: localExitProxyPort },
      { name: '零源跳板-2', type: 'http', server: `hop.${allFiveDomains[4]}`, port: dummyPort, headers: { Host: `edge.${allFiveDomains[3]}` } },
      { name: '零源跳板-1', type: 'http', server: `hop.${allFiveDomains[2]}`, port: dummyPort, headers: { Host: `edge.${allFiveDomains[1]}` }, 'dialer-proxy': '零源跳板-2' },
      { name: '全重合零源节点', type: 'http', server: `hop.${allFiveDomains[0]}`, port: dummyPort, 'dialer-proxy': '零源跳板-1' },
    ],
  });

  const localService = trackService(new PrivateProxyService(path.join(localRoot, 'kernels'), coreDir));
  const localGeo = new GeoIpService();
  const localExitProxyUrl = `http://127.0.0.1:${localExitProxyPort}`;

  // 验证在线归属查询 + 并发去重 + IP 缓存命中零额外请求 + 广播 IP 实时识别
  onlineGeoApiHits = 0;
  const [firstUs, dedupUs] = await Promise.all([
    localGeo.resolveCountryStrict('8.8.8.8', { proxyUrl: localExitProxyUrl }),
    localGeo.resolveCountryStrict('8.8.8.8', { proxyUrl: localExitProxyUrl }),
  ]);
  assert.equal(firstUs.countryCode, 'US');
  assert.equal(dedupUs.countryCode, 'US');
  const hitsAfterFirst = onlineGeoApiHits;
  assert.ok(hitsAfterFirst >= 1);
  assert.equal((await localGeo.resolveCountryStrict('8.8.8.8', { proxyUrl: localExitProxyUrl })).countryCode, 'US');
  assert.equal(onlineGeoApiHits, hitsAfterFirst, '命中 IP 缓存时不得重复请求在线 GeoIP 接口');
  assert.equal((await localGeo.resolveCountryStrict('79.176.52.68', { proxyUrl: localExitProxyUrl, knownLoc: 'JP' })).countryCode, 'JP');
  assert.equal(onlineGeoApiHits, hitsAfterFirst, '已有实时 trace loc 时不得额外请求在线 GeoIP 接口');

  // 校验在线 GeoIP 响应 IP 必须与查询目标一致：拒绝错配响应、不污染缓存并顺延到后续接口
  onlineGeoBehavior = 'mismatch-until-ipapi';
  assert.equal((await localGeo.resolveCountryStrict('9.9.9.9', { proxyUrl: localExitProxyUrl })).countryCode, 'CH');
  assert.equal(localGeo.lookup('9.9.9.9').countryCode, 'CH');
  onlineGeoBehavior = 'all-mismatch';
  await assert.rejects(localGeo.resolveCountryStrict('9.9.9.10', { proxyUrl: localExitProxyUrl }), /响应 IP 与查询目标不一致/);
  assert.equal(localGeo.lookup('9.9.9.10').countryCode, 'UNKNOWN', '响应 IP 不一致时不得写入缓存');
  onlineGeoBehavior = 'normal';
  assert.equal((await localGeo.resolveCountryStrict('2001:4860:4860:0000:0000:0000:0000:8888', { proxyUrl: localExitProxyUrl })).countryCode, 'US');

  // 延迟返回的在线 GeoIP (IL) 不得覆盖期间已写入的实时归属 (JP)
  onlineGeoBehavior = 'delayed-il';
  const delayedOnlinePromise = localGeo.resolveCountryStrict('1.0.16.9', { proxyUrl: localExitProxyUrl });
  await delay(60);
  localGeo.remember('1.0.16.9', 'JP', 'realtime');
  const delayedOnlineRes = await delayedOnlinePromise;
  assert.equal(delayedOnlineRes.countryCode, 'JP');
  assert.equal(localGeo.lookup('1.0.16.9').countryCode, 'JP', '延迟返回的在线 GeoIP 不得覆盖实时归属缓存');
  onlineGeoBehavior = 'normal';

  // 校验 loc=XX 触发短路时走真实归属查询链路且不发起任何在线 GeoIP 请求
  const hitsBeforeShort = onlineGeoApiHits;
  const locXxShort = await interpretClaudeTracePayload(
    'fl=29f1\nip=1.0.16.2\nloc=XX\nts=1700000000\n',
    (ip, knownLoc) => localGeo.resolveCountryStrict(ip, { proxyUrl: localExitProxyUrl, knownLoc }),
    Date.now(),
    20,
    { shouldShortCircuit: (p) => p.claudeTraceIp === '1.0.16.2' }
  );
  assert.equal(locXxShort.kind, 'trace-error');
  assert.equal(locXxShort.claudeTraceIp, '1.0.16.2');
  assert.equal(onlineGeoApiHits, hitsBeforeShort);

  const locXxKnownGeo = await interpretClaudeTracePayload(
    'fl=29f1\nip=8.8.4.4\nloc=XX\nts=1700000000\n',
    (ip, knownLoc) => localGeo.resolveCountryStrict(ip, { proxyUrl: localExitProxyUrl, knownLoc }),
    Date.now(),
    35
  );
  assert.equal(locXxKnownGeo.kind, 'trace-error');
  assert.equal(locXxKnownGeo.claudeTraceIp, '8.8.4.4');
  assert.equal(locXxKnownGeo.claudeTraceCountryCode, 'US');
  assert.match(locXxKnownGeo.claudeTraceError, /未解析到有效国家\/地区代码/);

  const locXxUnknownGeo = await interpretClaudeTracePayload(
    'fl=29f1\nip=203.0.113.10\nloc=XX\nts=1700000000\n',
    (ip, knownLoc) => localGeo.resolveCountryStrict(ip, { proxyUrl: localExitProxyUrl, knownLoc }),
    Date.now(),
    35
  );
  assert.equal(locXxUnknownGeo.kind, 'trace-error');
  assert.equal(locXxUnknownGeo.claudeTraceIp, '203.0.113.10');
  assert.equal(locXxUnknownGeo.claudeTraceCountryCode, undefined);

  for (const outcome of [locXxKnownGeo, locXxUnknownGeo]) {
    const locXxProbe: ProbeResult = {
      ip: outcome.claudeTraceIp!, countryCode: 'UNKNOWN', countryName: '未知', viaChannel: '测试通道',
      latencyMs: outcome.latencyMs ?? 35, checkedAt: outcome.claudeTraceCheckedAt ?? Date.now(),
      claudeTraceIp: outcome.claudeTraceIp, claudeTraceCountryCode: outcome.claudeTraceCountryCode,
      claudeTraceError: outcome.claudeTraceError, claudeTraceCheckedAt: outcome.claudeTraceCheckedAt, regionMismatchDetail: null,
    };
    const drift = evaluateClaudeNodeProbeSafety(locXxProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: '8.8.8.8' });
    assert.equal(drift?.alertType, 'ip-change');
    assert.equal(drift?.expectedIp, '8.8.8.8');
    assert.equal(drift?.actualIp, outcome.claudeTraceIp);
    assert.equal(evaluateClaudeNodeProbeSafety(locXxProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: outcome.claudeTraceIp })?.alertType, 'verification-unavailable');
  }

  const locXxAlertPaired = resolveAlertActualMismatchFields({
    isClaudeSource: true, alertType: 'ip-change', expectedCode: 'JP',
    refProbe: {
      ip: '198.51.100.2', countryCode: 'JP', countryName: '日本', viaChannel: '测试通道', latencyMs: 35, checkedAt: Date.now(),
      claudeTraceIp: '8.8.4.4', claudeTraceCountryCode: 'US', claudeTraceError: locXxKnownGeo.claudeTraceError, claudeTraceCheckedAt: Date.now(), regionMismatchDetail: null,
    },
  });
  assert.equal(locXxAlertPaired.actualIp, '8.8.4.4');
  assert.equal(locXxAlertPaired.actualCode, 'US');
  assert.equal(locXxAlertPaired.actualName, '美国');

  const localStore = new ConfigStore();
  const clearClaudeStore = () => localStore.update({ selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null, claudeExclusiveGuard: false });
  const setClaudeStore = (node: string, port: number) => localStore.update({ selectedClashNode: node, selectedClashProfileUid: 'local-prof', selectedClashProfileName: '本地测试订阅', dedicatedProxyPort: port, claudeExclusiveGuard: false });
  clearClaudeStore();
  const localEngine = new ProbeEngine(localStore, localGeo, new ClashMonitor(localSubDir), localService);

  try {
    assert.equal(await requestTextViaProxy(`http://127.0.0.1:${originPort}/`, `http://127.0.0.1:${forwardPort}`, 5000, undefined, 0, true), 'ok-body');
    assert.equal(forwardHits, 3);

    relayBehavior = 'hang';
    const cancelCtrl = new AbortController(), cancelTimer = setTimeout(() => cancelCtrl.abort(new Error('主动取消握手')), 250), startCancel = Date.now();
    await assert.rejects(requestTextViaProxy('https://example.com', `http://127.0.0.1:${relayPort}`, 8000, undefined, 0, false, cancelCtrl.signal), (err) => err === cancelCtrl.signal.reason);
    clearTimeout(cancelTimer);
    assert.ok(Date.now() - startCancel < 1500);
    await until(() => relayClients.size === 0, 1000, 20, '取消后必须关闭全部代理连接 socket');

    // 3. 全重合零源节点 Fail-Closed 阻断
    const zeroPort = await freePort(), zeroSnap = localCatalog.capture('local-prof', '全重合零源节点');
    assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, extractSnapshotTransportHosts(zeroSnap)).length, 0);
    await localService.channels.claude.select(zeroSnap, zeroPort);
    assert.equal(localService.channels.claude.getState().phase, 'ready');
    assert.match(localService.channels.claude.getState().verificationError || '', /传输层域名重合/);
    setClaudeStore('全重合零源节点', zeroPort);
    const zeroResult = await localEngine.probeClaudeNodeNow('全重合零源节点 Fail-Closed 校验', true);
    assert.equal(zeroResult.claudeState.nodeProbe, null);
    assert.equal(zeroResult.claudeState.canLaunch, false);
    assert.match(zeroResult.claudeState.nodeProbeError || '', /传输层域名重合/);
    clearClaudeStore();

    // 4a & 4b. 127.0.0.1 与 Windows 双栈 :: 端口抢占 Fail-Closed (disconnect) + 释放后重绑
    const directPort = await freePort(), directSnap = localCatalog.capture('local-prof', '直连测试节点');
    await localService.channels.claude.select(directSnap, directPort);
    assert.equal(await isLocalPortListening(directPort), true);
    const leaseInfo = readLeaseEndpoint(path.join(localRoot, 'kernels', 'claude'));
    let readyEvents = 0;
    localService.channels.claude.on('ready', () => readyEvents++);

    for (const bindOpts of [{ port: directPort, host: '127.0.0.1' }, { port: directPort, host: '::', ipv6Only: false }] as const) {
      await mutePortAndWaitClosed(leaseInfo.endpoint, directPort);
      const hijacker = net.createServer((s) => s.destroy());
      hijacker.listen(bindOpts);
      await once(hijacker, 'listening');
      try {
        assert.equal(await isLocalPortListening(directPort), true);
        setClaudeStore('直连测试节点', directPort);
        const readyBefore = readyEvents, snap = await localEngine.probeClaudeNodeNow('端口抢占运行期判定', true);
        assert.equal(readyEvents, readyBefore);
        assert.equal(localService.channels.claude.getState().phase, 'error');
        assert.equal(snap.privateChannels.claude.phase, 'error');
        assert.match(localService.channels.claude.getState().verificationError || '', /监听归属/);
        const safety = localEngine.evaluateClaudeSafety(true);
        assert.equal(safety.safe, false);
        assert.equal(safety.alertType, 'disconnect');
        assert.match(safety.reason, /代理绑定失效.*监听归属|监听归属/);
      } finally { clearClaudeStore(); await closeServer(hijacker); }
      assert.equal(await localService.channels.claude.recoverListenerIfNeeded(), 'rebound');
      assert.equal(localService.channels.claude.getState().phase, 'ready');
    }
    assert.equal(readyEvents, 2);
    assert.equal(await requestTextViaProxy(`http://127.0.0.1:${originPort}/`, `http://127.0.0.1:${directPort}`, 5000, undefined, 0, true), 'ok-body');

    // 从 error 恢复为 ready 后意外退出立即触发 lost
    let lostEventsAfterRecover = 0;
    const onLostAfterRecover = () => lostEventsAfterRecover++;
    localService.channels.claude.on('lost', onLostAfterRecover);
    try {
      const pidBeforeKill = localService.channels.claude.getState().pid!;
      process.kill(pidBeforeKill);
      await until(() => lostEventsAfterRecover === 1, 3000, 30, '内核意外退出必须立即触发 lost 事件');
      await until(() => localService.channels.claude.getState().phase === 'ready' && localService.channels.claude.getState().pid !== pidBeforeKill, 15000, 80);
    } finally { localService.channels.claude.off('lost', onLostAfterRecover); }
    const refreshedLeaseInfo = readLeaseEndpoint(path.join(localRoot, 'kernels', 'claude'));

    // 4c. 健康检查等待 getLocalPortOwnerPids() 期间子进程退出，丢弃过期端口归属结果
    await mutePortAndWaitClosed(refreshedLeaseInfo.endpoint, directPort);
    const pidBeforeHealthRace = localService.channels.claude.getState().pid!;
    let raceHijackHits = 0, killedDuringOwnerLookup = false, racePortConflictCount = 0, raceLostCount = 0;
    const onRacePortConflict = () => racePortConflictCount++, onRaceLost = () => raceLostCount++;
    localService.channels.claude.on('port-conflict', onRacePortConflict).on('lost', onRaceLost);
    const raceHijacker = net.createServer((sock) => {
      raceHijackHits++;
      if (raceHijackHits === 2 && !killedDuringOwnerLookup) {
        killedDuringOwnerLookup = true;
        killAndWaitKernelRundownSync(pidBeforeHealthRace);
      }
      sock.destroy();
    });
    raceHijacker.listen(directPort, '127.0.0.1');
    await once(raceHijacker, 'listening');
    try {
      await until(() => killedDuringOwnerLookup && raceLostCount === 1, 8000, 40, '应在健康检查端口归属查询期间触发子进程退出与 lost');
      await delay(600);
      assert.equal(racePortConflictCount, 0, '内核已退出后返回的过期端口归属结果不得误报 port-conflict');
    } finally {
      localService.channels.claude.off('port-conflict', onRacePortConflict).off('lost', onRaceLost);
      await closeServer(raceHijacker);
    }
    await until(() => localService.channels.claude.getState().phase === 'ready' && localService.channels.claude.getState().pid !== pidBeforeHealthRace, 18000, 80);
    let postRaceLeaseInfo = readLeaseEndpoint(path.join(localRoot, 'kernels', 'claude'));

    // 4d. 私有内核存活且无端口冲突、但控制接口挂起超时 -> verification-unavailable 保留会话
    const suspendedPid = localService.channels.claude.getState().pid!;
    try {
      execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', path.resolve('tests/suspendKernel.ps1'), '-KernelPid', String(suspendedPid), '-ExpectedExecutable', verifyCore(coreDir)], { windowsHide: true, stdio: 'pipe' });
      setClaudeStore('直连测试节点', directPort);
      const timeoutSnap = await localEngine.probeClaudeNodeNow('控制接口临时超时保留运行会话', true);
      assert.equal(localService.channels.claude.getState().phase, 'ready');
      assert.match(localService.channels.claude.getState().verificationError || '', /超时/);
      assert.equal(timeoutSnap.claudeState.canLaunch, false);
      const timeoutSafety = localEngine.evaluateClaudeSafety(true);
      assert.equal(timeoutSafety.safe, false);
      assert.equal(timeoutSafety.alertType, 'verification-unavailable');
    } finally {
      clearClaudeStore();
      await localService.channels.claude.restart();
      assert.equal(localService.channels.claude.getState().phase, 'ready');
      assert.notEqual(localService.channels.claude.getState().pid, suspendedPid);
      postRaceLeaseInfo = readLeaseEndpoint(path.join(localRoot, 'kernels', 'claude'));
    }

    // 4e. stopMonitoring() 与 shutdown() 立即取消在途端口归属查询
    const monitorStopService = trackService(new PrivateProxyService(path.join(localRoot, 'monitor-stop-kernels'), coreDir));
    const [monitorAgPort, monitorClaudePort] = await Promise.all([freePort(), freePort()]);
    try {
      await Promise.all([monitorStopService.channels.antigravity.select(directSnap, monitorAgPort), monitorStopService.channels.claude.select(directSnap, monitorClaudePort)]);
      const agMonitorPid = monitorStopService.channels.antigravity.getState().pid!;
      await mutePortAndWaitClosed(readLeaseEndpoint(path.join(localRoot, 'monitor-stop-kernels', 'antigravity')).endpoint, monitorAgPort);

      let agMonHits = 0, stoppedMonitoring = false, agMonConflictCount = 0;
      monitorStopService.channels.antigravity.on('port-conflict', () => agMonConflictCount++);
      const agMonHijacker = net.createServer((sock) => {
        if (++agMonHits === 2 && !stoppedMonitoring) { stoppedMonitoring = true; monitorStopService.channels.antigravity.stopMonitoring(); }
        sock.destroy();
      });
      agMonHijacker.listen(monitorAgPort, '127.0.0.1');
      await once(agMonHijacker, 'listening');
      try {
        await until(() => stoppedMonitoring, 8000, 40);
        await delay(300);
        assert.equal(agMonConflictCount, 0);
        assert.doesNotThrow(() => process.kill(agMonitorPid, 0));
      } finally { await closeServer(agMonHijacker); }

      await mutePortAndWaitClosed(readLeaseEndpoint(path.join(localRoot, 'monitor-stop-kernels', 'claude')).endpoint, monitorClaudePort);
      let clMonHits = 0, shutdownStartedAt = 0;
      let shutdownPromise: Promise<void> | null = null;
      const clMonHijacker = net.createServer((sock) => {
        if (++clMonHits === 2 && !shutdownPromise) { shutdownStartedAt = Date.now(); shutdownPromise = monitorStopService.shutdown(); }
        sock.destroy();
      });
      clMonHijacker.listen(monitorClaudePort, '127.0.0.1');
      await once(clMonHijacker, 'listening');
      try {
        await until(() => shutdownPromise !== null, 8000, 40);
        await shutdownPromise!;
        assert.ok(Date.now() - shutdownStartedAt < 5000);
      } finally { await closeServer(clMonHijacker); }
    } finally { await monitorStopService.shutdown(); untrackService(monitorStopService); }

    // 4f. 切换节点因新端口占用提前失败时保留原内核健康巡检定时器
    const occupiedSwitchServer = net.createServer((s) => s.destroy());
    const occupiedSwitchPort = await listen(occupiedSwitchServer);
    try {
      const pidBeforeFailedSwitch = localService.channels.claude.getState().pid!;
      await assert.rejects(localService.channels.claude.select(directSnap, occupiedSwitchPort), /占用/);
      assert.equal(localService.channels.claude.getState().phase, 'ready');
      assert.equal(localService.channels.claude.getState().pid, pidBeforeFailedSwitch);
      assert.equal(localService.channels.claude.hasScheduledHealthTimer(), true);
    } finally { await closeServer(occupiedSwitchServer); }

    // 4g. 托盘退出 stopMonitoring() 在启动期转发校验阶段保留已过监听校验的 Antigravity 内核
    const startupHoldClients = new Set<Duplex>();
    const startupHoldServer = http.createServer();
    startupHoldServer.on('clientError', (_e, s) => s.destroy()).on('connect', (_req, client) => {
      startupHoldClients.add(client);
      client.on('error', () => client.destroy());
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      client.once('end', () => client.end()).once('close', () => startupHoldClients.delete(client)).resume();
    });
    const startupHoldPort = await listen(startupHoldServer);
    const startupCat = writeVergeProfile(path.join(localRoot, 'startup-hold-verge'), 'startup-prof', '启动校验订阅', 'startup-prof.yaml', {
      proxies: [{ name: '启动转发挂起节点', type: 'http', server: '127.0.0.1', port: startupHoldPort }],
    });
    const hangForwardSnap = startupCat.capture('startup-prof', '启动转发挂起节点');
    const trayExitService = trackService(new PrivateProxyService(path.join(localRoot, 'tray-exit-kernels'), coreDir));
    const [agTrayPort, clTrayPort] = await Promise.all([freePort(), freePort()]);
    try {
      const agStartTask = trayExitService.channels.antigravity.select(hangForwardSnap, agTrayPort);
      await until(async () => startupHoldClients.size >= 1 && (await isLocalPortListening(agTrayPort)), 10000, 30);
      trayExitService.channels.antigravity.stopMonitoring();
      await agStartTask;
      const preservedAgPid = trayExitService.channels.antigravity.getState().pid!;
      assert.ok(preservedAgPid > 0);
      assert.doesNotThrow(() => process.kill(preservedAgPid, 0));
      assert.equal(await isLocalPortListening(agTrayPort), true);

      const clStartTask = trayExitService.channels.claude.select(hangForwardSnap, clTrayPort);
      await until(() => trayExitService.channels.claude.getState().pid !== null, 5000, 25);
      const shutdownDuringStartAt = Date.now();
      await trayExitService.shutdown();
      await clStartTask.catch(() => undefined);
      assert.ok(Date.now() - shutdownDuringStartAt < 5000);
    } finally {
      await trayExitService.shutdown(); untrackService(trayExitService);
      for (const s of startupHoldClients) s.destroy();
      await closeServer(startupHoldServer);
    }

    // 5. checkPrivateReady 与 recoverListenerIfNeeded 期间调用 stop() 零新请求/零配置重载
    let requestsAfterStop = 0;
    const stopGuardServer = http.createServer();
    stopGuardServer.on('connect', (_req, client) => { requestsAfterStop++; client.destroy(); });
    const stopGuardPort = await listen(stopGuardServer);
    try {
      const stopGuardStore = new ConfigStore();
      stopGuardStore.update({ selectedClashNode: '直连测试节点', selectedClashProfileUid: 'local-prof', selectedClashProfileName: '本地测试订阅', dedicatedProxyPort: stopGuardPort, claudeExclusiveGuard: false });
      const stopGuardEngine = new ProbeEngine(stopGuardStore, localGeo, new ClashMonitor(localSubDir), localService);
      const pendingProbe = stopGuardEngine.probeClaudeNodeNow('验证停止后不再发起新网络请求', true);
      stopGuardEngine.stop();
      await pendingProbe;
      await delay(150);
      assert.equal(requestsAfterStop, 0);
    } finally { await closeServer(stopGuardServer); }

    // 5b. 端口恢复进入监听归属核验时触发 stop() 不继续重载内核配置
    await mutePortAndWaitClosed(postRaceLeaseInfo.endpoint, directPort);
    let holderConnections = 0;
    const transientHolder = net.createServer((s) => { holderConnections++; s.destroy(); });
    transientHolder.listen(directPort, '127.0.0.1');
    await once(transientHolder, 'listening');
    try {
      const readyBeforeStop = readyEvents, cancelRecoveryStore = new ConfigStore();
      cancelRecoveryStore.update({ selectedClashNode: '直连测试节点', selectedClashProfileUid: 'local-prof', selectedClashProfileName: '本地测试订阅', dedicatedProxyPort: directPort, claudeExclusiveGuard: false });
      const cancelRecoveryEngine = new ProbeEngine(cancelRecoveryStore, localGeo, new ClashMonitor(localSubDir), localService);
      const inflightRecoveryProbe = cancelRecoveryEngine.probeClaudeNodeNow('验证恢复期间停止不重载内核配置', true);
      await until(() => holderConnections >= 2, 3000, 10);
      await closeServer(transientHolder);
      cancelRecoveryEngine.stop();
      await inflightRecoveryProbe;
      await delay(200);
      assert.equal((await mihomoRequest<Record<string, unknown>>(postRaceLeaseInfo.endpoint, '/configs'))['mixed-port'], 0);
      assert.equal(readyEvents, readyBeforeStop);
    } finally { await closeServer(transientHolder); clearClaudeStore(); }
    assert.equal(await localService.channels.claude.recoverListenerIfNeeded(), 'rebound');

    // 5c. 停止 Antigravity 探测时立即中断已建立的代理隧道连接
    const agHeldSockets = new Set<Duplex>();
    let agHoldConnects = false;
    const agUpstreamRelay = http.createServer();
    agUpstreamRelay.on('clientError', (_e, s) => s.destroy()).on('connect', (_req, client) => {
      if (!agHoldConnects) return void client.destroy();
      agHeldSockets.add(client);
      client.on('error', () => client.destroy());
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      client.once('end', () => client.end()).once('close', () => agHeldSockets.delete(client)).resume();
    });
    const [agUpstreamRelayPort, agTestPort] = await Promise.all([listen(agUpstreamRelay), freePort()]);
    try {
      const agVergeDir = path.join(localRoot, 'ag-verge');
      const agCat = writeVergeProfile(agVergeDir, 'ag-prof', 'AG测试订阅', 'ag-prof.yaml', {
        hosts: Object.fromEntries(BUILTIN_TRACE_ENDPOINTS.map((ep) => [new URL(ep.url).hostname, '198.51.100.10'])),
        proxies: [{ name: 'AG挂起测试节点', type: 'http', server: '127.0.0.1', port: agUpstreamRelayPort }],
      });
      await localService.channels.antigravity.select(agCat.capture('ag-prof', 'AG挂起测试节点'), agTestPort);
      assert.equal(localService.channels.antigravity.getState().phase, 'ready');

      agHoldConnects = true;
      const agStopStore = new ConfigStore();
      agStopStore.update({ selectedClashNode: null, antigravityClashNode: 'AG挂起测试节点', antigravityClashProfileUid: 'ag-prof', antigravityClashProfileName: 'AG测试订阅', antigravityDedicatedPort: agTestPort, claudeExclusiveGuard: false });
      const agStopEngine = new ProbeEngine(agStopStore, localGeo, new ClashMonitor(agVergeDir), localService);
      const agProbeTask = agStopEngine.probeAntigravityNodeNow();
      await until(() => agHeldSockets.size >= 1, 3000, 25);
      const stopStartedAt = Date.now();
      agStopEngine.stop();
      await agProbeTask;
      assert.ok(Date.now() - stopStartedAt < 2000);
      await until(() => agHeldSockets.size === 0, 1000, 20);
    } finally {
      localStore.update({ antigravityClashNode: null, antigravityClashProfileUid: null, antigravityClashProfileName: null });
      for (const s of agHeldSockets) s.destroy();
      await closeServer(agUpstreamRelay);
    }

    // 6. 重启后旧 runtime.json PID 复用碰撞自愈与 Fail-Closed 边界校验
    const staleRoot = path.join(localRoot, 'stale-lease-tests');
    const staleNodeExe = process.env.GUARD_TEST_NODE;
    assert.ok(staleNodeExe, '缺少 GUARD_TEST_NODE 环境变量');
    const isPidRunning = (pid: number): boolean => {
      try { process.kill(pid, 0); return true; }
      catch (err) { return (err as NodeJS.ErrnoException).code === 'EPERM'; }
    };
    const unrelatedChild = spawn(staleNodeExe, ['-e', 'setInterval(() => {}, 10000)'], { windowsHide: true, stdio: 'ignore' });
    const waitUnrelatedReady = new Promise<void>((res, rej) => {
      unrelatedChild.once('spawn', res);
      unrelatedChild.once('error', rej);
    });
    await waitUnrelatedReady;
    const unrelatedPid = unrelatedChild.pid!;
    assert.ok(unrelatedPid > 4 && isPidRunning(unrelatedPid));
    const coreExePath = verifyCore(coreDir);
    const staleSnap = localCatalog.capture('local-prof', '直连测试节点');
    try {
      // 6a. 无 createdMs 与 createdMs 不匹配的过期 runtime.json（指向真实存活无关进程 PID）-> restore() 自动清理并拉起新内核
      const staleDirA = path.join(staleRoot, 'case-a');
      const stalePortA = await freePort();
      const staleSvcA1 = trackService(new PrivateProxyService(staleDirA, coreDir));
      await staleSvcA1.channels.claude.select(staleSnap, stalePortA);
      assert.equal(staleSvcA1.channels.claude.getState().phase, 'ready');
      const origLeaseA = JSON.parse(fs.readFileSync(path.join(staleDirA, 'claude', 'runtime.json'), 'utf8')) as KernelLease;
      assert.ok(origLeaseA.createdMs && origLeaseA.createdMs > 0, '新启动内核的 runtime.json 应记录有效 createdMs');
      await staleSvcA1.shutdown();
      untrackService(staleSvcA1);

      for (const variant of ['no-created', 'mismatch-created'] as const) {
        const plantedLease: KernelLease = {
          ...origLeaseA,
          pid: unrelatedPid,
          ...(variant === 'no-created' ? { createdMs: undefined } : { createdMs: Date.now() - 3600_000 }),
        };
        if (variant === 'no-created') delete plantedLease.createdMs;
        fs.writeFileSync(path.join(staleDirA, 'claude', 'runtime.json'), JSON.stringify(plantedLease), 'utf8');

        const staleSvcA2 = trackService(new PrivateProxyService(staleDirA, coreDir));
        try {
          await staleSvcA2.restore();
          assert.equal(staleSvcA2.channels.claude.getState().phase, 'ready', staleSvcA2.channels.claude.getState().error || `${variant} restore 失败`);
          assert.equal(isPidRunning(unrelatedPid), true, '不得误杀复用了旧 PID 的无关进程');
          assert.notEqual(staleSvcA2.channels.claude.getState().pid, unrelatedPid);
          const refreshedLease = JSON.parse(fs.readFileSync(path.join(staleDirA, 'claude', 'runtime.json'), 'utf8')) as KernelLease;
          assert.ok(refreshedLease.createdMs && refreshedLease.createdMs > 0);
          assert.equal(await requestTextViaProxy(`http://127.0.0.1:${originPort}/`, `http://127.0.0.1:${stalePortA}`, 5000, undefined, 0, true), 'ok-body');
        } finally {
          await staleSvcA2.shutdown();
          untrackService(staleSvcA2);
        }
      }

      // 6b. 过期 runtime.json 碰撞下 select() 不死锁且不误杀无关进程（select -> stopProcess -> findExistingLease）
      const stalePortB = await freePort();
      const staleSvcB = trackService(new PrivateProxyService(staleDirA, coreDir));
      try {
        fs.writeFileSync(path.join(staleDirA, 'claude', 'runtime.json'), JSON.stringify({ ...origLeaseA, pid: unrelatedPid }), 'utf8');
        await staleSvcB.channels.claude.select(staleSnap, stalePortB);
        assert.equal(staleSvcB.channels.claude.getState().phase, 'ready');
        assert.equal(staleSvcB.channels.claude.getState().port, stalePortB);
        assert.equal(isPidRunning(unrelatedPid), true);
        await staleSvcB.channels.claude.restart();
        assert.equal(staleSvcB.channels.claude.getState().phase, 'ready');
        assert.equal(isPidRunning(unrelatedPid), true);
      } finally {
        await staleSvcB.shutdown();
        untrackService(staleSvcB);
      }

      // 6c. reconcilePendingTransition() 遇到过期 PID 复用的 runtime.json + pending.json -> 安全清理且不误杀无关进程
      const staleDirC = path.join(staleRoot, 'case-c');
      const stalePortC = await freePort();
      const staleSvcC1 = trackService(new PrivateProxyService(staleDirC, coreDir));
      await staleSvcC1.channels.claude.select(staleSnap, stalePortC);
      const committedRawC = fs.readFileSync(path.join(staleDirC, 'claude', 'current.json'), 'utf8');
      const committedRevC = (JSON.parse(committedRawC) as { revision: string }).revision;
      const committedDirC = path.join(staleDirC, 'claude', committedRevC);
      const committedBackupDirC = path.join(staleRoot, 'case-c-committed-backup');
      fs.cpSync(committedDirC, committedBackupDirC, { recursive: true });
      await staleSvcC1.channels.claude.select(staleSnap, stalePortC);
      const pendingRawC = fs.readFileSync(path.join(staleDirC, 'claude', 'current.json'), 'utf8');
      const pendingLeaseC = JSON.parse(fs.readFileSync(path.join(staleDirC, 'claude', 'runtime.json'), 'utf8')) as KernelLease;
      await staleSvcC1.shutdown();
      untrackService(staleSvcC1);
      if (!fs.existsSync(committedDirC)) fs.cpSync(committedBackupDirC, committedDirC, { recursive: true });
      fs.writeFileSync(path.join(staleDirC, 'claude', 'current.json'), committedRawC, 'utf8');
      fs.writeFileSync(path.join(staleDirC, 'claude', 'pending.json'), pendingRawC, 'utf8');
      fs.writeFileSync(path.join(staleDirC, 'claude', 'runtime.json'), JSON.stringify({ ...pendingLeaseC, pid: unrelatedPid }), 'utf8');

      const staleSvcC2 = trackService(new PrivateProxyService(staleDirC, coreDir));
      try {
        await staleSvcC2.restore();
        assert.equal(staleSvcC2.channels.claude.getState().phase, 'ready');
        assert.equal(fs.existsSync(path.join(staleDirC, 'claude', 'pending.json')), false);
        assert.equal(isPidRunning(unrelatedPid), true);
        const adoptedLeaseC = JSON.parse(fs.readFileSync(path.join(staleDirC, 'claude', 'runtime.json'), 'utf8')) as KernelLease;
        assert.equal(adoptedLeaseC.revision, committedRevC);
      } finally { await staleSvcC2.shutdown(); untrackService(staleSvcC2); }

      // 6d. 真实冲突的另一版本 guard-mihomo.exe 仍严格 Fail-Closed 报错且不误杀
      const staleDirD = path.join(staleRoot, 'case-d');
      const stalePortD = await freePort();
      const staleSvcD1 = trackService(new PrivateProxyService(staleDirD, coreDir));
      await staleSvcD1.channels.claude.select(staleSnap, stalePortD);
      const revARawD = fs.readFileSync(path.join(staleDirD, 'claude', 'current.json'), 'utf8');
      await staleSvcD1.channels.claude.select(staleSnap, stalePortD);
      const revBPidD = staleSvcD1.channels.claude.getState().pid!;
      assert.ok(revBPidD > 4 && isPidRunning(revBPidD));
      staleSvcD1.stopMonitoring();
      untrackService(staleSvcD1);
      fs.writeFileSync(path.join(staleDirD, 'claude', 'current.json'), revARawD, 'utf8');

      const staleSvcD2 = trackService(new PrivateProxyService(staleDirD, coreDir));
      try {
        await staleSvcD2.restore();
        assert.equal(staleSvcD2.channels.claude.getState().phase, 'error');
        assert.match(staleSvcD2.channels.claude.getState().error || '', /版本不一致|身份不匹配/);
        assert.equal(isPidRunning(revBPidD), true, '不得误杀真实运行的另一版本 guard-mihomo.exe');
      } finally {
        staleSvcD2.stopMonitoring();
        untrackService(staleSvcD2);
        killAndWaitKernelRundownSync(revBPidD, 4000);
        assert.equal(coreExePath.toLowerCase().endsWith('guard-mihomo.exe'), true);
      }

      // 6e. 清理过期 runtime.json 后目标端口仍被占用时，仍严格 Fail-Closed 报错
      const staleDirE = path.join(staleRoot, 'case-e');
      const stalePortE = await freePort();
      const staleSvcE1 = trackService(new PrivateProxyService(staleDirE, coreDir));
      await staleSvcE1.channels.claude.select(staleSnap, stalePortE);
      const origLeaseE = JSON.parse(fs.readFileSync(path.join(staleDirE, 'claude', 'runtime.json'), 'utf8')) as KernelLease;
      await staleSvcE1.shutdown();
      untrackService(staleSvcE1);
      fs.writeFileSync(path.join(staleDirE, 'claude', 'runtime.json'), JSON.stringify({ ...origLeaseE, pid: unrelatedPid }), 'utf8');

      const portBlocker = net.createServer((s) => s.destroy());
      portBlocker.listen(stalePortE, '127.0.0.1');
      await once(portBlocker, 'listening');
      const staleSvcE2 = trackService(new PrivateProxyService(staleDirE, coreDir));
      try {
        await staleSvcE2.restore();
        assert.equal(staleSvcE2.channels.claude.getState().phase, 'error');
        assert.equal(fs.existsSync(path.join(staleDirE, 'claude', 'runtime.json')), false, '过期 runtime.json 应已被清理');
        assert.equal(isPidRunning(unrelatedPid), true);
      } finally {
        await staleSvcE2.shutdown().catch(() => undefined);
        untrackService(staleSvcE2);
        await closeServer(portBlocker);
      }
    } finally {
      if (unrelatedChild.exitCode === null) unrelatedChild.kill();
    }

    console.log('通过：实时归属与在线 IP 缓存去重、本地代理瞬断重试与取消、全重合零源阻断、端口归属 Fail-Closed 恢复与停机零新请求');
  } finally {
    localEngine.stop();
    await localService.shutdown();
    untrackService(localService);
    for (const s of [...relayClients, ...forwardClients, ...localExitClients]) s.destroy();
    await Promise.all([closeServer(relayServer), closeServer(forwardRelay), closeServer(localExitProxy), closeServer(localTlsOrigin), closeServer(originServer)]);
  }
}
