import assert from 'node:assert/strict';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as yaml from 'js-yaml';
import { Ipv4ProxyBridge } from '../../electron/bridge';
import { ClashMonitor, isLocalPortListening, mihomoRequest, readYaml } from '../../electron/clash';
import { evaluateClaudeNodeProbeSafety, ProbeEngine } from '../../electron/guard';
import { PrivateProxyService } from '../../electron/kernel';
import { isLocalProxyRefusedCause, requestTextViaProxy } from '../../electron/net';
import { ConfigStore, DEFAULT_CONFIG, GeoIpService, spawnClaudeWithDedicatedProxy } from '../../electron/system';
import { getRawFs } from '../../electron/utils/rawFs';
import { getTargetServiceVerificationError } from '../../src/shared/probeValidation';
import { createIpv4VlessTestRig } from './ipv4VlessFixtures';
import {
  closeServer, freePort, hasTrackedService, listen, rawHttpRequest, readLeaseEndpoint,
  reloadKernelConfig, root, stageElectronShellFast, trackService, until, untrackService,
} from './testHarness';

export async function verifyClaudeIpv4Enforcement(coreDir: string): Promise<void> {
  const ipv4Root = path.join(root, 'claude-ipv4-enforcement');
  fs.mkdirSync(ipv4Root, { recursive: true });

  // 1. 默认配置启用强制 IPv4，且 IPv4 -> IPv6 漂移与强 IPv4 违规检测准确生效
  assert.equal(DEFAULT_CONFIG.claudeForceIpv4, true);
  const mkJpProbe = (traceIp: string) => ({
    ip: '35.75.214.251', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 40, checkedAt: Date.now(),
    claudeTraceLoc: 'JP', claudeTraceIp: traceIp, claudeTraceCountryCode: 'JP', claudeTraceCheckedAt: Date.now(),
  });
  const ipv6DriftCheck = evaluateClaudeNodeProbeSafety(mkJpProbe('2406:da14:428:8701:8627:42b:8d6d:ac89'), {
    claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, claudeForceIpv4: true, sessionInitialIp: '35.75.214.251',
  });
  assert.equal(ipv6DriftCheck?.alertType, 'ip-change');
  assert.match(ipv6DriftCheck?.reason || '', /IPv6/);
  assert.equal(evaluateClaudeNodeProbeSafety(mkJpProbe('35.75.214.252'), {
    claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: false, claudeForceIpv4: true, sessionInitialIp: '35.75.214.251',
  }), null);
  const unlockedV6 = evaluateClaudeNodeProbeSafety(mkJpProbe('2406:da14:428:8701:8627:42b:8d6d:ac89'), {
    claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: false, claudeForceIpv4: true, sessionInitialIp: null,
  });
  assert.equal(unlockedV6?.alertType, 'ip-change');
  assert.match(unlockedV6?.reason || '', /IPv6/);

  const tlsCertPath = process.env.GUARD_TEST_TLS_CERT, tlsKeyPath = process.env.GUARD_TEST_TLS_KEY;
  assert.ok(tlsCertPath && tlsKeyPath, '缺少测试 TLS 证书环境变量');
  const geo = new GeoIpService();
  await geo.init(process.cwd());
  const expectedIpv4Exit = '35.75.214.251', expectedIpv6Exit = '2406:da14:428:8701:8627:42b:8d6d:ac89';
  assert.equal(geo.lookupOfflineStrict(expectedIpv4Exit).countryCode, 'JP');
  assert.equal(geo.lookupOfflineStrict(expectedIpv6Exit).countryCode, 'JP');

  const rig = await createIpv4VlessTestRig(ipv4Root, fs.readFileSync(tlsCertPath, 'utf8'), fs.readFileSync(tlsKeyPath, 'utf8'), expectedIpv4Exit);
  const { dnsPort, dnsQueries, plainHostHeaders, vlessTargets, vergeDir, vlessSnap } = rig;
  const kernelDir = path.join(ipv4Root, 'kernels'), svc = trackService(new PrivateProxyService(kernelDir, coreDir));
  const claudePort = await freePort();
  let engine: ProbeEngine | null = null, isolatedClientPid: number | null = null;

  try {
    // 5. select(..., { ipv4Only: true }) 写出 dns.ipv6=false 与 IP-CIDR6 阻断规则
    await svc.channels.claude.select(vlessSnap, claudePort, { ipv4Only: true });
    assert.equal(svc.channels.claude.getState().phase, 'ready');
    assert.equal(svc.channels.claude.getIpv4Only(), true);
    const internalPort = svc.channels.claude.getInternalPort()!;
    assert.ok(Number.isInteger(internalPort) && internalPort > 0 && internalPort !== claudePort);
    const lease = readLeaseEndpoint(path.join(kernelDir, 'claude')), writtenCfg = readYaml(lease.configPath);
    assert.equal(writtenCfg['mixed-port'], internalPort);
    assert.equal((writtenCfg.dns as Record<string, unknown>).ipv6, false);
    assert.ok((writtenCfg.rules as string[]).includes('IP-CIDR6,::/0,REJECT,no-resolve'));

    const applyLocalDns = async (l: ReturnType<typeof readLeaseEndpoint>) => {
      const base = readYaml(l.configPath);
      const patched = yaml.dump({ ...base, dns: { ...(base.dns as Record<string, unknown>), nameserver: [`127.0.0.1:${dnsPort}`] } });
      fs.writeFileSync(l.configPath, patched, 'utf8');
      await reloadKernelConfig(l.endpoint, patched);
    };
    await applyLocalDns(lease);

    // 5b. PrivateKernel.probeForwarding() 在 ipv4Only=true 时仅向 VLESS 发送 ATYP=1 (IPv4)
    await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
    await until(async () => !(await isLocalPortListening(internalPort)), 3000, 30);
    vlessTargets.length = dnsQueries.length = 0;
    assert.equal(await svc.channels.claude.recoverListenerIfNeeded(), 'rebound');
    assert.equal(svc.channels.claude.getState().verificationError, null);
    assert.ok(vlessTargets.length >= 1);
    for (const t of vlessTargets) { assert.equal(t.atyp, 1); assert.equal(t.addr, '160.79.104.10'); }
    assert.equal(dnsQueries.some((q) => q.qtype === 28), false);

    const store = new ConfigStore();
    const bindVlessStore = (s: ConfigStore, port: number) => s.update({
      selectedClashNode: '双栈VLESS测试节点', selectedClashProfileUid: 'vless-prof', selectedClashProfileName: 'VLESS IPv4 测试订阅',
      dedicatedProxyPort: port, claudeExclusiveGuard: false, claudeForceIpv4: true, claudeLockExitIp: true,
    });
    bindVlessStore(store, claudePort);
    engine = new ProbeEngine(store, geo, new ClashMonitor(vergeDir), svc);

    // 6. 全链路 ProbeEngine 探测线缆层全部为 ATYP=1 (IPv4) 且无 AAAA 查询
    vlessTargets.length = dnsQueries.length = 0;
    const probeSnap = await engine.probeClaudeNodeNow('IPv4 强制出站线缆层验证', true);
    assert.ok(probeSnap.claudeState.nodeProbe && getTargetServiceVerificationError(probeSnap.claudeState.nodeProbe, 'claude') === null);
    assert.equal(probeSnap.claudeState.nodeProbe.claudeTraceIp, expectedIpv4Exit);
    assert.ok(vlessTargets.length >= 3);
    for (const t of vlessTargets) { assert.equal(t.atyp, 1); assert.equal(t.addr, '160.79.104.10'); }
    assert.equal(dnsQueries.some((q) => q.qtype === 28), false);

    // 7. 公开 dedicatedProxyPort 外部客户端 HTTP / SOCKS5h 强制 IPv4
    const publicHttpUrl = `http://127.0.0.1:${claudePort}`, publicSocksUrl = `socks5h://127.0.0.1:${claudePort}`;
    vlessTargets.length = 0;
    assert.match(await requestTextViaProxy('https://claude.ai/cdn-cgi/trace', publicSocksUrl, 6000), /ip=35\.75\.214\.251/);
    assert.equal(vlessTargets.length, 1);
    assert.equal(vlessTargets[0].atyp, 1);
    assert.equal(vlessTargets[0].addr, '160.79.104.10');

    vlessTargets.length = plainHostHeaders.length = 0;
    assert.equal(await requestTextViaProxy('http://claude.ai/hello', publicHttpUrl, 6000), 'plain-http-ipv4-ok');
    assert.equal(plainHostHeaders[0], 'claude.ai');
    assert.equal(vlessTargets.length, 1);
    assert.equal(vlessTargets[0].atyp, 1);
    assert.equal(vlessTargets[0].addr, '160.79.104.10');

    // 7b1. 短请求头 + 80KiB 大请求体通过，超大请求头返回 431
    const largePostBody = 'B'.repeat(80 * 1024);
    const largePost = await rawHttpRequest(claudePort, `POST http://claude.ai/echo HTTP/1.1\r\nHost: claude.ai\r\nContent-Length: ${Buffer.byteLength(largePostBody)}\r\nConnection: close\r\n\r\n${largePostBody}`);
    assert.match(largePost.header, /^HTTP\/1\.1 200 /);
    assert.equal(largePost.body, largePostBody);

    const oversized = await rawHttpRequest(claudePort, `GET http://claude.ai/hello HTTP/1.1\r\nHost: claude.ai\r\nX-Pad: ${'H'.repeat(70 * 1024)}\r\n\r\n`, 4000);
    assert.match(oversized.raw, /^HTTP\/1\.1 431 /);

    // 7b2. 明文 HTTP POST 分包请求体 + 400KiB chunked POST 背压零丢字节
    const slowBodyBridge = new Ipv4ProxyBridge({
      getUpstreamTarget: () => ({ status: 'ready', port: internalPort }),
      resolveIpv4: async (hostname, signal) => { await delay(150, undefined, { signal }); return svc.channels.claude.resolveIpv4(hostname, signal); },
    });
    try {
      const slowBridgePort = await slowBodyBridge.ensureStarted();
      const c1 = 'alpha-body-part-1|', c2 = 'beta-body-part-2-arriving-during-dns|', c3 = 'gamma-final-body-part-3', fullBody = `${c1}${c2}${c3}`;
      const splitPost = await rawHttpRequest(slowBridgePort, (sock) => {
        sock.write(`POST http://claude.ai/echo HTTP/1.1\r\nHost: claude.ai\r\nContent-Length: ${Buffer.byteLength(fullBody)}\r\nConnection: close\r\n\r\n${c1}`);
        setTimeout(() => { if (!sock.destroyed) sock.write(c2); }, 25);
        setTimeout(() => { if (!sock.destroyed) sock.write(c3); }, 70);
      });
      assert.match(splitPost.header, /^HTTP\/1\.1 200 /);
      assert.equal(splitPost.body, fullBody);

      const chunked400k = 'Z'.repeat(400 * 1024);
      const chunkedResp = await rawHttpRequest(
        slowBridgePort,
        `POST http://claude.ai/echo HTTP/1.1\r\nHost: claude.ai\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n${chunked400k.length.toString(16)}\r\n${chunked400k}\r\n0\r\n\r\n`,
        8000
      );
      assert.match(chunkedResp.header, /^HTTP\/1\.1 200 /);
      assert.equal(chunkedResp.body, chunked400k);
    } finally { slowBodyBridge.close(); }

    // 7b2b. 客户端在 DNS 等待期间正常关闭必须立即取消 DNS 并释放预连接上游套接字
    const cancelUpstreamSockets = new Set<net.Socket>();
    let cancelUpstreamOpenCount = 0, cancelUpstreamClosedAt = 0, cancelDnsAbortedAt = 0;
    const cancelUpstream = net.createServer((sock) => {
      cancelUpstreamSockets.add(sock); cancelUpstreamOpenCount++;
      sock.on('error', () => sock.destroy()).once('close', () => { cancelUpstreamSockets.delete(sock); cancelUpstreamClosedAt = Date.now(); });
    });
    const cancelUpstreamPort = await listen(cancelUpstream);
    const cancelBridge = new Ipv4ProxyBridge({
      getUpstreamTarget: () => ({ status: 'ready', port: cancelUpstreamPort }),
      resolveIpv4: (_h, signal) => new Promise((_res, rej) => {
        const timer = setTimeout(() => rej(new Error('DNS 未被及时取消')), 8000);
        timer.unref?.();
        signal?.addEventListener('abort', () => { clearTimeout(timer); cancelDnsAbortedAt = Date.now(); rej(Object.assign(new Error('aborted'), { name: 'AbortError' })); }, { once: true });
      }),
    });
    try {
      const cancelBridgePort = await cancelBridge.ensureStarted();
      for (const [idx, payload] of [
        [1, 'CONNECT slow-cancel.claude.test:443 HTTP/1.1\r\nHost: slow-cancel.claude.test:443\r\n\r\nearly-payload'],
        [2, 'POST http://slow-post-cancel.claude.test/echo HTTP/1.1\r\nHost: slow-post-cancel.claude.test\r\nContent-Length: 200\r\n\r\npartial-body'],
      ] as const) {
        cancelDnsAbortedAt = cancelUpstreamClosedAt = 0;
        const client = net.connect(cancelBridgePort, '127.0.0.1', () => client.write(payload));
        await until(() => cancelUpstreamOpenCount === idx, 2000, 15);
        const closedAt = Date.now();
        client.end();
        await until(() => cancelDnsAbortedAt > 0 && cancelUpstreamClosedAt > 0, 1500, 15);
        assert.ok(cancelUpstreamClosedAt - closedAt < 1000);
        client.destroy();
      }
    } finally {
      cancelBridge.close();
      for (const s of cancelUpstreamSockets) s.destroy();
      await closeServer(cancelUpstream);
    }

    // 7b3. 并发预连接在等待 DNS 期间遭上游重置时自动重连成功
    let flakyConnCount = 0;
    const flakySockets = new Set<net.Socket>();
    const flakyUpstream = net.createServer((client) => {
      flakySockets.add(client);
      if (++flakyConnCount === 1) {
        setTimeout(() => { if (!client.destroyed) client.resetAndDestroy(); }, 15);
        client.once('close', () => flakySockets.delete(client));
        return;
      }
      const up = net.connect(internalPort, '127.0.0.1');
      client.pipe(up); up.pipe(client);
      up.on('error', () => client.destroy());
      client.on('error', () => up.destroy()).once('close', () => { up.destroy(); flakySockets.delete(client); });
    });
    const flakyUpstreamPort = await listen(flakyUpstream);
    const flakyBridge = new Ipv4ProxyBridge({
      getUpstreamTarget: () => ({ status: 'ready', port: flakyUpstreamPort }),
      resolveIpv4: async (h, sig) => { await delay(120, undefined, { signal: sig }); return svc.channels.claude.resolveIpv4(h, sig); },
    });
    try {
      const flakyBridgePort = await flakyBridge.ensureStarted();
      assert.equal(await requestTextViaProxy('http://claude.ai/hello', `http://127.0.0.1:${flakyBridgePort}`, 6000), 'plain-http-ipv4-ok');
      assert.ok(flakyConnCount >= 2);
    } finally {
      flakyBridge.close();
      for (const s of flakySockets) s.destroy();
      await closeServer(flakyUpstream);
    }

    // 7b4. 建连后世代变化（TOCTOU 防护）与候选循环核验失败时预连接立即销毁
    let toctouBytesReceived = 0, toctouClosedAt = 0, toctouGen = 1;
    const toctouSockets = new Set<net.Socket>();
    const toctouUpstream = net.createServer((sock) => {
      toctouSockets.add(sock); toctouGen++;
      sock.on('data', (buf) => { toctouBytesReceived += buf.length; }).on('error', () => sock.destroy()).once('close', () => { toctouSockets.delete(sock); toctouClosedAt = Date.now(); });
    });
    const toctouUpstreamPort = await listen(toctouUpstream);
    const toctouBridge = new Ipv4ProxyBridge({
      getUpstreamTarget: async () => { await delay(15); return { status: 'ready', port: toctouUpstreamPort, generation: toctouGen }; },
      resolveIpv4: (h, sig) => svc.channels.claude.resolveIpv4(h, sig),
    });
    try {
      const toctouBridgePort = await toctouBridge.ensureStarted();
      await assert.rejects(requestTextViaProxy('https://160.79.104.10/', `http://127.0.0.1:${toctouBridgePort}`, 4000), /503/);
      await until(() => toctouClosedAt > 0, 1000, 15);
      assert.equal(toctouBytesReceived, 0);
    } finally {
      toctouBridge.close();
      for (const s of toctouSockets) s.destroy();
      await closeServer(toctouUpstream);
    }

    let preconnFailClosedAt = 0, preconnTargetCalls = 0;
    const preconnFailSockets = new Set<net.Socket>();
    const preconnFailUpstream = net.createServer((sock) => {
      preconnFailSockets.add(sock);
      sock.on('error', () => sock.destroy()).once('close', () => { preconnFailSockets.delete(sock); preconnFailClosedAt = Date.now(); });
    });
    const preconnFailUpstreamPort = await listen(preconnFailUpstream);
    const preconnFailBridge = new Ipv4ProxyBridge({
      getUpstreamTarget: () => (++preconnTargetCalls <= 2 ? { status: 'ready', port: preconnFailUpstreamPort, generation: 1 } : { status: 'blocked', reason: '最终核验阻断' }),
      resolveIpv4: (h, sig) => svc.channels.claude.resolveIpv4(h, sig),
    });
    try {
      const preconnFailPort = await preconnFailBridge.ensureStarted(), startedAt = Date.now();
      await assert.rejects(requestTextViaProxy('https://claude.ai/cdn-cgi/trace', `http://127.0.0.1:${preconnFailPort}`, 4000), /503/);
      await until(() => preconnFailClosedAt > 0, 1000, 15);
      assert.ok(preconnFailClosedAt - startedAt < 1500);
    } finally {
      preconnFailBridge.close();
      for (const s of preconnFailSockets) s.destroy();
      await closeServer(preconnFailUpstream);
    }

    // 7c. CNAME 链解析
    vlessTargets.length = 0;
    assert.deepEqual((await svc.channels.claude.resolveIpv4('cname.claude.test')).ips, ['198.51.100.42']);
    assert.equal(await requestTextViaProxy('http://cname.claude.test/check', publicHttpUrl, 6000), 'plain-http-ipv4-ok');
    assert.equal(vlessTargets[0]?.atyp, 1);
    assert.equal(vlessTargets[0]?.addr, '198.51.100.42');

    // 7d. 拦截 IPv6 字面量与纯 IPv6 域名
    vlessTargets.length = 0; rig.state.ipv6OriginHits = 0;
    await assert.rejects(requestTextViaProxy('https://[2607:6bc0::10]/', publicHttpUrl, 4000), /403/);
    await assert.rejects(requestTextViaProxy('https://[2607:6bc0::10]/', publicSocksUrl, 4000), /NotAllowed|0x02|not allowed|rejected/i);
    await assert.rejects(requestTextViaProxy('http://v6only.claude.test/', publicHttpUrl, 4000), /502/);
    await assert.rejects(requestTextViaProxy('https://[2607:6bc0::10]/', `http://127.0.0.1:${internalPort}`, 4000), /./);
    assert.equal(vlessTargets.length, 0);
    assert.equal(rig.state.ipv6OriginHits, 0);

    // 7e. 真实隔离 Electron 客户端回归
    const rawFs = getRawFs(), isolatedClientDir = path.join(ipv4Root, 'isolated-claude-client');
    stageElectronShellFast(rawFs, path.dirname(process.execPath), isolatedClientDir);
    const isolatedAppDir = path.join(isolatedClientDir, 'resources', 'app');
    rawFs.mkdirSync(isolatedAppDir, { recursive: true });
    const isolatedExe = path.join(isolatedClientDir, 'guard-test-client.exe');
    rawFs.renameSync(path.join(isolatedClientDir, 'electron.exe'), isolatedExe);
    const isolatedReportPath = path.join(ipv4Root, 'isolated-client-report.json'), isolatedUserData = path.join(ipv4Root, 'isolated-client-userdata');
    rawFs.writeFileSync(path.join(isolatedAppDir, 'package.json'), JSON.stringify({ name: 'guard-test-client', version: '1.0.0', main: 'main.cjs' }), 'utf8');
    rawFs.writeFileSync(path.join(isolatedAppDir, 'main.cjs'), [
      "const { app } = require('electron'), fs = require('node:fs'), http = require('node:http'), net = require('node:net');",
      `app.setPath('userData', ${JSON.stringify(isolatedUserData)}); const reportPath = ${JSON.stringify(isolatedReportPath)};`,
      'const httpGetViaHttpProxy = (proxyStr, targetUrl) => new Promise((resolve, reject) => {',
      '  const p = new URL(proxyStr), req = http.request({ host: p.hostname, port: Number(p.port), method: "GET", path: targetUrl, headers: { Host: new URL(targetUrl).host, Connection: "close" }, agent: false }, (res) => {',
      '    const chunks = []; res.on("data", (c) => chunks.push(c)).on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));',
      '  }); req.on("error", reject).end();',
      '});',
      'const httpGetViaSocks5h = (proxyStr, host, port, pathStr) => new Promise((resolve, reject) => {',
      '  const p = new URL(proxyStr), sock = net.connect(Number(p.port), p.hostname, () => sock.write(Buffer.from([0x05, 0x01, 0x00])));',
      '  let stage = 0; const respChunks = [];',
      '  sock.on("data", (chunk) => {',
      '    if (stage === 0) {',
      '      if (chunk.length < 2 || chunk[0] !== 0x05 || chunk[1] !== 0x00) { reject(new Error("socks5 greeting failed")); return sock.destroy(); }',
      '      stage = 1; const hb = Buffer.from(host, "utf8"), pb = Buffer.alloc(2); pb.writeUInt16BE(port, 0);',
      '      sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hb.length]), hb, pb]));',
      '    } else if (stage === 1) {',
      '      if (chunk.length < 2 || chunk[0] !== 0x05 || chunk[1] !== 0x00) { reject(new Error("socks5 connect failed: " + chunk[1])); return sock.destroy(); }',
      '      stage = 2; sock.write(`GET ${pathStr} HTTP/1.1\\r\\nHost: ${host}\\r\\nConnection: close\\r\\n\\r\\n`);',
      '    } else respChunks.push(chunk);',
      '  }).on("error", reject).on("end", () => {',
      '    const text = Buffer.concat(respChunks).toString("utf8"), idx = text.indexOf("\\r\\n\\r\\n");',
      '    resolve({ rawHeader: idx > 0 ? text.slice(0, idx) : "", body: idx > 0 ? text.slice(idx + 4) : text });',
      '  });',
      '});',
      'app.whenReady().then(async () => {',
      '  try {',
      '    const httpRes = await httpGetViaHttpProxy(process.env.HTTP_PROXY, "http://claude.ai/hello");',
      '    const socksRes = await httpGetViaSocks5h(process.env.ALL_PROXY, "claude.ai", 80, "/hello");',
      '    const payload = { pid: process.pid, argv: process.argv, env: { HTTP_PROXY: process.env.HTTP_PROXY, HTTPS_PROXY: process.env.HTTPS_PROXY, ALL_PROXY: process.env.ALL_PROXY, all_proxy: process.env.all_proxy, NO_PROXY: process.env.NO_PROXY }, httpRes, socksRes };',
      '    fs.writeFileSync(reportPath + ".tmp", JSON.stringify(payload), "utf8"); fs.renameSync(reportPath + ".tmp", reportPath);',
      '  } catch (err) { fs.writeFileSync(reportPath + ".tmp", JSON.stringify({ pid: process.pid, error: String(err) }), "utf8"); fs.renameSync(reportPath + ".tmp", reportPath); }',
      '  finally { app.exit(0); }',
      '});',
    ].join('\n'), 'utf8');

    vlessTargets.length = 0;
    const spawnRes = await spawnClaudeWithDedicatedProxy(isolatedExe, null, publicHttpUrl);
    assert.equal(spawnRes.ok, true, spawnRes.error);
    await until(() => fs.existsSync(isolatedReportPath), 15000, 50, '隔离客户端未写出报告');
    const clientReport = JSON.parse(fs.readFileSync(isolatedReportPath, 'utf8')) as {
      pid: number; error?: string; argv?: string[]; env?: Record<string, string | undefined>;
      httpRes?: { status: number; body: string }; socksRes?: { rawHeader: string; body: string };
    };
    isolatedClientPid = clientReport.pid;
    assert.equal(clientReport.error, undefined, clientReport.error);
    assert.ok(clientReport.argv?.includes(`--proxy-server=${publicHttpUrl}`));
    assert.ok(clientReport.argv?.includes('--proxy-bypass-list=<-loopback>'));
    assert.ok(clientReport.argv?.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
    assert.equal(clientReport.env?.HTTP_PROXY, publicHttpUrl);
    assert.equal(clientReport.env?.HTTPS_PROXY, publicHttpUrl);
    assert.equal(clientReport.env?.ALL_PROXY, publicSocksUrl);
    assert.equal(clientReport.env?.all_proxy, publicSocksUrl);
    assert.equal(clientReport.env?.NO_PROXY, 'localhost,127.0.0.1,::1');
    assert.equal(clientReport.httpRes?.status, 200);
    assert.equal(clientReport.httpRes?.body, 'plain-http-ipv4-ok');
    assert.match(clientReport.socksRes?.rawHeader || '', /^HTTP\/1\.1 200 /);
    assert.equal(clientReport.socksRes?.body, 'plain-http-ipv4-ok');
    assert.equal(vlessTargets.length, 2);
    for (const t of vlessTargets) { assert.equal(t.atyp, 1); assert.equal(t.addr, '160.79.104.10'); }

    // 8. 内部 Mihomo mixed-port 关闭时公开端口桥接回传本地 ECONNREFUSED 并触发自动重绑恢复
    await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
    await until(async () => !(await isLocalPortListening(internalPort)), 3000, 30);
    let refusedErr: unknown = null;
    try { await requestTextViaProxy('https://claude.ai/cdn-cgi/trace', publicHttpUrl, 5000); } catch (err) { refusedErr = err; }
    assert.ok(refusedErr);
    assert.equal(isLocalProxyRefusedCause(refusedErr, publicHttpUrl), true);

    let rebindCount = 0;
    const onRebind = () => rebindCount++;
    svc.channels.claude.on('ready', onRebind);
    try {
      const recoveredSnap = await engine.probeClaudeNodeNow('IPv4 桥接上游拒绝自动重绑', true);
      assert.equal(rebindCount, 1);
      assert.equal(await isLocalPortListening(internalPort), true);
      assert.ok(recoveredSnap.claudeState.nodeProbe && getTargetServiceVerificationError(recoveredSnap.claudeState.nodeProbe, 'claude') === null);
    } finally { svc.channels.claude.off('ready', onRebind); }

    // 8b. 端口归属冲突空窗期与未确认场景在转发前实时 Fail-Closed 阻断
    await svc.channels.claude.serial(async () => {
      await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
      await until(async () => !(await isLocalPortListening(internalPort)), 3000, 30);
      let hijackHits = 0;
      const hijackServer = net.createServer((s) => { hijackHits++; s.destroy(); });
      hijackServer.listen(internalPort, '127.0.0.1');
      await once(hijackServer, 'listening');
      try {
        assert.equal(svc.channels.claude.getState().phase, 'ready');
        let literalBlockedErr: unknown = null;
        try { await requestTextViaProxy('http://160.79.104.10/hijack-live', publicHttpUrl, 5000); } catch (err) { literalBlockedErr = err; }
        assert.ok(literalBlockedErr);
        assert.match(String(literalBlockedErr), /503/);
        assert.equal(isLocalProxyRefusedCause(literalBlockedErr, publicHttpUrl), false);
        assert.equal(svc.channels.claude.getState().phase, 'error');
        await assert.rejects(requestTextViaProxy('https://160.79.104.10/hijack-live', publicHttpUrl, 4000), /503/);
        assert.equal(hijackHits, 0);
      } finally { await closeServer(hijackServer); }
    });
    assert.equal(await svc.channels.claude.recoverListenerIfNeeded(), 'rebound');
    assert.equal(svc.channels.claude.getState().phase, 'ready');
    assert.equal(await requestTextViaProxy('http://claude.ai/hello', publicHttpUrl, 5000), 'plain-http-ipv4-ok');

    store.update({ selectedClashNode: null });
    engine.claude.abortActiveProbe('暂停后台重测以执行桥接归属与世代单测');
    try {
      // 8b(b). 真实归属复核失败与运行配置异常期间持续 503 阻断
      const savedPathEnv = process.env.PATH;
      try {
        process.env.PATH = '';
        assert.equal(await svc.channels.claude.recoverListenerIfNeeded(), 'failed');
        await svc.channels.claude.serial(async () => {
          vlessTargets.length = 0;
          assert.equal(svc.channels.claude.getState().phase, 'ready');
          assert.match(svc.channels.claude.getState().verificationError || '', /监听归属复核未完成/);
          await assert.rejects(requestTextViaProxy('http://160.79.104.10/unverified-owner', publicHttpUrl, 4000), /503/);
          assert.equal(vlessTargets.length, 0);
        });
      } finally { process.env.PATH = savedPathEnv; }
      await svc.channels.claude.checkReady();
      svc.channels.claude.clearForwardingError();
      assert.equal(await requestTextViaProxy('http://claude.ai/hello', publicHttpUrl, 5000), 'plain-http-ipv4-ok');

      await svc.channels.claude.serial(async () => {
        vlessTargets.length = 0;
        await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { mode: 'direct' });
        await assert.rejects(requestTextViaProxy('http://160.79.104.10/mode-mismatch-trigger', publicHttpUrl, 4000), /503/);
        await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { mode: 'rule' });
        assert.equal(svc.channels.claude.getState().phase, 'ready');
        await assert.rejects(requestTextViaProxy('http://160.79.104.10/still-unverified-after-restore', publicHttpUrl, 4000), /503/);
        assert.equal(vlessTargets.length, 0);
      });
      await svc.channels.claude.checkReady();
      assert.equal(await requestTextViaProxy('http://claude.ai/hello', publicHttpUrl, 5000), 'plain-http-ipv4-ok');

      // 8b(c). 同进程监听重绑触发世代递增，旧世代在途公开端口请求被 503 阻断
      plainHostHeaders.length = 0;
      const genBeforeRebind = svc.channels.claude.getState().generation, pidBeforeRebind = svc.channels.claude.getState().pid!;
      let releaseVerifyForwarding = null as (() => void) | null;
      const verifyForwardingGate = new Promise<void>((resolve) => { releaseVerifyForwarding = resolve; });
      let staleReqPromise = null as Promise<{ statusCode: number; body: string }> | null;
      let rebindPromise = null as Promise<'rebound' | 'already-ready' | 'failed'> | null;
      rig.state.onTraceRequest = async () => {
        if (!staleReqPromise) {
          staleReqPromise = new Promise((resolve, reject) => {
            const req = http.get({ host: '127.0.0.1', port: claudePort, path: 'http://gen-rebind.claude.test/stale-gen', headers: { Host: 'gen-rebind.claude.test', Connection: 'close' } }, (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c)).on('end', () => resolve({ statusCode: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
            });
            req.setTimeout(10000, () => req.destroy(new Error('单次旧世代代理请求超时')));
            req.once('error', reject);
          });
        }
        await verifyForwardingGate;
      };
      rig.state.onDnsQuery = async (qname, qtype) => {
        if (qname === 'gen-rebind.claude.test' && qtype === 1) { releaseVerifyForwarding?.(); await rebindPromise; }
      };
      try {
        await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
        await until(async () => !(await isLocalPortListening(internalPort)), 3000, 25);
        rebindPromise = svc.channels.claude.recoverListenerIfNeeded();
        assert.equal(await rebindPromise, 'rebound');
        assert.ok(staleReqPromise !== null);
        const staleGenRes = await staleReqPromise!;
        assert.equal(staleGenRes.statusCode, 503);
        assert.match(staleGenRes.body, /世代/);
        assert.equal(svc.channels.claude.getState().pid, pidBeforeRebind);
        assert.ok(svc.channels.claude.getState().generation > genBeforeRebind);
        assert.equal(plainHostHeaders.some((h) => h.toLowerCase().includes('gen-rebind.claude.test')), false);
        assert.equal(await requestTextViaProxy('http://gen-rebind.claude.test/fresh-gen', publicHttpUrl, 5000), 'plain-http-ipv4-ok');
      } finally {
        releaseVerifyForwarding?.();
        rig.state.onTraceRequest = rig.state.onDnsQuery = null;
      }
    } finally {
      store.update({ selectedClashNode: '双栈VLESS测试节点', selectedClashProfileUid: 'vless-prof', selectedClashProfileName: 'VLESS IPv4 测试订阅' });
    }

    // 9. 安全判定与运行期 IPv6 熔断校验
    engine.claude.detectedExe = isolatedExe;
    engine.winLocale = { timeZoneId: 'Tokyo Standard Time', timeZoneDisplayName: '(UTC+09:00) 大阪，札幌，东京', regionCode: 'JP', regionName: '日本' };
    assert.equal((await engine.probeClaudeNodeNow('恢复后确认 IPv4 出口可启动', true)).claudeState.canLaunch, true);

    rig.state.traceReplyIp = expectedIpv6Exit;
    const ipv6ForcedFailSnap = await engine.probeClaudeNodeNow('远端仍返回 IPv6 出口 Fail-Closed 拦截', true);
    assert.equal(ipv6ForcedFailSnap.claudeState.nodeProbe?.claudeTraceIp, expectedIpv6Exit);
    assert.equal(ipv6ForcedFailSnap.claudeState.canLaunch, false);
    assert.match(ipv6ForcedFailSnap.claudeState.launchBlockReason || '', /IPv6/);

    store.update({ claudeLockExitIp: false });
    engine.claude.running = true;
    try {
      const runtimeIpv6Safety = engine.evaluateClaudeSafety(true);
      assert.equal(runtimeIpv6Safety.safe, false);
      assert.equal(runtimeIpv6Safety.alertType, 'ip-change');
      assert.match(runtimeIpv6Safety.reason, /IPv6/);
    } finally {
      engine.claude.running = false;
      store.update({ claudeLockExitIp: true });
      rig.state.traceReplyIp = expectedIpv4Exit;
    }

    // 9b(a). 运行中 Claude 未传 confirmTerminateClaude -> 拒绝切换；未绑定节点可自由切换
    const pidBeforeConfirmReject = svc.channels.claude.getState().pid;
    engine.claude.running = true;
    try {
      await assert.rejects(engine.updateConfig({ claudeForceIpv4: false }), /CLAUDE_RUNNING_CONFIRM_REQUIRED/);
      assert.equal(store.get().claudeForceIpv4, true);
      assert.equal(svc.channels.claude.getIpv4Only(), true);
      assert.equal(svc.channels.claude.getState().pid, pidBeforeConfirmReject);
    } finally { engine.claude.running = false; }

    const unboundStore = new ConfigStore();
    unboundStore.update({ selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null, claudeForceIpv4: true, claudeExclusiveGuard: false });
    const unboundEngine = new ProbeEngine(unboundStore, geo, new ClashMonitor(vergeDir), svc);
    try {
      unboundEngine.claude.running = true;
      assert.equal((await unboundEngine.updateConfig({ claudeForceIpv4: false })).claudeForceIpv4, false);
    } finally { unboundEngine.stop(); }

    // 9b(b). 端口占用失败回滚 + 零外部 Clash Verge 控制接口写入
    const portBlocker = net.createServer((s) => s.destroy());
    const blockedPort = await listen(portBlocker);
    try {
      await assert.rejects(engine.updateConfig({ claudeForceIpv4: false, dedicatedProxyPort: blockedPort }), /已被其他进程占用/);
      assert.equal(store.get().claudeForceIpv4, true);
      assert.equal(store.get().dedicatedProxyPort, claudePort);
      assert.equal(svc.channels.claude.getIpv4Only(), true);
      assert.equal(svc.channels.claude.getState().phase, 'ready');
    } finally { await closeServer(portBlocker); }

    let legacyClashPutCount = 0;
    const legacyClashApi = http.createServer((req, res) => {
      if (req.method === 'PUT' && (req.url || '').startsWith('/configs')) legacyClashPutCount++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(req.method === 'GET' && req.url === '/proxies'
        ? JSON.stringify({ proxies: { __guard_claude_dedicated_proxy__: { type: 'Selector', now: 'DIRECT' } } })
        : JSON.stringify({ mode: 'rule' }));
    });
    const legacyClashApiPort = await listen(legacyClashApi);
    const legacyVergeDir = path.join(ipv4Root, 'legacy-clash-verge');
    fs.mkdirSync(path.join(legacyVergeDir, 'profiles'), { recursive: true });
    fs.copyFileSync(path.join(vergeDir, 'profiles.yaml'), path.join(legacyVergeDir, 'profiles.yaml'));
    fs.copyFileSync(path.join(vergeDir, 'profiles', 'vless.yaml'), path.join(legacyVergeDir, 'profiles', 'vless.yaml'));
    fs.writeFileSync(path.join(legacyVergeDir, 'clash-verge.yaml'), yaml.dump({ 'external-controller': `127.0.0.1:${legacyClashApiPort}`, secret: '' }), 'utf8');

    const noLegacySvc = trackService(new PrivateProxyService(path.join(ipv4Root, 'no-legacy-kernels'), coreDir));
    const noLegacyBlocker = net.createServer((s) => s.destroy());
    const noLegacyPort = await listen(noLegacyBlocker);
    try {
      const noLegacyStore = new ConfigStore();
      bindVlessStore(noLegacyStore, noLegacyPort);
      const noLegacyEngine = new ProbeEngine(noLegacyStore, geo, new ClashMonitor(legacyVergeDir), noLegacySvc);
      try {
        await assert.rejects(noLegacyEngine.updateConfig({ claudeForceIpv4: false }), /已被其他进程占用/);
        assert.equal(legacyClashPutCount, 0);
      } finally { noLegacyEngine.stop(); }
    } finally {
      await noLegacySvc.shutdown(); untrackService(noLegacySvc);
      await closeServer(noLegacyBlocker); await closeServer(legacyClashApi);
    }

    // 9b(c) & 9b(d). current.json 与 guard-config.json 提交失败原子回滚
    const currentJsonPath = path.join(kernelDir, 'claude', 'current.json');
    fs.renameSync(currentJsonPath, `${currentJsonPath}.bak`); fs.mkdirSync(currentJsonPath);
    try {
      await assert.rejects(engine.updateConfig({ claudeForceIpv4: false }), /./);
      assert.equal(store.get().claudeForceIpv4, true);
      assert.equal(svc.channels.claude.getIpv4Only(), true);
    } finally { fs.rmdirSync(currentJsonPath); fs.renameSync(`${currentJsonPath}.bak`, currentJsonPath); }
    await svc.channels.claude.restart();
    assert.equal(svc.channels.claude.getState().phase, 'ready');
    assert.equal(svc.channels.claude.getIpv4Only(), true);

    const guardConfigPath = path.join(root, 'guard-config.json'), guardConfigBackup = `${guardConfigPath}.bak`;
    if (fs.existsSync(guardConfigPath)) fs.renameSync(guardConfigPath, guardConfigBackup);
    fs.mkdirSync(guardConfigPath);
    try {
      await assert.rejects(engine.updateConfig({ claudeForceIpv4: false }), /./);
      assert.equal(store.get().claudeForceIpv4, true);
      assert.equal(svc.channels.claude.getIpv4Only(), true);
      assert.equal(svc.channels.claude.getState().phase, 'ready');
    } finally {
      fs.rmdirSync(guardConfigPath);
      if (fs.existsSync(guardConfigBackup)) fs.renameSync(guardConfigBackup, guardConfigPath);
    }

    // 9b(e). 模拟切换窗口期卫士崩溃残留 pending.json + 新版 runtime.json
    const crashKernelDir = path.join(ipv4Root, 'crash-pending-kernels'), crashPort = await freePort();
    const crashSvc1 = trackService(new PrivateProxyService(crashKernelDir, coreDir));
    try {
      await crashSvc1.channels.claude.select(vlessSnap, crashPort, { ipv4Only: true });
      const committedCurrentRaw = fs.readFileSync(path.join(crashKernelDir, 'claude', 'current.json'), 'utf8');
      await crashSvc1.channels.claude.select(vlessSnap, crashPort, { ipv4Only: false });
      const pendingNewRaw = fs.readFileSync(path.join(crashKernelDir, 'claude', 'current.json'), 'utf8');
      const pendingPid = crashSvc1.channels.claude.getState().pid!;
      assert.ok(pendingPid > 0);
      crashSvc1.stopMonitoring(); untrackService(crashSvc1);
      fs.writeFileSync(path.join(crashKernelDir, 'claude', 'current.json'), committedCurrentRaw, 'utf8');
      fs.writeFileSync(path.join(crashKernelDir, 'claude', 'pending.json'), pendingNewRaw, 'utf8');

      const crashSvc2 = trackService(new PrivateProxyService(crashKernelDir, coreDir));
      try {
        await crashSvc2.restore();
        assert.equal(crashSvc2.channels.claude.getState().phase, 'ready');
        assert.equal(crashSvc2.channels.claude.getIpv4Only(), true);
        assert.equal(fs.existsSync(path.join(crashKernelDir, 'claude', 'pending.json')), false);
        let pendingStillAlive = true;
        try { process.kill(pendingPid, 0); } catch { pendingStillAlive = false; }
        assert.equal(pendingStillAlive, false);
      } finally { await crashSvc2.shutdown(); untrackService(crashSvc2); }
    } finally { if (hasTrackedService(crashSvc1)) { await crashSvc1.shutdown(); untrackService(crashSvc1); } }

    // 9c. 关闭开关重建双栈内核允许访问纯 IPv6，再切回 claudeForceIpv4=true
    assert.equal((await engine.updateConfig({ claudeForceIpv4: false })).claudeForceIpv4, false);
    assert.equal(svc.channels.claude.getIpv4Only(), false);
    assert.equal(svc.channels.claude.getInternalPort(), claudePort);
    const dualLease = readLeaseEndpoint(path.join(kernelDir, 'claude')), dualWrittenCfg = readYaml(dualLease.configPath);
    assert.equal((dualWrittenCfg.dns as Record<string, unknown>).ipv6, true);
    assert.equal((dualWrittenCfg.rules as string[]).includes('IP-CIDR6,::/0,REJECT,no-resolve'), false);
    await applyLocalDns(dualLease);

    vlessTargets.length = 0; rig.state.ipv6OriginHits = 0;
    assert.equal(await requestTextViaProxy('http://v6only.claude.test/dual-check', publicHttpUrl, 6000), 'ipv6-only-origin-ok');
    assert.equal(await requestTextViaProxy('http://[2607:6bc0::10]/dual-check', publicHttpUrl, 6000), 'ipv6-only-origin-ok');
    assert.ok(rig.state.ipv6OriginHits >= 2 && vlessTargets.some((t) => t.atyp === 3));

    assert.equal((await engine.updateConfig({ claudeForceIpv4: true })).claudeForceIpv4, true);
    assert.equal(svc.channels.claude.getIpv4Only(), true);
    assert.notEqual(svc.channels.claude.getInternalPort(), claudePort);

    // 10. 旧版本无 ipv4Only 字段已保存副本的无损延后升级与空闲直升
    const legacyKernelDir = path.join(ipv4Root, 'legacy-upgrade-kernels'), legacyPort = await freePort();
    const legacySvc1 = trackService(new PrivateProxyService(legacyKernelDir, coreDir));
    try {
      await legacySvc1.channels.claude.select(vlessSnap, legacyPort);
      assert.equal(legacySvc1.channels.claude.getIpv4Only(), false);
      const originalLegacyPid = legacySvc1.channels.claude.getState().pid!;
      assert.equal((readYaml(readLeaseEndpoint(path.join(legacyKernelDir, 'claude')).configPath).dns as Record<string, unknown>).ipv6, true);
      legacySvc1.stopMonitoring(); untrackService(legacySvc1);

      const legacySvcRunning = trackService(new PrivateProxyService(legacyKernelDir, coreDir)), upgradeStoreRunning = new ConfigStore();
      bindVlessStore(upgradeStoreRunning, legacyPort);
      const upgradeEngineRunning = new ProbeEngine(upgradeStoreRunning, geo, new ClashMonitor(vergeDir), legacySvcRunning);
      try {
        upgradeEngineRunning.claude.running = true;
        await upgradeEngineRunning.restorePrivateSelections();
        assert.equal(legacySvcRunning.channels.claude.getState().pid, originalLegacyPid);
        assert.equal(legacySvcRunning.channels.claude.getIpv4Only(), false);
        assert.equal(upgradeStoreRunning.get().claudeForceIpv4, true);

        upgradeEngineRunning.claude.running = false;
        assert.equal((await upgradeEngineRunning.ensurePrivateChannelReadyForLaunch('claude')).ok, true);
        assert.equal(legacySvcRunning.channels.claude.getIpv4Only(), true);
        assert.equal((readYaml(readLeaseEndpoint(path.join(legacyKernelDir, 'claude')).configPath).dns as Record<string, unknown>).ipv6, false);
      } finally { upgradeEngineRunning.stop(); await legacySvcRunning.shutdown(); untrackService(legacySvcRunning); }

      const legacyKernelDirIdle = path.join(ipv4Root, 'legacy-upgrade-kernels-idle'), legacyPortIdle = await freePort();
      const legacySvcIdle1 = trackService(new PrivateProxyService(legacyKernelDirIdle, coreDir));
      await legacySvcIdle1.channels.claude.select(vlessSnap, legacyPortIdle);
      assert.equal(legacySvcIdle1.channels.claude.getIpv4Only(), false);
      legacySvcIdle1.stopMonitoring(); untrackService(legacySvcIdle1);

      const legacySvc2 = trackService(new PrivateProxyService(legacyKernelDirIdle, coreDir)), upgradeStore = new ConfigStore();
      bindVlessStore(upgradeStore, legacyPortIdle);
      const upgradeEngine = new ProbeEngine(upgradeStore, geo, new ClashMonitor(vergeDir), legacySvc2);
      try {
        await upgradeEngine.restorePrivateSelections();
        assert.equal(legacySvc2.channels.claude.getIpv4Only(), true);
        assert.equal((readYaml(readLeaseEndpoint(path.join(legacyKernelDirIdle, 'claude')).configPath).dns as Record<string, unknown>).ipv6, false);
      } finally { upgradeEngine.stop(); await legacySvc2.shutdown(); untrackService(legacySvc2); }
    } finally { if (hasTrackedService(legacySvc1)) { await legacySvc1.shutdown(); untrackService(legacySvc1); } }

    // 11. shutdown() 后公开桥接端口与内部端口均已关闭且零残留
    const latestInternalPort = svc.channels.claude.getInternalPort()!;
    engine.stop();
    await svc.shutdown();
    untrackService(svc);
    assert.equal(await isLocalPortListening(claudePort), false);
    assert.equal(await isLocalPortListening(latestInternalPort), false);

    console.log('通过：公开端口强制 IPv4 出站（流式 VLESS ATYP=1 / probeForwarding / HTTP解析器大请求体与431 / 客户端即时取消 / 预连接重置重连 / 真实隔离客户端 socks5h 注入）、空窗期端口冲突与归属不明阻断、提交失败原子回滚、双栈切换纯 IPv6 通行及无损延后升级全部验证通过');
  } finally {
    if (isolatedClientPid) {
      try { process.kill(isolatedClientPid); } catch { /* exited */ }
      const exitWait = Date.now() + 3000;
      while (Date.now() < exitWait) { try { process.kill(isolatedClientPid, 0); await delay(50); } catch { break; } }
    }
    engine?.stop();
    if (hasTrackedService(svc)) { await svc.shutdown(); untrackService(svc); }
    await rig.cleanup();
  }
}
