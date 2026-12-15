import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import type { Duplex } from 'node:stream';
import { NodeSnapshot } from '../../electron/clash';
import { closeServer, freePort, listen, parseHttpConnectAuthority, parseHttpHostHeader, writeVergeProfile } from './testHarness';
import { encodeVisitorToken } from './transportAndPureSafety';

export type ProxyClaudeTraceMode = 'normal' | 'bad-first-then-ok' | 'loc-xx-then-fail' | 'drift-loc-xx-then-old-ok' | 'foreign-loc-xx-then-proxy-ok' | 'proxy-loc-xx-then-foreign-ok' | 'drifted-ip-jp';
export type ForeignClaudeTraceMode = 'normal' | 'loc-xx-proxy-ip';
export type ProxyGoogleMode = 'normal' | 'cn-songzhong-hkredirect' | 'cn-songzhong-hkredirect-yt-fallback-us' | 'cn-songzhong-yt-protobuf-only' | 'same-country-ai-unsupported' | 'cross-region-ai-supported' | 'cross-region-ai-unconfirmed' | 'all-region-failed-ai-ok';
export type OnlineGeoTestMode = 'normal' | 'fail-all' | 'broadcast-stale-il';
export type RelayTimingMode = 'delay-target' | 'delay-target-short' | 'stall-first';

export interface ConsensusRelayRig {
  expectedProxyIp: string;
  expectedProxyDriftedIp: string;
  expectedForeignIp: string;
  expectedProxyCountry: string;
  expectedForeignCountry: string;
  upstreamPort: number;
  directUpstreamPort: number;
  baseUpstreamPort: number;
  subPort: number;
  relayPort: number;
  directDelayPort: number;
  connectHopPort: number;
  countedPassPort: number;
  holdBeforeTlsPort: number;
  claudeHoldPort: number;
  primarySnapshot: NodeSnapshot;
  foreignSnapshot: NodeSnapshot;
  observedHopTargets: Set<string>;
  observedHopHosts: Set<string>;
  acceptedPassHosts: Set<string>;
  heldDropClients: Set<Duplex>;
  claudeHoldClients: Set<Duplex>;
  state: {
    proxyClaudeTraceMode: ProxyClaudeTraceMode;
    proxyClaudeTraceHits: number;
    foreignClaudeTraceMode: ForeignClaudeTraceMode;
    proxyGoogleMode: ProxyGoogleMode;
    proxyGoogleHkRedirectFollowHits: number;
    proxyNotebookDomainMigrationHits: number;
    onlineGeoLookupHits: number;
    onlineGeoMode: OnlineGeoTestMode;
    onlineGeoDelayMs: number;
    proxyCloudflareDisabled: boolean;
    relayMode: RelayTimingMode;
    relayHits: number;
    holdClaudePrimary: boolean;
    claudeHoldReleasedCount: number;
    claudeHoldClosedBeforeReleaseCount: number;
    onPassHostAccepted: (() => void) | null;
    beforePassTunnelReady: ((host: string) => Promise<void>) | null;
    onHeldDropReady: (() => void) | null;
    onClaudeHoldReady: (() => void) | null;
    onProxyClaudeTraceHit1: (() => Promise<void> | void) | null;
  };
  cleanup: () => Promise<void>;
}

export async function createConsensusRelayRig(liveRoot: string, tlsCert: string, tlsKey: string): Promise<ConsensusRelayRig> {
  const expectedProxyIp = '1.0.16.1', expectedProxyDriftedIp = '1.0.16.2', expectedForeignIp = '8.8.8.8';
  const expectedProxyCountry = 'JP', expectedForeignCountry = 'US';
  assert.notEqual(expectedProxyCountry, expectedForeignCountry);
  const ipCountryBook: Record<string, string> = {
    [expectedProxyIp]: expectedProxyCountry,
    [expectedProxyDriftedIp]: expectedProxyCountry,
    [expectedForeignIp]: expectedForeignCountry,
    '79.176.52.68': 'JP',
    '8.8.4.4': 'US',
  };

  const allSockets = new Set<Duplex>();
  const state: ConsensusRelayRig['state'] = {
    proxyClaudeTraceMode: 'normal', proxyClaudeTraceHits: 0, foreignClaudeTraceMode: 'normal',
    proxyGoogleMode: 'normal', proxyGoogleHkRedirectFollowHits: 0, proxyNotebookDomainMigrationHits: 0, onlineGeoLookupHits: 0,
    onlineGeoMode: 'normal', onlineGeoDelayMs: 0, proxyCloudflareDisabled: false,
    relayMode: 'delay-target', relayHits: 0, holdClaudePrimary: false,
    claudeHoldReleasedCount: 0, claudeHoldClosedBeforeReleaseCount: 0,
    onPassHostAccepted: null, beforePassTunnelReady: null, onHeldDropReady: null, onClaudeHoldReady: null, onProxyClaudeTraceHit1: null,
  };
  const cfTrace = (host: string, ip: string, loc: string) => `fl=29f1\nh=${host}\nip=${ip}\nts=${Math.floor(Date.now() / 1000)}\nloc=${loc}\n`;
  const sendText = (res: http.ServerResponse, body: string, code = 200, ct = 'text/plain; charset=utf-8') => { res.writeHead(code, { 'Content-Type': ct }); res.end(body); };

  const createRealTlsExitOrigin = (exitIp: string, exitCountry: string, isProxySide: boolean) =>
    https.createServer({ key: tlsKey, cert: tlsCert }, (req, res) => {
      const host = String(req.headers.host || '').split(':')[0].toLowerCase(), reqPath = req.url || '/';
      if (host === 'ipwho.is' || host === 'ipinfo.io' || host === 'api.country.is' || host === 'ipapi.co') {
        state.onlineGeoLookupHits++;
        const replyGeo = () => {
          if (res.writableEnded || res.destroyed) return;
          if (state.onlineGeoMode === 'fail-all') return sendText(res, 'bad gateway', 502);
          const rawIp = decodeURIComponent(reqPath.split('?')[0].replace(/^\/|\/json\/?$/g, ''));
          const cc = state.onlineGeoMode === 'broadcast-stale-il' && rawIp === expectedProxyIp ? 'IL' : ipCountryBook[rawIp];
          if (!cc) return sendText(res, JSON.stringify({ success: false, bogon: true, error: true }), 200, 'application/json; charset=utf-8');
          const payload = host === 'ipwho.is' ? { success: true, ip: rawIp, country_code: cc }
            : host === 'ipapi.co' ? { ip: rawIp, country_code: cc }
            : { ip: rawIp, country: cc };
          return sendText(res, JSON.stringify(payload), 200, 'application/json; charset=utf-8');
        };
        if (state.onlineGeoDelayMs > 0) {
          const timer = setTimeout(replyGeo, state.onlineGeoDelayMs);
          req.once('close', () => clearTimeout(timer));
          return;
        }
        return replyGeo();
      }
      if (reqPath.startsWith('/cdn-cgi/trace')) {
        if (isProxySide && host !== 'claude.ai' && state.proxyCloudflareDisabled) return sendText(res, 'bad gateway', 502);
        if (isProxySide && host === 'claude.ai') {
          const hit = ++state.proxyClaudeTraceHits, mode = state.proxyClaudeTraceMode;
          if (mode === 'drifted-ip-jp') return sendText(res, cfTrace('claude.ai', expectedProxyDriftedIp, expectedProxyCountry));
          if (mode === 'bad-first-then-ok' && hit === 1) return sendText(res, 'ok-without-valid-ip\n');
          if (mode === 'loc-xx-then-fail') return hit === 1 ? sendText(res, cfTrace('claude.ai', expectedForeignIp, 'XX')) : sendText(res, 'bad gateway', 502);
          if (mode === 'drift-loc-xx-then-old-ok' && hit === 1) return sendText(res, cfTrace('claude.ai', expectedProxyDriftedIp, 'XX'));
          if (mode === 'foreign-loc-xx-then-proxy-ok' && hit === 1) {
            return void Promise.resolve(state.onProxyClaudeTraceHit1?.()).then(() => sendText(res, cfTrace('claude.ai', expectedForeignIp, 'XX')));
          }
          if (mode === 'proxy-loc-xx-then-foreign-ok') {
            if (hit === 1) return void Promise.resolve(state.onProxyClaudeTraceHit1?.()).then(() => sendText(res, cfTrace('claude.ai', expectedProxyIp, 'XX')));
            return sendText(res, cfTrace('claude.ai', expectedForeignIp, expectedForeignCountry));
          }
        }
        if (!isProxySide && host === 'claude.ai' && state.foreignClaudeTraceMode === 'loc-xx-proxy-ip') return sendText(res, cfTrace('claude.ai', expectedProxyIp, 'XX'));
        return sendText(res, cfTrace(host, exitIp, exitCountry));
      }
      if (reqPath.startsWith('/sw.js_data')) {
        if (isProxySide && state.proxyGoogleMode === 'all-region-failed-ai-ok') return sendText(res, 'bad gateway', 502);
        if (isProxySide && state.proxyGoogleMode === 'cn-songzhong-hkredirect-yt-fallback-us') {
          return sendText(res, `)]}'\n[["yt.sw.adr",null,[[["en","US",null,"${exitIp}"]]]]]`, 200, 'application/json; charset=utf-8');
        }
        const isCn = isProxySide && (state.proxyGoogleMode === 'cn-songzhong-hkredirect' || state.proxyGoogleMode === 'cn-songzhong-yt-protobuf-only');
        const isCrossUs = isProxySide && (state.proxyGoogleMode === 'cross-region-ai-supported' || state.proxyGoogleMode === 'cross-region-ai-unconfirmed');
        const effectiveCountry = isCn ? 'CN' : isCrossUs ? 'US' : exitCountry;
        const visitor = encodeVisitorToken(effectiveCountry), gl = isCn ? 'US' : effectiveCountry;
        return sendText(res, `)]}'\n[["yt.sw.adr",null,[[["en","${gl}",null,"${exitIp}",null,null,null,null,null,null,null,"Robot","Bot or Crawler","${visitor}"]]]]]`, 200, 'application/json; charset=utf-8');
      }
      if (host === 'notebooklm.google.com') {
        if (isProxySide && state.proxyGoogleMode === 'cross-region-ai-unconfirmed') return sendText(res, 'bad gateway', 502);
        const unsup = isProxySide && (state.proxyGoogleMode === 'cn-songzhong-hkredirect' || state.proxyGoogleMode === 'cn-songzhong-hkredirect-yt-fallback-us');
        res.writeHead(unsup ? 302 : 301, { Location: unsup ? 'https://notebooklm.google?location=unsupported' : 'https://notebook.google.com/' });
        return void res.end();
      }
      if (host === 'notebook.google.com') {
        if (isProxySide) state.proxyNotebookDomainMigrationHits++;
        const unsup = isProxySide && state.proxyGoogleMode === 'same-country-ai-unsupported';
        res.writeHead(302, { Location: unsup ? 'https://notebook.google?location=unsupported' : 'https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fnotebook.google.com%2F' });
        return void res.end();
      }
      if (host === 'www.google.com.hk') {
        if (isProxySide) state.proxyGoogleHkRedirectFollowHits++;
        return sendText(res, '<!doctype html><html><script>var cfg=["",2,1,200,"CHN",null];</script></html>', 200, 'text/html; charset=utf-8');
      }
      if (host.includes('google.com')) {
        if (isProxySide && (state.proxyGoogleMode === 'cn-songzhong-hkredirect' || state.proxyGoogleMode === 'cn-songzhong-hkredirect-yt-fallback-us')) {
          res.writeHead(302, { Location: 'https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=https://www.google.com.hk/%3Fhl%3Den' });
          return void res.end();
        }
        if (isProxySide && (state.proxyGoogleMode === 'cn-songzhong-yt-protobuf-only' || state.proxyGoogleMode === 'all-region-failed-ai-ok')) return sendText(res, 'bad gateway', 502);
        const searchCountry = isProxySide && (state.proxyGoogleMode === 'cross-region-ai-supported' || state.proxyGoogleMode === 'cross-region-ai-unconfirmed') ? 'US' : exitCountry;
        return sendText(res, `<!doctype html><html><script>var cfg={"MgUcDb":"${searchCountry}"};</script></html>`, 200, 'text/html; charset=utf-8');
      }
      sendText(res, `${exitIp}\n`);
    });

  const proxyOriginServer = createRealTlsExitOrigin(expectedProxyIp, expectedProxyCountry, true);
  const foreignOriginServer = createRealTlsExitOrigin(expectedForeignIp, expectedForeignCountry, false);
  const [proxyOriginPort, foreignOriginPort] = await Promise.all([listen(proxyOriginServer), listen(foreignOriginServer)]);

  const createConnectUpstreamProxy = (targetOriginPort: number) => {
    const srv = http.createServer();
    srv.on('clientError', (_e, sock) => sock.destroy());
    srv.on('connect', (_req, client, head) => {
      allSockets.add(client);
      const up = net.connect(targetOriginPort, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 Connection established\r\n\r\n');
        if (head.length) up.write(head);
        client.pipe(up); up.pipe(client);
      });
      up.on('error', () => client.destroy());
      client.on('error', () => up.destroy()).once('end', () => client.end()).once('close', () => { up.destroy(); allSockets.delete(client); });
    });
    return srv;
  };
  const proxyExitProxyServer = createConnectUpstreamProxy(proxyOriginPort), foreignExitProxyServer = createConnectUpstreamProxy(foreignOriginPort);
  const [proxyExitProxyPort, foreignExitProxyPort] = await Promise.all([listen(proxyExitProxyServer), listen(foreignExitProxyServer)]);

  const upstreamCatalog = writeVergeProfile(path.join(liveRoot, 'upstream-verge'), 'upstream-prof', '独立回归上游订阅', 'upstream-prof.yaml', {
    proxies: [
      { name: '独立主出口节点', type: 'http', server: '127.0.0.1', port: proxyExitProxyPort },
      { name: '独立异国出口节点', type: 'http', server: '127.0.0.1', port: foreignExitProxyPort },
    ],
  });
  const [upstreamPort, directUpstreamPort, baseUpstreamPort, subPort] = await Promise.all([freePort(), freePort(), freePort(), freePort()]);
  const primarySnapshot = upstreamCatalog.capture('upstream-prof', '独立主出口节点');
  const foreignSnapshot = upstreamCatalog.capture('upstream-prof', '独立异国出口节点');

  const relayServer = net.createServer((client) => {
    allSockets.add(client);
    const hit = ++state.relayHits;
    let timer: NodeJS.Timeout | undefined;
    const up = net.connect(baseUpstreamPort, '127.0.0.1');
    client.pipe(up);
    if (state.relayMode === 'delay-target' || state.relayMode === 'delay-target-short') {
      const waitMs = state.relayMode === 'delay-target-short' ? 2400 : 5000;
      up.once('data', (chunk) => { up.pause(); client.write(chunk); timer = setTimeout(() => up.pipe(client), waitMs); });
    } else if (state.relayMode === 'stall-first' && hit === 1) {
      up.once('data', (chunk) => { up.pause(); client.write(chunk); timer = setTimeout(() => { up.destroy(); client.end(); }, 10000); });
    } else up.pipe(client);
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy()).once('close', () => { if (timer) clearTimeout(timer); up.destroy(); allSockets.delete(client); });
  });

  const directDelayServer = net.createServer((client) => {
    allSockets.add(client);
    let timer: NodeJS.Timeout | undefined;
    const up = net.connect(directUpstreamPort, '127.0.0.1');
    client.pipe(up);
    up.once('data', (chunk) => { up.pause(); client.write(chunk); timer = setTimeout(() => up.pipe(client), 2400); }).on('error', () => client.destroy());
    client.on('error', () => up.destroy()).once('close', () => { if (timer) clearTimeout(timer); up.destroy(); allSockets.delete(client); });
  });

  const observedHopTargets = new Set<string>(), observedHopHosts = new Set<string>();
  const connectHopServer = http.createServer();
  connectHopServer.on('clientError', (_e, sock) => sock.destroy()).on('connect', (req, client, head) => {
    allSockets.add(client);
    const target = parseHttpConnectAuthority(req.url), hostHdr = parseHttpHostHeader(typeof req.headers.host === 'string' ? req.headers.host : undefined);
    if (target) observedHopTargets.add(target.host);
    if (hostHdr) observedHopHosts.add(hostHdr);
    if (!target) return void client.destroy();
    const up = net.connect(target.port, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      if (head.length) up.write(head);
      client.pipe(up); up.pipe(client);
    });
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy()).once('end', () => client.end()).once('close', () => { up.destroy(); allSockets.delete(client); });
  });

  const acceptedPassHosts = new Set<string>();
  const countedPassServer = http.createServer();
  countedPassServer.on('clientError', (_e, sock) => sock.destroy()).on('connect', (req, client, head) => {
    allSockets.add(client);
    const target = parseHttpConnectAuthority(req.url);
    let upSock: net.Socket | null = null;
    const upReq = http.request({ host: '127.0.0.1', port: baseUpstreamPort, method: 'CONNECT', path: req.url, agent: false, headers: { Host: req.headers.host || req.url || '' } });
    upReq.once('connect', (upRes, upstream, upHead) => {
      if (client.destroyed || upRes.statusCode !== 200) { upstream.destroy(); client.destroy(); return; }
      upSock = upstream;
      upstream.on('error', () => client.destroy());
      const establish = () => {
        if (client.destroyed || upstream.destroyed) return;
        client.write('HTTP/1.1 200 Connection established\r\n\r\n');
        if (upHead.length) client.write(upHead);
        if (head.length) upstream.write(head);
        client.pipe(upstream); upstream.pipe(client);
        if (target) { acceptedPassHosts.add(target.host); state.onPassHostAccepted?.(); }
      };
      if (target && state.beforePassTunnelReady) {
        upstream.pause();
        state.beforePassTunnelReady(target.host).catch(() => undefined).finally(() => { establish(); upstream.resume(); });
        return;
      }
      establish();
    }).on('error', () => client.destroy()).end();
    client.on('error', () => { upReq.destroy(); upSock?.destroy(); }).once('end', () => client.end()).once('close', () => {
      upReq.destroy(); upSock?.destroy(); allSockets.delete(client);
    });
  });

  const heldDropClients = new Set<Duplex>();
  const holdBeforeTlsServer = http.createServer();
  holdBeforeTlsServer.on('clientError', (_e, sock) => sock.destroy()).on('connect', (_req, client) => {
    allSockets.add(client); heldDropClients.add(client);
    client.on('error', () => client.destroy());
    client.write('HTTP/1.1 200 Connection established\r\n\r\n');
    client.once('end', () => client.end()).once('close', () => { heldDropClients.delete(client); allSockets.delete(client); });
    client.resume();
    state.onHeldDropReady?.();
  });

  const claudeHoldClients = new Set<Duplex>();
  const claudeHoldServer = http.createServer();
  claudeHoldServer.on('clientError', (_e, sock) => sock.destroy()).on('connect', (req, client, head) => {
    allSockets.add(client); claudeHoldClients.add(client);
    let upSock: net.Socket | null = null, releaseTimer: NodeJS.Timeout | undefined;
    const shouldHold = state.holdClaudePrimary;
    let released = !shouldHold;
    const upReq = http.request({ host: '127.0.0.1', port: baseUpstreamPort, method: 'CONNECT', path: req.url, agent: false, headers: { Host: req.headers.host || req.url || 'claude.ai:443' } });
    if (shouldHold) {
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      const buffered: Buffer[] = head.length ? [head] : [];
      const onData = (chunk: Buffer) => buffered.push(chunk);
      client.on('data', onData);
      state.onClaudeHoldReady?.();
      upReq.once('connect', (upRes, upstream, upHead) => {
        if (client.destroyed || upRes.statusCode !== 200) { upstream.destroy(); client.destroy(); return; }
        upSock = upstream; upstream.pause();
        client.off('data', onData);
        for (const c of buffered) upstream.write(c);
        buffered.length = 0;
        client.pipe(upstream);
        releaseTimer = setTimeout(() => { released = true; state.claudeHoldReleasedCount++; if (upHead.length) client.write(upHead); upstream.pipe(client); }, 8500);
        upstream.on('error', () => client.destroy());
      });
    } else {
      upReq.once('connect', (upRes, upstream, upHead) => {
        if (client.destroyed || upRes.statusCode !== 200) { upstream.destroy(); client.destroy(); return; }
        upSock = upstream;
        client.write('HTTP/1.1 200 Connection established\r\n\r\n');
        if (upHead.length) client.write(upHead);
        if (head.length) upstream.write(head);
        client.pipe(upstream); upstream.pipe(client);
        upstream.on('error', () => client.destroy());
      });
    }
    upReq.on('error', () => client.destroy()).end();
    client.on('error', () => { upReq.destroy(); upSock?.destroy(); }).once('end', () => client.end()).once('close', () => {
      if (releaseTimer) clearTimeout(releaseTimer);
      if (shouldHold && !released) state.claudeHoldClosedBeforeReleaseCount++;
      upReq.destroy(); upSock?.destroy(); claudeHoldClients.delete(client); allSockets.delete(client);
    });
  });

  const [relayPort, directDelayPort, connectHopPort, countedPassPort, holdBeforeTlsPort, claudeHoldPort] = await Promise.all([
    listen(relayServer), listen(directDelayServer), listen(connectHopServer), listen(countedPassServer), listen(holdBeforeTlsServer), listen(claudeHoldServer),
  ]);

  const cleanup = async () => {
    state.onPassHostAccepted = state.beforePassTunnelReady = state.onHeldDropReady = state.onClaudeHoldReady = null;
    for (const sock of allSockets) sock.destroy();
    await Promise.all([
      closeServer(relayServer), closeServer(directDelayServer), closeServer(connectHopServer), closeServer(countedPassServer),
      closeServer(holdBeforeTlsServer), closeServer(claudeHoldServer), closeServer(proxyExitProxyServer), closeServer(foreignExitProxyServer),
      closeServer(proxyOriginServer), closeServer(foreignOriginServer),
    ]);
  };

  return {
    expectedProxyIp, expectedProxyDriftedIp, expectedForeignIp, expectedProxyCountry, expectedForeignCountry,
    upstreamPort, directUpstreamPort, baseUpstreamPort, subPort, relayPort, directDelayPort, connectHopPort,
    countedPassPort, holdBeforeTlsPort, claudeHoldPort, primarySnapshot, foreignSnapshot,
    observedHopTargets, observedHopHosts, acceptedPassHosts, heldDropClients, claudeHoldClients, state, cleanup,
  };
}
