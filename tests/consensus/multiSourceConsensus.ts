import assert from 'node:assert/strict';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as yaml from 'js-yaml';
import { ClashMonitor, isLocalPortListening, mihomoRequest, readYaml } from '../../electron/clash';
import { evaluateClaudeNodeProbeSafety, isProbeRegionMismatched, ProbeEngine, resolveAlertActualMismatchFields } from '../../electron/guard';
import { PrivateProxyService } from '../../electron/kernel';
import { requestTextViaProxy } from '../../electron/net';
import { BUILTIN_TRACE_ENDPOINTS, MIN_CONSENSUS_MATCHES, parseTraceResponse, selectProbeEndpointsForTransportHosts, TraceEndpoint } from '../../electron/probe';
import { ConfigStore, GeoIpService, readWindowsLocaleState } from '../../electron/system';
import { getTargetServiceVerificationError } from '../../src/shared/probeValidation';
import { makeNodePickerQualityKey } from '../../src/shared/nodeQuality';
import { isWindowsLocaleMatchingCountry, resolveWindowsTimeZoneForCountry } from '../../src/shared/timezones';
import { createConsensusRelayRig } from './consensusRelayFixtures';
import { closeServer, extractEchoIpFromBody, freePort, readLeaseEndpoint, reloadKernelConfig, root, trackService, until, untrackService, writeVergeProfile } from './testHarness';

export async function verifyMultiSourceConsensus(coreDir: string): Promise<void> {
  const tlsCertPath = process.env.GUARD_TEST_TLS_CERT, tlsKeyPath = process.env.GUARD_TEST_TLS_KEY;
  assert.ok(tlsCertPath && tlsKeyPath && process.env.NODE_EXTRA_CA_CERTS && fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath));
  const tlsCert = fs.readFileSync(tlsCertPath, 'utf8'), tlsKey = fs.readFileSync(tlsKeyPath, 'utf8');

  const liveRoot = path.join(root, 'live-consensus');
  const upstreamService = trackService(new PrivateProxyService(path.join(liveRoot, 'upstream-kernels'), coreDir));
  const subService = trackService(new PrivateProxyService(path.join(liveRoot, 'sub-kernels'), coreDir));
  const geo = new GeoIpService();

  const rig = await createConsensusRelayRig(liveRoot, tlsCert, tlsKey);
  const {
    expectedProxyIp, expectedProxyDriftedIp, expectedForeignIp, expectedProxyCountry, expectedForeignCountry,
    upstreamPort, directUpstreamPort, baseUpstreamPort, subPort, relayPort, directDelayPort, connectHopPort,
    countedPassPort, holdBeforeTlsPort, claudeHoldPort, primarySnapshot, foreignSnapshot,
    observedHopTargets, observedHopHosts, acceptedPassHosts, heldDropClients, claudeHoldClients,
  } = rig;

  let subEngine: ProbeEngine | null = null;
  let onSubGeoLookup: ((countryCode: string) => void) | null = null;
  try {
    await upstreamService.channels.claude.select(primarySnapshot, upstreamPort);
    assert.equal(upstreamService.channels.claude.getState().phase, 'ready');

    const upLease = readLeaseEndpoint(path.join(liveRoot, 'upstream-kernels', 'claude')), upBaseCfg = readYaml(upLease.configPath);
    const upProxies = Array.isArray(upBaseCfg.proxies) ? (upBaseCfg.proxies as Array<Record<string, unknown>>) : [];
    const upHosts = (upBaseCfg.hosts && typeof upBaseCfg.hosts === 'object' ? upBaseCfg.hosts : {}) as Record<string, unknown>;
    const outboundGroup = 'guard-selected-outbound', foreignTarget = foreignSnapshot.nodeName;
    const extraForeignProxies = foreignSnapshot.proxies.map((p) => ({ ...p })), extraForeignHosts = { ...foreignSnapshot.hosts };

    const makeUpstreamConfig = (rules: string[], defaultTarget = outboundGroup) => yaml.dump({
      ...upBaseCfg,
      hosts: { ...upHosts, ...extraForeignHosts },
      listeners: [
        { name: 'test-base-upstream', type: 'mixed', port: baseUpstreamPort, listen: '127.0.0.1', proxy: outboundGroup },
        { name: 'test-direct-upstream', type: 'mixed', port: directUpstreamPort, listen: '127.0.0.1', proxy: foreignTarget },
      ],
      proxies: [
        ...upProxies, ...extraForeignProxies,
        { name: 'test-delay', type: 'http', server: '127.0.0.1', port: relayPort },
        { name: 'test-direct-delay', type: 'http', server: '127.0.0.1', port: directDelayPort },
        { name: 'test-counted-pass', type: 'http', server: '127.0.0.1', port: countedPassPort },
        { name: 'test-hold-drop', type: 'http', server: '127.0.0.1', port: holdBeforeTlsPort },
        { name: 'test-claude-hold', type: 'http', server: '127.0.0.1', port: claudeHoldPort },
      ],
      rules: [...rules, `MATCH,${defaultTarget}`],
    });

    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    const claudeTraceRaw = await requestTextViaProxy('https://claude.ai/cdn-cgi/trace', `http://127.0.0.1:${upstreamPort}`, 12000);
    const parsedClaudeTrace = parseTraceResponse(claudeTraceRaw, 'cf-trace');
    const proxyExitIp = extractEchoIpFromBody(claudeTraceRaw, 'cf-trace');
    const discoveryGeo = new GeoIpService();
    const proxyCountry = (await discoveryGeo.resolveCountryStrict(proxyExitIp, { proxyUrl: `http://127.0.0.1:${upstreamPort}`, knownLoc: parsedClaudeTrace.loc })).countryCode;
    assert.equal(proxyExitIp, expectedProxyIp);
    assert.equal(proxyCountry, expectedProxyCountry);
    console.log(`独立回归上游节点就绪，主出口：${proxyExitIp} (${proxyCountry})，异国出口：${expectedForeignIp} (${expectedForeignCountry})`);

    const directCandidates = (await Promise.all(BUILTIN_TRACE_ENDPOINTS.map(async (ep) => {
      try {
        const raw = await requestTextViaProxy(ep.url, `http://127.0.0.1:${directUpstreamPort}`, 5000);
        const parsed = parseTraceResponse(raw, ep.format);
        const echoIp = extractEchoIpFromBody(raw, ep.format);
        if (!echoIp) return null;
        const resolvedGeo = await discoveryGeo.resolveCountryStrict(echoIp, { proxyUrl: `http://127.0.0.1:${directUpstreamPort}`, knownLoc: parsed.loc });
        return resolvedGeo.countryCode !== proxyCountry ? { endpoint: ep, host: new URL(ep.url).hostname, countryCode: resolvedGeo.countryCode } : null;
      } catch { return null; }
    }))).filter((i): i is { endpoint: TraceEndpoint; host: string; countryCode: string } => i !== null);
    assert.ok(directCandidates.length >= 2);
    const [direct1, direct2] = directCandidates;
    const proxySideEndpoints = BUILTIN_TRACE_ENDPOINTS.filter((ep) => ep.registrableDomain !== direct1.endpoint.registrableDomain && ep.registrableDomain !== direct2.endpoint.registrableDomain);
    assert.ok(proxySideEndpoints.length >= MIN_CONSENSUS_MATCHES);

    const keptTwoPair = [direct1.endpoint, proxySideEndpoints[0]];
    const excludedThreeDomains = BUILTIN_TRACE_ENDPOINTS.filter((ep) => !keptTwoPair.some((k) => k.registrableDomain === ep.registrableDomain)).map((ep) => ep.registrableDomain);
    const fourKeptSet = new Set([direct1.endpoint.registrableDomain, direct2.endpoint.registrableDomain, proxySideEndpoints[0].registrableDomain, proxySideEndpoints[1].registrableDomain]);
    const fifthExcludedDomain = BUILTIN_TRACE_ENDPOINTS.find((ep) => !fourKeptSet.has(ep.registrableDomain))!.registrableDomain;
    const singleKeptDomain = proxySideEndpoints[0].registrableDomain;
    const allFiveOrdered = [singleKeptDomain, ...BUILTIN_TRACE_ENDPOINTS.map((ep) => ep.registrableDomain).filter((d) => d !== singleKeptDomain)];

    const subVergeDir = path.join(liveRoot, 'sub-verge');
    const subCat = writeVergeProfile(subVergeDir, 'reduced-prof', '受限源测试订阅', 'reduced-prof.yaml', {
      hosts: Object.fromEntries(allFiveOrdered.map((d) => [`hop.${d}`, '127.0.0.1'])),
      proxies: [
        { name: '五源标准节点', type: 'http', server: '127.0.0.1', port: upstreamPort },
        { name: '节点质量跳IP观测节点', type: 'http', server: '127.0.0.1', port: upstreamPort },
        { name: '受限前置跳板', type: 'http', server: `hop.${excludedThreeDomains[2]}`, port: connectHopPort, headers: { Host: `edge.${excludedThreeDomains[1]}` } },
        { name: '双源受限节点', type: 'http', server: `hop.${excludedThreeDomains[0]}`, port: upstreamPort, 'dialer-proxy': '受限前置跳板' },
        { name: '四源复核节点', type: 'http', server: `hop.${fifthExcludedDomain}`, port: upstreamPort },
        { name: '单源跳板-2', type: 'http', server: `hop.${allFiveOrdered[4]}`, port: connectHopPort, headers: { Host: `edge.${allFiveOrdered[3]}` } },
        { name: '单源跳板-1', type: 'http', server: `hop.${allFiveOrdered[2]}`, port: connectHopPort, headers: { Host: `edge.${allFiveOrdered[1]}` }, 'dialer-proxy': '单源跳板-2' },
        { name: '单源受限节点', type: 'http', server: '127.0.0.1', port: upstreamPort, 'dialer-proxy': '单源跳板-1' },
        { name: '全重合零源可达节点', type: 'http', server: `hop.${allFiveOrdered[0]}`, port: upstreamPort, 'dialer-proxy': '单源跳板-1' },
      ],
    });

    const subStore = new ConfigStore();
    subStore.update({
      selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null,
      antigravityClashNode: null, antigravityClashProfileUid: null, antigravityClashProfileName: null,
      claudeExclusiveGuard: false, claudeForceIpv4: false,
    });
    const trackedGeo = new Proxy(geo, {
      get(target, prop, receiver) {
        const val = Reflect.get(target, prop, receiver);
        if (prop === 'resolveCountryStrict' && typeof val === 'function') {
          return async (...args: unknown[]) => {
            const res = await (val as (...a: unknown[]) => Promise<{ countryCode: string; countryName: string }>).apply(target, args);
            onSubGeoLookup?.(res.countryCode);
            return res;
          };
        }
        return typeof val === 'function' ? val.bind(target) : val;
      },
    });
    subEngine = new ProbeEngine(subStore, trackedGeo, new ClashMonitor(subVergeDir), subService);

    const setSyntheticLocale = (eng: ProbeEngine, cc: string, fallbackTz: string) => {
      const tz = resolveWindowsTimeZoneForCountry(cc).windowsTimeZoneId || fallbackTz;
      eng.winLocale = { timeZoneId: tz, timeZoneDisplayName: tz, regionCode: cc, regionName: cc };
    };
    const bindSubNode = async (nodeName: string) => {
      subStore.update({ selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null, claudeExclusiveGuard: false });
      await subService.channels.claude.select(subCat.capture('reduced-prof', nodeName), subPort);
      assert.equal(subService.channels.claude.getState().phase, 'ready');
      subStore.update({ selectedClashNode: nodeName, selectedClashProfileUid: 'reduced-prof', selectedClashProfileName: '受限源测试订阅', dedicatedProxyPort: subPort, claudeExclusiveGuard: false });
    };

    // (0) 前 3 个转发探测源全部挂起时，第 4/5 源仍可验证通过
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,ipv4.icanhazip.com,REJECT-DROP', 'DOMAIN,checkip.amazonaws.com,REJECT-DROP', 'DOMAIN,api.ipify.org,REJECT-DROP']));
    await bindSubNode('五源标准节点');
    assert.equal(subService.channels.claude.getState().verificationError, null);

    // (0b–0e) Antigravity Google 校验、停止取消、端口冲突重测与送中/NotebookLM 校验
    const agLivePort = await freePort();
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN-SUFFIX,youtube.com,test-hold-drop', 'DOMAIN-SUFFIX,google.com,test-hold-drop']));
    await subService.channels.antigravity.select(subCat.capture('reduced-prof', '五源标准节点'), agLivePort);
    assert.equal(subService.channels.antigravity.getState().phase, 'ready');
    heldDropClients.clear();
    try {
      const makeAgEngine = () => {
        const s = new ConfigStore();
        s.update({ selectedClashNode: null, selectedClashProfileUid: null, selectedClashProfileName: null, antigravityClashNode: '五源标准节点', antigravityClashProfileUid: 'reduced-prof', antigravityClashProfileName: '受限源测试订阅', antigravityDedicatedPort: agLivePort, claudeExclusiveGuard: false });
        return new ProbeEngine(s, geo, new ClashMonitor(subVergeDir), subService);
      };
      const agLiveEngine = makeAgEngine(), agGoogleProbeTask = agLiveEngine.probeAntigravityNodeNow();
      await until(() => heldDropClients.size >= 1, 8000, 30);
      const googleStopAt = Date.now();
      agLiveEngine.stop();
      await agGoogleProbeTask;
      assert.ok(Date.now() - googleStopAt < 2000);
      await until(() => heldDropClients.size === 0, 1000, 20);

      rig.state.claudeHoldReleasedCount = rig.state.claudeHoldClosedBeforeReleaseCount = 0;
      rig.state.holdClaudePrimary = true;
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN-SUFFIX,youtube.com,test-claude-hold', 'DOMAIN-SUFFIX,google.com,test-claude-hold']));
      const agConflictEngine = makeAgEngine();
      const agSubLease = readLeaseEndpoint(path.join(liveRoot, 'sub-kernels', 'antigravity'));
      const agConflictHijacker = net.createServer((s) => s.destroy());
      try {
        const agConflictProbeTask = agConflictEngine.probeAntigravityNodeNow();
        await until(() => claudeHoldClients.size >= 1, 8000, 30);
        await mihomoRequest(agSubLease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
        await until(async () => !(await isLocalPortListening(agLivePort)), 3000, 30);
        agConflictHijacker.listen(agLivePort, '127.0.0.1');
        await once(agConflictHijacker, 'listening');
        assert.equal(await subService.channels.antigravity.recoverListenerIfNeeded(), 'failed');
        assert.equal(subService.channels.antigravity.getState().phase, 'error');

        await agConflictProbeTask;
        await until(() => claudeHoldClients.size === 0, 1500, 20);
        assert.equal(rig.state.claudeHoldReleasedCount, 0);
        assert.ok(rig.state.claudeHoldClosedBeforeReleaseCount >= 1);
        const conflictSnap = agConflictEngine.getSnapshot();
        assert.equal(conflictSnap.antigravityState.nodeProbe, null);
        assert.match(conflictSnap.antigravityState.nodeProbeError || '', /监听归属/);

        rig.state.holdClaudePrimary = false;
        await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
        await closeServer(agConflictHijacker);
        assert.equal(await subService.channels.antigravity.recoverListenerIfNeeded(), 'rebound');
        await until(() => Boolean(agConflictEngine.getSnapshot().antigravityState.nodeProbe?.googleCountryCode) && agConflictEngine.getSnapshot().antigravityState.nodeProbeError === null, 8000, 50);
        const recoveredAgSnap = agConflictEngine.getSnapshot();
        assert.equal(recoveredAgSnap.antigravityState.nodeProbe?.countryCode, proxyCountry);
        assert.equal(recoveredAgSnap.antigravityState.nodeProbe?.googleCountryCode, proxyCountry);

        // (0d) 重新绑定端口但上游仍不可达时不得清除 verificationError
        await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(BUILTIN_TRACE_ENDPOINTS.map((ep) => `DOMAIN,${new URL(ep.url).hostname},REJECT`)));
        await mihomoRequest(agSubLease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
        await until(async () => !(await isLocalPortListening(agLivePort)), 3000, 30);
        assert.equal(await subService.channels.antigravity.recoverListenerIfNeeded(), 'rebound');
        assert.equal(subService.channels.antigravity.getState().phase, 'ready');
        assert.match(subService.channels.antigravity.getState().verificationError || '', /专属代理请求失败/);
        assert.equal(agConflictEngine.getSnapshot().antigravityState.canLaunch, false);
        await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
        await until(() => subService.channels.antigravity.getState().verificationError === null, 8000, 80);

        // (0e) Antigravity Google 送中与 NotebookLM 域名迁移/地区受限检测
        try {
          rig.state.proxyGoogleHkRedirectFollowHits = rig.state.proxyNotebookDomainMigrationHits = 0;
          rig.state.proxyGoogleMode = 'cn-songzhong-hkredirect';
          const songzhongProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(songzhongProbe?.countryCode, proxyCountry);
          assert.equal(songzhongProbe?.googleCountryCode, 'CN');
          assert.equal(songzhongProbe?.googleAiSupported, false);
          assert.match(songzhongProbe?.regionMismatchDetail || '', /CN/);
          assert.match(songzhongProbe?.regionMismatchDetail || '', /NotebookLM.*不受支持/);
          assert.equal(rig.state.proxyGoogleHkRedirectFollowHits, 0);
          assert.ok(getTargetServiceVerificationError(songzhongProbe, 'antigravity'));

          rig.state.proxyGoogleHkRedirectFollowHits = 0;
          rig.state.proxyGoogleMode = 'cn-songzhong-hkredirect-yt-fallback-us';
          const hkWinsProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(hkWinsProbe?.countryCode, proxyCountry);
          assert.equal(hkWinsProbe?.googleCountryCode, 'CN');
          assert.equal(hkWinsProbe?.googleAiSupported, false);
          assert.equal(rig.state.proxyGoogleHkRedirectFollowHits, 0);

          rig.state.proxyGoogleMode = 'cn-songzhong-yt-protobuf-only';
          const protoProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(protoProbe?.googleCountryCode, 'CN');
          assert.match(protoProbe?.regionMismatchDetail || '', /CN/);

          rig.state.proxyNotebookDomainMigrationHits = 0;
          rig.state.proxyGoogleMode = 'same-country-ai-unsupported';
          const aiUnsupProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(aiUnsupProbe?.countryCode, proxyCountry);
          assert.equal(aiUnsupProbe?.googleCountryCode, proxyCountry);
          assert.equal(aiUnsupProbe?.googleAiSupported, false);
          assert.ok(rig.state.proxyNotebookDomainMigrationHits >= 1);
          assert.match(aiUnsupProbe?.regionMismatchDetail || '', /NotebookLM.*不受支持/);
          assert.ok(getTargetServiceVerificationError(aiUnsupProbe, 'antigravity'));

          rig.state.proxyNotebookDomainMigrationHits = 0;
          rig.state.proxyGoogleMode = 'cross-region-ai-supported';
          const crossRegionOkProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(crossRegionOkProbe?.countryCode, 'US');
          assert.equal(crossRegionOkProbe?.googleCountryCode, 'US');
          assert.equal(crossRegionOkProbe?.googleAiSupported, true);
          assert.equal(crossRegionOkProbe?.regionMismatchDetail, null);
          assert.equal(getTargetServiceVerificationError(crossRegionOkProbe, 'antigravity'), null);

          rig.state.proxyGoogleMode = 'cross-region-ai-unconfirmed';
          const crossRegionUnconfirmedProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(crossRegionUnconfirmedProbe?.countryCode, proxyCountry);
          assert.equal(crossRegionUnconfirmedProbe?.googleCountryCode, 'US');
          assert.equal(crossRegionUnconfirmedProbe?.googleAiSupported, undefined);
          assert.match(crossRegionUnconfirmedProbe?.regionMismatchDetail || '', /广播 IP/);
          assert.doesNotMatch(crossRegionUnconfirmedProbe?.regionMismatchDetail || '', /送中/);

          // Cloudflare 不可用时，Antigravity 不调用第三方 GeoIP，直接以 Google 实测地区为准（消除广播 IP 误判）
          const geoHitsBeforeAgCfOff = rig.state.onlineGeoLookupHits;
          rig.state.proxyCloudflareDisabled = true;
          rig.state.onlineGeoMode = 'broadcast-stale-il';
          rig.state.proxyGoogleMode = 'normal';
          const cfOffBroadcastProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(rig.state.onlineGeoLookupHits, geoHitsBeforeAgCfOff, 'Antigravity 探测不得调用第三方在线 GeoIP');
          assert.equal(cfOffBroadcastProbe?.countryCode, proxyCountry);
          assert.equal(cfOffBroadcastProbe?.googleCountryCode, proxyCountry);
          assert.equal(cfOffBroadcastProbe?.googleAiSupported, true);
          assert.equal(cfOffBroadcastProbe?.regionMismatchDetail, null);
          rig.state.proxyCloudflareDisabled = false;
          rig.state.onlineGeoMode = 'normal';

          // Cloudflare 与 Google 地区均失败但 NotebookLM 可用时，须 Fail-Closed 标为地区未确认，且轻量轮询不得复用该未知地区
          rig.state.proxyCloudflareDisabled = true;
          rig.state.proxyGoogleMode = 'all-region-failed-ai-ok';
          const unknownRegionProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(unknownRegionProbe?.countryCode, 'UNKNOWN');
          assert.equal(unknownRegionProbe?.googleCountryCode, undefined);
          assert.equal(unknownRegionProbe?.googleAiSupported, true);
          assert.match(unknownRegionProbe?.regionMismatchDetail || '', /未能确认/);
          assert.ok(getTargetServiceVerificationError(unknownRegionProbe, 'antigravity'));

          rig.state.proxyCloudflareDisabled = false;
          rig.state.proxyGoogleMode = 'normal';
          const recoveredFromUnknown = (await agConflictEngine.antigravity.probeNodeNow({ lightweight: true })).antigravityState.nodeProbe;
          assert.equal(recoveredFromUnknown?.countryCode, proxyCountry);
          assert.equal(recoveredFromUnknown?.googleCountryCode, proxyCountry);
          assert.equal(recoveredFromUnknown?.regionMismatchDetail, null);

          rig.state.proxyNotebookDomainMigrationHits = 0;
          rig.state.proxyGoogleMode = 'normal';
          const cleanProbe = (await agConflictEngine.probeAntigravityNodeNow()).antigravityState.nodeProbe;
          assert.equal(cleanProbe?.countryCode, proxyCountry);
          assert.equal(cleanProbe?.googleCountryCode, proxyCountry);
          assert.equal(cleanProbe?.googleAiSupported, true);
          assert.ok(rig.state.proxyNotebookDomainMigrationHits >= 1);
          assert.equal(cleanProbe?.regionMismatchDetail, null);
          assert.equal(getTargetServiceVerificationError(cleanProbe, 'antigravity'), null);
        } finally {
          rig.state.proxyGoogleMode = 'normal';
          rig.state.proxyCloudflareDisabled = false;
          rig.state.onlineGeoMode = 'normal';
          rig.state.proxyGoogleHkRedirectFollowHits = rig.state.proxyNotebookDomainMigrationHits = 0;
        }
      } finally {
        rig.state.holdClaudePrimary = false;
        agConflictEngine.stop();
        await closeServer(agConflictHijacker);
      }
    } finally {
      for (const s of heldDropClients) s.destroy();
      heldDropClients.clear();
      subStore.update({ antigravityClashNode: null, antigravityClashProfileUid: null, antigravityClashProfileName: null });
      await subService.channels.antigravity.select(null, agLivePort);
      await bindSubNode('五源标准节点');
    }

    // (1a) 错峰对冲绕过首连卡死
    rig.state.relayMode = 'stall-first'; rig.state.relayHits = 0;
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,test-delay']));
    const hedgeStart = Date.now(), hedgedSnap = await subEngine.probeClaudeNodeNow('验证 Claude 慢连接错峰对冲', true);
    const hedgedProbe = hedgedSnap.claudeState.nodeProbe;
    assert.ok(hedgedProbe && getTargetServiceVerificationError(hedgedProbe, 'claude') === null);
    assert.ok(rig.state.relayHits >= 2);
    const claudeOffset = hedgedProbe.claudeTraceCheckedAt! - hedgeStart;
    assert.ok(claudeOffset >= 2700 && claudeOffset < 9500);

    // (1a-1) 校验 Claude trace 响应内容后再取消备用请求，保留部分结果判定 IP 漂移与在途系统区域刷新
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    try {
      rig.state.proxyClaudeTraceMode = 'bad-first-then-ok'; rig.state.proxyClaudeTraceHits = 0;
      const badFirstProbe = (await subEngine.probeClaudeNodeNow('首路无效正文不取消有效对冲', true)).claudeState.nodeProbe;
      assert.ok(badFirstProbe && getTargetServiceVerificationError(badFirstProbe, 'claude') === null);
      assert.ok(rig.state.proxyClaudeTraceHits >= 2);
      assert.equal(badFirstProbe.claudeTraceIp, proxyExitIp);

      rig.state.proxyClaudeTraceMode = 'loc-xx-then-fail'; rig.state.proxyClaudeTraceHits = 0;
      const partialProbe = (await subEngine.probeClaudeNodeNow('保留含 IP 的部分结果', true)).claudeState.nodeProbe;
      assert.ok(partialProbe && rig.state.proxyClaudeTraceHits >= 2);
      assert.equal(partialProbe.claudeTraceIp, expectedForeignIp);
      assert.equal(partialProbe.claudeTraceCountryCode, expectedForeignCountry);
      assert.match(partialProbe.claudeTraceError || '', /未解析到有效国家\/地区代码/);
      assert.equal(evaluateClaudeNodeProbeSafety(partialProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: proxyExitIp })?.alertType, 'ip-change');

      const savedWinLocale = { ...subEngine.winLocale };
      try {
        setSyntheticLocale(subEngine, proxyCountry, savedWinLocale.timeZoneId);
        subStore.update({ claudeLockExitIp: true, claudeExclusiveGuard: false });
        subEngine.claude.sessionInitialIp = proxyExitIp;
        rig.state.proxyClaudeTraceMode = 'drift-loc-xx-then-old-ok'; rig.state.proxyClaudeTraceHits = 0;
        rig.state.onlineGeoDelayMs = 3500;
        const driftHitsBefore = rig.state.onlineGeoLookupHits, driftStartedAt = Date.now();
        try {
          const confirmedDriftSnap = await subEngine.probeClaudeNodeNow('首路部分结果已确认 IP 漂移不得被覆盖', true);
          assert.equal(confirmedDriftSnap.claudeState.nodeProbe?.claudeTraceIp, expectedProxyDriftedIp);
          assert.equal(rig.state.proxyClaudeTraceHits, 1);
          assert.ok(Date.now() - driftStartedAt < 2500, '已确认 IP 漂移时须在在线 GeoIP 查询与对冲延迟前立即短路');
          assert.equal(rig.state.onlineGeoLookupHits, driftHitsBefore, '已短路确认 IP 漂移时不得等待额外在线 GeoIP 查询');
          const driftSafety = subEngine.evaluateClaudeSafety(true);
          assert.equal(driftSafety.alertType, 'ip-change');
          assert.equal(driftSafety.expectedIp, proxyExitIp);
          assert.equal(driftSafety.actualIp, expectedProxyDriftedIp);
        } finally { rig.state.onlineGeoDelayMs = 0; }

        const activeSubEngine = subEngine, realHostLocale = await readWindowsLocaleState();
        const foreignViolatesHost = !isWindowsLocaleMatchingCountry(realHostLocale.timeZoneId, realHostLocale.regionCode, rig.expectedForeignCountry);
        const preRefreshCountry = foreignViolatesHost ? rig.expectedForeignCountry : proxyCountry;
        const expectedViolatingIp = foreignViolatesHost ? expectedForeignIp : proxyExitIp;
        activeSubEngine.claude.sessionInitialIp = null;
        activeSubEngine.claude.running = true;
        setSyntheticLocale(activeSubEngine, preRefreshCountry, realHostLocale.timeZoneId);
        rig.state.proxyClaudeTraceMode = foreignViolatesHost ? 'foreign-loc-xx-then-proxy-ok' : 'proxy-loc-xx-then-foreign-ok';
        rig.state.proxyClaudeTraceHits = 0;
        rig.state.onProxyClaudeTraceHit1 = () => { activeSubEngine.winLocale = realHostLocale; };
        try {
          const localeRefreshSnap = await subEngine.probeClaudeNodeNow('探测期间刷新真实系统区域后首路异国出口立即判定', true);
          assert.equal(localeRefreshSnap.claudeState.nodeProbe?.claudeTraceIp, expectedViolatingIp);
          assert.equal(rig.state.proxyClaudeTraceHits, 1);
          const localeRefreshSafety = subEngine.evaluateClaudeSafety(true);
          assert.equal(localeRefreshSafety.safe, false);
          assert.equal(localeRefreshSafety.alertType, 'locale-mismatch');
        } finally { rig.state.onProxyClaudeTraceHit1 = null; subEngine.claude.running = false; }
      } finally {
        subEngine.claude.sessionInitialIp = null;
        subEngine.claude.running = false;
        subEngine.winLocale = savedWinLocale;
      }
    } finally { rig.state.proxyClaudeTraceMode = 'normal'; rig.state.proxyClaudeTraceHits = 0; }

    // (1a-2) 全部常规探测源均阻断但 claude.ai 可达
    const allGeneralHosts = BUILTIN_TRACE_ENDPOINTS.map((ep) => new URL(ep.url).hostname);
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(allGeneralHosts.map((h) => `DOMAIN,${h},REJECT-DROP`)));
    const allGeneralFailStart = Date.now(), allGeneralFailSnap = await subEngine.probeClaudeNodeNow('全部常规源失败时保留 Claude IP 漂移检测', true);
    assert.ok(Date.now() - allGeneralFailStart < 15000);
    const claudeOnlyProbe = allGeneralFailSnap.claudeState.nodeProbe!;
    assert.ok(claudeOnlyProbe && claudeOnlyProbe.claudeTraceIp);
    assert.equal(allGeneralFailSnap.claudeState.canLaunch, false);
    assert.equal(claudeOnlyProbe.claudeTraceCountryCode, proxyCountry);
    assert.match(claudeOnlyProbe.claudeTraceError || '', /常规出口探测均不可达/);
    assert.equal(isProbeRegionMismatched(claudeOnlyProbe), false);
    assert.equal(evaluateClaudeNodeProbeSafety(claudeOnlyProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: claudeOnlyProbe.claudeTraceIp })?.alertType, 'verification-unavailable');
    const driftedIpCheck = evaluateClaudeNodeProbeSafety(claudeOnlyProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: '198.51.100.77' });
    assert.equal(driftedIpCheck?.alertType, 'ip-change');
    assert.equal(driftedIpCheck?.actualIp, claudeOnlyProbe.claudeTraceIp);
    assert.equal(resolveAlertActualMismatchFields({ isClaudeSource: true, alertType: 'ip-change', expectedCode: proxyCountry, explicitActualIp: claudeOnlyProbe.claudeTraceIp, refProbe: claudeOnlyProbe }).actualCode, proxyCountry);

    // (1a-3) 已确认 Claude 出口 IP 漂移时，即使常规源缺失且端口可重绑也不得进入下一轮丢弃漂移
    const subDriftLease = readLeaseEndpoint(path.join(liveRoot, 'sub-kernels', 'claude')), prevWinLocale = { ...subEngine.winLocale };
    let droppedPortAfterClaudeDrift = false, driftReadyCount = 0;
    const onDriftReady = () => driftReadyCount++;
    subService.channels.claude.on('ready', onDriftReady);
    rig.state.beforePassTunnelReady = async (host) => {
      if (droppedPortAfterClaudeDrift || host !== 'claude.ai') return;
      droppedPortAfterClaudeDrift = true;
      await delay(80);
      await mihomoRequest(subDriftLease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
      await until(async () => !(await isLocalPortListening(subPort)), 2000, 25);
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,REJECT', ...allGeneralHosts.map((h) => `DOMAIN,${h},REJECT-DROP`)]));
    };
    try {
      setSyntheticLocale(subEngine, proxyCountry, prevWinLocale.timeZoneId);
      subStore.update({ claudeLockExitIp: true, claudeExclusiveGuard: false });
      subEngine.claude.sessionInitialIp = '198.51.100.77';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,test-counted-pass', ...allGeneralHosts.map((h) => `DOMAIN,${h},REJECT-DROP`)]));
      const driftNoRetrySnap = await subEngine.probeClaudeNodeNow('常规源缺失且端口可重绑时不得丢弃已确认 IP 漂移', true);
      assert.equal(droppedPortAfterClaudeDrift, true);
      assert.equal(await isLocalPortListening(subPort), false);
      assert.equal(driftReadyCount, 0);
      const observedDriftedIp = driftNoRetrySnap.claudeState.nodeProbe?.claudeTraceIp;
      assert.ok(observedDriftedIp && observedDriftedIp !== '198.51.100.77');
      const liveSafety = subEngine.evaluateClaudeSafety(true);
      assert.equal(liveSafety.alertType, 'ip-change');
      assert.equal(liveSafety.expectedIp, '198.51.100.77');
      assert.equal(liveSafety.actualIp, observedDriftedIp);
    } finally {
      rig.state.beforePassTunnelReady = null;
      subService.channels.claude.off('ready', onDriftReady);
      subEngine.claude.sessionInitialIp = null;
      subEngine.winLocale = prevWinLocale;
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
      assert.equal(await subService.channels.claude.recoverListenerIfNeeded(), 'rebound');
    }

    // (1a-4) 全重合零常规源链式节点仍检 Claude 实际出口
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    await bindSubNode('全重合零源可达节点');
    assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, subService.channels.claude.getBoundTransportHosts()).length, 0);
    try {
      const zeroReachableSnap = await subEngine.probeClaudeNodeNow('零常规源链式节点仍检 Claude 实际出口', true);
      const zeroReachableProbe = zeroReachableSnap.claudeState.nodeProbe!;
      assert.equal(zeroReachableSnap.claudeState.canLaunch, false);
      assert.ok(zeroReachableProbe);
      assert.equal(zeroReachableProbe.countryCode, 'UNKNOWN');
      assert.equal(zeroReachableProbe.claudeTraceIp, proxyExitIp);
      assert.equal(zeroReachableProbe.claudeTraceCountryCode, proxyCountry);
      assert.match(zeroReachableProbe.claudeTraceError || '', /传输层域名重合/);

      setSyntheticLocale(subEngine, expectedForeignCountry, prevWinLocale.timeZoneId);
      assert.equal(subEngine.evaluateClaudeSafety(false).alertType, 'locale-mismatch');

      setSyntheticLocale(subEngine, proxyCountry, prevWinLocale.timeZoneId);
      subStore.update({ claudeLockExitIp: true, claudeExclusiveGuard: false });
      subEngine.claude.sessionInitialIp = '198.51.100.77';
      const zeroIpDrift = subEngine.evaluateClaudeSafety(false);
      assert.equal(zeroIpDrift.alertType, 'ip-change');
      assert.equal(zeroIpDrift.actualIp, proxyExitIp);

      subEngine.claude.sessionInitialIp = proxyExitIp;
      assert.equal(subEngine.evaluateClaudeSafety(false).alertType, 'verification-unavailable');
    } finally {
      subEngine.claude.sessionInitialIp = null;
      subEngine.winLocale = prevWinLocale;
      await bindSubNode('五源标准节点');
    }

    // (1b) 单探测源被旁路至异国，其余 >=2 个独立主域与 Claude 一致 -> 共识通过
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${foreignTarget}`]));
    const singleOutlierProbe = (await subEngine.probeClaudeNodeNow('验证单源旁路多主域共识', true)).claudeState.nodeProbe!;
    assert.ok(singleOutlierProbe);
    assert.equal(getTargetServiceVerificationError(singleOutlierProbe, 'claude'), null);
    assert.equal(isProbeRegionMismatched(singleOutlierProbe), false);
    assert.equal(singleOutlierProbe.countryCode, proxyCountry);
    assert.equal((await geo.resolveCountryStrict(singleOutlierProbe.ip, { proxyUrl: `http://127.0.0.1:${upstreamPort}` })).countryCode, proxyCountry);

    // (1c) 单探测源异常且其余复核源全部断流 -> Fail-Closed
    const otherHosts = BUILTIN_TRACE_ENDPOINTS.filter((ep) => ep.registrableDomain !== direct1.endpoint.registrableDomain).map((ep) => new URL(ep.url).hostname);
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${foreignTarget}`, ...otherHosts.map((h) => `DOMAIN,${h},REJECT-DROP`)]));
    const inconclusiveSnap = await subEngine.probeClaudeNodeNow('单源异常其余源断流', true);
    assert.equal(inconclusiveSnap.claudeState.nodeProbe, null);
    assert.equal(inconclusiveSnap.claudeState.canLaunch, false);
    assert.match(inconclusiveSnap.claudeState.nodeProbeError || '', /常规出口复核未完成/);

    // (1d) 异国常规源先回 + Claude 校验失败 -> claudeTraceError 存在、绝不判为 mismatch
    rig.state.relayMode = 'delay-target-short';
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${foreignTarget}`, ...otherHosts.map((h) => `DOMAIN,${h},test-delay`), 'DOMAIN,claude.ai,REJECT']));
    const traceErrProbe = (await subEngine.probeClaudeNodeNow('异国源先回叠加 Claude 失败', true)).claudeState.nodeProbe!;
    assert.ok(traceErrProbe?.claudeTraceError);
    assert.equal(traceErrProbe.countryCode, direct1.countryCode);
    assert.equal(isProbeRegionMismatched(traceErrProbe), false);
    assert.equal(evaluateClaudeNodeProbeSafety(traceErrProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: proxyExitIp })?.alertType, 'verification-unavailable');

    // (1d-2) 单异国旁路源先回 + 同国 Claude 出口 IP 漂移提前中止
    try {
      setSyntheticLocale(subEngine, proxyCountry, prevWinLocale.timeZoneId);
      subStore.update({ claudeLockExitIp: true, claudeExclusiveGuard: false });
      subEngine.claude.sessionInitialIp = '198.51.100.88';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${foreignTarget}`, ...otherHosts.map((h) => `DOMAIN,${h},test-delay`)]));
      const earlyDriftProbe = (await subEngine.probeClaudeNodeNow('单源旁路叠加同国 IP 漂移提前中止', true)).claudeState.nodeProbe!;
      assert.ok(earlyDriftProbe);
      assert.equal(isProbeRegionMismatched(earlyDriftProbe), false);
      assert.notEqual(earlyDriftProbe.countryCode, direct1.countryCode);
      assert.equal(evaluateClaudeNodeProbeSafety(earlyDriftProbe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: '198.51.100.88' })?.alertType, 'ip-change');
    } finally { subEngine.claude.sessionInitialIp = null; subEngine.winLocale = prevWinLocale; }

    // (1e) 跨国分流双序验证 + 告警同源配对校验
    const proxySideHosts = proxySideEndpoints.map((ep) => new URL(ep.url).hostname);
    rig.state.relayMode = 'delay-target-short';
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},test-direct-delay`, `DOMAIN,${direct2.host},test-direct-delay`]));
    const order1Start = Date.now(), order1Probe = (await subEngine.probeClaudeNodeNow('跨国分流顺序一', true)).claudeState.nodeProbe!;
    assert.ok(Date.now() - order1Start >= 2100);
    assert.ok(order1Probe?.regionMismatchDetail && isProbeRegionMismatched(order1Probe));
    assert.equal(evaluateClaudeNodeProbeSafety(order1Probe, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: order1Probe.claudeTraceIp })?.alertType, 'mismatch');
    const order1Alert = resolveAlertActualMismatchFields({ isClaudeSource: true, alertType: 'mismatch', expectedCode: proxyCountry, refProbe: order1Probe });
    assert.equal(order1Alert.actualCode, direct1.countryCode);
    assert.ok(order1Alert.actualIp && order1Alert.actualIp !== order1Probe.claudeTraceIp);
    assert.equal((await geo.resolveCountryStrict(order1Alert.actualIp, { proxyUrl: `http://127.0.0.1:${upstreamPort}` })).countryCode, order1Alert.actualCode);

    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${foreignTarget}`, `DOMAIN,${direct2.host},${foreignTarget}`, ...proxySideHosts.map((h) => `DOMAIN,${h},test-delay`)]));
    const order2Probe = (await subEngine.probeClaudeNodeNow('跨国分流顺序二', true)).claudeState.nodeProbe!;
    assert.ok(order2Probe?.regionMismatchDetail && isProbeRegionMismatched(order2Probe));
    const order2Alert = resolveAlertActualMismatchFields({ isClaudeSource: true, alertType: 'mismatch', expectedCode: proxyCountry, refProbe: order2Probe });
    assert.equal(order2Alert.actualCode, direct1.countryCode);
    assert.ok(order2Alert.actualIp && order2Alert.actualIp !== order2Probe.claudeTraceIp);
    assert.equal((await geo.resolveCountryStrict(order2Alert.actualIp, { proxyUrl: `http://127.0.0.1:${upstreamPort}` })).countryCode, order2Alert.actualCode);

    // (1e-2) 广播 IP 同 IP 归并（纯 IP 源先返回且旧缓存/在线库为 IL，Claude/CF 实时返回 JP 时不得误杀）
    const cfTraceHosts = BUILTIN_TRACE_ENDPOINTS.filter((ep) => ep.format === 'cf-trace').map((ep) => new URL(ep.url).hostname);
    const plainIpHosts = BUILTIN_TRACE_ENDPOINTS.filter((ep) => ep.format === 'plain-ip').map((ep) => new URL(ep.url).hostname);
    assert.ok(cfTraceHosts.length >= 2 && plainIpHosts.length >= 2);
    const broadcastGeo = new GeoIpService();
    broadcastGeo.remember(expectedProxyIp, 'IL', 'online');
    const broadcastStore = new ConfigStore();
    broadcastStore.update({ selectedClashNode: '五源标准节点', selectedClashProfileUid: 'reduced-prof', selectedClashProfileName: '受限源测试订阅', dedicatedProxyPort: subPort, claudeExclusiveGuard: false, claudeForceIpv4: false });
    const broadcastEngine = new ProbeEngine(broadcastStore, broadcastGeo, new ClashMonitor(subVergeDir), subService);
    try {
      rig.state.relayMode = 'delay-target-short';
      rig.state.onlineGeoMode = 'broadcast-stale-il';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,test-delay', ...cfTraceHosts.map((h) => `DOMAIN,${h},test-delay`)]));
      const broadcastSnap = await broadcastEngine.probeClaudeNodeNow('广播 IP 同 IP 归并复核', true);
      const broadcastProbe = broadcastSnap.claudeState.nodeProbe;
      assert.ok(broadcastProbe && getTargetServiceVerificationError(broadcastProbe, 'claude') === null, broadcastSnap.claudeState.nodeProbeError || '同 IP 广播节点应以实时 loc=JP 通过');
      assert.equal(broadcastProbe.countryCode, proxyCountry);
      assert.equal(broadcastProbe.regionMismatchDetail, null);
      assert.equal(broadcastGeo.lookup(expectedProxyIp).countryCode, proxyCountry);

      // (1e-2b) Claude 返回另一出口 IP (JP)，纯 IP 源先凭旧缓存 IL 产生异议时，不得提前取消仍在途的 Cloudflare 实时纠偏探测
      broadcastGeo.clearCache();
      broadcastGeo.remember(expectedProxyIp, 'IL', 'online');
      rig.state.proxyClaudeTraceMode = 'drifted-ip-jp';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(cfTraceHosts.map((h) => `DOMAIN,${h},test-delay`)));
      const delayedCfCorrectSnap = await broadcastEngine.probeClaudeNodeNow('延迟 CF 实时结果纠正旧缓存异议', true);
      const delayedCfProbe = delayedCfCorrectSnap.claudeState.nodeProbe;
      assert.ok(delayedCfProbe && getTargetServiceVerificationError(delayedCfProbe, 'claude') === null, delayedCfCorrectSnap.claudeState.nodeProbeError || '在途 CF 实时 JP 应纠正旧缓存 IL 异议');
      assert.equal(delayedCfProbe.countryCode, proxyCountry);
      assert.equal(delayedCfProbe.regionMismatchDetail, null);
      assert.equal(broadcastGeo.lookup(expectedProxyIp).countryCode, proxyCountry);

      // (1e-2c) 多纯 IP 源命中不同出口的旧缓存 JP、仅剩 1 个在途 CF 实测为 US 时，不得提前结束放行
      broadcastGeo.clearCache();
      broadcastGeo.remember(expectedForeignIp, proxyCountry, 'online');
      rig.state.proxyClaudeTraceMode = 'normal';
      rig.state.onlineGeoMode = 'normal';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([
        `DOMAIN,${plainIpHosts[0]},${foreignTarget}`,
        `DOMAIN,${plainIpHosts[1]},${foreignTarget}`,
        `DOMAIN,${cfTraceHosts[1]},test-direct-delay`,
      ]));
      const staleCacheSplitProbe = (await broadcastEngine.probeClaudeNodeNow('禁止旧缓存早停取消在途 CF 实测', true)).claudeState.nodeProbe;
      assert.ok(staleCacheSplitProbe && isProbeRegionMismatched(staleCacheSplitProbe), '必须等待在途 CF 返回真实 US 并拦截跨国分流');
      assert.equal(broadcastGeo.lookup(expectedForeignIp).countryCode, expectedForeignCountry);
    } finally {
      rig.state.proxyClaudeTraceMode = 'normal';
      rig.state.onlineGeoMode = 'normal';
      broadcastEngine.stop();
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    }

    // (1e-3) 跨源分流返回不同出口 IP 且在线归属全部失败时须 Fail-Closed，不得依据其余匹配源放行
    const unresolvedGeo = new GeoIpService();
    const unresolvedStore = new ConfigStore();
    unresolvedStore.update({ selectedClashNode: '五源标准节点', selectedClashProfileUid: 'reduced-prof', selectedClashProfileName: '受限源测试订阅', dedicatedProxyPort: subPort, claudeExclusiveGuard: false, claudeForceIpv4: false });
    const unresolvedEngine = new ProbeEngine(unresolvedStore, unresolvedGeo, new ClashMonitor(subVergeDir), subService);
    try {
      rig.state.onlineGeoMode = 'fail-all';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(plainIpHosts.map((h) => `DOMAIN,${h},${foreignTarget}`)));
      const unresolvedSnap = await unresolvedEngine.probeClaudeNodeNow('不同出口 IP 在线归属失败 Fail-Closed', true);
      assert.equal(unresolvedSnap.claudeState.nodeProbe, null);
      assert.equal(unresolvedSnap.claudeState.canLaunch, false);
      assert.match(unresolvedSnap.claudeState.nodeProbeError || '', /发现不同出口 IP.*归属未确认/);
    } finally {
      rig.state.onlineGeoMode = 'normal';
      unresolvedEngine.stop();
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    }

    // (1f) 时区同步前后的 Claude 状态策略校验
    const localeStore = new ConfigStore();
    localeStore.update({ selectedClashNode: '五源标准节点', selectedClashProfileUid: 'reduced-prof', selectedClashProfileName: '受限源测试订阅', dedicatedProxyPort: subPort, claudeExclusiveGuard: false, claudeForceIpv4: false });
    const localeEngine = new ProbeEngine(localeStore, geo, new ClashMonitor(subVergeDir), subService);
    try {
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,REJECT'], foreignTarget));
      assert.ok((await localeEngine.probeClaudeNodeNow('未校验节点 trace 失败', true)).claudeState.nodeProbe?.claudeTraceError);
      const blockedSync = localeEngine.resolveLocaleSyncTarget('claude');
      assert.equal(blockedSync.ok, false);
      assert.match(blockedSync.message, /校验未通过/);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('US', 'Eastern Standard Time'), true);

      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], foreignTarget));
      const verifiedUsSnap = await localeEngine.probeClaudeNodeNow('真实探测确立 US 基线', true);
      assert.equal(verifiedUsSnap.claudeState.proxyCountryCode, expectedForeignCountry);
      assert.equal(getTargetServiceVerificationError(verifiedUsSnap.claudeState.nodeProbe, 'claude'), null);
      const allowedSync = localeEngine.resolveLocaleSyncTarget('claude');
      assert.equal(allowedSync.ok, true);
      if (allowedSync.ok) assert.equal(allowedSync.targetCode, expectedForeignCountry);

      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,REJECT'], foreignTarget));
      assert.ok((await localeEngine.probeClaudeNodeNow('US 基线确立后 trace 暂不可达', true)).claudeState.nodeProbe?.claudeTraceError);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('US', 'Eastern Standard Time'), false);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('JP', 'Tokyo Standard Time'), true);

      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,REJECT', ...allGeneralHosts.map((h) => `DOMAIN,${h},REJECT`)], foreignTarget));
      assert.equal((await localeEngine.probeClaudeNodeNow('US 基线确立后全源暂不可达', true)).claudeState.nodeProbe, null);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('US', 'Central Standard Time'), false);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('GB', 'GMT Standard Time'), true);

      rig.state.foreignClaudeTraceMode = 'loc-xx-proxy-ip';
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], foreignTarget));
      assert.equal((await localeEngine.probeClaudeNodeNow('trace 返回 loc=XX 且离线归属为 JP', true)).claudeState.nodeProbe?.claudeTraceCountryCode, expectedProxyCountry);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('US', 'Eastern Standard Time'), true);
      rig.state.foreignClaudeTraceMode = 'normal';

      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([`DOMAIN,${direct1.host},${outboundGroup}`, `DOMAIN,${direct2.host},${outboundGroup}`], foreignTarget));
      assert.equal(isProbeRegionMismatched((await localeEngine.probeClaudeNodeNow('真实探测触发跨国分流', true)).claudeState.nodeProbe), true);
      assert.equal(localeEngine.shouldStopClaudeBeforeLocaleChange('US', 'Eastern Standard Time'), true);
    } finally {
      rig.state.foreignClaudeTraceMode = 'normal';
      localeEngine.stop();
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    }

    // (2) 双源受限节点的双序 1:1 冲突校验
    observedHopTargets.clear(); observedHopHosts.clear();
    await bindSubNode('双源受限节点');
    assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, subService.channels.claude.getBoundTransportHosts()).length, 2);
    const twoOk = await subEngine.probeClaudeNodeNow('双源受限节点正常校验', true);
    assert.ok(twoOk.claudeState.nodeProbe && getTargetServiceVerificationError(twoOk.claudeState.nodeProbe, 'claude') === null);
    assert.equal(observedHopTargets.has(`hop.${excludedThreeDomains[0]}`), true);
    assert.equal(observedHopHosts.has(`edge.${excludedThreeDomains[1]}`), true);

    const keptProxyHost = new URL(proxySideEndpoints[0].url).hostname;
    rig.state.relayMode = 'delay-target-short';
    for (const [label, rules] of [['双源 1:1 冲突顺序一', [`DOMAIN,${direct1.host},test-direct-delay`]], ['双源 1:1 冲突顺序二', [`DOMAIN,${direct1.host},${foreignTarget}`, `DOMAIN,${keptProxyHost},test-delay`]]] as const) {
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([...rules]));
      const tieStart = Date.now(), tieSnap = await subEngine.probeClaudeNodeNow(label, true);
      assert.ok(Date.now() - tieStart >= 2100);
      assert.equal(tieSnap.claudeState.nodeProbe, null);
      assert.match(tieSnap.claudeState.nodeProbeError || '', /常规出口复核未完成/);
    }

    // (3) 单源受限节点：错峰备用请求 ECONNREFUSED 立即中断主连接并触发私有内核重绑
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    await bindSubNode('单源受限节点');
    assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, subService.channels.claude.getBoundTransportHosts()).length, 1);
    const subOneLease = readLeaseEndpoint(path.join(liveRoot, 'sub-kernels', 'claude'));
    rig.state.claudeHoldReleasedCount = rig.state.claudeHoldClosedBeforeReleaseCount = 0;
    rig.state.holdClaudePrimary = true;
    let preHedgeLookups = 0, triggeredHedgeRefusal = false, primaryStillOpenAfterClose = false, hedgeReadyCount = 0;
    let hedgeFaultTask: Promise<void> = Promise.resolve();
    const onHedgeReady = () => hedgeReadyCount++;
    subService.channels.claude.on('ready', onHedgeReady);
    const maybeTriggerHedgeRefusal = () => {
      if (triggeredHedgeRefusal || claudeHoldClients.size === 0 || preHedgeLookups < 1) return;
      triggeredHedgeRefusal = true;
      rig.state.holdClaudePrimary = false;
      hedgeFaultTask = (async () => {
        await delay(40);
        await mihomoRequest(subOneLease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
        await delay(150);
        primaryStillOpenAfterClose = claudeHoldClients.size > 0;
      })();
      hedgeFaultTask.catch(() => undefined);
    };
    rig.state.onClaudeHoldReady = maybeTriggerHedgeRefusal;
    onSubGeoLookup = (code) => { if (!triggeredHedgeRefusal) { if (code === proxyCountry) preHedgeLookups++; maybeTriggerHedgeRefusal(); } };
    try {
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN,claude.ai,test-claude-hold']));
      const hedgeRefusedSnap = await subEngine.probeClaudeNodeNow('Claude 对冲端口拒绝重绑', true);
      await hedgeFaultTask;
      assert.equal(triggeredHedgeRefusal, true);
      assert.equal(primaryStillOpenAfterClose, true);
      assert.equal(rig.state.claudeHoldReleasedCount, 0);
      assert.ok(rig.state.claudeHoldClosedBeforeReleaseCount >= 1);
      assert.equal(hedgeReadyCount, 1);
      assert.equal(await isLocalPortListening(subPort), true);
      assert.ok(hedgeRefusedSnap.claudeState.nodeProbe && getTargetServiceVerificationError(hedgeRefusedSnap.claudeState.nodeProbe, 'claude') === null);
    } finally {
      rig.state.holdClaudePrimary = false; rig.state.onClaudeHoldReady = null; onSubGeoLookup = null;
      subService.channels.claude.off('ready', onHedgeReady);
      await hedgeFaultTask.catch(() => undefined);
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    }

    // (4) 四源复核节点：已取得 >=2 匹配样本 + 1 异国样本 + Claude 后，第 4 源触发 ECONNREFUSED 仍优先重绑
    await bindSubNode('四源复核节点');
    const subFourLease = readLeaseEndpoint(path.join(liveRoot, 'sub-kernels', 'claude'));
    const passHost0 = new URL(proxySideEndpoints[0].url).hostname.toLowerCase(), passHost1 = new URL(proxySideEndpoints[1].url).hostname.toLowerCase();
    acceptedPassHosts.clear();
    let preRefusalProxyLookups = 0, preRefusalForeignLookups = 0, triggeredRefusal = false, fourReadyCount = 0;
    let fourFaultTask: Promise<void> = Promise.resolve();
    const onFourReady = () => fourReadyCount++;
    subService.channels.claude.on('ready', onFourReady);
    const maybeTriggerFourRefusal = () => {
      if (triggeredRefusal || heldDropClients.size === 0 || !acceptedPassHosts.has(passHost0) || !acceptedPassHosts.has(passHost1) || !acceptedPassHosts.has('claude.ai') || preRefusalProxyLookups < MIN_CONSENSUS_MATCHES + 1 || preRefusalForeignLookups < 1) return;
      triggeredRefusal = true;
      fourFaultTask = (async () => {
        await delay(40);
        await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
        await mihomoRequest(subFourLease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
        await until(async () => !(await isLocalPortListening(subPort)), 2000, 20);
        for (const s of heldDropClients) s.destroy();
      })();
      fourFaultTask.catch(() => undefined);
    };
    rig.state.onPassHostAccepted = maybeTriggerFourRefusal;
    rig.state.onHeldDropReady = maybeTriggerFourRefusal;
    onSubGeoLookup = (code) => { if (!triggeredRefusal) { code === proxyCountry ? preRefusalProxyLookups++ : preRefusalForeignLookups++; maybeTriggerFourRefusal(); } };
    try {
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([
        `DOMAIN,${direct1.host},${foreignTarget}`, `DOMAIN,${passHost0},test-counted-pass`,
        `DOMAIN,${passHost1},test-counted-pass`, 'DOMAIN,claude.ai,test-counted-pass', `DOMAIN,${direct2.host},test-hold-drop`,
      ]));
      const refusedRecoveredSnap = await subEngine.probeClaudeNodeNow('两源匹配后本地端口拒绝优先重绑', true);
      await fourFaultTask;
      assert.equal(triggeredRefusal, true);
      assert.ok(preRefusalProxyLookups >= MIN_CONSENSUS_MATCHES + 1 && preRefusalForeignLookups >= 1);
      assert.equal(fourReadyCount, 1);
      assert.equal(await isLocalPortListening(subPort), true);
      assert.ok(refusedRecoveredSnap.claudeState.nodeProbe && getTargetServiceVerificationError(refusedRecoveredSnap.claudeState.nodeProbe, 'claude') === null);
    } finally {
      rig.state.onPassHostAccepted = rig.state.onHeldDropReady = onSubGeoLookup = null;
      subService.channels.claude.off('ready', onFourReady);
      await fourFaultTask.catch(() => undefined);
      await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([]));
    }

    // (5) 双通道节点质量滑窗采集（反复跳 IP 识别）+ Antigravity 轻量轮询保留 Google 地区核验结果回归
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], outboundGroup));
    await bindSubNode('节点质量跳IP观测节点');
    const q1 = await subEngine.probeClaudeNodeNow('质量采样-1', true);
    assert.equal(q1.claudeState.nodeQuality?.level, 'sampling');
    assert.equal(q1.claudeState.nodeQuality?.sampleCount, 1);
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], foreignTarget));
    const q2 = await subEngine.probeClaudeNodeNow('质量采样-2', true);
    assert.equal(q2.claudeState.nodeQuality?.level, 'changed');
    assert.equal(q2.claudeState.nodeQuality?.ipChangeCount, 1);
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], outboundGroup));
    const q3 = await subEngine.probeClaudeNodeNow('质量采样-3', true);
    assert.equal(q3.claudeState.nodeQuality?.level, 'hopping');
    assert.equal(q3.claudeState.nodeQuality?.ipChangeCount, 2);
    assert.equal(q3.claudeState.nodeQuality?.distinctIpCount, 2);
    assert.equal(q3.nodeQualityIndex?.[makeNodePickerQualityKey('claude', 'reduced-prof', '节点质量跳IP观测节点')]?.level, 'hopping');
    assert.ok(q3.logs.some((l) => l.level === 'warn' && l.message.includes('反复跳变')));

    // 验证 Antigravity 通道质量采集、轻量轮询（不重复拉取 Google/YouTube 页面并保留地区结果）以及跳 IP 升级
    await subService.channels.antigravity.select(subCat.capture('reduced-prof', '节点质量跳IP观测节点'), agLivePort);
    subStore.update({
      antigravityClashNode: '节点质量跳IP观测节点',
      antigravityClashProfileUid: 'reduced-prof',
      antigravityClashProfileName: '受限源测试订阅',
      antigravityDedicatedPort: agLivePort,
    });
    const agFull = await subEngine.probeAntigravityNodeNow();
    assert.equal(agFull.antigravityState.nodeQuality?.level, 'sampling');
    assert.equal(agFull.antigravityState.nodeQuality?.sampleCount, 1);
    assert.equal(agFull.antigravityState.nodeProbe?.googleCountryCode, proxyCountry);

    // 阻断 youtube/google 验证轻量轮询不会重爬 Google 页面，且仍能累计质量样本达到 stable
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig(['DOMAIN-SUFFIX,youtube.com,REJECT-DROP', 'DOMAIN-SUFFIX,google.com,REJECT-DROP'], outboundGroup));
    const agLight1 = await subEngine.antigravity.probeNodeNow({ lightweight: true });
    assert.equal(agLight1.antigravityState.nodeQuality?.sampleCount, 2);
    assert.equal(agLight1.antigravityState.nodeQuality?.level, 'sampling');
    assert.equal(agLight1.antigravityState.nodeProbe?.googleCountryCode, proxyCountry);
    const agLight2 = await subEngine.antigravity.probeNodeNow({ lightweight: true });
    assert.equal(agLight2.antigravityState.nodeQuality?.sampleCount, 3);
    assert.equal(agLight2.antigravityState.nodeQuality?.level, 'stable');
    assert.equal(agLight2.antigravityState.nodeProbe?.googleCountryCode, proxyCountry);
    assert.equal(agLight2.nodeQualityIndex?.[makeNodePickerQualityKey('antigravity', 'reduced-prof', '节点质量跳IP观测节点')]?.level, 'stable');

    // 恢复正常路由并验证 setMainWindowVisible 切换无异常
    await reloadKernelConfig(upLease.endpoint, makeUpstreamConfig([], outboundGroup));
    subEngine.setMainWindowVisible(true);
    subEngine.setMainWindowVisible(false);
    subStore.update({ antigravityClashNode: null, antigravityClashProfileUid: null, antigravityClashProfileName: null });
    await subService.channels.antigravity.select(null, agLivePort);

    console.log('通过：基于独立真实测试节点完成错峰对冲、零常规源 Claude 出口检查、单源旁路共识、双源 1:1 双序冲突、多源跨国分流双序与告警同源配对、Antigravity 冲突取消重测、对冲/复核期端口拒绝自动重绑及双通道跳 IP 质量轮询');
  } finally {
    onSubGeoLookup = null;
    subEngine?.stop();
    await Promise.all([subService.shutdown(), upstreamService.shutdown()]);
    untrackService(subService); untrackService(upstreamService);
    await rig.cleanup();
  }
}
