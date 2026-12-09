import { BinaryWriter, WireType } from '@bufbuild/protobuf/wire';
import assert from 'node:assert/strict';
import { extractProxyTransportHosts } from '../../electron/clash';
import { ClaudeVerificationRecovery, evaluateClaudeNodeProbeSafety, isProbeRegionMismatched, resolveAlertActualMismatchFields } from '../../electron/guard';
import {
  BUILTIN_TRACE_ENDPOINTS, classifyNotebookLmResponse, doesHostShareDomain, extractGoogleRedirectCountry,
  extractYoutubeVisitorCountryCode, MIN_CONSENSUS_MATCHES, parseGoogleSearchHtml, parseYoutubeSwJsData, selectProbeEndpointsForTransportHosts,
} from '../../electron/probe';
import { getTargetServiceVerificationError } from '../../src/shared/probeValidation';
import type { ProbeResult } from '../../src/shared/types';

export function encodeVisitorToken(country: string | Uint8Array, visitorId = 'B_0FWZLX6ec', ts = 1795570159): string {
  const geoWriter = new BinaryWriter();
  geoWriter.tag(1, WireType.LengthDelimited).bytes(typeof country === 'string' ? Buffer.from(country, 'utf8') : country);
  geoWriter.tag(2, WireType.LengthDelimited).bytes(new Uint8Array([0x1a, 0x00, 0x20, 0x64]));
  const rootWriter = new BinaryWriter();
  rootWriter.tag(1, WireType.LengthDelimited).string(visitorId);
  rootWriter.tag(5, WireType.Varint).uint64(ts);
  rootWriter.tag(6, WireType.LengthDelimited).bytes(geoWriter.finish());
  rootWriter.tag(9, WireType.Varint).uint32(1);
  return Buffer.from(rootWriter.finish()).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function verifyTransportHostsAndPureSafety(): void {
  assert.equal(MIN_CONSENSUS_MATCHES, 2);
  assert.equal(new Set(BUILTIN_TRACE_ENDPOINTS.map((i) => i.registrableDomain)).size, BUILTIN_TRACE_ENDPOINTS.length);
  assert.equal(doesHostShareDomain('www.cloudflare.com', 'cloudflare.com'), true);
  assert.equal(doesHostShareDomain('ipv4.icanhazip.com', 'cloudflare.com'), false);

  const sampleTransportHosts = extractProxyTransportHosts([
    { type: 'vless', tls: true, network: 'ws', server: '121.54.188.12', servername: 'www.cloudflare.com', 'ws-opts': { headers: { Host: 'edge.amazonaws.com:443' } } },
    { type: 'trojan', server: 'relay.example.net', sni: 'node.ipify.org.' },
  ]);
  assert.deepEqual(sampleTransportHosts, ['edge.amazonaws.com', 'node.ipify.org', 'relay.example.net', 'www.cloudflare.com']);
  assert.deepEqual(extractProxyTransportHosts([{
    type: 'http', server: '127.0.0.1', sni: 'unused.ident.me', servername: 'unused.cloudflare.com',
    'h2-opts': { host: ['unused.icanhazip.com'] }, 'ws-opts': { headers: { Host: 'unused.ipify.org' } },
  }]), []);
  assert.deepEqual(extractProxyTransportHosts([{
    type: 'http', tls: true, server: 'hop.icanhazip.com', sni: 'tls.ident.me', headers: { host: 'edge.amazonaws.com:8080' },
  }]), ['edge.amazonaws.com', 'hop.icanhazip.com', 'tls.ident.me']);

  const vlessXhttpHosts = extractProxyTransportHosts([{
    type: 'vless', tls: true, network: 'xhttp', server: '198.51.100.20', servername: 'up.icanhazip.com',
    'xhttp-opts': {
      host: 'cp.cloudflare.com', headers: { Host: 'hdr.amazonaws.com:443' },
      'download-settings': { server: 'dl.ident.me', host: 'api.ipify.org', headers: { Host: 'dl-hdr.amazonaws.com:443' }, servername: 'sni.example.org' },
    },
  }]);
  assert.deepEqual(vlessXhttpHosts, ['api.ipify.org', 'cp.cloudflare.com', 'dl.ident.me', 'sni.example.org', 'up.icanhazip.com']);
  assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, vlessXhttpHosts).some((ep) => ep.registrableDomain === 'amazonaws.com'), true);
  assert.deepEqual(extractProxyTransportHosts([{
    type: 'vless', tls: false, network: 'xhttp', server: '198.51.100.22', servername: 'fallback.amazonaws.com',
    'xhttp-opts': { 'download-settings': { server: '198.51.100.23', tls: false, host: 'dl-only.ident.me', servername: 'unused-dl-sni.ipify.org' } },
  }]), ['dl-only.ident.me', 'fallback.amazonaws.com']);
  assert.deepEqual(extractProxyTransportHosts([{ type: 'vmess', network: 'xhttp', server: '198.51.100.24', 'xhttp-opts': { host: 'unused-vmess.cloudflare.com' } }]), []);

  assert.equal(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, sampleTransportHosts).length, 2);
  assert.deepEqual(
    selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, BUILTIN_TRACE_ENDPOINTS.slice(0, -1).map((ep) => `hop.${ep.registrableDomain}`)),
    [BUILTIN_TRACE_ENDPOINTS.at(-1)!]
  );
  assert.deepEqual(selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, BUILTIN_TRACE_ENDPOINTS.map((ep) => `hop.${ep.registrableDomain}`)), []);

  const makeOfflineGeoMissingProbe = (countryCode: string): ProbeResult => ({
    ip: countryCode === 'US' ? '198.51.100.1' : '198.51.100.2', countryCode, countryName: countryCode === 'US' ? '美国' : '日本',
    viaChannel: '测试通道', latencyMs: 50, checkedAt: Date.now(), claudeTraceLoc: 'JP', claudeTraceIp: '203.0.113.10',
    claudeTraceCountryCode: undefined, claudeTraceError: '离线 GeoIP 数据库无法确定出口 203.0.113.10 的国家',
    claudeTraceCheckedAt: Date.now(), regionMismatchDetail: null,
  });

  assert.equal(isProbeRegionMismatched(makeOfflineGeoMissingProbe('US')), false);
  assert.equal(isProbeRegionMismatched(makeOfflineGeoMissingProbe('JP')), false);
  assert.ok(getTargetServiceVerificationError(makeOfflineGeoMissingProbe('US'), 'claude')?.includes('离线 GeoIP'));
  assert.equal(isProbeRegionMismatched({ ...makeOfflineGeoMissingProbe('US'), claudeTraceError: undefined, claudeTraceCountryCode: 'JP' }), true);

  for (const cc of ['US', 'JP']) {
    const p = makeOfflineGeoMissingProbe(cc);
    assert.equal(evaluateClaudeNodeProbeSafety(p, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: '203.0.113.10' })?.alertType, 'verification-unavailable');
    const drifted = evaluateClaudeNodeProbeSafety(p, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: true, sessionInitialIp: '198.51.100.9' });
    assert.equal(drifted?.alertType, 'ip-change');
    assert.equal(drifted?.expectedIp, '198.51.100.9');
    assert.equal(drifted?.actualIp, '203.0.113.10');
    const alert = resolveAlertActualMismatchFields({ isClaudeSource: true, alertType: 'ip-change', expectedCode: 'JP', explicitActualIp: '203.0.113.10', refProbe: p });
    assert.equal(alert.actualCode, null);
    assert.equal(alert.actualName, '归属地未知');
    assert.equal(alert.actualIp, '203.0.113.10');
    assert.equal(evaluateClaudeNodeProbeSafety(p, { claudeRunning: true, claudeExternalBaselinePending: false, claudeLockExitIp: false, sessionInitialIp: '198.51.100.9' })?.alertType, 'verification-unavailable');
  }

  const dedup = new ClaudeVerificationRecovery(async () => undefined, 60_000);
  try {
    assert.deepEqual(dedup.recordFailure('Claude 专属节点出口不可达 (Claude 专属节点 [A] (127.0.0.1:27897)：Cloudflare IPv4 Trace：连接超时；AWS CheckIP (IPv4)：Client network socket disconnected before secure TLS connection was established)'), { shouldLog: true, stateChanged: true });
    assert.deepEqual(dedup.recordFailure('Claude 专属节点出口不可达 (Claude 专属节点 [A] (127.0.0.1:27897)：IdentMe Echo：Client network socket disconnected before secure TLS connection was established；IPify IPv4：连接超时)'), { shouldLog: false, stateChanged: true });
    assert.deepEqual(dedup.recordFailure('Claude 专属节点出口不可达 (Claude 专属节点 [A] (127.0.0.1:27897)：常规出口复核未完成：单源 CN 与 Claude (JP) 待核实；AWS CheckIP (IPv4)：连接超时；IPify IPv4：连接超时)'), { shouldLog: true, stateChanged: true });
    assert.deepEqual(dedup.recordFailure('Claude 专属节点出口不可达 (Claude 专属节点 [A] (127.0.0.1:27897)：常规出口复核未完成：单源 CN 与 Claude (JP) 待核实；IdentMe Echo：连接超时)'), { shouldLog: false, stateChanged: true });
    assert.deepEqual(dedup.recordFailure('目标服务地区校验未通过：https://claude.ai/cdn-cgi/trace：连接超时'), { shouldLog: true, stateChanged: true });
    assert.deepEqual(dedup.recordFailure('目标服务地区校验未通过：https://claude.ai/cdn-cgi/trace:连接超时'), { shouldLog: false, stateChanged: true });
  } finally { dedup.clear(); }

  const cnToken = encodeVisitorToken('CN'), usToken = encodeVisitorToken('US'), highBitToken = encodeVisitorToken(new Uint8Array([0xc3, 0xce]));
  assert.equal(extractYoutubeVisitorCountryCode(cnToken), 'CN');
  assert.equal(extractYoutubeVisitorCountryCode(usToken), 'US');
  assert.equal(extractYoutubeVisitorCountryCode(highBitToken), null);
  assert.equal(extractYoutubeVisitorCountryCode('not-a-valid-protobuf-token!!!'), null);
  assert.equal(extractYoutubeVisitorCountryCode(''), null);

  const songzhongSw = parseYoutubeSwJsData(`)]}'\n[["yt.sw.adr",null,[[["en","US",null,"23.237.50.28",null,null,null,null,null,null,null,"Robot","Bot or Crawler","${cnToken}"]]]]]`);
  assert.equal(songzhongSw?.countryCode, 'CN');
  assert.equal(songzhongSw?.glCountryCode, 'US');
  assert.equal(songzhongSw?.visitorCountryCode, 'CN');
  assert.equal(songzhongSw?.ip, '23.237.50.28');

  const highBitSw = parseYoutubeSwJsData(`)]}'\n[["yt.sw.adr",null,[[["en","JP",null,"1.0.16.1",null,null,null,null,null,null,null,"Robot","Bot or Crawler","${highBitToken}"]]]]]`);
  assert.equal(highBitSw?.visitorCountryCode, undefined);
  assert.equal(highBitSw?.countryCode, 'JP');

  const legacySw = parseYoutubeSwJsData(`)]}'\n["yt.sw.adr",null,[[["","JP",null,"1.2.3.4"]]]]`);
  assert.equal(legacySw?.countryCode, 'JP');
  assert.equal(legacySw?.ip, '1.2.3.4');

  assert.equal(extractGoogleRedirectCountry('https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=https://www.google.com.hk/%3Fhl%3Den'), 'CN');
  assert.equal(extractGoogleRedirectCountry('https://www.google.cn/search?q=test'), 'CN');
  assert.equal(extractGoogleRedirectCountry('https://consent.google.com/m?continue=https://www.google.com/&gl=DE'), 'DE');
  assert.equal(extractGoogleRedirectCountry('https://www.google.com.hk/?hl=en'), null);
  assert.equal(parseGoogleSearchHtml('var x=["",2,1,200,"CHN",null];')?.countryCode, 'CN');
  assert.equal(parseGoogleSearchHtml('{"MgUcDb":"JP"}')?.countryCode, 'JP');

  assert.equal(classifyNotebookLmResponse({ statusCode: 302, location: 'https://notebooklm.google?location=unsupported' }), false);
  assert.equal(classifyNotebookLmResponse({ statusCode: 302, location: 'https://notebook.google?location=unsupported' }), false);
  assert.equal(classifyNotebookLmResponse({ statusCode: 301, location: 'https://notebook.google.com/' }), undefined);
  assert.equal(classifyNotebookLmResponse({ statusCode: 302, location: 'https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fnotebook.google.com%2F', finalUrl: 'https://notebook.google.com/' }), true);
  assert.equal(classifyNotebookLmResponse({ statusCode: 302, location: 'https://notebook.google/', finalUrl: 'https://notebook.google.com/' }), true);
  assert.equal(classifyNotebookLmResponse({ statusCode: 200, location: null }), true);
  assert.equal(classifyNotebookLmResponse({ statusCode: 302, location: 'https://www.google.com/sorry/index' }), undefined);

  assert.match(getTargetServiceVerificationError({
    ip: '198.51.100.8', countryCode: 'HK', countryName: '中国香港', viaChannel: '测试通道', latencyMs: 42, checkedAt: Date.now(),
    googleCountryCode: 'HK', googleCountryName: '中国香港', googleAiSupported: false, regionMismatchDetail: null,
  }, 'antigravity') || '', /NotebookLM.*不受支持/);

  console.log('通过：独立探测池、传输层域名提取过滤、离线归属未知优先级、后台复核去重与 Google 送中/NotebookLM 解析校验');
}
