import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as yaml from 'js-yaml';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { ClashMonitor, MihomoEndpoint, mihomoRequest, NodeSnapshot } from '../electron/clash';
import { allocateFreeLoopbackPort, isDualLoopbackPortBindable, isLoopbackUdpPortBindable, PrivateKernel, PrivateProxyService, verifyCore } from '../electron/kernel';
import { requestTextViaProxy } from '../electron/net';
import { ConfigStore, NodeQualityStore } from '../electron/system';
import { createStatusTrayIcon, createWindowAppIcon } from '../electron/ui';
import { signUpdateManifest, verifyUpdateManifestSignature } from '../electron/updater';
import { makeNodePickerQualityKey, NODE_QUALITY_TTL_MS, summarizeNodeQuality } from '../src/shared/nodeQuality';
import { getTargetServiceVerificationError, isValidIpAddress } from '../src/shared/probeValidation';
import { isWindowsLocaleMatchingCountry } from '../src/shared/timezones';
import { AppStateSnapshot, ProbeResult } from '../src/shared/types';
import { UpdateReleaseManifest, validateUpdateManifestStructure } from '../src/shared/updateManifest';
import { applyGoogleRegionToProbe } from '../electron/probe';
import { buildAntigravityHeroModel, buildClaudeHeroModel, describeAntigravityGoogleIssue, formatShortTimeZone } from '../src/components/dashboard/launcherStatusModel';
import { assertPortReleased, closeServer, freePort, listen, root, stageMihomoCore, until, writeVergeProfile } from './consensus/testHarness';
import { validateSnapshots } from './snapshotValidation';
import { validateWindowsLocaleHandling } from './winLocaleValidation';

const core = path.join(root, '中文内核 文件'), kernelRoot = path.join(root, '中文 路径', '内核 配置'), referenceRoot = path.join(root, 'reference');
let service: PrivateProxyService | undefined, reference: PrivateKernel | undefined, server: http.Server | undefined;
let stream: http.IncomingMessage | undefined, monitor: ClashMonitor | undefined, neighbor: ChildProcess | undefined;
const sockets = new Set<net.Socket>();
const endpoint = (dir: string): MihomoEndpoint => JSON.parse(fs.readFileSync(path.join(dir, 'runtime.json'), 'utf8')).endpoint;

async function getThrough(port: number, url: string): Promise<string> {
  const agent = new SocksProxyAgent(`socks5h://127.0.0.1:${port}`);
  try {
    return await new Promise<string>((resolve, reject) => {
      const req = http.get(url, { agent, timeout: 5000 }, (res) => {
        let body = '';
        res.setEncoding('utf8').on('data', (c) => { body += c; }).on('end', () => resolve(body)).on('error', reject);
      });
      req.on('error', reject).on('timeout', () => req.destroy(new Error('真实代理请求超时')));
    });
  } finally { agent.destroy(); }
}

async function run(): Promise<void> {
  if (process.env.GUARD_TEST_ROLE === 'neighbor') {
    server = http.createServer((_req, res) => res.end('同端口服务'));
    server.listen(Number(process.env.GUARD_TEST_PORT), '127.0.0.2');
    await once(server, 'listening');
    process.send!('ready');
    assert.equal((await once(process, 'message'))[0], 'stop');
    return;
  }
  if (process.env.GUARD_TEST_ROLE === 'owner') {
    service = new PrivateProxyService(kernelRoot, core);
    await service.restore();
    assert.equal(service.channels.claude.getState().phase, 'ready');
    return void app.exit(0);
  }

  stageMihomoCore(core);
  await validateWindowsLocaleHandling(root, core);
  const store = new ConfigStore();
  validateSnapshots(root);
  assert.throws(() => store.update({ dedicatedProxyPort: 27898 }), /不同/);
  assert.equal(store.get().dedicatedProxyPort, 27897);
  assert.equal(isWindowsLocaleMatchingCountry('Tokyo Standard Time', 'JP', 'JP'), true);
  assert.equal(isWindowsLocaleMatchingCountry('China Standard Time', 'JP', 'JP'), false);
  assert.equal(isValidIpAddress('not-an-ip'), false);
  assert.ok(getTargetServiceVerificationError(null, 'claude'));
  for (const st of ['ok', 'mismatch', 'error', 'unset', 'checking'] as const) assert.ok(!createStatusTrayIcon(st).isEmpty());
  assert.ok(!createWindowAppIcon('ok').isEmpty());

  const baseUiSnap: AppStateSnapshot = {
    status: 'ok',
    isSyncingLocale: false,
    config: store.get(),
    winLocale: { timeZoneId: 'Tokyo Standard Time', timeZoneDisplayName: '(UTC+09:00) 大阪，札幌，东京', regionCode: 'JP', regionName: '日本' },
    clashInfo: { connected: true, error: null, tunEnabled: false, catalogErrors: [], source: 'test', mode: 'rule', mixedPort: 7897, activeNode: null, activeProfileUid: null, activeProfileName: null, nodeChain: [], availableNodes: [], profileGroups: [] },
    privateChannels: {
      claude: { phase: 'ready', pid: 1, port: 27897, nodeName: 'JP-01', profileUid: 'p1', profileName: 'Sub', generation: 1, error: null, verificationError: null, sourceStatus: 'current', sourceError: null, restartAttempts: 0, nextRetryAt: null },
      antigravity: { phase: 'ready', pid: 2, port: 27898, nodeName: 'JP-03', profileUid: 'p1', profileName: 'Sub', generation: 1, error: null, verificationError: null, sourceStatus: 'current', sourceError: null, restartAttempts: 0, nextRetryAt: null },
    },
    claudeState: {
      detectedExePath: 'C:\\Claude\\claude.exe', installType: 'squirrel', running: false, processCount: 0, desktopRunning: false, desktopProcessCount: 0, cliSessionCount: 0,
      authorizedSession: false, envReady: true, guardBlockReason: null, canLaunch: true, launchBlockReason: null, threeWayMatched: true,
      proxyCountryCode: 'JP', proxyCountryName: '日本', winRegionMatched: true, winTimeZoneMatched: true, isProbingNode: false,
      nodeProbe: { ip: '153.142.88.104', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 86, checkedAt: Date.now(), claudeTraceLoc: 'JP', claudeTraceIp: '153.142.88.104', claudeTraceCountryCode: 'JP' },
      nodeProbeError: null, verificationFailure: null, lastVerificationSuccessAt: Date.now(), lockedSessionIp: null,
    },
    antigravityState: {
      detectedExePath: 'C:\\Antigravity\\Antigravity.exe', installType: 'standard', running: false, uiProcessCount: 0, languageServerCount: 0, totalProcessCount: 0, cliSessionCount: 0,
      proxiedSession: false, canLaunch: true, launchHint: null, isProbingNode: false,
      nodeProbe: { ip: '103.88.14.21', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 881, checkedAt: Date.now(), googleCountryCode: 'HK', googleCountryName: '中国香港', googleAiSupported: false, regionMismatchDetail: '线路出口为 日本 (JP)，但 Google 实际识别为 中国香港 (HK)，且 NotebookLM 判定该地区不受支持' },
      nodeProbeError: null,
    },
    cliState: {
      shimsDir: 'C:\\shims', userPathRegistered: true, pathSyncError: null,
      claudeCli: { command: 'claude', channel: 'claude', enabled: true, shimReady: true, detectedTargetPath: 'C:\\claude.cmd', activeSessions: 0 },
      antigravityCli: { command: 'agy', channel: 'antigravity', enabled: true, shimReady: true, detectedTargetPath: 'C:\\agy.cmd', activeSessions: 0 },
    },
    updateState: { currentVersion: '2.2.0', electronVersion: '33.2.1', isPackaged: false, status: 'idle', hasUpdate: false, latestVersion: null, publishedAt: null, releaseNotes: null, deliveryMode: null, includeMmdbUpdate: false, downloadTotalBytes: null, downloadedBytes: 0, progressPercent: null, signatureVerified: false, lastCheckedAt: null, lastSuccessfulCheckAt: null, viaChannel: null, error: null, releasePageUrl: 'https://example.com' },
    geoDbSource: '实时出口识别 + 在线归属缓存',
    logs: [],
  };
  baseUiSnap.config = { ...baseUiSnap.config, selectedClashNode: 'JP-01', antigravityClashNode: 'JP-03' };
  assert.equal(formatShortTimeZone('(UTC+09:00) 大阪，札幌，东京'), '东京 (UTC+9)');
  const agRestrictedMismatch = buildAntigravityHeroModel(baseUiSnap, { isSwitchingNode: false });
  assert.equal(agRestrictedMismatch.tone, 'warn');
  assert.equal(agRestrictedMismatch.actionKind, 'risky-launch');
  assert.equal(agRestrictedMismatch.exitIp, '103.88.14.21');
  assert.match(agRestrictedMismatch.title, /日本线路被 Google 识别为中国香港/);
  assert.match(agRestrictedMismatch.badgeText, /地区受限/);
  assert.doesNotMatch(agRestrictedMismatch.description, /建议换美\/日\/新|疑似送中/);

  const agCnProbe = { ip: '103.88.14.21', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 220, checkedAt: Date.now(), googleCountryCode: 'CN', googleCountryName: '中国大陆', googleAiSupported: false, regionMismatchDetail: '线路出口为 日本 (JP)，但 Google 实际识别为 中国大陆 (CN)，且 NotebookLM 判定该地区不受支持（疑似送中节点）' };
  const agCnSongzhong = buildAntigravityHeroModel({
    ...baseUiSnap,
    antigravityState: { ...baseUiSnap.antigravityState, nodeProbe: agCnProbe },
  }, { isSwitchingNode: false });
  assert.match(agCnSongzhong.badgeText, /地区受限/);
  assert.match(agCnSongzhong.description, /疑似送中节点/);
  assert.equal(describeAntigravityGoogleIssue(agCnProbe)?.severity, 'restricted');

  // 广播 IP + Google 非受限地区 + AI 确认可用：直接采用 Google 地区，不报差异或风险
  const agAdoptedProbe: ProbeResult = { ip: '79.176.52.68', countryCode: 'IL', countryName: '以色列', viaChannel: 'test', latencyMs: 262, checkedAt: Date.now() };
  applyGoogleRegionToProbe(agAdoptedProbe, { countryCode: 'JP', aiSupported: true });
  assert.equal(agAdoptedProbe.countryCode, 'JP');
  assert.equal(agAdoptedProbe.googleCountryCode, 'JP');
  assert.equal(agAdoptedProbe.regionMismatchDetail, null);
  assert.equal(describeAntigravityGoogleIssue(agAdoptedProbe), null);

  // 广播 IP + Google 非受限地区 + NotebookLM 未确认（undefined）：温和提示“地区有差异”，且不误报“AI 服务可用”
  const agUnconfirmedProbe: ProbeResult = { ip: '79.176.52.68', countryCode: 'IL', countryName: '以色列', viaChannel: 'test', latencyMs: 262, checkedAt: Date.now() };
  applyGoogleRegionToProbe(agUnconfirmedProbe, { countryCode: 'JP', aiSupported: undefined });
  const agUnconfirmedIssue = describeAntigravityGoogleIssue(agUnconfirmedProbe);
  assert.equal(agUnconfirmedIssue?.severity, 'notice');
  assert.equal(agUnconfirmedIssue?.aiServiceLabel, '待确认');
  assert.match(agUnconfirmedIssue?.description || '', /待确认/);
  assert.doesNotMatch(agUnconfirmedIssue?.description || '', /AI 服务可用/);
  assert.match(agUnconfirmedIssue?.confirmMessage || '', /待确认/);
  assert.doesNotMatch(agUnconfirmedIssue?.confirmMessage || '', /AI 服务可用/);

  const agBroadcastDiff = buildAntigravityHeroModel({
    ...baseUiSnap,
    antigravityState: { ...baseUiSnap.antigravityState, nodeProbe: agUnconfirmedProbe },
  }, { isSwitchingNode: false });
  assert.equal(agBroadcastDiff.tone, 'warn');
  assert.match(agBroadcastDiff.badgeText, /地区有差异/);
  assert.doesNotMatch(agBroadcastDiff.badgeText, /地区受限/);
  assert.match(agBroadcastDiff.description, /广播 IP/);
  assert.doesNotMatch(agBroadcastDiff.description, /送中/);

  // Google 识别受限地区且 NotebookLM 未确认时，仍按受限地区阻断
  const agRestrictedSame: ProbeResult = { ip: '203.0.113.8', countryCode: 'HK', countryName: '中国香港', viaChannel: 'test', latencyMs: 120, checkedAt: Date.now() };
  applyGoogleRegionToProbe(agRestrictedSame, { countryCode: 'HK', aiSupported: undefined });
  assert.ok(agRestrictedSame.regionMismatchDetail);
  const agRestrictedSameIssue = describeAntigravityGoogleIssue(agRestrictedSame);
  assert.equal(agRestrictedSameIssue?.severity, 'restricted');
  assert.equal(agRestrictedSameIssue?.googleRegionLabel, '中国香港（受限）');

  // Cloudflare 与 Google 均未能确认地区（UNKNOWN）时，不得显示“检测通过”，且不传无效国旗码、终端分类为 unconfirmed
  const agUnknownProbe: ProbeResult = { ip: '203.0.113.9', countryCode: 'UNKNOWN', countryName: '未知地区', viaChannel: 'test', latencyMs: 110, checkedAt: Date.now() };
  applyGoogleRegionToProbe(agUnknownProbe, { aiSupported: true });
  assert.match(agUnknownProbe.regionMismatchDetail || '', /未能确认/);
  assert.equal(describeAntigravityGoogleIssue(agUnknownProbe)?.severity, 'unconfirmed');
  const agUnknownHero = buildAntigravityHeroModel({
    ...baseUiSnap,
    antigravityState: { ...baseUiSnap.antigravityState, nodeProbe: agUnknownProbe },
  }, { isSwitchingNode: false });
  assert.equal(agUnknownHero.tone, 'warn');
  assert.equal(agUnknownHero.flagCode, null);
  assert.match(agUnknownHero.badgeText, /地区未确认/);
  assert.doesNotMatch(agUnknownHero.badgeText, /检测通过/);

  // 地区一致但 NotebookLM 未完成（googleAiSupported === undefined）时，AI 服务显示“待确认”而非“均已核验通过”
  const agSameRegionAiPending: ProbeResult = { ip: '79.176.52.68', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 180, checkedAt: Date.now(), googleCountryCode: 'JP', googleCountryName: '日本', googleAiSupported: undefined, regionMismatchDetail: null };
  const agSameRegionAiPendingHero = buildAntigravityHeroModel({
    ...baseUiSnap,
    antigravityState: { ...baseUiSnap.antigravityState, nodeProbe: agSameRegionAiPending },
  }, { isSwitchingNode: false });
  assert.equal(agSameRegionAiPendingHero.tone, 'ok');
  assert.equal(agSameRegionAiPendingHero.checks[2].value, '待确认');
  assert.equal(agSameRegionAiPendingHero.checks[2].state, 'muted');
  assert.match(agSameRegionAiPendingHero.description, /待确认/);
  assert.doesNotMatch(agSameRegionAiPendingHero.description, /AI 服务均已核验通过/);

  // Google 主结果与 Cloudflare 均为 JP，仅 YouTube 次要 altCountryCode 为 US 且 AI 可用时，保留 JP 不误改美国
  const agPrimaryWins: ProbeResult = { ip: '79.176.52.68', countryCode: 'JP', countryName: '日本', viaChannel: 'test', latencyMs: 180, checkedAt: Date.now() };
  applyGoogleRegionToProbe(agPrimaryWins, { countryCode: 'JP', altCountryCode: 'US', aiSupported: true });
  assert.equal(agPrimaryWins.countryCode, 'JP');
  assert.equal(agPrimaryWins.googleCountryCode, 'JP');
  assert.equal(agPrimaryWins.regionMismatchDetail, null);
  const agKernelErr = buildAntigravityHeroModel({
    ...baseUiSnap,
    privateChannels: { ...baseUiSnap.privateChannels, antigravity: { ...baseUiSnap.privateChannels.antigravity, phase: 'error', error: '端口 27898 已被占用' } },
    antigravityState: { ...baseUiSnap.antigravityState, canLaunch: false, launchHint: '端口 27898 已被占用', nodeProbe: null },
  }, { isSwitchingNode: false });
  assert.equal(agKernelErr.tone, 'err');
  assert.equal(agKernelErr.actionKind, 'reconnect-kernel');
  assert.match(agKernelErr.badgeText, /不可启动/);
  const clReady = buildClaudeHeroModel(baseUiSnap, { isSwitchingNode: false });
  assert.equal(clReady.tone, 'ok');
  assert.equal(clReady.actionKind, 'launch-ready');
  assert.equal(clReady.exitIp, '153.142.88.104');
  const clTzBlocked = buildClaudeHeroModel({
    ...baseUiSnap,
    winLocale: { timeZoneId: 'China Standard Time', timeZoneDisplayName: '(UTC+08:00) 北京，重庆', regionCode: 'CN', regionName: '中国' },
    claudeState: { ...baseUiSnap.claudeState, envReady: false, canLaunch: false, winRegionMatched: false, winTimeZoneMatched: false, guardBlockReason: '系统区域不一致' },
  }, { isSwitchingNode: false });
  assert.equal(clTzBlocked.tone, 'warn');
  assert.equal(clTzBlocked.actionKind, 'align-tz');
  assert.match(clTzBlocked.badgeText, /不可启动/);

  // 节点质量滑窗判定、本地持久化、指纹变更重置、7 天过期、损坏文件告警与 Hero 跳 IP 提醒回归
  const nowTs = Date.now();
  const s1 = summarizeNodeQuality([{ ip: '103.214.88.12', checkedAt: nowTs - 30000, latencyMs: 120 }], nowTs);
  assert.equal(s1.level, 'sampling');
  assert.equal(s1.sampleCount, 1);
  const s3 = summarizeNodeQuality([
    { ip: '103.214.88.12', checkedAt: nowTs - 45000, latencyMs: 110 },
    { ip: '103.214.88.12', checkedAt: nowTs - 30000, latencyMs: 130 },
    { ip: '103.214.88.12', checkedAt: nowTs - 15000, latencyMs: 120 },
  ], nowTs);
  assert.equal(s3.level, 'stable');
  assert.equal(s3.distinctIpCount, 1);
  assert.equal(s3.ipChangeCount, 0);
  assert.equal(s3.avgLatencyMs, 120);
  const sChanged = summarizeNodeQuality([
    { ip: '103.214.88.12', checkedAt: nowTs - 30000, latencyMs: 110 },
    { ip: '45.134.12.71', checkedAt: nowTs - 15000, latencyMs: 140 },
  ], nowTs);
  assert.equal(sChanged.level, 'changed');
  assert.equal(sChanged.ipChangeCount, 1);
  const sHopping = summarizeNodeQuality([
    { ip: '103.214.88.12', checkedAt: nowTs - 45000, latencyMs: 110 },
    { ip: '45.134.12.71', checkedAt: nowTs - 30000, latencyMs: 140 },
    { ip: '103.214.88.12', checkedAt: nowTs - 15000, latencyMs: 125 },
  ], nowTs);
  assert.equal(sHopping.level, 'hopping');
  assert.equal(sHopping.distinctIpCount, 2);
  assert.equal(sHopping.ipChangeCount, 2);

  // 连续 10 次同 IP 滚出旧跳变后应恢复 stable
  const recoveredSamples = [
    { ip: '45.134.12.71', checkedAt: nowTs - 120000, latencyMs: 200 },
    { ip: '103.214.88.12', checkedAt: nowTs - 110000, latencyMs: 150 },
    ...Array.from({ length: 10 }, (_, idx) => ({ ip: '103.214.88.12', checkedAt: nowTs - (10 - idx) * 5000, latencyMs: 100 })),
  ];
  assert.equal(summarizeNodeQuality(recoveredSamples, nowTs).level, 'stable');

  const qualityFile = path.join(root, 'node-quality-test.json');
  const qStore = new NodeQualityStore({ filePath: qualityFile });
  qStore.recordSample({ channel: 'claude', profileUid: 'p1', nodeName: 'JP-01', ipv4Only: true, fingerprint: 'fp-1', ip: '103.214.88.12', latencyMs: 100, checkedAt: nowTs - 45000 });
  qStore.recordSample({ channel: 'claude', profileUid: 'p1', nodeName: 'JP-01', ipv4Only: true, fingerprint: 'fp-1', ip: '45.134.12.71', latencyMs: 120, checkedAt: nowTs - 30000 });
  const hopRes = qStore.recordSample({ channel: 'claude', profileUid: 'p1', nodeName: 'JP-01', ipv4Only: true, fingerprint: 'fp-1', ip: '103.214.88.12', latencyMs: 110, checkedAt: nowTs - 15000 });
  assert.equal(hopRes?.previousLevel, 'changed');
  assert.equal(hopRes?.summary.level, 'hopping');
  qStore.recordSample({ channel: 'antigravity', profileUid: 'p1', nodeName: 'JP-03', ipv4Only: false, fingerprint: 'fp-ag', ip: '103.88.14.21', latencyMs: 80, checkedAt: nowTs - NODE_QUALITY_TTL_MS - 1000 });
  for (let i = 0; i < 3; i++) {
    qStore.recordSample({ channel: 'antigravity', profileUid: 'p1', nodeName: 'JP-03', ipv4Only: false, fingerprint: 'fp-ag', ip: '103.88.14.21', latencyMs: 85, checkedAt: nowTs - (3 - i) * 5000 });
  }
  qStore.dispose();

  const qReloaded = new NodeQualityStore({ filePath: qualityFile });
  const reloadedClaude = qReloaded.getSummary('claude', 'p1', 'JP-01', true, 'fp-1', nowTs);
  assert.equal(reloadedClaude?.level, 'hopping');
  assert.equal(reloadedClaude?.ipChangeCount, 2);
  // 节点配置指纹变更后自动失效旧质量记录
  assert.equal(qReloaded.getSummary('claude', 'p1', 'JP-01', true, 'fp-2', nowTs)?.sampleCount, 0);
  const pickerIdx = qReloaded.buildPickerIndex(true, nowTs);
  assert.equal(pickerIdx[makeNodePickerQualityKey('claude', 'p1', 'JP-01')]?.level, 'hopping');
  assert.equal(pickerIdx[makeNodePickerQualityKey('antigravity', 'p1', 'JP-03')]?.level, 'stable');
  assert.equal(qReloaded.buildPickerIndex(false, nowTs)[makeNodePickerQualityKey('claude', 'p1', 'JP-01')], undefined);

  const corruptFile = path.join(root, 'node-quality-corrupt.json');
  fs.writeFileSync(corruptFile, '{bad-json', 'utf8');
  const warnings: string[] = [];
  new NodeQualityStore({ filePath: corruptFile, onWarning: (m) => warnings.push(m) });
  assert.equal(warnings.length, 1);

  const clHopHero = buildClaudeHeroModel({
    ...baseUiSnap,
    claudeState: { ...baseUiSnap.claudeState, nodeQuality: sHopping },
  }, { isSwitchingNode: false });
  assert.equal(clHopHero.tone, 'ok');
  assert.equal(clHopHero.actionKind, 'launch-ready');
  assert.equal(clHopHero.hoppingIpAlert?.ipChangeCount, 2);
  const agHopHero = buildAntigravityHeroModel({
    ...baseUiSnap,
    antigravityState: {
      ...baseUiSnap.antigravityState,
      nodeProbe: { ...baseUiSnap.antigravityState.nodeProbe!, googleCountryCode: 'JP', googleCountryName: '日本', googleAiSupported: true, regionMismatchDetail: null },
      nodeQuality: sHopping,
    },
  }, { isSwitchingNode: false });
  assert.equal(agHopHero.tone, 'ok');
  assert.equal(agHopHero.hoppingIpAlert?.distinctIpCount, 2);
  console.log('通过：端口冲突配置拒绝保存，地区与目标服务校验、节点质量持久化与状态展示模型保持准确');

  const fixture = path.join(root, 'subscriptions'), name = '本地真实转发,#🙂', sourceFile = path.join(fixture, 'profiles', 'local.yaml');
  const source = { proxies: [{ name, type: 'direct', udp: true }], dns: { 'proxy-server-nameserver': ['223.5.5.5'] } };
  const catalog = writeVergeProfile(fixture, 'local', '本地协议检查', 'local.yaml', source);
  const snapshot = catalog.capture('local', name);
  assert.equal(snapshot.proxies.length, 1);
  assert.throws(() => catalog.capture('missing', name), /不存在/);
  const udpBlocker = dgram.createSocket({ type: 'udp4', reuseAddr: false });
  await new Promise<void>((res, rej) => { udpBlocker.once('error', rej); udpBlocker.bind({ address: '127.0.0.1', port: 0, exclusive: true }, () => res()); });
  const udpBlockedPort = (udpBlocker.address() as net.AddressInfo).port;
  const tcpBlocker = net.createServer();
  const tcpBlockedPort = await listen(tcpBlocker);
  try {
    assert.equal(await isLoopbackUdpPortBindable(udpBlockedPort), false, 'UDP 已被占用或受系统保留的端口必须判定为不可绑定');
    assert.equal(await isDualLoopbackPortBindable(udpBlockedPort), false);
    assert.equal(await isDualLoopbackPortBindable(tcpBlockedPort), false);
    // 模拟 WinNAT 在连续 256 个临时端口区间划出保留段时仍能跨段快速分配双协议可用端口
    const contiguousBlock = new Set<number>([udpBlockedPort, tcpBlockedPort]);
    for (let i = 0; i < 256; i++) contiguousBlock.add(Math.min(65535, tcpBlockedPort + i));
    const dualSafePort = await allocateFreeLoopbackPort(contiguousBlock);
    assert.equal(contiguousBlock.has(dualSafePort), false);
    assert.equal(await isDualLoopbackPortBindable(dualSafePort), true);
  } finally {
    udpBlocker.close();
    await closeServer(tcpBlocker);
  }
  const [claudePort, agPort, refPort] = await Promise.all([freePort(), freePort(), freePort()]);
  assert.equal(new Set([claudePort, agPort, refPort]).size, 3);
  service = new PrivateProxyService(kernelRoot, core);
  reference = new PrivateKernel('claude', referenceRoot, verifyCore(core));
  await Promise.all([service.channels.claude.select(snapshot, claudePort), service.channels.antigravity.select(snapshot, agPort), reference.select(snapshot, refPort)]);
  for (const k of [...Object.values(service.channels), reference]) assert.equal(k.getState().phase, 'ready');
  assert.notEqual(service.channels.claude.getState().pid, service.channels.antigravity.getState().pid);

  const nonce = randomUUID(), peerConnections = new Set<net.Socket>();
  server = http.createServer((req, res) => {
    if (req.url === '/peer') { peerConnections.add(req.socket); return void res.end(req.socket.remoteAddress); }
    if (req.url === '/slow') return void setTimeout(() => res.end(nonce), 3000);
    if (req.url !== '/stream') return void res.end(nonce);
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    let seq = 0;
    const timer = setInterval(() => res.write(`${++seq}\n`), 20);
    res.on('close', () => clearInterval(timer));
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  const origin = `http://127.0.0.1:${await listen(server)}`;
  assert.equal(await getThrough(claudePort, origin), nonce);
  assert.equal(await getThrough(agPort, origin), nonce);

  const streamAgent = new SocksProxyAgent(`socks5h://127.0.0.1:${agPort}`);
  stream = await new Promise<http.IncomingMessage>((resolve, reject) => http.get(`${origin}/stream`, { agent: streamAgent }, resolve).on('error', reject));
  let received = 0, closed = false;
  stream.on('data', () => received++).on('close', () => { closed = true; });
  await until(() => received > 5, 30000);
  const agPid = service.channels.antigravity.getState().pid, before = received;
  await reference.restart();
  source.proxies[0].udp = false;
  fs.writeFileSync(sourceFile, yaml.dump(source));
  catalog.refresh();
  service.channels.claude.refreshSource(catalog);
  assert.equal(service.channels.claude.getState().sourceStatus, 'changed');
  assert.equal(service.channels.claude.getSnapshot()!.proxies[0].udp, true);
  await service.channels.claude.select(catalog.capture('local', name), claudePort);
  assert.equal(service.channels.claude.getSnapshot()!.proxies[0].udp, false);
  assert.equal(service.channels.antigravity.getState().pid, agPid);
  assert.ok(received > before && !closed);
  console.log('通过：独立参考内核重启、Claude 手动更新期间，Antigravity 持续传输连接保持正常');

  const pid = service.channels.claude.getState().pid;
  const invalid: NodeSnapshot = structuredClone(snapshot);
  invalid.proxies[0].type = 'invalid-protocol';
  await assert.rejects(service.channels.claude.select(invalid, claudePort));
  assert.equal(service.channels.claude.getState().pid, pid);
  const occupied = net.createServer();
  const occupiedPort = await listen(occupied);
  try { await assert.rejects(service.channels.claude.select(snapshot, occupiedPort), /占用/); }
  finally { await closeServer(occupied); }
  assert.equal(service.channels.claude.getState().pid, pid);
  fs.writeFileSync(sourceFile, yaml.dump({ proxies: [] }));
  catalog.refresh(); service.channels.claude.refreshSource(catalog);
  assert.equal(service.channels.claude.getState().sourceStatus, 'missing');
  assert.equal(await getThrough(claudePort, origin), nonce);
  console.log('通过：源节点删除继续使用副本，无效配置和端口占用不会终止当前内核');

  process.kill(pid!);
  await until(() => service!.channels.claude.getState().phase === 'ready' && service!.channels.claude.getState().pid !== pid, 30000);
  assert.equal(service.channels.antigravity.getState().pid, agPid);
  assert.equal(closed, false);
  assert.equal(await getThrough(claudePort, origin), nonce);
  console.log('通过：内核异常退出后自动恢复，另一通道的持续传输连接保持正常');

  const requestPending = service.channels.claude.serial(() => getThrough(agPort, `${origin}/slow`));
  process.kill(service.channels.claude.getState().pid!);
  await until(() => service!.channels.claude.getState().phase === 'recovering', 30000);
  const selectionPending = service.channels.claude.select(snapshot, claudePort);
  await requestPending; await selectionPending;
  const selectedPid = service.channels.claude.getState().pid;
  await delay(1500);
  assert.equal(service.channels.claude.getState().pid, selectedPid);
  assert.equal(service.channels.claude.getState().phase, 'ready');
  assert.equal(service.channels.claude.getState().restartAttempts, 0);
  assert.equal(closed, false);
  console.log('通过：已经排队的自动恢复不会终止手动选择启动的新内核');
  stream.destroy(); streamAgent.destroy();

  const referenceSaved = JSON.parse(fs.readFileSync(path.join(referenceRoot, 'current.json'), 'utf8'));
  fs.copyFileSync(path.join(referenceRoot, referenceSaved.revision, 'config.yaml'), path.join(fixture, 'clash-verge.yaml'));
  monitor = new ClashMonitor(fixture);
  await monitor.refresh();
  assert.equal(monitor.getRuntimeInfo().connected, true);
  assert.equal(monitor.getRuntimeInfo().tunEnabled, false);
  const refEndpoint = endpoint(referenceRoot);
  assert.equal((await mihomoRequest<{ version: string }>(refEndpoint, '/version')).version, 'v1.19.34');
  if (process.env.GUARD_TEST_TUN === '1') {
    let warnings = 0;
    monitor.on('tun-enabled', () => warnings++);
    const tun = { enable: true, device: `GuardTest${process.pid}`, stack: 'gvisor', 'auto-route': false, 'auto-redirect': false, 'auto-detect-interface': false, 'dns-hijack': [] };
    try {
      await mihomoRequest(refEndpoint, '/configs', 'PATCH', { tun });
      await monitor.refresh(); await monitor.refresh();
      assert.equal(monitor.getRuntimeInfo().tunEnabled, true); assert.equal(warnings, 1);
      await mihomoRequest(refEndpoint, '/configs', 'PATCH', { tun: { enable: false } });
      await monitor.refresh();
      await mihomoRequest(refEndpoint, '/configs', 'PATCH', { tun });
      await monitor.refresh(); assert.equal(warnings, 2);
      console.log('通过：真实参考内核 TUN 开启提醒、重复检测抑制及关闭后重新开启提醒');
    } finally { await mihomoRequest(refEndpoint, '/configs', 'PATCH', { tun: { enable: false } }); }
  }
  await reference.shutdown();
  await assertPortReleased(refPort);
  await monitor.refresh();
  assert.equal(monitor.getRuntimeInfo().tunEnabled, null);
  assert.equal(await getThrough(agPort, origin), nonce);
  console.log('通过：本地命名管道控制接口、未知 TUN 状态、参考内核退出后专属代理继续运行');

  await service.shutdown();
  await assertPortReleased(claudePort);
  await assertPortReleased(agPort);
  console.log('通过：真实内核停止后，三个专属端口均可立即重新绑定');

  const owner = spawn(process.execPath, [process.argv[1]], { windowsHide: true, env: { ...process.env, GUARD_TEST_ROLE: 'owner' }, stdio: 'inherit' });
  assert.equal((await once(owner, 'exit'))[0], 0);
  const runtimeFile = path.join(kernelRoot, 'claude', 'runtime.json'), originalRuntime = fs.readFileSync(runtimeFile, 'utf8');
  const adoptedPid = JSON.parse(originalRuntime).pid;
  const otherPid = JSON.parse(fs.readFileSync(path.join(kernelRoot, 'antigravity', 'runtime.json'), 'utf8')).pid;
  const wrongRuntime = JSON.stringify({ ...JSON.parse(originalRuntime), pid: otherPid });
  fs.writeFileSync(runtimeFile, wrongRuntime);
  service = new PrivateProxyService(kernelRoot, core);
  try {
    await service.restore();
    assert.equal(service.channels.claude.getState().phase, 'error');
    assert.match(service.channels.claude.getState().error!, /身份不匹配/);
    await assert.rejects(service.channels.claude.restart(), /身份不匹配/);
    assert.equal(fs.readFileSync(runtimeFile, 'utf8'), wrongRuntime);
    assert.equal(await getThrough(claudePort, origin), nonce);
    assert.equal(await getThrough(agPort, origin), nonce);
  } finally { fs.writeFileSync(runtimeFile, originalRuntime); }
  await service.channels.claude.restart();
  assert.notEqual(service.channels.claude.getState().pid, adoptedPid);
  assert.equal(await getThrough(claudePort, origin), nonce);
  console.log('通过：身份不匹配时保留进程记录和真实监听，修复记录后手动重启成功');
  await service.shutdown();

  const recoveryOwner = spawn(process.execPath, [process.argv[1]], { windowsHide: true, env: { ...process.env, GUARD_TEST_ROLE: 'owner' }, stdio: 'inherit' });
  assert.equal((await once(recoveryOwner, 'exit'))[0], 0);
  const recoveredPid = JSON.parse(fs.readFileSync(runtimeFile, 'utf8')).pid;
  fs.unlinkSync(runtimeFile);
  neighbor = spawn(process.execPath, [process.argv[1]], {
    windowsHide: true, env: { ...process.env, GUARD_TEST_ROLE: 'neighbor', GUARD_TEST_PORT: String(claudePort) }, stdio: ['ignore', 'inherit', 'inherit', 'ipc'],
  });
  const neighborReady = await new Promise<unknown>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('等待 neighbor 就绪超时')), 15000);
    neighbor!.once('message', (msg) => { clearTimeout(timer); resolve(msg); });
    neighbor!.once('exit', (code) => { clearTimeout(timer); reject(new Error(`同端口测试服务提前退出：${code}`)); });
  });
  assert.equal(neighborReady, 'ready');
  service = new PrivateProxyService(kernelRoot, core);
  await service.restore();
  assert.equal(service.channels.claude.getState().phase, 'ready', service.channels.claude.getState().error!);
  assert.equal(service.channels.claude.getState().pid, recoveredPid);
  assert.equal(JSON.parse(fs.readFileSync(runtimeFile, 'utf8')).pid, recoveredPid);
  assert.equal(await getThrough(claudePort, origin), nonce);
  assert.equal(await getThrough(agPort, `http://127.0.0.2:${claudePort}`), '同端口服务');
  const neighborExit = once(neighbor, 'exit');
  neighbor.send('stop');
  assert.equal((await neighborExit)[0], 0);
  neighbor = undefined;
  console.log('通过：中文及空格路径下恢复丢失的进程记录，其他地址的同端口服务保持正常');

  execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', path.resolve('tests/suspendKernel.ps1'), '-KernelPid', String(recoveredPid), '-ExpectedExecutable', verifyCore(core)], { windowsHide: true, stdio: 'pipe' });
  await assert.rejects(service.channels.claude.checkReady(), /超时/);
  await assert.rejects(requestTextViaProxy('https://example.com', `http://127.0.0.1:${claudePort}`, 700), /超时/);
  const pendingConnections = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    '@(Get-NetTCPConnection -OwningProcess $env:GUARD_CLIENT_PID -RemotePort $env:GUARD_PROXY_PORT -State Established -ErrorAction SilentlyContinue).Count'],
    { windowsHide: true, encoding: 'utf8', env: { ...process.env, GUARD_CLIENT_PID: String(process.pid), GUARD_PROXY_PORT: String(claudePort) } });
  assert.equal(pendingConnections.trim(), '0', 'CONNECT 超时后客户端应关闭代理连接');
  await service.channels.claude.restart();
  assert.notEqual(service.channels.claude.getState().pid, recoveredPid);
  assert.equal(await getThrough(claudePort, origin), nonce);
  console.log('通过：接管内核的真实进程挂起后，控制接口超时仍可手动重启');

  const currentFile = path.join(kernelRoot, 'claude', 'current.json');
  fs.renameSync(currentFile, `${currentFile}.saved`); fs.mkdirSync(currentFile);
  await assert.rejects(service.channels.claude.select(snapshot, claudePort));
  assert.equal(service.channels.claude.getState().phase, 'error');
  assert.equal(service.channels.claude.getState().pid, null);
  fs.rmdirSync(currentFile); fs.renameSync(`${currentFile}.saved`, currentFile);
  await service.channels.claude.restart();
  assert.equal(await getThrough(claudePort, origin), nonce);
  console.log('通过：保存失败准确报告停用状态，修复后可以手动恢复');

  const binary = fs.readFileSync(verifyCore(core)), digest = createHash('sha256').update(binary).digest('hex');
  const asset = { name: 'app.asar.gz', url: 'https://github.com/liudg/proxy-region-guard/releases/download/v2.0.0/app.asar.gz', size: binary.length, sha256: digest, uncompressedSize: binary.length, uncompressedSha256: digest };
  const manifest: UpdateReleaseManifest = {
    schemaVersion: 2, version: '2.0.0', publishedAt: new Date().toISOString(), electronVersion: process.versions.electron!, minNativeShellVersion: '1.0.0',
    mihomo: { version: '1.19.34', sha256: digest }, notes: '验证', asar: asset, fullZip: { ...asset, name: 'app.zip', url: asset.url.replace('app.asar.gz', 'app.zip') }, signature: '',
  };
  const keys = generateKeyPairSync('ed25519');
  manifest.signature = signUpdateManifest(manifest, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
  const publicKey = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  assert.equal(verifyUpdateManifestSignature(manifest, publicKey), true);
  assert.equal(validateUpdateManifestStructure(manifest).mihomo.sha256, digest);
  manifest.mihomo.sha256 = '0'.repeat(64);
  assert.equal(verifyUpdateManifestSignature(manifest, publicKey), false);
  console.log('通过：真实 Ed25519 签名覆盖私有内核版本与二进制校验值');

  const httpProxy = `http://127.0.0.1:${claudePort}`, socksProxy = `socks5h://127.0.0.1:${claudePort}`;
  for (const proxy of [httpProxy, httpProxy, socksProxy, socksProxy]) assert.equal(await requestTextViaProxy(`${origin}/peer`, proxy, 5000), '127.0.0.1');
  assert.equal(peerConnections.size, 4);
  await Promise.all([null, httpProxy, socksProxy].map(async (proxy) => assert.equal(await requestTextViaProxy(`${origin}/slow`, proxy, 5000), nonce)));
  await assert.rejects(requestTextViaProxy('https://example.com', `http://user%2:pass@127.0.0.1:${claudePort}`, 5000), /URI malformed/i);
  console.log('通过：HTTP 与 SOCKS 四次请求建立四条连接，直连和代理均在五秒内收到三秒延迟响应');

  const ipv6Server = http.createServer((req, res) => res.end(req.socket.remoteAddress));
  const ipv6Port = await listen(ipv6Server, '::1');
  try {
    for (const proxy of [httpProxy, socksProxy]) assert.equal(await requestTextViaProxy(`http://[::1]:${ipv6Port}`, proxy, 5000), '::1');
    console.log('通过：同一个私有内核可以分别通过 IPv4 和 IPv6 访问本机服务');
  } finally { await closeServer(ipv6Server); }
}

async function cleanup(): Promise<void> {
  monitor?.stop(); stream?.destroy();
  if (neighbor && neighbor.exitCode === null && neighbor.signalCode === null) { const exited = once(neighbor, 'exit'); neighbor.kill(); await exited; }
  await Promise.all([service?.shutdown(), reference?.shutdown()]);
  for (const s of sockets) s.destroy();
  await closeServer(server);
}

app.whenReady().then(run).then(async () => { if (process.env.GUARD_TEST_ROLE !== 'owner') await cleanup(); }).then(() => app.exit(0)).catch(async (error) => {
  console.error(error);
  try { await cleanup(); } finally { app.exit(1); }
});
