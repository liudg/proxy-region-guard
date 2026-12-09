import * as net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { getCountryNameZh, isValidIsoCountryCode, normalizeIsoCountryCode } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import { isWindowsLocaleMatchingCountry, isWindowsLocaleReadable } from '../../src/shared/timezones';
import { ProbeResult, WindowsLocaleState } from '../../src/shared/types';
import { BUILTIN_TRACE_ENDPOINTS, selectProbeEndpointsForTransportHosts, TraceEndpoint } from '../clash/transportHosts';
import { formatNetworkErrorMessage, isLocalProxyRefusedCause, requestTextViaProxy } from '../net';
import { GeoIpService } from '../system/geoipService';

export const EXIT_PROBE_TIMEOUT_MS = 15000;
export const CLAUDE_MAX_RUNTIME_POLL_SEC = 10;
export const MIN_CONSENSUS_MATCHES = 2;
const GENERAL_SOURCE_TIMEOUT_MS = 8000, CLAUDE_TRACE_TIMEOUT_MS = 14500, CLAUDE_TRACE_HEDGE_DELAY_MS = 2800;

export function parseTraceResponse(raw: string, format: 'cf-trace' | 'plain-ip'): { ip: string | null; loc?: string } {
  const text = raw.trim();
  if (format === 'cf-trace' || /^ip=/m.test(text)) {
    let ip: string | null = null, loc: string | undefined;
    for (const line of text.split(/\r?\n/)) {
      const idx = line.indexOf('=');
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim(), v = line.slice(idx + 1).trim();
      if (k === 'ip' && net.isIP(v)) ip = normalizeIpAddress(v) || v;
      else if (k === 'loc' && v) loc = v.toUpperCase();
    }
    return { ip, loc };
  }
  if (net.isIP(text)) return { ip: normalizeIpAddress(text) || text };
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const cand = String(parsed.ip || parsed.query || '').trim();
    if (net.isIP(cand)) return { ip: normalizeIpAddress(cand) || cand };
  } catch {
    const first = text.split(/\r?\n/)[0]?.trim() || '';
    if (net.isIP(first)) return { ip: normalizeIpAddress(first) || first };
  }
  return { ip: null };
}

export function simplifyNetworkError(errMsg: string, channelDesc: string): string {
  if (errMsg.includes('ECONNREFUSED')) return `代理端口拒绝连接 (${channelDesc})，请检查 VPN/Clash 是否已启动`;
  if (errMsg.includes('超时') || errMsg.includes('ETIMEDOUT') || errMsg.includes('Timeout')) return `经由 [${channelDesc}] 访问超时，当前指定的代理节点可能已失效`;
  if (errMsg.includes('ENOTFOUND')) return `DNS 解析失败 (${channelDesc})，网络连接异常`;
  return `${errMsg} (${channelDesc})`;
}

export function buildProbeEndpointsList(customProbeUrl: string, includeCustom = true, transportHosts: readonly string[] = []): TraceEndpoint[] {
  const list: TraceEndpoint[] = [], custom = includeCustom ? customProbeUrl.trim() : '';
  if (custom) {
    let domain = '';
    try { domain = new URL(custom).hostname.toLowerCase(); } catch { domain = ''; }
    list.push({ name: '自定义探测源', url: custom, format: custom.includes('cdn-cgi/trace') ? 'cf-trace' : 'plain-ip', registrableDomain: domain });
  }
  list.push(...selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, transportHosts));
  return list;
}

export interface GeneralChannelProbeOptions {
  proxyUrl: string | null;
  viaChannel: string;
  timeoutMs: number;
  defaultErrMsg?: string;
  customProbeUrl?: string;
  includeCustom?: boolean;
  transportHosts?: readonly string[];
  signal?: AbortSignal;
  geoIp: GeoIpService;
}

export async function probeOnceViaChannel(options: GeneralChannelProbeOptions): Promise<{ result: ProbeResult | null; errMsg: string; localProxyRefused: boolean }> {
  const { proxyUrl, viaChannel, timeoutMs, defaultErrMsg = '探测超时', customProbeUrl = '', includeCustom = true, transportHosts = [], geoIp } = options;
  const endpoints = buildProbeEndpointsList(customProbeUrl, includeCustom, transportHosts);
  if (endpoints.length === 0) return { result: null, errMsg: '常规探测源均与当前节点传输层域名重合，无法执行独立出口校验', localProxyRefused: false };

  const hasCustomFirst = includeCustom && Boolean(customProbeUrl.trim());
  const channelDeadlineAt = Date.now() + Math.max(timeoutMs, EXIT_PROBE_TIMEOUT_MS), backupTimeoutMs = Math.min(timeoutMs, 3600);
  const ctrl = new AbortController();
  const outerSignal = options.signal ? AbortSignal.any([options.signal, ctrl.signal]) : ctrl.signal;
  let unknownRegion: ProbeResult | null = null, errOut = defaultErrMsg;

  const probeEp = async (ep: TraceEndpoint, budgetMs: number, sig: AbortSignal): Promise<ProbeResult> => {
    const startedAt = Date.now();
    const body = await requestTextViaProxy(ep.url, proxyUrl, budgetMs, undefined, undefined, false, sig);
    const parsed = parseTraceResponse(body, ep.format);
    if (!parsed.ip) throw new Error('响应中未解析到有效公网 IP');
    const checkedAt = Date.now();
    const res: ProbeResult = { ip: parsed.ip, ...geoIp.lookup(parsed.ip, parsed.loc), edgeLoc: parsed.loc, viaChannel, latencyMs: checkedAt - startedAt, checkedAt };
    if (!isValidIsoCountryCode(res.countryCode)) { unknownRegion ??= res; throw new Error('尚未获取有效出口国家'); }
    return res;
  };

  try {
    for (let index = 0; index < endpoints.length; ) {
      if (outerSignal.aborted) break;
      const remainingMs = channelDeadlineAt - Date.now();
      const limitMs = index === 0 ? (hasCustomFirst ? Math.min(timeoutMs, 5500) : timeoutMs) : backupTimeoutMs;
      const canHedge = index === 0 && !hasCustomFirst && endpoints.length >= 2 && remainingMs > limitMs + backupTimeoutMs;
      const batch = remainingMs <= limitMs + backupTimeoutMs ? endpoints.slice(index) : canHedge ? endpoints.slice(0, 2) : [endpoints[index]];
      const batchCtrl = new AbortController(), batchSignal = AbortSignal.any([outerSignal, batchCtrl.signal]);
      let batchRefused: string | null = null;
      try {
        const result = await Promise.any(
          batch.map(async (ep, offset) => {
            if (canHedge && offset === 1) { await sleep(650, undefined, { signal: batchSignal }).catch(() => undefined); batchSignal.throwIfAborted(); }
            const rem = Math.min(limitMs, channelDeadlineAt - Date.now());
            if (rem <= 0) throw new Error('连接超时');
            return probeEp(ep, rem, batchSignal).catch((cause) => {
              if (isLocalProxyRefusedCause(cause, proxyUrl)) { batchRefused ??= `${ep.url}：${formatNetworkErrorMessage(cause)}`; batchCtrl.abort(cause); }
              throw cause;
            });
          })
        );
        return batchRefused ? { result: null, errMsg: batchRefused, localProxyRefused: true } : { result, errMsg: '', localProxyRefused: false };
      } catch (error) {
        if (outerSignal.aborted) return { result: null, errMsg: '探测已取消', localProxyRefused: false };
        if (batchRefused) return { result: null, errMsg: batchRefused, localProxyRefused: true };
        if (!(error instanceof AggregateError)) throw error;
        for (const [offset, cause] of error.errors.entries()) {
          errOut = `${batch[offset].url}：${formatNetworkErrorMessage(cause)}`;
          if (isLocalProxyRefusedCause(cause, proxyUrl)) return { result: null, errMsg: errOut, localProxyRefused: true };
        }
      } finally { batchCtrl.abort(); }
      index += batch.length;
    }
    return { result: unknownRegion, errMsg: unknownRegion ? '' : errOut, localProxyRefused: false };
  } finally { ctrl.abort(); }
}

export type ClaudeSampleOutcome =
  | { kind: 'refused' }
  | { kind: 'trace-error'; claudeTraceError: string; claudeTraceLoc?: string; claudeTraceIp?: string; claudeTraceCountryCode?: string; claudeTraceCheckedAt?: number; latencyMs?: number }
  | { kind: 'ok'; loc: string; ip: string; countryCode: string; countryName: string; checkedAt: number; latencyMs: number };

export interface ClaudeConsensusSessionContext {
  hasSessionBaseline: boolean;
  claudeExternalBaselinePending: boolean;
  claudeLockExitIp: boolean;
  effectiveForceIpv4: boolean;
  sessionInitialIp: string | null;
  winLocale: WindowsLocaleState;
}

export function interpretClaudeTracePayload(
  raw: string, lookupOfflineStrict: (ip: string) => { countryCode: string; countryName: string }, checkedAt: number, latencyMs: number
): Exclude<ClaudeSampleOutcome, { kind: 'refused' }> {
  const parsed = parseTraceResponse(raw, 'cf-trace'), loc = normalizeIsoCountryCode(parsed.loc), ip = normalizeIpAddress(parsed.ip);
  if (!ip) return { kind: 'trace-error', claudeTraceLoc: loc ?? undefined, claudeTraceCheckedAt: checkedAt, latencyMs, claudeTraceError: 'https://claude.ai/cdn-cgi/trace：响应中未解析到有效出口 IP' };
  let geo: { countryCode: string; countryName: string } | null = null, geoErr: string | null = null;
  try { geo = lookupOfflineStrict(ip); } catch (e) { geoErr = e instanceof Error ? e.message : String(e); }
  if (!loc) {
    return {
      kind: 'trace-error', claudeTraceIp: ip, claudeTraceCountryCode: geo ? geo.countryCode.toUpperCase() : undefined,
      claudeTraceCheckedAt: checkedAt, latencyMs, claudeTraceError: 'https://claude.ai/cdn-cgi/trace：响应中未解析到有效国家/地区代码',
    };
  }
  if (!geo) return { kind: 'trace-error', claudeTraceLoc: loc, claudeTraceIp: ip, claudeTraceCheckedAt: checkedAt, latencyMs, claudeTraceError: geoErr || '离线 GeoIP 校验失败' };
  return { kind: 'ok', loc, ip, countryCode: geo.countryCode.toUpperCase(), countryName: geo.countryName, checkedAt, latencyMs };
}

export function attachClaudeOutcomeToSample(baseSample: ProbeResult, claudeOutcome: Exclude<ClaudeSampleOutcome, { kind: 'refused' }>): ProbeResult {
  const probe: ProbeResult = {
    ...baseSample, claudeTraceLoc: undefined, claudeTraceIp: undefined, claudeTraceCountryCode: undefined,
    claudeTraceError: undefined, claudeTraceCheckedAt: undefined, regionMismatchDetail: null,
  };
  if (claudeOutcome.kind === 'trace-error') {
    return Object.assign(probe, {
      claudeTraceLoc: claudeOutcome.claudeTraceLoc, claudeTraceIp: claudeOutcome.claudeTraceIp,
      claudeTraceCountryCode: claudeOutcome.claudeTraceCountryCode, claudeTraceCheckedAt: claudeOutcome.claudeTraceCheckedAt, claudeTraceError: claudeOutcome.claudeTraceError,
    });
  }
  Object.assign(probe, {
    claudeTraceLoc: claudeOutcome.loc, claudeTraceIp: claudeOutcome.ip,
    claudeTraceCountryCode: claudeOutcome.countryCode, claudeTraceCheckedAt: claudeOutcome.checkedAt,
  });
  const baseCode = probe.countryCode.toUpperCase();
  if (!isValidIsoCountryCode(baseCode)) return probe;
  if (claudeOutcome.loc !== baseCode) {
    const splitNote = claudeOutcome.ip && claudeOutcome.ip !== probe.ip ? `，且分流出口 IP 变为 ${claudeOutcome.ip}` : '';
    probe.regionMismatchDetail = `离线库为 ${probe.countryName} (${baseCode})，但访问 Claude 实际识别为 ${getCountryNameZh(claudeOutcome.loc)} (${claudeOutcome.loc})${splitNote}`;
  } else if (claudeOutcome.countryCode !== baseCode) {
    probe.regionMismatchDetail = `节点常规出口为 ${probe.countryName} (${baseCode})，但访问 Claude 的实际分流出口 IP (${claudeOutcome.ip}) 离线库归属为 ${claudeOutcome.countryName} (${claudeOutcome.countryCode})（跨国分流拦截）`;
  }
  return probe;
}

export async function requestClaudeTraceOutcome(
  proxyUrl: string, geoIp: GeoIpService, signal: AbortSignal, timeoutMs = CLAUDE_TRACE_TIMEOUT_MS,
  doesConfirmViolation?: (outcome: Exclude<ClaudeSampleOutcome, { kind: 'refused' }>) => boolean
): Promise<{ outcome: Exclude<ClaudeSampleOutcome, { kind: 'refused' }>; localRefusedError?: unknown }> {
  const url = 'https://claude.ai/cdn-cgi/trace', effectiveTimeoutMs = Math.max(1, Math.min(CLAUDE_TRACE_TIMEOUT_MS, timeoutMs));
  const startedAt = Date.now(), deadline = startedAt + effectiveTimeoutMs;
  const hedgeCtrl = new AbortController(), reqSig = AbortSignal.any([signal, hedgeCtrl.signal]);
  const delayCtrl = new AbortController(), delaySig = AbortSignal.any([reqSig, delayCtrl.signal]);
  let localRefusedError: unknown = null, bestPartial: Extract<ClaudeSampleOutcome, { kind: 'trace-error' }> | null = null;
  let confirmedViolation: Exclude<ClaudeSampleOutcome, { kind: 'refused' }> | null = null;

  const score = (i: Extract<ClaudeSampleOutcome, { kind: 'trace-error' }>) => (i.claudeTraceIp ? 2 : 0) + (i.claudeTraceCountryCode ? 2 : 0) + (i.claudeTraceLoc ? 1 : 0);
  const interpret = (raw: string): Exclude<ClaudeSampleOutcome, { kind: 'refused' }> => {
    const now = Date.now(), out = interpretClaudeTracePayload(raw, (ip) => geoIp.lookupOfflineStrict(ip), now, now - startedAt);
    if (out.kind === 'ok') { if (doesConfirmViolation?.(out)) confirmedViolation ??= out; return out; }
    if (!bestPartial || score(out) >= score(bestPartial)) bestPartial = out;
    if (doesConfirmViolation?.(out)) { confirmedViolation ??= out; return out; }
    throw new Error(out.claudeTraceError);
  };
  const onBranchErr = (err: unknown): never => {
    if (isLocalProxyRefusedCause(err, proxyUrl)) { localRefusedError ??= err; hedgeCtrl.abort(err); }
    throw err;
  };

  const primary = requestTextViaProxy(url, proxyUrl, effectiveTimeoutMs, undefined, undefined, false, reqSig)
    .then(interpret)
    .catch((e) => { delayCtrl.abort(); return onBranchErr(e); });

  const hedged = (async () => {
    await sleep(CLAUDE_TRACE_HEDGE_DELAY_MS, undefined, { signal: delaySig }).catch(() => undefined);
    reqSig.throwIfAborted();
    const rem = deadline - Date.now();
    if (rem <= 0) throw new Error('连接超时');
    return interpret(await requestTextViaProxy(url, proxyUrl, rem, undefined, undefined, false, reqSig));
  })().catch(onBranchErr);

  try {
    const win = await Promise.any([primary, hedged]);
    return { outcome: confirmedViolation ?? win, ...(localRefusedError ? { localRefusedError } : {}) };
  } catch (error) {
    signal.throwIfAborted();
    const fb = confirmedViolation ?? bestPartial;
    if (fb) return { outcome: fb, ...(localRefusedError ? { localRefusedError } : {}) };
    if (localRefusedError) throw localRefusedError;
    if (error instanceof AggregateError) {
      const nonAbort = error.errors.filter((i) => !(i instanceof Error && i.name === 'AbortError'));
      throw nonAbort[nonAbort.length - 1] ?? error.errors[0] ?? error;
    }
    throw error;
  } finally { delayCtrl.abort(); hedgeCtrl.abort(); }
}

export async function probeAndVerifyClaudeExitConsensus(options: {
  proxyUrl: string;
  viaChannel: string;
  endpoints: readonly TraceEndpoint[];
  geoIp: GeoIpService;
  getSession: () => ClaudeConsensusSessionContext;
  signal: AbortSignal;
}): Promise<{ result: ProbeResult | null; errMsg: string; localProxyRefused: boolean }> {
  const { proxyUrl, viaChannel, endpoints, geoIp, getSession, signal } = options;
  const roundStartedAt = Date.now(), deadline = roundStartedAt + EXIT_PROBE_TIMEOUT_MS;
  const roundCtrl = new AbortController(), reqSig = AbortSignal.any([signal, roundCtrl.signal]);
  const generalSamples: Array<{ index: number; sample: ProbeResult }> = [], generalErrors: string[] = [];
  let settledGeneral = 0, refused = false, claudeOutcome: ClaudeSampleOutcome | null = null;

  const isIpDrifted = (ip: string | null | undefined): boolean => {
    const s = getSession();
    if (!s.hasSessionBaseline || s.claudeExternalBaselinePending || !s.claudeLockExitIp) return false;
    const locked = normalizeIpAddress(s.sessionInitialIp), cur = normalizeIpAddress(ip);
    return Boolean(locked && cur && cur !== locked);
  };
  const isCountryViolating = (cc: string | null | undefined): boolean => {
    const s = getSession();
    return Boolean(s.hasSessionBaseline && isWindowsLocaleReadable(s.winLocale) && isValidIsoCountryCode(cc) && !isWindowsLocaleMatchingCountry(s.winLocale.timeZoneId, s.winLocale.regionCode, cc.toUpperCase()));
  };
  const isIpv4Violated = (ip: string | null | undefined): boolean => {
    if (!getSession().effectiveForceIpv4) return false;
    const cur = normalizeIpAddress(ip);
    return Boolean(cur && net.isIPv6(cur));
  };
  const isOkViolating = (o: Extract<ClaudeSampleOutcome, { kind: 'ok' }>): boolean =>
    getSession().hasSessionBaseline && (isIpDrifted(o.ip) || isIpv4Violated(o.ip) || isCountryViolating(o.countryCode));
  const confirmsViolation = (o: ClaudeSampleOutcome | null): boolean => {
    if (!o || o.kind === 'refused') return false;
    if (o.kind === 'trace-error') return isIpDrifted(o.claudeTraceIp) || (getSession().hasSessionBaseline && isIpv4Violated(o.claudeTraceIp)) || isCountryViolating(o.claudeTraceCountryCode);
    return o.loc !== o.countryCode || isOkViolating(o);
  };

  const evaluateEarlyStop = (): void => {
    if (roundCtrl.signal.aborted) return;
    if (refused || claudeOutcome?.kind === 'refused') return void roundCtrl.abort();
    if (!claudeOutcome) return;
    if (claudeOutcome.kind === 'trace-error') { if (confirmsViolation(claudeOutcome) || generalSamples.length >= 1) roundCtrl.abort(); return; }
    if (claudeOutcome.loc !== claudeOutcome.countryCode || isOkViolating(claudeOutcome)) return void roundCtrl.abort();
    let matchCount = 0, dissentCount = 0;
    for (const item of generalSamples) {
      if (item.sample.countryCode.toUpperCase() === claudeOutcome.countryCode) matchCount++;
      else dissentCount++;
    }
    const pendingCount = endpoints.length - settledGeneral;
    if (dissentCount >= MIN_CONSENSUS_MATCHES || (dissentCount + pendingCount <= 1 && matchCount >= MIN_CONSENSUS_MATCHES)) roundCtrl.abort();
  };

  const claudeTask = (async () => {
    try {
      const rem = deadline - Date.now();
      if (rem <= 0) throw new Error('探测超时');
      const tr = await requestClaudeTraceOutcome(proxyUrl, geoIp, reqSig, Math.min(CLAUDE_TRACE_TIMEOUT_MS, rem), confirmsViolation);
      if (tr.localRefusedError) { refused = true; generalErrors.push(`本地代理端口连接被拒绝 (${formatNetworkErrorMessage(tr.localRefusedError)})`); }
      claudeOutcome = tr.outcome;
    } catch (err) {
      const detail = formatNetworkErrorMessage(err);
      if (isLocalProxyRefusedCause(err, proxyUrl)) {
        refused = true;
        generalErrors.push(`本地代理端口连接被拒绝 (${detail})`);
        claudeOutcome = { kind: 'refused' };
        return;
      }
      if (!signal.aborted && !roundCtrl.signal.aborted) claudeOutcome = { kind: 'trace-error', claudeTraceError: `https://claude.ai/cdn-cgi/trace：${detail}` };
    } finally { evaluateEarlyStop(); }
  })();

  const generalTasks = endpoints.map(async (ep, index) => {
    try {
      const rem = deadline - Date.now();
      if (rem <= 0) throw new Error('探测超时');
      const start = Date.now();
      const raw = await requestTextViaProxy(ep.url, proxyUrl, Math.min(GENERAL_SOURCE_TIMEOUT_MS, rem), undefined, undefined, false, reqSig);
      const { ip, loc } = parseTraceResponse(raw, ep.format);
      if (!ip) throw new Error('响应中未解析到有效公网 IP');
      const geo = geoIp.lookupOfflineStrict(ip), checkedAt = Date.now();
      generalSamples.push({ index, sample: { ip, ...geo, edgeLoc: loc, viaChannel, latencyMs: checkedAt - start, checkedAt } });
    } catch (error) {
      const detail = formatNetworkErrorMessage(error);
      if (isLocalProxyRefusedCause(error, proxyUrl)) { refused = true; generalErrors.push(`本地代理端口连接被拒绝 (${detail})`); }
      else if (!signal.aborted && !roundCtrl.signal.aborted) generalErrors.push(`${ep.name}：${detail}`);
    } finally { settledGeneral++; evaluateEarlyStop(); }
  });

  try { await Promise.allSettled([claudeTask, ...generalTasks]); } finally { roundCtrl.abort(); }
  if (signal.aborted) return { result: null, errMsg: '探测已取消', localProxyRefused: false };
  const finalClaude = claudeOutcome as ClaudeSampleOutcome | null;
  if (refused && !confirmsViolation(finalClaude)) return { result: null, errMsg: generalErrors.join('；') || '本地代理端口连接被拒绝', localProxyRefused: true };

  const makeFallbackSample = (ip: string, countryCode: string, countryName: string, latencyMs: number, checkedAt: number): ProbeResult => ({
    ip, countryCode, countryName, viaChannel, latencyMs, checkedAt,
  });

  if (generalSamples.length === 0) {
    const noEpMsg = '常规探测源均与当前节点传输层域名重合，无法执行独立出口校验';
    const genErr = endpoints.length === 0 ? noEpMsg : generalErrors.join('；') || '探测超时';
    if (finalClaude?.kind === 'ok') {
      const mismatch = finalClaude.loc !== finalClaude.countryCode;
      const base = makeFallbackSample(finalClaude.ip, mismatch ? finalClaude.countryCode : 'UNKNOWN', mismatch ? finalClaude.countryName : '未知', finalClaude.latencyMs, finalClaude.checkedAt);
      const attached = attachClaudeOutcomeToSample(base, finalClaude);
      if (!mismatch) attached.claudeTraceError = endpoints.length === 0 ? noEpMsg : `常规出口探测均不可达（${genErr}）`;
      return { result: attached, errMsg: '', localProxyRefused: false };
    }
    if (finalClaude?.kind === 'trace-error' && finalClaude.claudeTraceIp) {
      const base = makeFallbackSample(finalClaude.claudeTraceIp, 'UNKNOWN', '未知', finalClaude.latencyMs ?? Math.max(0, Date.now() - roundStartedAt), finalClaude.claudeTraceCheckedAt ?? Date.now());
      const attached = attachClaudeOutcomeToSample(base, finalClaude);
      if (endpoints.length === 0) attached.claudeTraceError = `${finalClaude.claudeTraceError}；${noEpMsg}`;
      return { result: attached, errMsg: '', localProxyRefused: false };
    }
    const errs = finalClaude?.kind === 'trace-error' ? [finalClaude.claudeTraceError, ...(endpoints.length === 0 ? [noEpMsg] : generalErrors)] : endpoints.length === 0 ? [noEpMsg] : generalErrors;
    return { result: null, errMsg: errs.join('；') || '探测超时', localProxyRefused: false };
  }

  const byIndex = [...generalSamples].sort((a, b) => a.index - b.index);
  if (!finalClaude || finalClaude.kind === 'refused') return { result: null, errMsg: generalErrors.join('；') || '目标服务校验未完成', localProxyRefused: false };
  if (finalClaude.kind === 'trace-error') {
    const pref = (finalClaude.claudeTraceLoc ? byIndex.find((i) => i.sample.countryCode.toUpperCase() === finalClaude.claudeTraceLoc) : undefined) || byIndex[0];
    return { result: attachClaudeOutcomeToSample(pref.sample, finalClaude), errMsg: '', localProxyRefused: false };
  }

  const target = finalClaude.countryCode;
  const matched = byIndex.filter((i) => i.sample.countryCode.toUpperCase() === target);
  const dissenting = byIndex.filter((i) => i.sample.countryCode.toUpperCase() !== target);

  if (finalClaude.loc !== target) {
    const base = matched[0]?.sample ?? makeFallbackSample(finalClaude.ip, target, finalClaude.countryName, finalClaude.latencyMs, finalClaude.checkedAt);
    return { result: attachClaudeOutcomeToSample(base, finalClaude), errMsg: '', localProxyRefused: false };
  }
  if (dissenting.length >= MIN_CONSENSUS_MATCHES) return { result: attachClaudeOutcomeToSample(dissenting[0].sample, finalClaude), errMsg: '', localProxyRefused: false };
  if ((dissenting.length === 0 && settledGeneral === endpoints.length && matched.length >= 1) || (dissenting.length <= 1 && matched.length >= MIN_CONSENSUS_MATCHES)) {
    return { result: attachClaudeOutcomeToSample(matched[0].sample, finalClaude), errMsg: '', localProxyRefused: false };
  }
  if (isOkViolating(finalClaude)) {
    const attached = attachClaudeOutcomeToSample(makeFallbackSample(finalClaude.ip, 'UNKNOWN', '未知', finalClaude.latencyMs, finalClaude.checkedAt), finalClaude);
    attached.claudeTraceError = '常规出口复核未完成（已优先拦截 Claude 会话异常）';
    return { result: attached, errMsg: '', localProxyRefused: false };
  }

  const outlier = dissenting[0]?.sample.countryCode.toUpperCase() || 'UNKNOWN';
  const details = endpoints.length === 1 ? ['无其余独立常规探测源可供复核'] : generalErrors.length > 0 ? generalErrors : [`仅 ${matched.length} 个独立常规源支持 ${target}，不足 ${MIN_CONSENSUS_MATCHES} 个共识阈值`];
  return { result: null, errMsg: [`常规出口复核未完成：单源 ${outlier} 与 Claude (${target}) 待核实`, ...details].join('；'), localProxyRefused: false };
}
