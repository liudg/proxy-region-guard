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
const IN_ROUND_OBSERVE_WAIT_MS = 1800, ONLINE_GEO_RESOLVE_CAP_MS = 4500;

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
    const locCand = typeof parsed.country_code === 'string' ? parsed.country_code
      : typeof parsed.cc === 'string' ? parsed.cc
      : typeof parsed.country === 'string' ? parsed.country
      : undefined;
    const loc = normalizeIsoCountryCode(locCand) ?? undefined;
    if (net.isIP(cand)) return { ip: normalizeIpAddress(cand) || cand, ...(loc ? { loc } : {}) };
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
  allowOnlineGeoLookup?: boolean;
  signal?: AbortSignal;
  geoIp: GeoIpService;
}

export async function probeOnceViaChannel(options: GeneralChannelProbeOptions): Promise<{ result: ProbeResult | null; errMsg: string; localProxyRefused: boolean }> {
  const {
    proxyUrl, viaChannel, timeoutMs, defaultErrMsg = '探测超时', customProbeUrl = '', includeCustom = true,
    transportHosts = [], allowOnlineGeoLookup = false, geoIp,
  } = options;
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
    const latencyMs = Date.now() - startedAt;
    const knownLoc = normalizeIsoCountryCode(parsed.loc);
    let geo: { countryCode: string; countryName: string };
    if (knownLoc) {
      geo = geoIp.remember(parsed.ip, knownLoc) ?? { countryCode: knownLoc, countryName: getCountryNameZh(knownLoc) };
    } else if (allowOnlineGeoLookup) {
      const remForGeo = Math.min(ONLINE_GEO_RESOLVE_CAP_MS, Math.max(800, channelDeadlineAt - Date.now()));
      try {
        geo = await geoIp.resolveCountryStrict(parsed.ip, { proxyUrl, signal: sig, timeoutMs: remForGeo });
      } catch (geoErr) {
        if (sig.aborted || isLocalProxyRefusedCause(geoErr, proxyUrl)) throw geoErr;
        geo = { countryCode: 'UNKNOWN', countryName: getCountryNameZh('UNKNOWN') };
      }
    } else {
      geo = { countryCode: 'UNKNOWN', countryName: getCountryNameZh('UNKNOWN') };
    }
    const checkedAt = Date.now();
    const res: ProbeResult = { ip: parsed.ip, ...geo, edgeLoc: parsed.loc, viaChannel, latencyMs, checkedAt };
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
      if (unknownRegion && !allowOnlineGeoLookup && !endpoints.slice(index).some((e) => e.format === 'cf-trace')) break;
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

export interface InterpretClaudeTraceOptions {
  lookupCached?: (ip: string) => { countryCode: string; countryName: string } | null;
  shouldShortCircuit?: (partial: Extract<ClaudeSampleOutcome, { kind: 'trace-error' }>) => boolean;
  isFatalLookupError?: (err: unknown) => boolean;
}

export async function interpretClaudeTracePayload(
  raw: string,
  resolveIpCountry: (ip: string, knownLoc?: string) => Promise<{ countryCode: string; countryName: string }>,
  checkedAt: number,
  latencyMs: number,
  options?: InterpretClaudeTraceOptions
): Promise<Exclude<ClaudeSampleOutcome, { kind: 'refused' }>> {
  const parsed = parseTraceResponse(raw, 'cf-trace'), loc = normalizeIsoCountryCode(parsed.loc), ip = normalizeIpAddress(parsed.ip);
  if (!ip) return { kind: 'trace-error', claudeTraceLoc: loc ?? undefined, claudeTraceCheckedAt: checkedAt, latencyMs, claudeTraceError: 'https://claude.ai/cdn-cgi/trace：响应中未解析到有效出口 IP' };

  if (loc) {
    const geo = await resolveIpCountry(ip, loc).catch((err) => {
      if (options?.isFatalLookupError?.(err)) throw err;
      return { countryCode: loc, countryName: getCountryNameZh(loc) };
    });
    const finalCode = normalizeIsoCountryCode(geo.countryCode) ?? loc;
    return { kind: 'ok', loc, ip, countryCode: finalCode, countryName: getCountryNameZh(finalCode), checkedAt, latencyMs };
  }

  const cachedCode = normalizeIsoCountryCode(options?.lookupCached?.(ip)?.countryCode) ?? undefined;
  const preliminary: Extract<ClaudeSampleOutcome, { kind: 'trace-error' }> = {
    kind: 'trace-error', claudeTraceIp: ip, claudeTraceCountryCode: cachedCode,
    claudeTraceCheckedAt: checkedAt, latencyMs, claudeTraceError: 'https://claude.ai/cdn-cgi/trace：响应中未解析到有效国家/地区代码',
  };
  if (options?.shouldShortCircuit?.(preliminary)) return preliminary;

  let geo: { countryCode: string; countryName: string } | null = null;
  try {
    geo = await resolveIpCountry(ip);
  } catch (err) {
    if (options?.isFatalLookupError?.(err)) throw err;
  }
  const resolvedCode = normalizeIsoCountryCode(geo?.countryCode) ?? cachedCode;
  return { ...preliminary, claudeTraceCountryCode: resolvedCode };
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
    probe.regionMismatchDetail = `节点常规出口为 ${probe.countryName} (${baseCode})，但访问 Claude 实际识别为 ${getCountryNameZh(claudeOutcome.loc)} (${claudeOutcome.loc})${splitNote}`;
  } else if (claudeOutcome.countryCode !== baseCode) {
    probe.regionMismatchDetail = `节点常规出口为 ${probe.countryName} (${baseCode})，但访问 Claude 的实际分流出口 IP (${claudeOutcome.ip}) 归属为 ${claudeOutcome.countryName} (${claudeOutcome.countryCode})（跨国分流拦截）`;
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

  const isFatalLookupErr = (err: unknown): boolean =>
    reqSig.aborted || (err instanceof Error && err.name === 'AbortError') || isLocalProxyRefusedCause(err, proxyUrl);

  const score = (i: Extract<ClaudeSampleOutcome, { kind: 'trace-error' }>) => (i.claudeTraceIp ? 2 : 0) + (i.claudeTraceCountryCode ? 2 : 0) + (i.claudeTraceLoc ? 1 : 0);
  const interpret = async (raw: string): Promise<Exclude<ClaudeSampleOutcome, { kind: 'refused' }>> => {
    const now = Date.now();
    const out = await interpretClaudeTracePayload(
      raw,
      (ip, knownLoc) => geoIp.resolveCountryStrict(ip, { proxyUrl, knownLoc, signal: reqSig, timeoutMs: Math.min(3500, Math.max(600, deadline - Date.now())) }),
      now,
      now - startedAt,
      {
        lookupCached: (ip) => geoIp.lookupCached(ip),
        shouldShortCircuit: (partial) => {
          if (!doesConfirmViolation?.(partial)) return false;
          confirmedViolation ??= partial;
          delayCtrl.abort();
          return true;
        },
        isFatalLookupError: isFatalLookupErr,
      }
    );
    if (out.kind === 'ok') { if (doesConfirmViolation?.(out)) confirmedViolation ??= out; return out; }
    if (!bestPartial || score(out) >= score(bestPartial)) bestPartial = out;
    if (doesConfirmViolation?.(out)) { confirmedViolation ??= out; delayCtrl.abort(); return out; }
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
    if (confirmedViolation) return confirmedViolation;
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

interface UnresolvedGeneralSample {
  index: number;
  ip: string;
  latencyMs: number;
  checkedAt: number;
  error: string;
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
  const generalSamples: Array<{ index: number; sample: ProbeResult }> = [];
  const unresolvedGeneralSamples: UnresolvedGeneralSample[] = [];
  const generalErrors: string[] = [];
  let settledGeneral = 0, refused = false, claudeOutcome: ClaudeSampleOutcome | null = null;

  // 仅保存本轮实时 cf-trace (claude.ai / Cloudflare 源) 返回的 IP -> 国家映射，用于同 IP 样本对齐，不被第三方库覆盖
  const observedIpCountries = new Map<string, string>();
  const ipWaiters = new Map<string, Array<(cc: string | null) => void>>();
  let pendingTraceSources = 1 + endpoints.filter((ep) => ep.format === 'cf-trace').length;

  const notifyObservedIp = (ip: string, countryCode: string): void => {
    const cleanIp = normalizeIpAddress(ip), code = normalizeIsoCountryCode(countryCode);
    if (!cleanIp || !code) return;
    observedIpCountries.set(cleanIp, code);
    const waiters = ipWaiters.get(cleanIp);
    if (waiters) {
      ipWaiters.delete(cleanIp);
      for (const resolve of waiters) resolve(code);
    }
  };

  const markTraceSourceSettled = (): void => {
    pendingTraceSources = Math.max(0, pendingTraceSources - 1);
    if (pendingTraceSources === 0) {
      for (const [ip, waiters] of ipWaiters.entries()) {
        ipWaiters.delete(ip);
        const cc = observedIpCountries.get(ip) ?? null;
        for (const resolve of waiters) resolve(cc);
      }
    }
  };

  const waitForInRoundIpCountry = (ip: string, maxWaitMs: number, sig: AbortSignal): Promise<string | null> => {
    const cleanIp = normalizeIpAddress(ip);
    if (!cleanIp) return Promise.resolve(null);
    const existing = observedIpCountries.get(cleanIp);
    if (existing) return Promise.resolve(existing);
    if (pendingTraceSources === 0 || maxWaitMs <= 0 || sig.aborted) return Promise.resolve(null);
    return new Promise<string | null>((resolve) => {
      let settled = false;
      const done = (val: string | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        sig.removeEventListener('abort', onAbort);
        const list = ipWaiters.get(cleanIp);
        if (list) {
          const idx = list.indexOf(done);
          if (idx >= 0) list.splice(idx, 1);
          if (list.length === 0) ipWaiters.delete(cleanIp);
        }
        resolve(val);
      };
      const onAbort = () => done(null);
      const timer = setTimeout(() => done(observedIpCountries.get(cleanIp) ?? null), maxWaitMs);
      timer.unref?.();
      sig.addEventListener('abort', onAbort, { once: true });
      const list = ipWaiters.get(cleanIp) ?? [];
      list.push(done);
      ipWaiters.set(cleanIp, list);
    });
  };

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

  const classifyGeneralSamples = (targetIp: string, targetCountry: string) => {
    const matched: Array<{ index: number; sample: ProbeResult }> = [];
    const dissenting: Array<{ index: number; sample: ProbeResult }> = [];
    const unresolvedDiffIp: UnresolvedGeneralSample[] = [];
    const resolveInRound = (rawIp: string): string | null => {
      const clean = normalizeIpAddress(rawIp);
      if (!clean) return null;
      if (clean === targetIp) return targetCountry;
      return observedIpCountries.get(clean) ?? null;
    };

    for (const item of generalSamples) {
      const inRoundCc = resolveInRound(item.sample.ip);
      const effectiveCc = inRoundCc ?? item.sample.countryCode.toUpperCase();
      const sample = inRoundCc && inRoundCc !== item.sample.countryCode.toUpperCase()
        ? { ...item.sample, countryCode: inRoundCc, countryName: getCountryNameZh(inRoundCc) }
        : item.sample;
      if (effectiveCc === targetCountry) matched.push({ index: item.index, sample });
      else dissenting.push({ index: item.index, sample });
    }

    for (const item of unresolvedGeneralSamples) {
      const inRoundCc = resolveInRound(item.ip);
      if (inRoundCc) {
        const sample: ProbeResult = {
          ip: item.ip, countryCode: inRoundCc, countryName: getCountryNameZh(inRoundCc),
          viaChannel, latencyMs: item.latencyMs, checkedAt: item.checkedAt,
        };
        if (inRoundCc === targetCountry) matched.push({ index: item.index, sample });
        else dissenting.push({ index: item.index, sample });
      } else {
        unresolvedDiffIp.push(item);
      }
    }

    matched.sort((a, b) => a.index - b.index);
    dissenting.sort((a, b) => a.index - b.index);
    unresolvedDiffIp.sort((a, b) => a.index - b.index);
    return { matched, dissenting, unresolvedDiffIp };
  };

  const evaluateEarlyStop = (): void => {
    if (roundCtrl.signal.aborted) return;
    if (refused || claudeOutcome?.kind === 'refused') return void roundCtrl.abort();
    if (!claudeOutcome) return;
    if (claudeOutcome.kind === 'trace-error') { if (confirmsViolation(claudeOutcome) || generalSamples.length >= 1) roundCtrl.abort(); return; }
    if (claudeOutcome.loc !== claudeOutcome.countryCode || isOkViolating(claudeOutcome)) return void roundCtrl.abort();
    const targetIp = claudeOutcome.ip;
    const { matched, dissenting, unresolvedDiffIp } = classifyGeneralSamples(targetIp, claudeOutcome.countryCode);
    const pendingCount = endpoints.length - settledGeneral;
    const nonMatchCount = dissenting.length + unresolvedDiffIp.length;
    const realtimeDissenting = dissenting.filter((d) => Boolean(normalizeIsoCountryCode(d.sample.edgeLoc))).length;
    const hasUnverifiedDiffIpMatch = matched.some((m) => {
      const cleanIp = normalizeIpAddress(m.sample.ip);
      return Boolean(cleanIp && cleanIp !== targetIp && !normalizeIsoCountryCode(m.sample.edgeLoc) && !observedIpCountries.has(cleanIp));
    });
    if (
      realtimeDissenting >= MIN_CONSENSUS_MATCHES ||
      (dissenting.length >= MIN_CONSENSUS_MATCHES && pendingTraceSources === 0) ||
      (nonMatchCount + pendingCount <= 1 && matched.length >= MIN_CONSENSUS_MATCHES && !(pendingTraceSources > 0 && hasUnverifiedDiffIpMatch))
    ) {
      roundCtrl.abort();
    }
  };

  const claudeTask = (async () => {
    try {
      const rem = deadline - Date.now();
      if (rem <= 0) throw new Error('探测超时');
      const tr = await requestClaudeTraceOutcome(proxyUrl, geoIp, reqSig, Math.min(CLAUDE_TRACE_TIMEOUT_MS, rem), confirmsViolation);
      if (tr.localRefusedError) { refused = true; generalErrors.push(`本地代理端口连接被拒绝 (${formatNetworkErrorMessage(tr.localRefusedError)})`); }
      claudeOutcome = tr.outcome;
      if (tr.outcome.kind === 'ok') notifyObservedIp(tr.outcome.ip, tr.outcome.countryCode);
    } catch (err) {
      const detail = formatNetworkErrorMessage(err);
      if (isLocalProxyRefusedCause(err, proxyUrl)) {
        refused = true;
        generalErrors.push(`本地代理端口连接被拒绝 (${detail})`);
        claudeOutcome = { kind: 'refused' };
        return;
      }
      if (!signal.aborted && !roundCtrl.signal.aborted) claudeOutcome = { kind: 'trace-error', claudeTraceError: `https://claude.ai/cdn-cgi/trace：${detail}` };
    } finally { markTraceSourceSettled(); evaluateEarlyStop(); }
  })();

  const generalTasks = endpoints.map(async (ep, index) => {
    let traceSettled = false;
    const settleTraceOnce = () => {
      if (!traceSettled && ep.format === 'cf-trace') {
        traceSettled = true;
        markTraceSourceSettled();
      }
    };
    try {
      const rem = deadline - Date.now();
      if (rem <= 0) throw new Error('探测超时');
      const start = Date.now();
      const raw = await requestTextViaProxy(ep.url, proxyUrl, Math.min(GENERAL_SOURCE_TIMEOUT_MS, rem), undefined, undefined, false, reqSig);
      const { ip, loc } = parseTraceResponse(raw, ep.format);
      if (!ip) throw new Error('响应中未解析到有效公网 IP');
      const latencyMs = Date.now() - start;
      let knownLoc = normalizeIsoCountryCode(loc) ?? undefined;
      if (knownLoc) {
        notifyObservedIp(ip, knownLoc);
        settleTraceOnce();
      } else {
        settleTraceOnce();
        const inRound = observedIpCountries.get(ip);
        if (inRound) {
          knownLoc = inRound;
        } else {
          const observed = await waitForInRoundIpCountry(ip, Math.min(IN_ROUND_OBSERVE_WAIT_MS, Math.max(0, deadline - Date.now() - 800)), reqSig);
          reqSig.throwIfAborted();
          if (observed) knownLoc = observed;
        }
      }
      const geoTimeout = Math.min(ONLINE_GEO_RESOLVE_CAP_MS, Math.max(500, deadline - Date.now()));
      try {
        const geo = await geoIp.resolveCountryStrict(ip, { proxyUrl, knownLoc, signal: reqSig, timeoutMs: geoTimeout });
        generalSamples.push({ index, sample: { ip, ...geo, edgeLoc: loc, viaChannel, latencyMs, checkedAt: Date.now() } });
      } catch (geoErr) {
        if (reqSig.aborted || isLocalProxyRefusedCause(geoErr, proxyUrl)) throw geoErr;
        const detail = formatNetworkErrorMessage(geoErr);
        unresolvedGeneralSamples.push({ index, ip, latencyMs, checkedAt: Date.now(), error: detail });
        generalErrors.push(`${ep.name}：${detail}`);
      }
    } catch (error) {
      const detail = formatNetworkErrorMessage(error);
      if (isLocalProxyRefusedCause(error, proxyUrl)) { refused = true; generalErrors.push(`本地代理端口连接被拒绝 (${detail})`); }
      else if (!signal.aborted && !roundCtrl.signal.aborted) generalErrors.push(`${ep.name}：${detail}`);
    } finally { settleTraceOnce(); settledGeneral++; evaluateEarlyStop(); }
  });

  try { await Promise.allSettled([claudeTask, ...generalTasks]); } finally { roundCtrl.abort(); }
  if (signal.aborted) return { result: null, errMsg: '探测已取消', localProxyRefused: false };
  const finalClaude = claudeOutcome as ClaudeSampleOutcome | null;
  if (refused && !confirmsViolation(finalClaude)) return { result: null, errMsg: generalErrors.join('；') || '本地代理端口连接被拒绝', localProxyRefused: true };

  const makeFallbackSample = (ip: string, countryCode: string, countryName: string, latencyMs: number, checkedAt: number): ProbeResult => ({
    ip, countryCode, countryName, viaChannel, latencyMs, checkedAt,
  });

  if (generalSamples.length === 0 && unresolvedGeneralSamples.length === 0) {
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
    if (byIndex.length > 0) {
      const pref = (finalClaude.claudeTraceLoc ? byIndex.find((i) => i.sample.countryCode.toUpperCase() === finalClaude.claudeTraceLoc) : undefined) || byIndex[0];
      return { result: attachClaudeOutcomeToSample(pref.sample, finalClaude), errMsg: '', localProxyRefused: false };
    }
    const firstUnresolved = unresolvedGeneralSamples[0];
    const base = makeFallbackSample(finalClaude.claudeTraceIp || firstUnresolved.ip, 'UNKNOWN', '未知', finalClaude.latencyMs ?? firstUnresolved.latencyMs, finalClaude.claudeTraceCheckedAt ?? firstUnresolved.checkedAt);
    return { result: attachClaudeOutcomeToSample(base, finalClaude), errMsg: '', localProxyRefused: false };
  }

  const target = finalClaude.countryCode;
  const { matched, dissenting, unresolvedDiffIp } = classifyGeneralSamples(finalClaude.ip, target);
  const nonMatchCount = dissenting.length + unresolvedDiffIp.length;

  if (finalClaude.loc !== target) {
    const base = matched[0]?.sample ?? makeFallbackSample(finalClaude.ip, target, finalClaude.countryName, finalClaude.latencyMs, finalClaude.checkedAt);
    return { result: attachClaudeOutcomeToSample(base, finalClaude), errMsg: '', localProxyRefused: false };
  }
  if (dissenting.length >= MIN_CONSENSUS_MATCHES) return { result: attachClaudeOutcomeToSample(dissenting[0].sample, finalClaude), errMsg: '', localProxyRefused: false };
  if ((nonMatchCount === 0 && settledGeneral === endpoints.length && matched.length >= 1) || (nonMatchCount <= 1 && matched.length >= MIN_CONSENSUS_MATCHES)) {
    return { result: attachClaudeOutcomeToSample(matched[0].sample, finalClaude), errMsg: '', localProxyRefused: false };
  }
  if (isOkViolating(finalClaude)) {
    const attached = attachClaudeOutcomeToSample(makeFallbackSample(finalClaude.ip, 'UNKNOWN', '未知', finalClaude.latencyMs, finalClaude.checkedAt), finalClaude);
    attached.claudeTraceError = '常规出口复核未完成（已优先拦截 Claude 会话异常）';
    return { result: attached, errMsg: '', localProxyRefused: false };
  }

  if (dissenting.length === 0 && unresolvedDiffIp.length > 0) {
    const distinctIps = [...new Set(unresolvedDiffIp.map((u) => u.ip))].join(', ');
    const details = generalErrors.length > 0 ? generalErrors : [`发现与 Claude (${finalClaude.ip}) 不同的出口 IP 且未能确认归属国家`];
    return { result: null, errMsg: [`常规出口复核未完成：发现不同出口 IP (${distinctIps}) 归属未确认`, ...details].join('；'), localProxyRefused: false };
  }

  const outlier = dissenting[0]?.sample.countryCode.toUpperCase() || 'UNKNOWN';
  const details = endpoints.length === 1 ? ['无其余独立常规探测源可供复核'] : generalErrors.length > 0 ? generalErrors : [`仅 ${matched.length} 个独立常规源支持 ${target}，不足 ${MIN_CONSENSUS_MATCHES} 个共识阈值`];
  return { result: null, errMsg: [`常规出口复核未完成：单源 ${outlier} 与 Claude (${target}) 待核实`, ...details].join('；'), localProxyRefused: false };
}
