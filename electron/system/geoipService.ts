import * as net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { getCountryNameZh, normalizeIsoCountryCode } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import { formatNetworkErrorMessage, isLocalProxyRefusedCause, requestTextViaProxy } from '../net';

const MAX_IP_CACHE_ENTRIES = 1024;
const DEFAULT_IP_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const DEFAULT_ONLINE_GEOIP_TIMEOUT_MS = 4500;
const ONLINE_GEOIP_HEDGE_DELAY_MS = 450;

export interface GeoCountryResult {
  countryCode: string;
  countryName: string;
}

export interface ParsedOnlineGeoIpResponse {
  ip: string | null;
  countryCode: string | null;
}

export interface OnlineGeoIpApiSpec {
  url: (ip: string) => string;
  parse: (data: Record<string, unknown>) => ParsedOnlineGeoIpResponse;
}

export interface ResolveIpCountryOptions {
  proxyUrl: string | null;
  knownLoc?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface GeoIpServiceOptions {
  apiSpecs?: readonly OnlineGeoIpApiSpec[];
  cacheTtlMs?: number;
  allowLocalhost?: boolean;
}

export const DEFAULT_ONLINE_GEOIP_APIS: readonly OnlineGeoIpApiSpec[] = [
  {
    url: (ip) => `https://ipwho.is/${encodeURIComponent(ip)}`,
    parse: (d) => d.success === false ? { ip: null, countryCode: null } : {
      ip: normalizeIpAddress(typeof d.ip === 'string' ? d.ip : undefined),
      countryCode: normalizeIsoCountryCode(typeof d.country_code === 'string' ? d.country_code : undefined),
    },
  },
  {
    url: (ip) => `https://ipinfo.io/${encodeURIComponent(ip)}/json`,
    parse: (d) => d.bogon === true ? { ip: null, countryCode: null } : {
      ip: normalizeIpAddress(typeof d.ip === 'string' ? d.ip : undefined),
      countryCode: normalizeIsoCountryCode(typeof d.country === 'string' ? d.country : undefined),
    },
  },
  {
    url: (ip) => `https://api.country.is/${encodeURIComponent(ip)}`,
    parse: (d) => ({
      ip: normalizeIpAddress(typeof d.ip === 'string' ? d.ip : undefined),
      countryCode: normalizeIsoCountryCode(typeof d.country === 'string' ? d.country : undefined),
    }),
  },
  {
    url: (ip) => `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
    parse: (d) => d.error === true ? { ip: null, countryCode: null } : {
      ip: normalizeIpAddress(typeof d.ip === 'string' ? d.ip : undefined),
      countryCode: normalizeIsoCountryCode(typeof d.country_code === 'string' ? d.country_code : undefined),
    },
  },
];

interface CachedCountryEntry {
  countryCode: string;
  cachedAt: number;
  source: 'realtime' | 'online';
}

interface InFlightLookup {
  ctrl: AbortController;
  waiters: number;
  promise: Promise<GeoCountryResult>;
}

function toAbortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : Object.assign(new Error('GeoIP 查询已取消'), { name: 'AbortError' });
}

export class GeoIpService {
  private readonly ipCache = new Map<string, CachedCountryEntry>();
  private readonly inFlight = new Map<string, InFlightLookup>();
  private readonly apiSpecs: readonly OnlineGeoIpApiSpec[];
  private readonly cacheTtlMs: number;
  private readonly allowLocalhost: boolean;

  constructor(options: GeoIpServiceOptions = {}) {
    this.apiSpecs = options.apiSpecs ?? DEFAULT_ONLINE_GEOIP_APIS;
    this.cacheTtlMs = Math.max(1000, options.cacheTtlMs ?? DEFAULT_IP_CACHE_TTL_MS);
    this.allowLocalhost = Boolean(options.allowLocalhost);
  }

  public getSourceDescription(): string {
    return '实时出口识别 + 在线归属缓存';
  }

  public clearCache(): void {
    this.ipCache.clear();
  }

  public remember(ip: string, countryCode: string, source: 'realtime' | 'online' = 'realtime'): GeoCountryResult | null {
    const cleanIp = normalizeIpAddress(ip), code = normalizeIsoCountryCode(countryCode);
    if (!cleanIp || !code) return null;
    const existing = this.ipCache.get(cleanIp);
    if (source === 'online' && existing && existing.source === 'realtime' && Date.now() - existing.cachedAt < this.cacheTtlMs) {
      return { countryCode: existing.countryCode, countryName: getCountryNameZh(existing.countryCode) };
    }
    if (existing) this.ipCache.delete(cleanIp);
    else if (this.ipCache.size >= MAX_IP_CACHE_ENTRIES) {
      const oldest = this.ipCache.keys().next().value;
      if (oldest !== undefined) this.ipCache.delete(oldest);
    }
    this.ipCache.set(cleanIp, { countryCode: code, cachedAt: Date.now(), source });
    return { countryCode: code, countryName: getCountryNameZh(code) };
  }

  public lookupCached(ip: string): GeoCountryResult | null {
    const cleanIp = normalizeIpAddress(ip);
    if (!cleanIp) return null;
    const hit = this.ipCache.get(cleanIp);
    if (!hit) return null;
    if (Date.now() - hit.cachedAt >= this.cacheTtlMs) {
      this.ipCache.delete(cleanIp);
      return null;
    }
    this.ipCache.delete(cleanIp);
    this.ipCache.set(cleanIp, hit);
    return { countryCode: hit.countryCode, countryName: getCountryNameZh(hit.countryCode) };
  }

  public lookup(ip: string, fallbackLoc?: string): GeoCountryResult {
    const known = normalizeIsoCountryCode(fallbackLoc);
    if (known) return { countryCode: known, countryName: getCountryNameZh(known) };
    const cached = this.lookupCached(ip);
    if (cached) return cached;
    return { countryCode: 'UNKNOWN', countryName: getCountryNameZh('UNKNOWN') };
  }

  private async queryOnlineApis(cleanIp: string, proxyUrl: string | null, timeoutMs: number, signal: AbortSignal): Promise<GeoCountryResult> {
    if (this.apiSpecs.length === 0) throw new Error(`未配置在线 GeoIP 查询源 (${cleanIp})`);
    const deadlineAt = Date.now() + Math.max(500, timeoutMs);
    const runCtrl = new AbortController();
    const runSignal = AbortSignal.any([signal, runCtrl.signal]);
    let localRefusedError: unknown = null;

    try {
      const code = await Promise.any(
        this.apiSpecs.map(async (spec, idx) => {
          if (idx > 0) {
            await sleep(idx * ONLINE_GEOIP_HEDGE_DELAY_MS, undefined, { signal: runSignal }).catch(() => undefined);
            runSignal.throwIfAborted();
          }
          const rem = deadlineAt - Date.now();
          if (rem <= 0) throw new Error('连接超时');
          try {
            const raw = await requestTextViaProxy(spec.url(cleanIp), proxyUrl, rem, 'application/json, text/plain, */*', 2, this.allowLocalhost, runSignal);
            const parsed = JSON.parse(raw) as unknown;
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('响应格式无效');
            const { ip: respIp, countryCode: cc } = spec.parse(parsed as Record<string, unknown>);
            if (!respIp || respIp !== cleanIp) throw new Error('响应 IP 与查询目标不一致');
            if (!cc) throw new Error('响应中未包含有效国家代码');
            return cc;
          } catch (err) {
            if (isLocalProxyRefusedCause(err, proxyUrl)) {
              localRefusedError ??= err;
              runCtrl.abort(err);
            }
            throw err;
          }
        })
      );
      return this.remember(cleanIp, code, 'online') ?? { countryCode: code, countryName: getCountryNameZh(code) };
    } catch (err) {
      if (localRefusedError) throw localRefusedError;
      if (signal.aborted) throw toAbortError(signal);
      let detail = formatNetworkErrorMessage(err);
      if (err instanceof AggregateError) {
        const nonAbort = err.errors.filter((e) => !(e instanceof Error && e.name === 'AbortError'));
        const last = nonAbort[nonAbort.length - 1] ?? err.errors[0];
        if (last) detail = formatNetworkErrorMessage(last);
      }
      throw new Error(`在线 GeoIP 无法确定出口 ${cleanIp} 的国家（${detail}）`);
    } finally {
      runCtrl.abort();
    }
  }

  public async resolveCountryStrict(ip: string, options: ResolveIpCountryOptions): Promise<GeoCountryResult> {
    const cleanIp = normalizeIpAddress(ip);
    if (!cleanIp || !net.isIP(cleanIp)) throw new Error(`无效的出口 IP：${ip}`);

    const known = normalizeIsoCountryCode(options.knownLoc);
    if (known) return this.remember(cleanIp, known) ?? { countryCode: known, countryName: getCountryNameZh(known) };

    const cached = this.lookupCached(cleanIp);
    if (cached) return cached;

    if (options.signal?.aborted) throw toAbortError(options.signal);

    const key = `${options.proxyUrl ?? 'direct'}|${cleanIp}`;
    let entry = this.inFlight.get(key);
    if (!entry) {
      const ctrl = new AbortController();
      const timeoutMs = Math.max(500, options.timeoutMs ?? DEFAULT_ONLINE_GEOIP_TIMEOUT_MS);
      const promise = this.queryOnlineApis(cleanIp, options.proxyUrl, timeoutMs, ctrl.signal).finally(() => {
        if (this.inFlight.get(key) === entry) this.inFlight.delete(key);
      });
      promise.catch(() => undefined);
      entry = { ctrl, waiters: 0, promise };
      this.inFlight.set(key, entry);
    }

    const active = entry;
    active.waiters++;
    const callerSignal = options.signal;
    return new Promise<GeoCountryResult>((resolve, reject) => {
      let settled = false;
      const detach = () => {
        callerSignal?.removeEventListener('abort', onAbort);
        active.waiters = Math.max(0, active.waiters - 1);
        if (active.waiters === 0) {
          if (this.inFlight.get(key) === active) this.inFlight.delete(key);
          if (!active.ctrl.signal.aborted) active.ctrl.abort(callerSignal?.reason);
        }
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        detach();
        reject(toAbortError(callerSignal!));
      };
      if (callerSignal) {
        if (callerSignal.aborted) return onAbort();
        callerSignal.addEventListener('abort', onAbort, { once: true });
      }
      active.promise.then(
        (res) => {
          if (settled) return;
          settled = true;
          callerSignal?.removeEventListener('abort', onAbort);
          active.waiters = Math.max(0, active.waiters - 1);
          resolve(res);
        },
        (err) => {
          if (settled) return;
          settled = true;
          callerSignal?.removeEventListener('abort', onAbort);
          active.waiters = Math.max(0, active.waiters - 1);
          reject(err);
        }
      );
    });
  }
}
