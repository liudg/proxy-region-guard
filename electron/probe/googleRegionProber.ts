import { BinaryReader, WireType } from '@bufbuild/protobuf/wire';
import * as net from 'node:net';
import { getCountryNameZh, GOOGLE_RESTRICTED_CODES, isValidIsoCountryCode, normalizeIsoCountryCode } from '../../src/shared/countries';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import { ProbeResult } from '../../src/shared/types';
import { ProxyHttpResponse, requestHttpViaProxy, requestTextViaProxy } from '../net';

const PROBE_TIMEOUT_MS = 8500;
const AI_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
const isAsciiAlpha = (b: number): boolean => (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);

export interface YoutubeSwJsDataResult { countryCode: string; ip?: string; glCountryCode?: string; visitorCountryCode?: string; }
export interface GoogleRegionProbeResult { countryCode?: string; countryCodeAuthoritative?: boolean; ip?: string; altCountryCode?: string; aiSupported?: boolean; }

export function extractYoutubeVisitorCountryCode(rawToken: string): string | null {
  let text = rawToken.trim();
  if (!text || text.length < 16 || text.length > 2048) return null;
  if (text.includes('%')) { try { text = decodeURIComponent(text); } catch { return null; } }
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) return null;
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const buf = Buffer.from(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='), 'base64');
  if (buf.length < 12) return null;
  let visitorId: Uint8Array | null = null, timestamp: bigint | null = null, geo: Uint8Array | null = null, cc: Uint8Array | null = null;
  try {
    for (const r = new BinaryReader(buf); r.pos < r.len; ) {
      const [f, w] = r.tag();
      if (f <= 0) return null;
      if (f === 1 && w === WireType.LengthDelimited && !visitorId) visitorId = r.bytes();
      else if (f === 5 && w === WireType.Varint && timestamp === null) timestamp = BigInt(r.uint64());
      else if (f === 6 && w === WireType.LengthDelimited && !geo) geo = r.bytes();
      else r.skip(w, f);
    }
    if (!visitorId || visitorId.length < 6 || visitorId.length > 32 || timestamp === null || timestamp < 1_000_000_000n || !geo || geo.length < 4) return null;
    for (const gr = new BinaryReader(geo); gr.pos < gr.len; ) {
      const [f, w] = gr.tag();
      if (f <= 0) return null;
      if (f === 1 && w === WireType.LengthDelimited && !cc) cc = gr.bytes();
      else gr.skip(w, f);
    }
    return cc && cc.length === 2 && isAsciiAlpha(cc[0]) && isAsciiAlpha(cc[1]) ? normalizeIsoCountryCode(String.fromCharCode(cc[0], cc[1])) : null;
  } catch { return null; }
}

export function parseYoutubeSwJsData(raw: string): YoutubeSwJsDataResult | null {
  let glCountryCode: string | undefined, visitorCountryCode: string | undefined, ip: string | undefined;
  try {
    const parsed = JSON.parse(raw.replace(/^\)\]\}'\s*/, '')) as unknown;
    const entry = Array.isArray(parsed) ? (parsed[0] === 'yt.sw.adr' ? parsed : (parsed.find((x) => Array.isArray(x) && x[0] === 'yt.sw.adr') as unknown[] | undefined)) : undefined;
    const inner = ((entry?.[2] as unknown[])?.[0] as unknown[])?.[0];
    if (Array.isArray(inner)) {
      glCountryCode = normalizeIsoCountryCode(String(inner[1] || '')) || undefined;
      const ipCand = String(inner[3] || '').trim();
      if (net.isIP(ipCand)) ip = normalizeIpAddress(ipCand) || ipCand;
      const tokens: string[] = typeof inner[13] === 'string' ? [inner[13]] : [];
      for (let i = 4; i < inner.length; i++) if (i !== 13 && typeof inner[i] === 'string' && inner[i].length >= 16) tokens.push(inner[i]);
      for (const tok of tokens) { const ex = extractYoutubeVisitorCountryCode(tok); if (ex) { visitorCountryCode = ex; break; } }
    }
  } catch { /* fallback to regex */ }
  if (!glCountryCode && !visitorCountryCode) {
    const m = raw.match(/\["yt\.sw\.adr"\s*,\s*null\s*,\s*\[\[\[\s*"[^"]*"\s*,\s*"([A-Za-z]{2,3})"\s*,\s*null\s*,\s*"([^"]*)"/);
    if (m) {
      glCountryCode = normalizeIsoCountryCode(m[1]) || undefined;
      const ipStr = m[2].trim();
      if (net.isIP(ipStr)) ip = normalizeIpAddress(ipStr) || ipStr;
    }
  }
  const countryCode = visitorCountryCode || glCountryCode;
  return countryCode ? { countryCode, ip, glCountryCode, visitorCountryCode } : null;
}

export function extractGoogleRedirectCountry(rawLocation: string, baseUrl = 'https://www.google.com/'): string | null {
  try {
    const parsed = new URL(rawLocation, baseUrl), host = parsed.hostname.toLowerCase();
    if (parsed.searchParams.get('pref')?.toLowerCase() === 'hkredirect' || host === 'google.cn' || host.endsWith('.google.cn')) return 'CN';
    if (host === 'consent.google.com') return normalizeIsoCountryCode(parsed.searchParams.get('gl'));
  } catch { /* ignore */ }
  return null;
}

export function parseGoogleSearchHtml(raw: string): { countryCode: string } | null {
  for (const pat of [/"MgUcDb"\s*:\s*"([A-Za-z]{2,3})"/, /,\d+,\d+,200,"([A-Za-z]{2,3})",null/]) {
    const code = normalizeIsoCountryCode(raw.match(pat)?.[1]);
    if (code) return { countryCode: code };
  }
  return null;
}

function isNotebookLmMigrationRedirect(rawLocation: string, fromUrl = 'https://notebooklm.google.com/'): boolean {
  try {
    const p = new URL(rawLocation, fromUrl), h = p.hostname.toLowerCase();
    return p.protocol === 'https:' && p.searchParams.get('location')?.toLowerCase() !== 'unsupported' && (h === 'notebook.google.com' || h === 'notebooklm.google.com');
  } catch { return false; }
}

export function classifyNotebookLmResponse(res: Pick<ProxyHttpResponse, 'statusCode' | 'location'> & { finalUrl?: string }): boolean | undefined {
  if (res.location && res.statusCode >= 300 && res.statusCode < 400) {
    try {
      const p = new URL(res.location, res.finalUrl || 'https://notebooklm.google.com/'), h = p.hostname.toLowerCase();
      if (p.searchParams.get('location')?.toLowerCase() === 'unsupported') return false;
      return h === 'accounts.google.com' || h === 'notebooklm.google' || h === 'notebook.google' ? true : undefined;
    } catch { return undefined; }
  }
  return res.statusCode >= 200 && res.statusCode < 300 ? true : undefined;
}

export async function probeGoogleRegionViaProxy(proxyUrl: string | null, signal?: AbortSignal): Promise<GoogleRegionProbeResult | null> {
  const [ytSettled, gSearchSettled, nbSettled] = await Promise.allSettled([
    requestTextViaProxy('https://www.youtube.com/sw.js_data', proxyUrl, PROBE_TIMEOUT_MS, undefined, 2, false, signal),
    requestHttpViaProxy('https://www.google.com/?hl=en', proxyUrl, PROBE_TIMEOUT_MS, {
      acceptHeader: 'text/html, */*', redirectsLeft: 2, allowLocalhost: false, signal, allowRedirectStatus: true,
      onRedirect: ({ location, fromUrl }) => (extractGoogleRedirectCountry(location, fromUrl.toString()) ? 'stop' : 'follow'),
      earlyBodyStop: (partial) => Boolean(parseGoogleSearchHtml(partial)),
    }),
    requestHttpViaProxy('https://notebooklm.google.com/', proxyUrl, PROBE_TIMEOUT_MS, {
      acceptHeader: 'text/html, */*', redirectsLeft: 2, allowLocalhost: false, signal, userAgent: AI_UA,
      headers: { 'Accept-Language': 'en-US,en;q=0.9' }, allowRedirectStatus: true, discardBody: true,
      onRedirect: ({ location, fromUrl }) => (isNotebookLmMigrationRedirect(location, fromUrl.toString()) ? 'follow' : 'stop'),
    }),
  ]);
  const ytRes = ytSettled.status === 'fulfilled' ? parseYoutubeSwJsData(ytSettled.value) : null;
  let gRes: { countryCode: string; authoritative: boolean } | null = null;
  if (gSearchSettled.status === 'fulfilled') {
    const resp = gSearchSettled.value, redir = resp.location ? extractGoogleRedirectCountry(resp.location, resp.finalUrl) : null;
    if (redir) gRes = { countryCode: redir, authoritative: true };
    else if (resp.statusCode >= 200 && resp.statusCode < 300 && resp.body) {
      const html = parseGoogleSearchHtml(resp.body);
      if (html) gRes = { countryCode: html.countryCode, authoritative: false };
    }
  }
  const aiSupported = nbSettled.status === 'fulfilled' ? classifyNotebookLmResponse(nbSettled.value) : undefined;
  if (ytRes && gRes && ytRes.countryCode !== gRes.countryCode) {
    return { countryCode: gRes.countryCode, countryCodeAuthoritative: gRes.authoritative, ip: ytRes.ip, altCountryCode: gRes.authoritative && !ytRes.visitorCountryCode ? undefined : ytRes.countryCode, aiSupported };
  }
  if (gRes) return { countryCode: gRes.countryCode, countryCodeAuthoritative: gRes.authoritative, ip: ytRes?.ip, aiSupported };
  if (ytRes) return { countryCode: ytRes.countryCode, countryCodeAuthoritative: Boolean(ytRes.visitorCountryCode), ip: ytRes.ip, aiSupported };
  return aiSupported !== undefined ? { aiSupported } : null;
}

export function applyGoogleRegionToProbe(probe: ProbeResult, googleRes: GoogleRegionProbeResult | null): void {
  probe.googleCountryCode = undefined;
  probe.googleCountryName = undefined;
  probe.googleAiSupported = undefined;
  probe.regionMismatchDetail = null;
  let baseCode = isValidIsoCountryCode(probe.countryCode) ? probe.countryCode.toUpperCase() : '';
  const gPrimary = isValidIsoCountryCode(googleRes?.countryCode) ? googleRes!.countryCode!.toUpperCase() : undefined;
  const gAlt = isValidIsoCountryCode(googleRes?.altCountryCode) ? googleRes!.altCountryCode!.toUpperCase() : undefined;
  const googleCode =
    gPrimary && GOOGLE_RESTRICTED_CODES.has(gPrimary) ? gPrimary
    : gAlt && GOOGLE_RESTRICTED_CODES.has(gAlt) ? gAlt
    : gPrimary ?? gAlt;
  if (googleRes) probe.googleAiSupported = googleRes.aiSupported;
  const aiUnsupported = probe.googleAiSupported === false;
  const aiConfirmedOk = probe.googleAiSupported === true;

  if (!googleCode) {
    if (aiUnsupported) {
      probe.regionMismatchDetail = baseCode
        ? `线路出口为 ${probe.countryName} (${baseCode})，但 NotebookLM 判定当前节点地区不受支持（疑似受限地区节点）`
        : 'NotebookLM 判定当前节点地区不受支持（疑似受限地区节点）';
    } else if (!baseCode) {
      probe.regionMismatchDetail = '未能确认线路出口与 Google 识别地区，请重测或更换线路';
    }
    return;
  }

  probe.googleCountryCode = googleCode;
  probe.googleCountryName = getCountryNameZh(googleCode);
  const isCn = googleCode === 'CN';
  const isRestricted = GOOGLE_RESTRICTED_CODES.has(googleCode);

  // Google 实测为非受限地区且 AI 服务确认可用时，直接采用 Google 实测地区（消除广播 IP / 边缘 POP 误报）
  if (!isRestricted && aiConfirmedOk) {
    probe.countryCode = googleCode;
    probe.countryName = probe.googleCountryName;
    return;
  }

  if (!baseCode) {
    baseCode = googleCode;
    probe.countryCode = googleCode;
    probe.countryName = probe.googleCountryName;
  }
  const mismatch = googleCode !== baseCode;

  if (mismatch) {
    if (isCn) {
      probe.regionMismatchDetail = `线路出口为 ${probe.countryName} (${baseCode})，但 Google 实际识别为 ${probe.googleCountryName} (${googleCode})${aiUnsupported ? '，且 NotebookLM 判定该地区不受支持' : ''}（疑似送中节点）`;
    } else if (aiUnsupported) {
      probe.regionMismatchDetail = `线路出口为 ${probe.countryName} (${baseCode})，但 Google 实际识别为 ${probe.googleCountryName} (${googleCode})，且 NotebookLM 判定该地区不受支持`;
    } else if (isRestricted) {
      probe.regionMismatchDetail = `线路出口为 ${probe.countryName} (${baseCode})，但 Google 实际识别为 ${probe.googleCountryName} (${googleCode})（受限地区）`;
    } else {
      probe.regionMismatchDetail = `线路出口为 ${probe.countryName} (${baseCode})，但 Google 实际识别为 ${probe.googleCountryName} (${googleCode})（常见于广播 IP 或跨区路由）`;
    }
  } else if (aiUnsupported) {
    probe.regionMismatchDetail = `Google 识别地区为 ${probe.googleCountryName} (${googleCode})，但 NotebookLM 判定当前节点地区不受支持`;
  } else if (isRestricted) {
    probe.regionMismatchDetail = isCn
      ? `Google 实际识别为 ${probe.googleCountryName} (${googleCode})（疑似送中节点）`
      : `Google 实际识别为 ${probe.googleCountryName} (${googleCode})，该地区属于 Google AI 受限地区`;
  }
}

export async function verifyAntigravityGoogleRegion(proxyUrl: string | null, probe: ProbeResult, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  const googleRes = await probeGoogleRegionViaProxy(proxyUrl, signal);
  if (!signal?.aborted) applyGoogleRegionToProbe(probe, googleRes);
}
