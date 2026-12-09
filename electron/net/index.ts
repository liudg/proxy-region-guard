import * as crypto from 'node:crypto';
import type * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import type { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import * as tls from 'node:tls';
import { isRegisteredBridgeUpstreamRefusedHeader } from '../bridge';
import { getRawFs } from '../utils/rawFs';

export const MAX_RESPONSE_BYTES = 256 * 1024;
export const MAX_HEADER_BYTES = 64 * 1024;
export const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const RETRY_DELAYS_MS = [200, 600] as const;

export function normalizeProxyUrlScheme(proxyUrl: string): string {
  const t = proxyUrl.trim();
  return /^socks5?:\/\//i.test(t) ? t.replace(/^socks5?:\/\//i, 'socks5h://') : t;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const nums = parts.map((p) => (/^(0|[1-9]\d*)$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = nums;
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

export function isLoopbackOrPrivateHost(rawHostname: string): boolean {
  const h = rawHostname.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.localhost')) return true;
  const ipVer = net.isIP(h);
  if (ipVer === 4) return isPrivateOrReservedIpv4(h);
  if (ipVer === 6) {
    if (h === '::' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '0:0:0:0:0:0:0:0') return true;
    if (/^fe[89ab][0-9a-f]:/i.test(h) || /^f[cd][0-9a-f]{2}:/i.test(h)) return true;
    if (h.startsWith('::ffff:')) {
      const tail = h.slice(7);
      if (net.isIP(tail) === 4) return isPrivateOrReservedIpv4(tail);
      const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(tail);
      if (!m) return true;
      const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
      return isPrivateOrReservedIpv4(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
    }
    return false;
  }
  return /^(0x[0-9a-f]+|\d+)$/i.test(h) || /^[0-9x.]+$/i.test(h);
}

export function resolveSafeRedirectUrl(fromUrl: URL, rawLocation: string, allowLocalhost = false): string {
  let nextUrl: URL;
  try { nextUrl = new URL(rawLocation, fromUrl); } catch { throw new Error('重定向地址无效'); }
  if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') throw new Error(`重定向目标协议不受支持: ${nextUrl.protocol}`);
  if (nextUrl.username || nextUrl.password) throw new Error('安全策略拦截：禁止重定向至含凭据的 URL');
  if (fromUrl.protocol === 'https:' && nextUrl.protocol !== 'https:') throw new Error('安全策略拦截：禁止从 HTTPS 重定向降级至明文 HTTP');
  if (isLoopbackOrPrivateHost(nextUrl.hostname) && !(allowLocalhost && (nextUrl.hostname === '127.0.0.1' || nextUrl.hostname === 'localhost'))) {
    throw new Error(`安全策略拦截：禁止重定向至本机或内网地址 (${nextUrl.hostname})`);
  }
  return nextUrl.toString();
}

export function formatNetworkErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    if (err.message.trim()) return err.message.trim();
    const agg = (err as Error & { errors?: unknown[] }).errors;
    if (Array.isArray(agg) && agg.length > 0) {
      const subs = agg.map((i) => (i instanceof Error ? i.message.trim() : String(i || '').trim())).filter(Boolean);
      if (subs.length > 0) return subs.join('; ');
    }
    const code = (err as NodeJS.ErrnoException).code;
    return code ? `connect ${code}` : err.name || '网络连接异常';
  }
  return String(err || '网络连接异常').trim() || '网络连接异常';
}

export function isLocalProxyRefusedCause(error: unknown, proxyUrl: string | null): boolean {
  if (!proxyUrl || !error) return false;
  let parsed: URL;
  try { parsed = new URL(normalizeProxyUrlScheme(proxyUrl)); } catch { return false; }
  const proxyHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (proxyHost !== '127.0.0.1' && proxyHost !== 'localhost' && proxyHost !== '::1') return false;
  const proto = parsed.protocol.toLowerCase();
  const effectivePort = Number(parsed.port || (proto === 'https:' ? '443' : proto.startsWith('socks') ? '1080' : '80'));
  if (!Number.isInteger(effectivePort) || effectivePort <= 0) return false;

  const checkCause = (cause: unknown): boolean | null => {
    if (!cause || typeof cause !== 'object') return null;
    const nested = (cause as { errors?: unknown[] }).errors;
    if (Array.isArray(nested) && nested.length > 0) {
      let sawStructured = false;
      for (const item of nested) {
        const r = checkCause(item);
        if (r === true) return true;
        if (r === false) sawStructured = true;
      }
      if (sawStructured) return false;
    }
    const err = cause as NodeJS.ErrnoException & { address?: string; port?: number };
    if (err.code !== 'ECONNREFUSED') return null;
    if (typeof err.address === 'string' && err.port !== undefined) {
      const addr = err.address.replace(/^\[|\]$/g, '').toLowerCase();
      const hostOk = addr === proxyHost || (proxyHost === 'localhost' && (addr === '127.0.0.1' || addr === '::1'));
      return hostOk && Number(err.port) === effectivePort;
    }
    return null;
  };

  const structured = checkCause(error);
  if (structured !== null) return structured;
  const errMsg = formatNetworkErrorMessage(error);
  if (!/ECONNREFUSED/i.test(errMsg)) return false;
  const body = errMsg.replace(/^https?:\/\/[^\s：]+?(?:：|:\s+)/i, '').trim();
  if (!/ECONNREFUSED/i.test(body)) return false;
  if (new RegExp(`(?:^|[\\s(\\[])(?:127\\.0\\.0\\.1|localhost|\\[::1\\]|::1):${effectivePort}(?!\\d)`, 'i').test(body)) return true;
  if (/(?:[0-9a-zA-Z.-]+|\[[0-9a-fA-F:]+\]):\d+\b/.test(body)) return false;
  return !/[0-9a-fA-F]*:[0-9a-fA-F]*:[0-9a-fA-F:]+/.test(body);
}

function abortReason(signal?: AbortSignal): Error {
  return signal?.reason instanceof Error ? signal.reason : Object.assign(new Error('探测请求已取消'), { name: 'AbortError' });
}

function readExactBytes(sock: net.Socket, count: number, signal: AbortSignal, initial?: Buffer): Promise<{ data: Buffer; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = initial?.length ? [initial] : [];
    let total = initial?.length || 0;
    const cleanup = () => {
      sock.removeListener('data', onData);
      sock.removeListener('error', onErr);
      sock.removeListener('close', onClose);
      sock.removeListener('end', onClose);
      signal.removeEventListener('abort', onAbort);
    };
    const tryFlush = (): boolean => {
      if (total < count) return false;
      cleanup();
      const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
      resolve({ data: buf.subarray(0, count), rest: buf.subarray(count) });
      return true;
    };
    const onData = (c: Buffer) => { chunks.push(c); total += c.length; tryFlush(); };
    const onErr = (e: Error) => { cleanup(); reject(e); };
    const onClose = () => { cleanup(); reject(new Error('SOCKS5 代理握手连接提前关闭')); };
    const onAbort = () => { cleanup(); reject(abortReason(signal)); };
    if (signal.aborted) return onAbort();
    if (tryFlush()) return;
    sock.on('data', onData);
    sock.once('error', onErr);
    sock.once('close', onClose);
    sock.once('end', onClose);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function dialSocks5hSocket(proxy: URL, targetHost: string, targetPort: number, signal: AbortSignal, track: (s: net.Socket) => void): Promise<net.Socket> {
  const proxyHost = proxy.hostname.replace(/^\[|\]$/g, ''), proxyPort = Number(proxy.port || 1080);
  const rawSock = await new Promise<net.Socket>((resolve, reject) => {
    if (signal.aborted) return reject(abortReason(signal));
    const s = net.connect({ host: proxyHost, port: proxyPort });
    track(s);
    const onAbort = () => { s.destroy(); reject(abortReason(signal)); };
    signal.addEventListener('abort', onAbort, { once: true });
    s.once('connect', () => { signal.removeEventListener('abort', onAbort); resolve(s); });
    s.once('error', (err) => { signal.removeEventListener('abort', onAbort); reject(err); });
  });
  try {
    const hasAuth = Boolean(proxy.username || proxy.password);
    rawSock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    let r = await readExactBytes(rawSock, 2, signal);
    if (r.data[0] !== 0x05 || r.data[1] === 0xff) throw new Error('SOCKS5 代理拒绝认证方式');
    if (r.data[1] === 0x02) {
      const u = Buffer.from(decodeURIComponent(proxy.username), 'utf8'), p = Buffer.from(decodeURIComponent(proxy.password), 'utf8');
      rawSock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
      r = await readExactBytes(rawSock, 2, signal, r.rest);
      if (r.data[1] !== 0x00) throw new Error('SOCKS5 代理用户名或密码认证失败');
    }
    const cleanTarget = targetHost.replace(/^\[|\]$/g, '');
    const addrPart = net.isIPv4(cleanTarget)
      ? Buffer.from([0x01, ...cleanTarget.split('.').map(Number)])
      : Buffer.concat([Buffer.from([0x03, Buffer.byteLength(cleanTarget)]), Buffer.from(cleanTarget, 'utf8')]);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    rawSock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));
    r = await readExactBytes(rawSock, 4, signal, r.rest);
    if (r.data[0] !== 0x05 || r.data[1] !== 0x00) throw new Error(`SOCKS5 CONNECT 失败 (reply=0x${r.data[1].toString(16).padStart(2, '0')})`);
    const atyp = r.data[3];
    if (atyp === 0x01) r = await readExactBytes(rawSock, 6, signal, r.rest);
    else if (atyp === 0x04) r = await readExactBytes(rawSock, 18, signal, r.rest);
    else if (atyp === 0x03) {
      const lenR = await readExactBytes(rawSock, 1, signal, r.rest);
      r = await readExactBytes(rawSock, lenR.data[0] + 2, signal, lenR.rest);
    } else throw new Error(`无效的 SOCKS5 BND ATYP: ${atyp}`);
    if (r.rest.length > 0) rawSock.unshift(r.rest);
    return rawSock;
  } catch (err) {
    if (!rawSock.destroyed) rawSock.destroy();
    throw err;
  }
}

async function dialHttpConnectSocket(proxy: URL, targetHost: string, targetPort: number, signal: AbortSignal, track: (s: net.Socket) => void): Promise<net.Socket> {
  const authority = `${net.isIPv6(targetHost) ? `[${targetHost}]` : targetHost}:${targetPort}`;
  const proxyHost = proxy.hostname.replace(/^\[|\]$/g, ''), proxyPort = Number(proxy.port || (proxy.protocol === 'https:' ? 443 : 80));
  const headers: http.OutgoingHttpHeaders = { Host: authority, 'Proxy-Connection': 'close' };
  if (proxy.username || proxy.password) {
    headers['Proxy-Authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}`;
  }
  return new Promise<net.Socket>((resolve, reject) => {
    const connectReq = (proxy.protocol === 'https:' ? https : http).request({
      hostname: proxyHost, port: proxyPort, method: 'CONNECT', path: authority, headers, agent: false, signal, maxHeaderSize: MAX_HEADER_BYTES,
    });
    connectReq.once('socket', track);
    connectReq.once('error', reject);
    connectReq.once('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        if (res.statusCode === 503 && isRegisteredBridgeUpstreamRefusedHeader(proxy.href, res.headers)) {
          return reject(Object.assign(new Error(`connect ECONNREFUSED ${proxyHost}:${proxyPort}`), { code: 'ECONNREFUSED', address: proxyHost, port: proxyPort }));
        }
        return reject(new Error(`HTTP 状态码 ${res.statusCode}`));
      }
      track(socket);
      if (head.length) socket.unshift(head);
      resolve(socket);
    });
    connectReq.end();
  });
}

class NativeProxyAgent extends https.Agent {
  declare protocol: string;
  declare defaultPort: number;
  private readonly activeSockets = new Set<net.Socket>();
  private readonly controller = new AbortController();
  private readonly proxy: URL;
  private readonly isSocks: boolean;
  private readonly isHttpsTarget: boolean;

  constructor(normalizedProxyUrl: string, isHttpsTarget: boolean, opts: https.AgentOptions) {
    super(opts);
    this.proxy = new URL(normalizedProxyUrl);
    this.isSocks = this.proxy.protocol.toLowerCase().startsWith('socks');
    this.isHttpsTarget = isHttpsTarget;
    this.protocol = isHttpsTarget ? 'https:' : 'http:';
    this.defaultPort = isHttpsTarget ? 443 : 80;
  }

  private track(sock: net.Socket): void {
    sock.on('error', () => { if (sock.listenerCount('error') <= 1 && !sock.destroyed) sock.destroy(); });
    this.activeSockets.add(sock);
    sock.once('close', () => this.activeSockets.delete(sock));
  }

  override createConnection(opts: http.ClientRequestArgs, cb?: (err: Error | null, stream: Duplex) => void): Duplex | null | undefined {
    const done = cb ?? ((err: Error | null, stream?: Duplex) => { if (err) stream?.destroy(); });
    if (this.controller.signal.aborted) { done(new Error('连接超时'), undefined as unknown as Duplex); return undefined; }
    const targetHost = String(opts.host || opts.hostname || 'localhost').replace(/^\[|\]$/g, '');
    const targetPort = Number(opts.port || (this.isHttpsTarget ? 443 : 80));
    const tlsOpts = opts as tls.ConnectionOptions;
    const dial = this.isSocks
      ? dialSocks5hSocket(this.proxy, targetHost, targetPort, this.controller.signal, (s) => this.track(s))
      : dialHttpConnectSocket(this.proxy, targetHost, targetPort, this.controller.signal, (s) => this.track(s));
    dial.then((rawSocket) => {
      if (this.controller.signal.aborted) { rawSocket.destroy(); done(new Error('连接超时'), undefined as unknown as Duplex); return; }
      if (!this.isHttpsTarget) { done(null, rawSocket); return; }
      const tlsSock = tls.connect({
        socket: rawSocket,
        servername: tlsOpts.servername ?? (!net.isIP(targetHost) ? targetHost : undefined),
        rejectUnauthorized: tlsOpts.rejectUnauthorized ?? true,
      });
      this.track(tlsSock);
      done(null, tlsSock);
    }).catch((err) => done(err instanceof Error ? err : new Error(String(err)), undefined as unknown as Duplex));
    return undefined;
  }

  override destroy(): void {
    this.controller.abort();
    for (const sock of this.activeSockets) if (!sock.destroyed) sock.destroy();
    this.activeSockets.clear();
    super.destroy();
  }
}

function createOneShotAgent(normalizedProxy: string | null, isHttps: boolean, timeoutMs: number): http.Agent {
  const opts = { keepAlive: false, timeout: Math.max(1, timeoutMs) };
  return normalizedProxy ? new NativeProxyAgent(normalizedProxy, isHttps, opts) : isHttps ? new https.Agent(opts) : new http.Agent(opts);
}

export interface ProxyHttpResponse { statusCode: number; location: string | null; finalUrl: string; body: string; }

export interface ProxyHttpRequestOptions {
  acceptHeader?: string;
  redirectsLeft?: number;
  allowLocalhost?: boolean;
  signal?: AbortSignal;
  userAgent?: string;
  headers?: Record<string, string>;
  allowRedirectStatus?: boolean;
  onRedirect?: (info: { statusCode: number; location: string; fromUrl: URL }) => 'follow' | 'stop';
  discardBody?: boolean;
  earlyBodyStop?: (accumulatedUtf8: string) => boolean;
}

function parseHttpTargetUrl(targetUrl: string, errPrefix: string): URL {
  let parsed: URL;
  try { parsed = new URL(targetUrl); } catch { throw new Error(`${errPrefix} URL 格式无效: ${targetUrl}`); }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`不支持的${errPrefix === '下载' ? '下载 ' : ' '}URL 协议: ${parsed.protocol}`.replace('  ', ' '));
  }
  return parsed;
}

function startOutgoingHttpRequest(
  parsedUrl: URL,
  normalizedProxy: string | null,
  timeoutMs: number,
  baseHeaders: Record<string, string>,
  onResponse: (res: http.IncomingMessage) => void
): { req: http.ClientRequest; ownedAgent: http.Agent } {
  const isHttps = parsedUrl.protocol === 'https:', safeTimeout = Math.max(1, timeoutMs);
  if (normalizedProxy && !normalizedProxy.toLowerCase().startsWith('socks') && !isHttps) {
    const p = new URL(normalizedProxy);
    const ownedAgent = p.protocol === 'https:' ? new https.Agent({ keepAlive: false, timeout: safeTimeout }) : new http.Agent({ keepAlive: false, timeout: safeTimeout });
    const headers: Record<string, string> = { ...baseHeaders, Host: parsedUrl.host };
    if (p.username || p.password) {
      headers['Proxy-Authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64')}`;
    }
    const req = (p.protocol === 'https:' ? https : http).request({
      hostname: p.hostname.replace(/^\[|\]$/g, ''),
      port: p.port || (p.protocol === 'https:' ? 443 : 80),
      method: 'GET',
      path: parsedUrl.toString(),
      agent: ownedAgent,
      timeout: safeTimeout,
      maxHeaderSize: MAX_HEADER_BYTES,
      headers,
    }, onResponse);
    return { req, ownedAgent };
  }
  const ownedAgent = createOneShotAgent(normalizedProxy, isHttps, safeTimeout);
  const req = (isHttps ? https : http).request(parsedUrl, { method: 'GET', agent: ownedAgent, timeout: safeTimeout, maxHeaderSize: MAX_HEADER_BYTES, headers: baseHeaders }, onResponse);
  return { req, ownedAgent };
}

function isNonRetriableRequestError(msg: string): boolean {
  if (/探测 URL 格式无效|不支持的 URL 协议|重定向|安全策略拦截|响应体积超出安全上限|代理响应头超出安全上限|URI malformed/i.test(msg)) return true;
  const m = /^HTTP 状态码 (\d+)/.exec(msg);
  if (!m) return false;
  const code = Number(m[1]);
  return code !== 408 && code !== 429 && code < 500;
}

export async function requestHttpViaProxy(targetUrl: string, proxyUrl: string | null, timeoutMs: number, options: ProxyHttpRequestOptions = {}): Promise<ProxyHttpResponse> {
  const deadlineAt = Date.now() + timeoutMs, normalizedProxy = proxyUrl ? normalizeProxyUrlScheme(proxyUrl) : null, signal = options.signal;
  let attempt = 0;
  while (true) {
    try {
      return await requestHttpViaProxyOnce(targetUrl, normalizedProxy, deadlineAt, options);
    } catch (error) {
      signal?.throwIfAborted();
      const msg = formatNetworkErrorMessage(error);
      if ((!normalizedProxy && timeoutMs < 5000) || isNonRetriableRequestError(msg) || isLocalProxyRefusedCause(error, normalizedProxy)) throw error;
      const retryDelayMs = RETRY_DELAYS_MS[attempt];
      const code = typeof (error as NodeJS.ErrnoException)?.code === 'string' ? (error as NodeJS.ErrnoException).code! : '';
      const transient = /ETIMEDOUT|before secure TLS connection was established|socket hang up|ECONNRESET|EPIPE|EAI_AGAIN/i.test(`${code} ${msg}`) || Boolean(normalizedProxy && /ENOTFOUND|^HTTP 状态码 (?:408|429|5\d\d)/i.test(msg));
      if (retryDelayMs === undefined || !transient || deadlineAt - Date.now() < 1400 + retryDelayMs) throw error;
      attempt++;
      await delay(retryDelayMs, undefined, { signal });
    }
  }
}

export async function requestTextViaProxy(
  targetUrl: string, proxyUrl: string | null, timeoutMs: number, acceptHeader = 'text/plain, */*', redirectsLeft = 2, allowLocalhost = false, signal?: AbortSignal
): Promise<string> {
  return (await requestHttpViaProxy(targetUrl, proxyUrl, timeoutMs, { acceptHeader, redirectsLeft, allowLocalhost, signal })).body;
}

export async function requestJsonViaProxy<T = Record<string, unknown>>(
  targetUrl: string, proxyUrl: string | null, timeoutMs: number, redirectsLeft = 2, allowLocalhost = false
): Promise<T> {
  return JSON.parse(await requestTextViaProxy(targetUrl, proxyUrl, timeoutMs, 'application/json', redirectsLeft, allowLocalhost)) as T;
}

async function requestHttpViaProxyOnce(targetUrl: string, normalizedProxy: string | null, deadlineAt: number, options: ProxyHttpRequestOptions): Promise<ProxyHttpResponse> {
  const {
    acceptHeader = 'text/plain, */*', redirectsLeft = 2, allowLocalhost = false, signal, userAgent = 'curl/8.7.1',
    headers: extraHeaders, allowRedirectStatus = false, onRedirect, discardBody = false, earlyBodyStop,
  } = options;
  signal?.throwIfAborted();
  const parsedUrl = parseHttpTargetUrl(targetUrl, '探测'), budgetMs = deadlineAt - Date.now();
  if (budgetMs <= 0) throw new Error('连接超时');

  return new Promise<ProxyHttpResponse>((resolve, reject) => {
    let settled = false, req: http.ClientRequest | null = null, ownedAgent: http.Agent | null = null;
    const finish = (err: Error | null, result?: ProxyHttpResponse, destroyReq = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardDeadline);
      signal?.removeEventListener('abort', onAbort);
      if (err || destroyReq) req?.destroy();
      try { ownedAgent?.destroy(); } catch { /* ignore */ }
      if (err) {
        reject(err.message.trim() ? err : Object.assign(new Error(formatNetworkErrorMessage(err)), {
          code: (err as NodeJS.ErrnoException).code,
          address: (err as NodeJS.ErrnoException & { address?: string }).address,
          port: (err as NodeJS.ErrnoException & { port?: number }).port,
          errors: (err as Error & { errors?: unknown[] }).errors,
        }));
      } else resolve(result ?? { statusCode: 200, location: null, finalUrl: parsedUrl.toString(), body: '' });
    };
    const hardDeadline = setTimeout(() => { req?.destroy(new Error('连接超时')); finish(new Error('连接超时')); }, budgetMs);
    const onAbort = () => finish(abortReason(signal));
    signal?.addEventListener('abort', onAbort, { once: true });
    const baseHeaders: Record<string, string> = {
      'User-Agent': userAgent, Accept: acceptHeader, 'Cache-Control': 'no-cache', Connection: 'close', ...extraHeaders,
    };

    try {
      const started = startOutgoingHttpRequest(parsedUrl, normalizedProxy, budgetMs, baseHeaders, (res) => {
        res.on('error', (err) => finish(err));
        const code = res.statusCode || 0, loc = Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location;
        if (REDIRECT_STATUS_CODES.has(code) && loc) {
          const action = redirectsLeft > 0 ? onRedirect?.({ statusCode: code, location: loc, fromUrl: parsedUrl }) ?? 'follow' : 'stop';
          if (action === 'follow') {
            if (settled) return;
            settled = true;
            clearTimeout(hardDeadline);
            signal?.removeEventListener('abort', onAbort);
            res.destroy();
            try { ownedAgent?.destroy(); } catch { /* ignore */ }
            let nextUrl: string;
            try { nextUrl = resolveSafeRedirectUrl(parsedUrl, loc, allowLocalhost); } catch (err) { return reject(err instanceof Error ? err : new Error(String(err))); }
            if (deadlineAt - Date.now() <= 0) return reject(new Error('连接超时'));
            requestHttpViaProxyOnce(nextUrl, normalizedProxy, deadlineAt, { ...options, redirectsLeft: redirectsLeft - 1 }).then(resolve, reject);
            return;
          }
          if (allowRedirectStatus) {
            finish(null, { statusCode: code, location: loc, finalUrl: parsedUrl.toString(), body: '' }, true);
            res.destroy();
            return;
          }
        }
        if (code < 200 || code >= 300) {
          res.destroy();
          if (normalizedProxy && code === 503 && isRegisteredBridgeUpstreamRefusedHeader(normalizedProxy, res.headers)) {
            try {
              const p = new URL(normalizedProxy), pHost = p.hostname.replace(/^\[|\]$/g, ''), pPort = Number(p.port || (p.protocol === 'https:' ? 443 : 80));
              return finish(Object.assign(new Error(`connect ECONNREFUSED ${pHost}:${pPort}`), { code: 'ECONNREFUSED', address: pHost, port: pPort }));
            } catch { /* fall through */ }
          }
          return finish(new Error(`HTTP 状态码 ${code}`));
        }
        if (discardBody) {
          finish(null, { statusCode: code, location: null, finalUrl: parsedUrl.toString(), body: '' }, true);
          res.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.length;
          if (totalBytes > MAX_RESPONSE_BYTES) { res.destroy(); req?.destroy(); return finish(new Error('响应体积超出安全上限')); }
          chunks.push(buf);
          if (earlyBodyStop) {
            const partial = Buffer.concat(chunks).toString('utf-8');
            if (earlyBodyStop(partial)) {
              finish(null, { statusCode: code, location: null, finalUrl: parsedUrl.toString(), body: partial }, true);
              res.destroy();
            }
          }
        });
        res.on('end', () => finish(null, { statusCode: code, location: null, finalUrl: parsedUrl.toString(), body: Buffer.concat(chunks).toString('utf-8') }));
      });
      req = started.req;
      ownedAgent = started.ownedAgent;
      req.on('timeout', () => req?.destroy(new Error('连接超时')));
      req.on('error', (err) => finish(err));
      req.end();
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export interface DownloadFileOptions {
  targetUrl: string;
  proxyUrl: string | null;
  destFilePath: string;
  timeoutMs: number;
  stallTimeoutMs?: number;
  maxBytes?: number;
  redirectsLeft?: number;
  allowLocalhost?: boolean;
  deadlineAt?: number;
  onProgress?: (downloadedBytes: number, totalBytes: number | null) => void;
}

export async function downloadFileViaProxy(options: DownloadFileOptions): Promise<{ size: number; sha256: string }> {
  const {
    targetUrl, proxyUrl, destFilePath, timeoutMs, stallTimeoutMs = 20000, maxBytes = 512 * 1024 * 1024,
    redirectsLeft = 6, allowLocalhost = false, onProgress,
  } = options;
  const rawFs = getRawFs(), deadlineAt = options.deadlineAt ?? Date.now() + timeoutMs, parsedUrl = parseHttpTargetUrl(targetUrl, '下载');
  const budgetMs = deadlineAt - Date.now();
  if (budgetMs <= 0) throw new Error('下载总时长超出上限');

  await rawFs.promises.mkdir(path.dirname(destFilePath), { recursive: true });
  const normalizedProxy = proxyUrl ? normalizeProxyUrlScheme(proxyUrl) : null, effectiveStallMs = Math.min(stallTimeoutMs, budgetMs);

  return new Promise<{ size: number; sha256: string }>((resolve, reject) => {
    let settled = false, req: http.ClientRequest | null = null, ownedAgent: http.Agent | null = null, fileStream: fs.WriteStream | null = null, lastActivityAt = Date.now();
    const finish = (err: Error | null, result?: { size: number; sha256: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardDeadline);
      clearInterval(stallWatch);
      if (err) req?.destroy();
      try { ownedAgent?.destroy(); } catch { /* ignore */ }
      if (err) {
        const ws = fileStream;
        fileStream = null;
        const rmFile = () => { try { if (rawFs.existsSync(destFilePath)) rawFs.rmSync(destFilePath, { force: true }); } catch { /* ignore */ } };
        if (ws) { ws.once('close', rmFile); try { ws.destroy(); } catch { rmFile(); } } else rmFile();
        reject(err);
      } else if (result) resolve(result);
    };
    const hardDeadline = setTimeout(() => { req?.destroy(new Error('下载总时长超出上限')); finish(new Error('下载总时长超出上限')); }, budgetMs);
    const stallWatch = setInterval(() => {
      if (Date.now() - lastActivityAt >= effectiveStallMs) { req?.destroy(new Error('下载连接停滞超时')); finish(new Error('下载连接停滞超时')); }
    }, Math.min(1000, Math.max(100, Math.floor(effectiveStallMs / 3))));
    const baseHeaders = { 'User-Agent': 'ProxyRegionGuard-Updater/1.0', Accept: 'application/octet-stream, */*', 'Cache-Control': 'no-cache', Connection: 'close' };

    try {
      const started = startOutgoingHttpRequest(parsedUrl, normalizedProxy, effectiveStallMs, baseHeaders, (res) => {
        res.on('error', (err) => finish(err));
        lastActivityAt = Date.now();
        const code = res.statusCode || 0;
        if (REDIRECT_STATUS_CODES.has(code) && res.headers.location && redirectsLeft > 0) {
          if (settled) return;
          settled = true;
          clearTimeout(hardDeadline);
          clearInterval(stallWatch);
          const loc = res.headers.location;
          res.destroy();
          try { ownedAgent?.destroy(); } catch { /* ignore */ }
          let nextUrl: string;
          try { nextUrl = resolveSafeRedirectUrl(parsedUrl, loc, allowLocalhost); } catch (err) { return reject(err instanceof Error ? err : new Error(String(err))); }
          const rem = deadlineAt - Date.now();
          if (rem <= 0) return reject(new Error('下载总时长超出上限'));
          downloadFileViaProxy({ ...options, targetUrl: nextUrl, proxyUrl: normalizedProxy, timeoutMs: rem, deadlineAt, redirectsLeft: redirectsLeft - 1 }).then(resolve, reject);
          return;
        }
        if (code < 200 || code >= 300) { res.destroy(); return finish(new Error(`下载返回异常 HTTP 状态码 ${code}`)); }
        const rawTotal = res.headers['content-length'] ? Number(res.headers['content-length']) : NaN;
        const totalBytes = Number.isFinite(rawTotal) && rawTotal > 0 ? rawTotal : null;
        if (totalBytes !== null && totalBytes > maxBytes) { res.destroy(); req?.destroy(); return finish(new Error('下载文件体积超出安全上限')); }

        const hash = crypto.createHash('sha256');
        let downloadedBytes = 0;
        fileStream = rawFs.createWriteStream(destFilePath, { flags: 'w' });
        fileStream.on('error', (err) => { res.destroy(); req?.destroy(); finish(err); });
        res.on('data', (chunk: Buffer | string) => {
          if (settled) return;
          lastActivityAt = Date.now();
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          downloadedBytes += buf.length;
          if (downloadedBytes > maxBytes) { res.destroy(); req?.destroy(); return finish(new Error('下载文件体积超出安全上限')); }
          hash.update(buf);
          if (fileStream && !fileStream.write(buf)) { res.pause(); fileStream.once('drain', () => { if (!settled) res.resume(); }); }
          onProgress?.(downloadedBytes, totalBytes);
        });
        res.on('end', () => {
          if (settled) return;
          if (totalBytes !== null && downloadedBytes !== totalBytes) return finish(new Error(`下载文件不完整 (${downloadedBytes}/${totalBytes} 字节)`));
          const ws = fileStream;
          fileStream = null;
          if (!ws) return finish(new Error('文件写入流意外关闭'));
          const digest = hash.digest('hex').toLowerCase();
          ws.once('error', (err) => finish(err));
          ws.once('close', () => finish(null, { size: downloadedBytes, sha256: digest }));
          ws.end();
        });
      });
      req = started.req;
      ownedAgent = started.ownedAgent;
      req.on('timeout', () => req?.destroy(new Error('下载套接字读取超时')));
      req.on('error', (err) => finish(err));
      req.end();
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });
}
