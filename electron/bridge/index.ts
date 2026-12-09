import { randomBytes } from 'node:crypto';
import * as http from 'node:http';
import * as net from 'node:net';

export const UPSTREAM_REFUSED_HEADER = 'x-guard-upstream-refused';
const MAX_HEADER_BYTES = 64 * 1024, MAX_HANDSHAKE_BODY_BYTES = 256 * 1024, HANDSHAKE_TIMEOUT_MS = 15000;
const DNS_CACHE_MAX_ENTRIES = 512, MAX_IPV4_CONNECT_ATTEMPTS = 2;
const activeBridgeRefusedTokens = new Map<number, string>();

export function isRegisteredBridgeUpstreamRefusedHeader(proxyUrl: string | null | undefined, headers: http.IncomingHttpHeaders | undefined): boolean {
  if (!proxyUrl || !headers) return false;
  const raw = headers[UPSTREAM_REFUSED_HEADER], token = Array.isArray(raw) ? raw[0] : raw;
  if (typeof token !== 'string' || !token.trim()) return false;
  try {
    const parsed = new URL(proxyUrl), host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') return false;
    const port = Number(parsed.port);
    return Number.isInteger(port) && port > 0 && activeBridgeRefusedTokens.get(port) === token.trim();
  } catch { return false; }
}

export interface Ipv4ResolveResult { ips: string[]; ttlSec: number; }
export type BridgeUpstreamTarget =
  | { status: 'ready'; port: number; generation?: number }
  | { status: 'refused'; port: number; reason: string }
  | { status: 'blocked'; reason: string }
  | { status: 'unavailable'; reason: string };

export interface Ipv4ProxyBridgeOptions {
  bindPort?: number;
  getUpstreamTarget: (signal?: AbortSignal) => Promise<BridgeUpstreamTarget> | BridgeUpstreamTarget;
  resolveIpv4: (hostname: string, signal?: AbortSignal) => Promise<Ipv4ResolveResult>;
  onUnexpectedClose?: (reason: string) => void;
}

class BridgeHttpError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly statusText: string,
    message: string,
    public readonly socksReplyCode = 0x01,
    public readonly upstreamRefused = false
  ) {
    super(message);
    this.name = 'BridgeHttpError';
  }
}

const isAbortError = (err: unknown): boolean => err instanceof Error && err.name === 'AbortError';
const makeAbortError = (msg = '代理连接已取消'): Error => Object.assign(new Error(msg), { name: 'AbortError' });

function parseConnectAuthority(raw: string): { host: string; port: number } | null {
  const t = raw.trim();
  if (!t) return null;
  if (t.startsWith('[')) {
    const idx = t.indexOf(']');
    if (idx <= 1 || t[idx + 1] !== ':') return null;
    const host = t.slice(1, idx).trim(), port = Number(t.slice(idx + 2));
    return host && Number.isInteger(port) && port >= 1 && port <= 65535 ? { host, port } : null;
  }
  const idx = t.lastIndexOf(':');
  if (idx <= 0) return null;
  const host = t.slice(0, idx).trim(), port = Number(t.slice(idx + 1));
  return host && !host.includes(':') && Number.isInteger(port) && port >= 1 && port <= 65535 ? { host, port } : null;
}

class SocketByteReader {
  private chunks: Buffer[] = [];
  private totalBytes = 0;
  private ended = false;
  private failure: Error | null = null;
  private waiter: (() => void) | null = null;
  private readonly onData = (c: Buffer) => { this.chunks.push(c); this.totalBytes += c.length; this.notify(); };
  private readonly onEnd = () => { this.ended = true; this.notify(); };
  private readonly onError = (e: Error) => { this.failure = e; this.notify(); };

  constructor(private readonly socket: net.Socket, initialChunk?: Buffer) {
    if (initialChunk?.length) { this.chunks.push(initialChunk); this.totalBytes = initialChunk.length; }
    socket.on('data', this.onData);
    socket.once('end', this.onEnd);
    socket.once('close', this.onEnd);
    socket.once('error', this.onError);
  }

  private notify(): void { const w = this.waiter; this.waiter = null; w?.(); }

  private waitForMore(signal: AbortSignal): Promise<void> {
    if (this.failure) return Promise.reject(this.failure);
    if (signal.aborted) return Promise.reject(makeAbortError());
    if (this.ended) return Promise.reject(new Error('连接提前关闭'));
    return new Promise((resolve, reject) => {
      const onAbort = () => { if (this.waiter === wake) this.waiter = null; reject(makeAbortError()); };
      const wake = () => { signal.removeEventListener('abort', onAbort); resolve(); };
      this.waiter = wake;
      signal.addEventListener('abort', onAbort, { once: true });
    });
  }

  public async readExact(length: number, signal: AbortSignal): Promise<Buffer> {
    while (this.totalBytes < length) await this.waitForMore(signal);
    const merged = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks);
    const out = merged.subarray(0, length), rest = merged.subarray(length);
    this.chunks = rest.length > 0 ? [rest] : [];
    this.totalBytes = rest.length;
    return out;
  }

  public async readUntil(delimiter: Buffer, maxBytes: number, signal: AbortSignal): Promise<Buffer> {
    while (true) {
      if (this.totalBytes >= delimiter.length) {
        const merged = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks);
        const idx = merged.indexOf(delimiter);
        if (idx !== -1) {
          if (idx > maxBytes) throw new BridgeHttpError(431, 'Request Header Fields Too Large', '请求头超过安全上限');
          const data = merged.subarray(0, idx), rest = merged.subarray(idx + delimiter.length);
          this.chunks = rest.length > 0 ? [rest] : [];
          this.totalBytes = rest.length;
          return data;
        }
        this.chunks = [merged];
      }
      if (this.totalBytes > maxBytes) throw new BridgeHttpError(431, 'Request Header Fields Too Large', '请求头超过安全上限');
      await this.waitForMore(signal);
    }
  }

  public detachRemaining(pauseSocket = true): Buffer {
    if (pauseSocket && !this.socket.destroyed) this.socket.pause();
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('end', this.onEnd);
    this.socket.removeListener('close', this.onEnd);
    this.socket.removeListener('error', this.onError);
    const merged = this.chunks.length === 0 ? Buffer.alloc(0) : this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks);
    this.chunks = [];
    this.totalBytes = 0;
    return merged;
  }
}

function attachTunnelHandshakeGuard(clientSocket: net.Socket, initialBytes: Buffer, onClientClosed: () => void) {
  const chunks: Buffer[] = initialBytes.length > 0 ? [initialBytes] : [];
  let buffered = initialBytes.length, detached = false;
  const onData = (c: Buffer) => {
    if (detached) return;
    chunks.push(c);
    buffered += c.length;
    if (buffered >= MAX_HANDSHAKE_BODY_BYTES && !clientSocket.destroyed) clientSocket.pause();
  };
  const onEnd = () => { if (!detached) onClientClosed(); };
  clientSocket.on('data', onData);
  clientSocket.once('end', onEnd);
  if (!clientSocket.destroyed && buffered < MAX_HANDSHAKE_BODY_BYTES) clientSocket.resume();
  const dispose = () => {
    if (!detached) { detached = true; clientSocket.removeListener('data', onData); clientSocket.removeListener('end', onEnd); }
  };
  return {
    dispose,
    collectAndDetach: () => { dispose(); return chunks.length === 0 ? Buffer.alloc(0) : chunks.length === 1 ? chunks[0] : Buffer.concat(chunks); },
  };
}

function pipeBidirectional(clientSocket: net.Socket, upstreamSocket: net.Socket, initialToClient: Buffer, initialToUpstream: Buffer): void {
  const closePeer = (peer: net.Socket, hadError: boolean) => {
    if (peer.destroyed) return;
    if (hadError) return void peer.destroy();
    peer.end();
    const grace = setTimeout(() => { if (!peer.destroyed) peer.destroy(); }, 1000);
    grace.unref?.();
    peer.once('finish', () => { clearTimeout(grace); if (!peer.destroyed) peer.destroy(); });
  };
  clientSocket.on('error', () => { if (!upstreamSocket.destroyed) upstreamSocket.destroy(); });
  upstreamSocket.on('error', () => { if (!clientSocket.destroyed) clientSocket.destroy(); });
  clientSocket.once('close', (e) => closePeer(upstreamSocket, e));
  upstreamSocket.once('close', (e) => closePeer(clientSocket, e));
  if (initialToClient.length > 0 && !clientSocket.destroyed) clientSocket.write(initialToClient);
  if (initialToUpstream.length > 0 && !upstreamSocket.destroyed) upstreamSocket.write(initialToUpstream);
  if (!clientSocket.destroyed && !upstreamSocket.destroyed) { clientSocket.pipe(upstreamSocket); upstreamSocket.pipe(clientSocket); }
}

class Ipv4DnsResolverCache {
  private dnsEpoch = 0;
  private closed = false;
  private readonly cache = new Map<string, { ips: string[]; createdAt: number; expiresAt: number }>();
  private readonly inFlight = new Map<string, { epoch: number; waiters: number; ctrl: AbortController; promise: Promise<Ipv4ResolveResult> }>();

  constructor(private readonly resolveIpv4Fn: (hostname: string, signal?: AbortSignal) => Promise<Ipv4ResolveResult>) {}
  public reopen(): void { this.closed = false; }
  public clear(): void {
    this.dnsEpoch++;
    this.cache.clear();
    for (const e of this.inFlight.values()) e.ctrl.abort(makeAbortError('DNS 缓存已重置'));
    this.inFlight.clear();
  }
  public close(): void { this.closed = true; this.clear(); }

  private ensureInFlight(cleanHost: string) {
    let entry = this.inFlight.get(cleanHost);
    if (!entry) {
      const epoch = this.dnsEpoch, ctrl = new AbortController();
      const promise = this.resolveIpv4Fn(cleanHost, ctrl.signal).then((res) => {
        const validIps = [...new Set(res.ips.filter((ip) => net.isIPv4(ip)))];
        if (validIps.length === 0) throw new BridgeHttpError(502, 'Bad Gateway', `域名 ${cleanHost} 未解析到可用 IPv4 地址`, 0x04);
        const ttlSec = Math.max(15, Math.min(300, Math.round(res.ttlSec || 60)));
        if (!this.closed && this.dnsEpoch === epoch) {
          if (this.cache.size >= DNS_CACHE_MAX_ENTRIES) {
            const oldest = this.cache.keys().next().value;
            if (oldest !== undefined) this.cache.delete(oldest);
          }
          const now = Date.now();
          this.cache.set(cleanHost, { ips: validIps, createdAt: now, expiresAt: now + ttlSec * 1000 });
        }
        return { ips: validIps, ttlSec };
      });
      entry = { epoch, waiters: 0, ctrl, promise };
      this.inFlight.set(cleanHost, entry);
      promise.finally(() => { if (this.inFlight.get(cleanHost) === entry) this.inFlight.delete(cleanHost); }).catch(() => undefined);
    }
    return entry;
  }

  public async resolveDomainCached(cleanHost: string, signal: AbortSignal): Promise<string[]> {
    signal.throwIfAborted();
    const now = Date.now(), hit = this.cache.get(cleanHost);
    if (hit && hit.expiresAt > now && hit.ips.length > 0) {
      this.cache.delete(cleanHost);
      this.cache.set(cleanHost, hit);
      if (hit.expiresAt - now < (hit.expiresAt - hit.createdAt) * 0.2 && !this.inFlight.has(cleanHost)) {
        const bg = this.ensureInFlight(cleanHost);
        bg.waiters++;
        bg.promise.finally(() => { bg.waiters = Math.max(0, bg.waiters - 1); }).catch(() => undefined);
      }
      return hit.ips;
    }
    if (hit) this.cache.delete(cleanHost);

    const active = this.ensureInFlight(cleanHost);
    active.waiters++;
    return new Promise<string[]>((resolve, reject) => {
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        active.waiters = Math.max(0, active.waiters - 1);
        if (active.waiters === 0 && !active.ctrl.signal.aborted) active.ctrl.abort(makeAbortError('DNS 解析等待方已取消'));
        reject(makeAbortError());
      };
      if (signal.aborted) return onAbort();
      signal.addEventListener('abort', onAbort, { once: true });
      active.promise.then(
        (res) => { if (!settled) { settled = true; signal.removeEventListener('abort', onAbort); active.waiters = Math.max(0, active.waiters - 1); resolve(res.ips); } },
        (err) => { if (!settled) { settled = true; signal.removeEventListener('abort', onAbort); active.waiters = Math.max(0, active.waiters - 1); reject(err); } }
      );
    });
  }
}

export class Ipv4ProxyBridge {
  private server: net.Server | null = null;
  private httpServer: http.Server | null = null;
  private startPromise: Promise<number> | null = null;
  private port: number | null = null;
  private refusedToken: string | null = null;
  private closed = false;
  private readonly activeSockets = new Set<net.Socket>();
  private readonly activeConnections = new Set<AbortController>();
  private readonly dnsCache: Ipv4DnsResolverCache;

  constructor(private readonly options: Ipv4ProxyBridgeOptions) { this.dnsCache = new Ipv4DnsResolverCache(options.resolveIpv4); }
  public getPort(): number | null { return this.port; }
  public isListening(): boolean { return Boolean(this.server?.listening && this.port !== null && !this.closed); }
  public clearDnsCache(): void { this.dnsCache.clear(); }

  public disconnectAll(reason = '私有代理通道不可用'): void {
    this.dnsCache.clear();
    for (const ctrl of this.activeConnections) if (!ctrl.signal.aborted) ctrl.abort(makeAbortError(reason));
    this.activeConnections.clear();
    for (const sock of this.activeSockets) if (!sock.destroyed) sock.destroy();
    this.activeSockets.clear();
  }

  private trackSocket(sock: net.Socket): void { this.activeSockets.add(sock); sock.once('close', () => this.activeSockets.delete(sock)); }

  private connectUpstreamLoopback(upstreamPort: number, signal: AbortSignal): Promise<net.Socket> {
    return new Promise((resolve, reject) => {
      if (signal.aborted) return reject(makeAbortError());
      const sock = net.connect({ host: '127.0.0.1', port: upstreamPort });
      this.trackSocket(sock);
      sock.on('error', () => { if (sock.listenerCount('error') <= 1 && !sock.destroyed) sock.destroy(); });
      let settled = false;
      const cleanup = () => { signal.removeEventListener('abort', onAbort); sock.removeListener('connect', onConnect); sock.removeListener('error', onError); };
      const onAbort = () => { if (!settled) { settled = true; cleanup(); sock.destroy(); reject(makeAbortError()); } };
      const onConnect = () => { if (!settled) { settled = true; cleanup(); resolve(sock); } };
      const onError = (err: NodeJS.ErrnoException) => {
        if (settled) return;
        settled = true; cleanup(); sock.destroy();
        reject(err.code === 'ECONNREFUSED'
          ? new BridgeHttpError(503, 'Service Unavailable', `本地私有代理端口 127.0.0.1:${upstreamPort} 拒绝连接`, 0x05, true)
          : new BridgeHttpError(502, 'Bad Gateway', `连接本地私有代理失败：${err.message || err.code || 'unknown'}`, 0x01));
      };
      signal.addEventListener('abort', onAbort, { once: true });
      sock.once('connect', onConnect);
      sock.once('error', onError);
    });
  }

  private async resolveVerifiedTarget(signal: AbortSignal): Promise<{ port: number; generation?: number }> {
    signal.throwIfAborted();
    const t = await this.options.getUpstreamTarget(signal);
    signal.throwIfAborted();
    if (t.status === 'refused') throw new BridgeHttpError(503, 'Service Unavailable', t.reason || `本地私有代理端口 127.0.0.1:${t.port} 拒绝连接`, 0x05, true);
    if (t.status === 'blocked') throw new BridgeHttpError(503, 'Service Unavailable', t.reason || '私有代理端口归属异常，已阻断转发', 0x02, false);
    if (t.status !== 'ready' || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) {
      throw new BridgeHttpError(503, 'Service Unavailable', t.status === 'unavailable' ? t.reason : '本地私有代理端口尚未就绪', 0x05, false);
    }
    return { port: t.port, generation: t.generation };
  }

  private async openTunnel(rawHost: string, targetPort: number, signal: AbortSignal): Promise<{ upstreamSocket: net.Socket; upHead: Buffer }> {
    signal.throwIfAborted();
    const cleanHost = rawHost.trim().replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
    if (!cleanHost) throw new BridgeHttpError(400, 'Bad Request', '目标主机名为空', 0x01);
    if (net.isIPv6(cleanHost)) throw new BridgeHttpError(403, 'Forbidden', `已开启强制 IPv4 出站，已拦截 IPv6 目标 ${cleanHost}`, 0x02);

    const initial = await this.resolveVerifiedTarget(signal);
    let ips: string[], preconnected: net.Socket | null = null;

    if (net.isIPv4(cleanHost)) ips = [cleanHost];
    else if (cleanHost === 'localhost') ips = ['127.0.0.1'];
    else {
      const stepCtrl = new AbortController(), stepSignal = AbortSignal.any([signal, stepCtrl.signal]);
      let tcpSock: net.Socket | null = null, tcpErr: unknown = null, tcpDone = false, handedOff = false;
      const tcpPromise = this.connectUpstreamLoopback(initial.port, stepSignal).then(
        (s) => { tcpDone = true; if (stepSignal.aborted) { s.destroy(); return null; } tcpSock = s; return s; },
        (e) => { tcpErr = e; tcpDone = true; if (e instanceof BridgeHttpError && e.upstreamRefused) stepCtrl.abort(e); return null; }
      );
      try {
        ips = await this.dnsCache.resolveDomainCached(cleanHost, stepSignal);
        const connected = await tcpPromise;
        if (tcpErr) throw tcpErr;
        const afterDns = await this.resolveVerifiedTarget(signal);
        if (afterDns.port !== initial.port || afterDns.generation !== initial.generation) {
          connected?.destroy();
          throw new BridgeHttpError(503, 'Service Unavailable', '私有代理端口或内核世代在解析期间发生变更，已阻断旧请求转发', 0x02, false);
        }
        preconnected = connected;
        handedOff = true;
      } catch (err) {
        if (tcpSock && !(tcpSock as net.Socket).destroyed) (tcpSock as net.Socket).destroy();
        if (tcpErr instanceof BridgeHttpError && tcpErr.upstreamRefused) throw tcpErr;
        if (!tcpDone && !signal.aborted) {
          try {
            const recheck = await this.resolveVerifiedTarget(signal);
            const pCtrl = new AbortController(), pTimer = setTimeout(() => pCtrl.abort(), 1200);
            pTimer.unref?.();
            try { await this.connectUpstreamLoopback(recheck.port, AbortSignal.any([signal, pCtrl.signal])).then((s) => s.destroy()); }
            finally { clearTimeout(pTimer); }
          } catch (reErr) {
            stepCtrl.abort();
            if (reErr instanceof BridgeHttpError && reErr.upstreamRefused) throw reErr;
          }
        }
        if (err instanceof BridgeHttpError || isAbortError(err)) throw err;
        throw new BridgeHttpError(502, 'Bad Gateway', err instanceof Error ? err.message : String(err), 0x04);
      } finally {
        stepCtrl.abort();
        if (!handedOff && tcpSock && !(tcpSock as net.Socket).destroyed) (tcpSock as net.Socket).destroy();
      }
    }

    const candidates = ips.slice(0, MAX_IPV4_CONNECT_ATTEMPTS);
    let lastError: unknown = new BridgeHttpError(502, 'Bad Gateway', '无法建立 IPv4 代理隧道', 0x04);
    const destroyPre = () => { if (preconnected && !preconnected.destroyed) preconnected.destroy(); preconnected = null; };
    signal.addEventListener('abort', destroyPre, { once: true });

    try {
      for (let i = 0; i < candidates.length; i++) {
        let sock: net.Socket;
        if (i === 0 && preconnected && !preconnected.destroyed && preconnected.readable && preconnected.writable) {
          sock = preconnected; preconnected = null;
        } else {
          destroyPre();
          const beforeDial = await this.resolveVerifiedTarget(signal);
          if (beforeDial.port !== initial.port || beforeDial.generation !== initial.generation) {
            throw new BridgeHttpError(503, 'Service Unavailable', '私有代理端口或内核世代在建连前发生变更，已阻断旧请求转发', 0x02, false);
          }
          sock = await this.connectUpstreamLoopback(beforeDial.port, signal);
        }

        try {
          const afterDial = await this.resolveVerifiedTarget(signal);
          if (sock.destroyed || afterDial.port !== initial.port || afterDial.generation !== initial.generation) {
            throw new BridgeHttpError(503, 'Service Unavailable', '私有代理端口在建连期间发生变更或归属失效，已阻断转发', 0x02, false);
          }
          signal.throwIfAborted();
          const authority = `${candidates[i]}:${targetPort}`, reader = new SocketByteReader(sock);
          try {
            await new Promise<void>((res, rej) => {
              if (signal.aborted) return rej(makeAbortError());
              sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Connection: close\r\n\r\n`, (e) => (e ? rej(e) : res()));
            });
            const data = await reader.readUntil(Buffer.from('\r\n\r\n'), MAX_HEADER_BYTES, signal);
            const code = Number(/^HTTP\/\d\.\d\s+(\d{3})\b/i.exec(data.toString('latin1').split('\r\n')[0] || '')?.[1] || 0);
            if (code !== 200) throw new BridgeHttpError(502, 'Bad Gateway', `私有代理 CONNECT ${authority} 返回 HTTP ${code || 'invalid'}`, 0x04);
            return { upstreamSocket: sock, upHead: reader.detachRemaining(true) };
          } catch (e) { reader.detachRemaining(true); throw e; }
        } catch (err) {
          if (!sock.destroyed) sock.destroy();
          lastError = err;
          if (signal.aborted || (err instanceof BridgeHttpError && err.upstreamRefused) || isAbortError(err)) throw err;
        }
      }
      throw lastError;
    } finally { signal.removeEventListener('abort', destroyPre); destroyPre(); }
  }

  public async ensureStarted(bindPortOverride?: number): Promise<number> {
    const requestedPort = bindPortOverride ?? this.options.bindPort ?? 0;
    if (this.isListening() && this.port !== null && (requestedPort === 0 || this.port === requestedPort)) return this.port;
    if (this.startPromise) return this.startPromise;
    if (this.isListening()) this.close();
    this.closed = false;
    this.dnsCache.reopen();

    const starting = new Promise<number>((resolve, reject) => {
      const httpSrv = http.createServer({ maxHeaderSize: MAX_HEADER_BYTES, keepAliveTimeout: 5000 });
      httpSrv.headersTimeout = HANDSHAKE_TIMEOUT_MS;
      httpSrv.on('clientError', (err: NodeJS.ErrnoException, socket) => {
        if (socket.destroyed || !socket.writable) return void socket.destroy();
        socket.end(err?.code === 'HPE_HEADER_OVERFLOW'
          ? 'HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'
          : 'HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      });
      httpSrv.on('connect', (req, clientSocket, head) => void this.handleHttpConnect(req, clientSocket as net.Socket, head));
      httpSrv.on('request', (req, res) => void this.handlePlainHttpRequest(req, res));

      const server = net.createServer((clientSocket) => {
        if (this.closed) return void clientSocket.destroy();
        this.trackSocket(clientSocket);
        const timer = setTimeout(() => { if (!clientSocket.destroyed) clientSocket.destroy(); }, HANDSHAKE_TIMEOUT_MS);
        timer.unref?.();
        const clear = () => clearTimeout(timer);
        clientSocket.once('close', clear);
        clientSocket.on('error', () => { clear(); if (!clientSocket.destroyed) clientSocket.destroy(); });
        const onFirst = (chunk: Buffer) => {
          if (chunk.length === 0) return void clientSocket.once('data', onFirst);
          clear();
          if (chunk[0] === 0x05) void this.handleSocks5(clientSocket, chunk);
          else { clientSocket.pause(); clientSocket.unshift(chunk); httpSrv.emit('connection', clientSocket); clientSocket.resume(); }
        };
        clientSocket.once('data', onFirst);
      });

      let settled = false;
      server.on('error', (err) => {
        if (!settled) { settled = true; if (this.server === server) this.server = null; return reject(err); }
        if (!this.closed && this.server === server) this.options.onUnexpectedClose?.(`IPv4 强制代理桥接监听异常：${err instanceof Error ? err.message : String(err)}`);
      });
      server.on('close', () => {
        if (!this.closed && this.server === server) {
          this.server = null;
          if (this.port !== null) activeBridgeRefusedTokens.delete(this.port);
          this.port = null; this.refusedToken = null;
          this.options.onUnexpectedClose?.('IPv4 强制代理桥接监听意外关闭');
        }
      });
      server.listen(requestedPort, '127.0.0.1', () => {
        const addr = server.address();
        if (!addr || typeof addr === 'string' || this.closed) {
          settled = true; server.close();
          return reject(this.closed ? makeAbortError('IPv4 强制代理桥接已停止') : new Error('无法获取 IPv4 强制代理桥接监听端口'));
        }
        settled = true;
        this.server = server; this.httpServer = httpSrv; this.port = addr.port;
        this.refusedToken = randomBytes(16).toString('hex');
        activeBridgeRefusedTokens.set(addr.port, this.refusedToken);
        resolve(addr.port);
      });
    });

    this.startPromise = starting;
    try { return await starting; } finally { if (this.startPromise === starting) this.startPromise = null; }
  }

  public close(): void {
    this.closed = true;
    if (this.port !== null) activeBridgeRefusedTokens.delete(this.port);
    this.port = null; this.refusedToken = null;
    this.dnsCache.close();
    this.disconnectAll('IPv4 强制代理桥接已关闭');
    try { this.httpServer?.close(); } catch { /* ignore */ }
    this.httpServer = null;
    try { this.server?.close(); } catch { /* ignore */ }
    this.server = null;
  }

  private createHandshakeScope(destroyTarget: () => void) {
    const ctrl = new AbortController();
    this.activeConnections.add(ctrl);
    const timer = setTimeout(() => { ctrl.abort(makeAbortError('代理握手超时')); destroyTarget(); }, HANDSHAKE_TIMEOUT_MS);
    timer.unref?.();
    const abort = (reason: string) => { if (!ctrl.signal.aborted) ctrl.abort(makeAbortError(reason)); };
    const clearTimer = () => clearTimeout(timer);
    const cleanup = (reason: string) => { clearTimer(); this.activeConnections.delete(ctrl); abort(reason); };
    return { ctrl, abort, clearTimer, cleanup };
  }

  private formatBridgeError(err: unknown) {
    const b = err instanceof BridgeHttpError ? err : new BridgeHttpError(502, 'Bad Gateway', err instanceof Error ? err.message : String(err));
    return { b, body: Buffer.from(b.message || b.statusText, 'utf8'), token: b.upstreamRefused ? this.refusedToken : null };
  }

  private async handleHttpConnect(req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer): Promise<void> {
    if (this.closed) return void clientSocket.destroy();
    const scope = this.createHandshakeScope(() => { if (!clientSocket.destroyed) clientSocket.destroy(); });
    clientSocket.once('close', () => scope.cleanup('客户端连接已关闭'));
    clientSocket.once('error', () => { scope.cleanup('客户端连接异常'); if (!clientSocket.destroyed) clientSocket.destroy(); });
    const guard = attachTunnelHandshakeGuard(clientSocket, head, () => scope.abort('客户端在隧道握手期间关闭连接'));
    try {
      const parsed = parseConnectAuthority(req.url || '');
      if (!parsed) throw new BridgeHttpError(400, 'Bad Request', `无效的 CONNECT 目标：${req.url || ''}`);
      const { upstreamSocket, upHead } = await this.openTunnel(parsed.host, parsed.port, scope.ctrl.signal);
      scope.clearTimer();
      const rem = guard.collectAndDetach();
      if (clientSocket.destroyed || scope.ctrl.signal.aborted) return void upstreamSocket.destroy();
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      pipeBidirectional(clientSocket, upstreamSocket, upHead, rem);
    } catch (err) {
      guard.dispose(); scope.clearTimer();
      if (!isAbortError(err) && !clientSocket.destroyed && clientSocket.writable) {
        const { b, body, token } = this.formatBridgeError(err), extra = token ? `${UPSTREAM_REFUSED_HEADER}: ${token}\r\n` : '';
        clientSocket.end(Buffer.concat([Buffer.from(`HTTP/1.1 ${b.statusCode} ${b.statusText}\r\n${extra}Content-Type: text/plain; charset=utf-8\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`, 'latin1'), body]));
      } else if (!clientSocket.destroyed) clientSocket.destroy();
    }
  }

  private async handlePlainHttpRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (this.closed) return void res.destroy();
    const scope = this.createHandshakeScope(() => { if (!res.destroyed) res.destroy(); });
    const onClientAbort = () => scope.abort('客户端取消了 HTTP 请求');
    req.once('aborted', onClientAbort);
    req.socket?.once('close', onClientAbort);
    res.once('close', () => {
      if (!res.writableEnded) onClientAbort();
      req.removeListener('aborted', onClientAbort);
      req.socket?.removeListener('close', onClientAbort);
      scope.cleanup('客户端请求已关闭');
    });

    const bodyChunks: Buffer[] = [];
    let bufferedBytes = 0, reqEnded = false, detached = false;
    const onData = (c: Buffer) => { if (!detached) { bodyChunks.push(c); bufferedBytes += c.length; if (bufferedBytes >= MAX_HANDSHAKE_BODY_BYTES) req.pause(); } };
    const onEnd = () => { reqEnded = true; };
    req.on('data', onData);
    req.once('end', onEnd);
    const detachReq = () => { if (!detached) { detached = true; req.removeListener('data', onData); req.removeListener('end', onEnd); } };

    const writeResErr = (err: unknown) => {
      if (res.destroyed || res.writableEnded) return;
      const { b, body, token } = this.formatBridgeError(err);
      if (!res.headersSent) {
        res.writeHead(b.statusCode, b.statusText, {
          'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(body.length), Connection: 'close',
          ...(token ? { [UPSTREAM_REFUSED_HEADER]: token } : {}),
        });
      }
      res.end(body);
    };

    try {
      let parsedUrl: URL;
      try { parsedUrl = new URL(req.url || ''); } catch { throw new BridgeHttpError(400, 'Bad Request', `无效的代理请求 URL：${req.url || ''}`); }
      if (parsedUrl.protocol !== 'http:') throw new BridgeHttpError(400, 'Bad Request', `不支持的明文代理协议：${parsedUrl.protocol}`);
      const targetPort = parsedUrl.port ? Number(parsedUrl.port) : 80;
      if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) throw new BridgeHttpError(400, 'Bad Request', `无效的目标端口：${parsedUrl.port}`);

      const { upstreamSocket, upHead } = await this.openTunnel(parsedUrl.hostname, targetPort, scope.ctrl.signal);
      scope.clearTimer();
      if (res.destroyed || scope.ctrl.signal.aborted) { detachReq(); return void upstreamSocket.destroy(); }
      if (upHead.length > 0) upstreamSocket.unshift(upHead);
      if (!upstreamSocket.destroyed) upstreamSocket.resume();

      const headers: http.OutgoingHttpHeaders = {};
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const k = req.rawHeaders[i], v = req.rawHeaders[i + 1], l = k.toLowerCase();
        if (l === 'proxy-connection' || l === 'proxy-authorization' || l === 'connection') continue;
        const ex = headers[k];
        headers[k] = ex === undefined ? v : Array.isArray(ex) ? [...ex, v] : [String(ex), v];
      }
      if (!Object.keys(headers).some((k) => k.toLowerCase() === 'host')) headers.Host = parsedUrl.host;
      headers.Connection = 'close';

      const upReq = http.request({ method: req.method || 'GET', path: `${parsedUrl.pathname || '/'}${parsedUrl.search}`, headers, createConnection: () => upstreamSocket });
      const onUpAbort = () => { upReq.destroy(); if (!upstreamSocket.destroyed) upstreamSocket.destroy(); };
      scope.ctrl.signal.addEventListener('abort', onUpAbort, { once: true });
      upReq.once('close', () => scope.ctrl.signal.removeEventListener('abort', onUpAbort));
      upReq.once('response', (upRes) => {
        if (!res.headersSent && !res.destroyed) res.writeHead(upRes.statusCode || 502, upRes.statusMessage, { ...upRes.headers, connection: 'close' });
        upRes.pipe(res);
        upRes.once('error', () => { if (!res.destroyed) res.destroy(); });
      });
      upReq.once('error', (e) => { if (!res.headersSent && !res.destroyed) writeResErr(e); else if (!res.destroyed) res.destroy(); });

      detachReq();
      for (const c of bodyChunks) { if (upReq.destroyed) break; upReq.write(c); }
      bodyChunks.length = 0;
      if (reqEnded) { if (!upReq.destroyed) upReq.end(); } else { req.pipe(upReq); req.resume(); }
    } catch (err) {
      detachReq(); scope.clearTimer();
      if (!isAbortError(err) && !res.destroyed) writeResErr(err);
      else if (!res.destroyed) res.destroy();
    }
  }

  private async handleSocks5(clientSocket: net.Socket, firstChunk: Buffer): Promise<void> {
    if (this.closed) return void clientSocket.destroy();
    const scope = this.createHandshakeScope(() => { if (!clientSocket.destroyed) clientSocket.destroy(); });
    clientSocket.once('close', () => scope.cleanup('客户端连接已关闭'));
    clientSocket.once('error', () => { scope.cleanup('客户端连接异常'); if (!clientSocket.destroyed) clientSocket.destroy(); });

    const reader = new SocketByteReader(clientSocket, firstChunk);
    let guard: ReturnType<typeof attachTunnelHandshakeGuard> | null = null;
    try {
      const greeting = await reader.readExact(2, scope.ctrl.signal);
      if (greeting[0] !== 0x05) throw new BridgeHttpError(400, 'Bad Request', '无效的 SOCKS5 版本', 0x01);
      const methods = await reader.readExact(greeting[1], scope.ctrl.signal);
      if (!methods.includes(0x00)) { clientSocket.end(Buffer.from([0x05, 0xff])); reader.detachRemaining(false); scope.clearTimer(); return; }
      clientSocket.write(Buffer.from([0x05, 0x00]));
      const hdr = await reader.readExact(4, scope.ctrl.signal);
      if (hdr[0] !== 0x05) throw new BridgeHttpError(400, 'Bad Request', '无效的 SOCKS5 请求头', 0x01);

      let targetHost: string;
      if (hdr[3] === 0x01) {
        const ip = await reader.readExact(4, scope.ctrl.signal);
        targetHost = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
      } else if (hdr[3] === 0x03) {
        const len = (await reader.readExact(1, scope.ctrl.signal))[0];
        targetHost = (await reader.readExact(len, scope.ctrl.signal)).toString('utf8');
      } else if (hdr[3] === 0x04) {
        await reader.readExact(18, scope.ctrl.signal);
        throw new BridgeHttpError(403, 'Forbidden', '已开启强制 IPv4 出站，已拦截 SOCKS5 IPv6 请求', 0x02);
      } else throw new BridgeHttpError(400, 'Bad Request', `不支持的 SOCKS5 地址类型：${hdr[3]}`, 0x08);

      const targetPort = (await reader.readExact(2, scope.ctrl.signal)).readUInt16BE(0);
      const initRem = reader.detachRemaining(false);
      if (hdr[1] !== 0x01) throw new BridgeHttpError(400, 'Bad Request', `不支持的 SOCKS5 命令：${hdr[1]}`, 0x07);

      guard = attachTunnelHandshakeGuard(clientSocket, initRem, () => scope.abort('SOCKS5 客户端在握手期间关闭连接'));
      const { upstreamSocket, upHead } = await this.openTunnel(targetHost, targetPort, scope.ctrl.signal);
      scope.clearTimer();
      const rem = guard.collectAndDetach();
      if (clientSocket.destroyed || scope.ctrl.signal.aborted) return void upstreamSocket.destroy();
      clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      pipeBidirectional(clientSocket, upstreamSocket, upHead, rem);
    } catch (err) {
      guard?.dispose(); reader.detachRemaining(false); scope.clearTimer();
      if (!isAbortError(err) && !clientSocket.destroyed && clientSocket.writable) {
        clientSocket.end(Buffer.from([0x05, err instanceof BridgeHttpError ? err.socksReplyCode : 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      } else if (!clientSocket.destroyed) clientSocket.destroy();
    }
  }
}
