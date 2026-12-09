import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as path from 'node:path';
import * as yaml from 'js-yaml';
import { ClashRuntimeInfo } from '../../src/shared/types';
import { SubscriptionCatalog } from './subscriptionCatalog';

export * from './subscriptionCatalog';
export * from './transportHosts';

export interface MihomoEndpoint { pipePath?: string; host?: string; port?: number; secret: string; }

const pipeKeepAliveAgents = new Map<string, http.Agent>();

function getMihomoAgent(endpoint: MihomoEndpoint, method: string): http.Agent | false {
  if (method !== 'GET') return false;
  const key = endpoint.pipePath || `${endpoint.host || '127.0.0.1'}:${endpoint.port || 0}`;
  let agent = pipeKeepAliveAgents.get(key);
  if (!agent) {
    if (pipeKeepAliveAgents.size >= 16) {
      const oldestKey = pipeKeepAliveAgents.keys().next().value;
      if (oldestKey !== undefined) { pipeKeepAliveAgents.get(oldestKey)?.destroy(); pipeKeepAliveAgents.delete(oldestKey); }
    }
    agent = new http.Agent({ keepAlive: true, maxSockets: 6, maxFreeSockets: 4, keepAliveMsecs: 10_000 });
    pipeKeepAliveAgents.set(key, agent);
  }
  return agent;
}

export function mihomoRequest<T>(endpoint: MihomoEndpoint, route: string, method = 'GET', body?: unknown, signal?: AbortSignal, timeoutMs = 3000): Promise<T> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? Object.assign(new Error('内核控制接口请求已取消'), { name: 'AbortError' }));
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const request = http.request(
      {
        socketPath: endpoint.pipePath, hostname: endpoint.host || '127.0.0.1', port: endpoint.port, path: route, method,
        headers: { Authorization: `Bearer ${endpoint.secret}`, ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}) },
        agent: getMihomoAgent(endpoint, method),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        response.on('data', (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes > 8 * 1024 * 1024) response.destroy(new Error('内核控制接口响应超过大小限制'));
          else chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => {
          if (!response.statusCode || response.statusCode < 200 || response.statusCode >= 300) {
            return reject(new Error(`内核控制接口 ${method} ${route} 返回 HTTP ${response.statusCode}`));
          }
          try {
            const text = Buffer.concat(chunks).toString('utf8');
            resolve((text ? JSON.parse(text) : undefined) as T);
          } catch (error) { reject(error); }
        });
      }
    );
    const onAbort = () => request.destroy(signal?.reason instanceof Error ? signal.reason : Object.assign(new Error('内核控制接口请求已取消'), { name: 'AbortError' }));
    signal?.addEventListener('abort', onAbort, { once: true });
    const deadline = setTimeout(() => request.destroy(new Error('内核控制接口请求超时')), Math.max(100, timeoutMs));
    request.on('close', () => { clearTimeout(deadline); signal?.removeEventListener('abort', onAbort); });
    request.on('error', reject);
    request.end(payload);
  });
}

export function isLocalPortListening(port: number, timeoutMs = 800, signal?: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    const socket = net.connect({ host: '127.0.0.1', port });
    let settled = false;
    const onAbort = () => finish(false);
    const finish = (result: boolean) => {
      if (!settled) { settled = true; signal?.removeEventListener('abort', onAbort); socket.destroy(); resolve(result); }
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.setTimeout(timeoutMs, () => finish(false));
  });
}

export class ClashMonitor extends EventEmitter {
  public readonly catalog: SubscriptionCatalog;
  private timer: NodeJS.Timeout | null = null;
  private polling: Promise<void> | null = null;
  private stopped = true;
  private previousTun: boolean | null = null;
  private lastStatusSig = '';
  private info: ClashRuntimeInfo = {
    connected: false, error: null, tunEnabled: null, catalogErrors: [], source: 'Clash Verge', mode: 'unknown',
    mixedPort: null, activeNode: null, activeProfileUid: null, activeProfileName: null, nodeChain: [], availableNodes: [], profileGroups: [],
  };

  constructor(directory?: string | null) { super(); this.catalog = new SubscriptionCatalog(directory); }
  public getRuntimeInfo(): ClashRuntimeInfo { return { ...this.info, catalogErrors: [...this.info.catalogErrors], nodeChain: [...this.info.nodeChain] }; }
  public start(): void { this.stopped = false; void this.refresh(); }
  public stop(): void { this.stopped = true; if (this.timer) clearTimeout(this.timer); this.timer = null; }

  public refresh(): Promise<void> {
    if (this.polling) return this.polling;
    if (this.timer) clearTimeout(this.timer);
    this.polling = this.poll().finally(() => {
      this.polling = null;
      if (!this.stopped) this.timer = setTimeout(() => void this.refresh(), 3000);
    });
    return this.polling;
  }

  public readEndpoint(): MihomoEndpoint {
    if (!this.catalog.directory) throw new Error('未找到 Clash Verge 配置目录');
    const file = path.join(this.catalog.directory, 'clash-verge.yaml');
    const doc = yaml.load(fs.readFileSync(file, 'utf8'), { schema: yaml.FAILSAFE_SCHEMA }) as Record<string, unknown>;
    if (!doc || typeof doc !== 'object') throw new Error('Clash Verge 运行配置无效');
    const secret = String(doc.secret || ''), pipe = doc['external-controller-pipe'];
    if (typeof pipe === 'string' && pipe) return { pipePath: pipe, secret };
    const address = doc['external-controller'];
    if (typeof address !== 'string' || !address) throw new Error('Clash Verge 未启用本地控制接口');
    const url = new URL(`http://${address}`);
    if (!['127.0.0.1', 'localhost', '[::1]', '0.0.0.0', '[::]'].includes(url.hostname)) throw new Error('Clash Verge 控制接口必须位于本机');
    return { host: url.hostname === '[::1]' ? '::1' : '127.0.0.1', port: Number(url.port), secret };
  }

  private async poll(): Promise<void> {
    const prevKey = `${this.info.connected}|${this.info.mode}|${this.info.activeNode}|${this.info.activeProfileUid}`;
    let catalogChanged = false;
    try {
      catalogChanged = this.catalog.refreshIfChanged();
      this.info.catalogErrors = [...this.catalog.errors];
    } catch (error) {
      catalogChanged = true;
      this.info.catalogErrors = [error instanceof Error ? error.message : String(error)];
      this.catalog.errors = [...this.info.catalogErrors];
    }
    if (catalogChanged) {
      const profileGroups = structuredClone(this.catalog.groups), active = profileGroups.find((g) => g.isActive);
      this.info.profileGroups = profileGroups;
      this.info.availableNodes = profileGroups.flatMap((g) => g.nodes);
      this.info.activeProfileUid = active?.uid || null;
      this.info.activeProfileName = active?.name || null;
    }

    try {
      const endpoint = this.readEndpoint();
      const [config, response] = await Promise.all([
        mihomoRequest<Record<string, unknown>>(endpoint, '/configs'),
        mihomoRequest<{ proxies: Record<string, { now?: string; type: string }> }>(endpoint, '/proxies'),
      ]);
      this.info.connected = true;
      this.info.error = null;
      this.info.mode = String(config.mode);
      this.info.mixedPort = Number(config['mixed-port'] || config.port) || null;
      const tun = config.tun as { enable?: unknown } | undefined;
      this.info.tunEnabled = typeof tun?.enable === 'boolean' ? tun.enable : null;
      const chain: string[] = [];
      let next = this.info.mode === 'global' ? 'GLOBAL' : Object.keys(response.proxies).find((k) => k !== 'GLOBAL' && response.proxies[k].now);
      while (next && !chain.includes(next)) { chain.push(next); next = response.proxies[next]?.now; }
      this.info.nodeChain = chain;
      this.info.activeNode = chain.at(-1) || null;
      if (this.info.tunEnabled === true && this.previousTun !== true) this.emit('tun-enabled');
      if (this.info.tunEnabled !== null) this.previousTun = this.info.tunEnabled;
    } catch (error) {
      this.info.connected = false;
      this.info.error = error instanceof Error ? error.message : String(error);
      this.info.tunEnabled = null;
      this.info.mixedPort = null;
      this.info.activeNode = null;
      this.info.nodeChain = [];
      this.info.mode = 'unknown';
    }

    if (catalogChanged) this.emit('catalog-updated');
    const nextSig = `${this.info.connected}|${this.info.error}|${this.info.tunEnabled}|${this.info.mode}|${this.info.mixedPort}|${this.info.activeNode}|${this.info.activeProfileUid}|${this.info.nodeChain.join('>')}|${this.info.catalogErrors.join(';')}`;
    if (catalogChanged || nextSig !== this.lastStatusSig) { this.lastStatusSig = nextSig; this.emit('clash-status-updated'); }
    if (prevKey !== `${this.info.connected}|${this.info.mode}|${this.info.activeNode}|${this.info.activeProfileUid}`) {
      this.emit('clash-change', 'Clash Verge 运行状态变化');
    }
  }
}
