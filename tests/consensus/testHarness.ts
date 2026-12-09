import { app } from 'electron';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as yaml from 'js-yaml';
import { MihomoEndpoint, mihomoRequest, SubscriptionCatalog } from '../../electron/clash';
import { allocateFreeLoopbackPort, PrivateProxyService } from '../../electron/kernel';
import { TraceEndpoint } from '../../electron/probe';

assert.ok(process.env.GUARD_TEST_DATA);
export const root = process.env.GUARD_TEST_DATA;
fs.mkdirSync(root, { recursive: true });
app.setPath('userData', root);

const activeServices = new Set<PrivateProxyService>();
export const trackService = (svc: PrivateProxyService): PrivateProxyService => (activeServices.add(svc), svc);
export const untrackService = (svc: PrivateProxyService): void => { activeServices.delete(svc); };
export const hasTrackedService = (svc: PrivateProxyService): boolean => activeServices.has(svc);
export async function shutdownAllServices(): Promise<void> {
  const pending = [...activeServices];
  activeServices.clear();
  await Promise.allSettled(pending.map((svc) => svc.shutdown()));
}

export async function listen(server: net.Server, host = '127.0.0.1'): Promise<number> {
  server.listen(0, host);
  await once(server, 'listening');
  return (server.address() as net.AddressInfo).port;
}

export const closeServer = (srv?: { listening?: boolean; close(cb: (err?: Error) => void): unknown } | null): Promise<void> =>
  !srv || srv.listening === false ? Promise.resolve() : new Promise((resolve) => srv.close(() => resolve()));

const recentAllocatedPorts = new Set<number>();
let portAllocChain: Promise<void> = Promise.resolve();
export async function freePort(): Promise<number> {
  let allocated = 0;
  const next = portAllocChain.then(async () => {
    if (recentAllocatedPorts.size > 256) recentAllocatedPorts.clear();
    allocated = await allocateFreeLoopbackPort(recentAllocatedPorts);
    recentAllocatedPorts.add(allocated);
  });
  portAllocChain = next.catch(() => undefined);
  await next;
  return allocated;
}

export async function assertPortReleased(port: number): Promise<void> {
  const srv = net.createServer();
  srv.listen(port, '127.0.0.1');
  await once(srv, 'listening');
  await new Promise<void>((resolve, reject) => srv.close((err) => (err ? reject(err) : resolve())));
}

export async function until(pred: () => boolean | Promise<boolean>, timeoutMs = 15000, intervalMs = 40, label = '等待状态超时'): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await pred())) {
    assert.ok(Date.now() < deadline, label);
    await delay(intervalMs);
  }
}

export function writeVergeProfile(vergeDir: string, uid: string, name: string, file: string, config: Record<string, unknown>): SubscriptionCatalog {
  fs.mkdirSync(path.join(vergeDir, 'profiles'), { recursive: true });
  fs.writeFileSync(path.join(vergeDir, 'profiles.yaml'), yaml.dump({ current: uid, items: [{ uid, name, type: 'local', file }] }), 'utf8');
  fs.writeFileSync(path.join(vergeDir, 'profiles', file), yaml.dump(config), 'utf8');
  const cat = new SubscriptionCatalog(vergeDir);
  cat.refresh();
  return cat;
}

export function readLeaseEndpoint(kernelChannelDir: string): { endpoint: MihomoEndpoint; configPath: string; configText: string } {
  const lease = JSON.parse(fs.readFileSync(path.join(kernelChannelDir, 'runtime.json'), 'utf8')) as { revision: string; endpoint: MihomoEndpoint };
  const configPath = path.join(kernelChannelDir, lease.revision, 'config.yaml');
  return { endpoint: lease.endpoint, configPath, configText: fs.readFileSync(configPath, 'utf8') };
}

export async function reloadKernelConfig(endpoint: MihomoEndpoint, payload: string): Promise<void> {
  await mihomoRequest(endpoint, '/configs?force=true', 'PUT', { payload });
}

export function extractEchoIpFromBody(raw: string, format: TraceEndpoint['format']): string {
  const text = raw.trim();
  if (format === 'cf-trace' || /^ip=/m.test(text)) return /^ip=(.+)$/m.exec(text)?.[1].trim() ?? '';
  return text.split(/\r?\n/)[0]?.trim() ?? '';
}

export function parseHttpConnectAuthority(authority: string | undefined): { host: string; port: number } | null {
  if (!authority) return null;
  try {
    const parsed = new URL(`http://${authority.trim()}`);
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase(), port = Number(parsed.port);
    return host && Number.isInteger(port) && port > 0 ? { host, port } : null;
  } catch { return null; }
}

export function parseHttpHostHeader(rawHost: string | undefined): string | null {
  if (!rawHost) return null;
  try { return new URL(`http://${rawHost.trim()}`).hostname.replace(/^\[|\]$/g, '').toLowerCase() || null; }
  catch { return null; }
}

export function rawHttpRequest(port: number, payload: string | ((sock: net.Socket) => void), timeoutMs = 6000): Promise<{ raw: string; header: string; body: string }> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => (typeof payload === 'string' ? sock.write(payload) : payload(sock)));
    const timer = setTimeout(() => sock.destroy(new Error('HTTP 原始套接字请求超时')), timeoutMs);
    const chunks: Buffer[] = [];
    sock.on('data', (c: Buffer) => chunks.push(c));
    sock.on('error', (err) => { clearTimeout(timer); reject(err); });
    sock.on('end', () => {
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString('utf8'), idx = raw.indexOf('\r\n\r\n');
      resolve({ raw, header: idx > 0 ? raw.slice(0, idx) : raw, body: idx > 0 ? raw.slice(idx + 4) : '' });
    });
  });
}

const KEEP_LOCALES = new Set(['zh-CN.pak', 'en-US.pak']);
export function stageMihomoCore(destDir: string, srcDir = path.resolve('resources/mihomo')): void {
  fs.mkdirSync(destDir, { recursive: true });
  fs.copyFileSync(path.join(srcDir, 'manifest.json'), path.join(destDir, 'manifest.json'));
  const srcExe = path.join(srcDir, 'guard-mihomo.exe'), dstExe = path.join(destDir, 'guard-mihomo.exe');
  fs.rmSync(dstExe, { force: true });
  try { fs.linkSync(srcExe, dstExe); } catch { fs.copyFileSync(srcExe, dstExe); }
}

export function stageElectronShellFast(rawFs: typeof fs, srcDir: string, destDir: string, cacheDir = path.join(root, '.electron-shell-cache'), exeName?: string): void {
  const walk = (from: string, to: string, useHardlink: boolean, inLocales = false) => {
    rawFs.mkdirSync(to, { recursive: true });
    for (const e of rawFs.readdirSync(from, { withFileTypes: true })) {
      if (e.name.endsWith('.pdb') || e.name === 'LICENSES.chromium.html' || e.name === 'default_app.asar') continue;
      if (inLocales && !KEEP_LOCALES.has(e.name)) continue;
      const s = path.join(from, e.name), d = path.join(to, e.name);
      if (e.isDirectory()) walk(s, d, useHardlink, e.name === 'locales');
      else if (useHardlink && exeName && !inLocales && e.name.toLowerCase() === 'electron.exe') rawFs.copyFileSync(s, path.join(to, exeName));
      else if (useHardlink) { try { rawFs.linkSync(s, d); } catch { rawFs.copyFileSync(s, d); } }
      else rawFs.copyFileSync(s, d);
    }
  };
  if (!rawFs.existsSync(path.join(cacheDir, 'electron.exe'))) walk(srcDir, cacheDir, false);
  walk(cacheDir, destDir, true);
}

const REG_EXE = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe');
export function regAddValue(keyPath: string, valueName: string, data: string, regType: 'REG_SZ' | 'REG_EXPAND_SZ' = 'REG_SZ'): void {
  execFileSync(REG_EXE, ['add', keyPath, '/v', valueName, '/t', regType, '/d', data, '/f'], { windowsHide: true, stdio: 'ignore', timeout: 10000 });
}
export function regQueryRaw(keyPath: string, valueName: string): string {
  return execFileSync(REG_EXE, ['query', keyPath, '/v', valueName], { windowsHide: true, encoding: 'utf-8', timeout: 10000 });
}
export function regDeleteTree(keyPath: string): void {
  try { execFileSync(REG_EXE, ['delete', keyPath, '/f'], { windowsHide: true, stdio: 'ignore', timeout: 10000 }); } catch { /* absent */ }
}
