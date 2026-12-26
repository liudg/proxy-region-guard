import { execFile } from 'node:child_process';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import * as yaml from 'js-yaml';
import { PrivateChannelId } from '../../src/shared/types';
import { BUILTIN_TRACE_ENDPOINTS, MihomoEndpoint, mihomoRequest, NodeSnapshot, selectProbeEndpointsForTransportHosts, snapshotFingerprint } from '../clash';
import { requestTextViaProxy } from '../net';
import { atomicWriteJsonSync, callWin32Helper, canonicalizeWinFsPathLower, queryWin32ProcessDetailsBatch, resolveWindowsPowerShellExe, sha256FileChunkedSync } from '../system';

const execute = promisify(execFile);
export { atomicWriteJsonSync };

export interface SavedChannel {
  schema: 1;
  snapshot: NodeSnapshot;
  port: number;
  internalPort?: number;
  revision: string;
  ipv4Only?: boolean;
}

export interface KernelLease { pid: number; executable: string; revision: string; endpoint: MihomoEndpoint; createdMs?: number; }

export type KernelProcessInspection =
  | { status: 'match'; createdMs: number }
  | { status: 'exited' }
  | { status: 'foreign-process'; executablePath: string; commandLine: string }
  | { status: 'other-kernel-instance'; executablePath: string; commandLine: string; createdMs: number }
  | { status: 'unreadable'; reason: string }
  | { status: 'query-failed'; reason: string };

export class PortOwnershipError extends Error {
  constructor(message: string) { super(message); this.name = 'PortOwnershipError'; }
}

export class PortOwnershipLookupError extends Error {
  constructor(message: string) { super(message); this.name = 'PortOwnershipLookupError'; }
}

export const errorText = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export function verifyCore(directory: string): string {
  const manifest = JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json'), 'utf8')) as { version: string; sha256: string };
  const executable = path.join(directory, 'guard-mihomo.exe');
  if (sha256FileChunkedSync(executable) !== manifest.sha256.toLowerCase()) throw new Error('私有 Mihomo 文件完整性校验失败');
  return executable;
}

export function checkKernelPidAlive(pid: number): 'alive' | 'dead' | 'eperm' {
  try { process.kill(pid, 0); return 'alive'; }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ESRCH') return 'dead';
    if (code === 'EPERM') return 'eperm';
    throw error;
  }
}

export function isKernelPidAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false; throw error; }
}

export function isNamedPipeAbsent(pipePath: string | undefined, timeoutMs = 600): Promise<boolean> {
  if (typeof pipePath !== 'string' || !pipePath.startsWith('\\\\.\\pipe\\')) return Promise.resolve(false);
  return new Promise((resolve) => {
    let settled = false;
    let socket: net.Socket | null = null;
    const finish = (absent: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket && !socket.destroyed) socket.destroy();
      resolve(absent);
    };
    const timer = setTimeout(() => finish(false), Math.max(100, timeoutMs));
    timer.unref?.();
    try {
      socket = net.connect({ path: pipePath });
      socket.once('connect', () => finish(false));
      socket.once('error', (err: NodeJS.ErrnoException) => finish(err.code === 'ENOENT'));
    } catch (err) {
      finish((err as NodeJS.ErrnoException)?.code === 'ENOENT');
    }
  });
}

export async function isUnreadableLeaseProvenStale(lease: KernelLease, mihomoPort: number | null): Promise<boolean> {
  if (!(await isNamedPipeAbsent(lease.endpoint?.pipePath))) return false;
  if (mihomoPort) {
    try {
      const owners = await getLocalPortOwnerPids(mihomoPort);
      if (owners.includes(lease.pid)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

export function isLoopbackUdpPortBindable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const udp = dgram.createSocket({ type: 'udp4', reuseAddr: false });
    udp.unref();
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      if (!ok) {
        try { udp.close(); } catch { /* ignore */ }
        resolve(false);
        return;
      }
      let resolved = false;
      const done = () => { if (!resolved) { resolved = true; resolve(true); } };
      try { udp.close(done); } catch { done(); }
    };
    udp.once('error', () => finish(false));
    try { udp.bind({ address: '127.0.0.1', port, exclusive: true }, () => finish(true)); }
    catch { finish(false); }
  });
}

function isLoopbackTcpPortBindable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      if (!srv.listening) {
        try { srv.close(); } catch { /* ignore */ }
        resolve(false);
        return;
      }
      srv.close(() => resolve(ok));
    };
    srv.once('error', () => finish(false));
    try { srv.listen({ host: '127.0.0.1', port, exclusive: true }, () => finish(true)); }
    catch { finish(false); }
  });
}

export function isDualLoopbackPortBindable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      if (!srv.listening) {
        try { srv.close(); } catch { /* ignore */ }
        resolve(false);
        return;
      }
      srv.close(() => resolve(ok));
    };
    srv.once('error', () => finish(false));
    try {
      srv.listen({ host: '127.0.0.1', port, exclusive: true }, () => {
        void isLoopbackUdpPortBindable(port).then((udpOk) => finish(udpOk), () => finish(false));
      });
    } catch { finish(false); }
  });
}

export async function allocateFreeLoopbackPort(excludePorts: Set<number> = new Set()): Promise<number> {
  const tried = new Set<number>(excludePorts);

  // 1. 优先在 Windows 默认动态端口段 (49152..65535) 之外随机采样，直接避开 WinNAT / Hyper-V 连续 100 端口保留块
  for (let attempt = 0; attempt < 96; attempt++) {
    const candidate = randomInt(20000, 49001);
    if (tried.has(candidate)) continue;
    tried.add(candidate);
    if (await isDualLoopbackPortBindable(candidate)) return candidate;
  }

  // 2. 全非特权端口段随机采样，跨过任意位置的大段连续保留区
  for (let attempt = 0; attempt < 128; attempt++) {
    const candidate = randomInt(10000, 65001);
    if (tried.has(candidate)) continue;
    tried.add(candidate);
    if (await isDualLoopbackPortBindable(candidate)) return candidate;
  }

  // 3. 回退到系统 UDP 临时端口分配（由内核自动跳过 UDP 保留段）并核验 TCP 可绑定
  const heldUdp: dgram.Socket[] = [];
  try {
    for (let attempt = 0; attempt < 16; attempt++) {
      const bound = await new Promise<{ udp: dgram.Socket; port: number } | null>((resolve) => {
        const u = dgram.createSocket({ type: 'udp4', reuseAddr: false });
        u.unref();
        u.once('error', () => { try { u.close(); } catch { /* ignore */ } resolve(null); });
        try {
          u.bind({ address: '127.0.0.1', port: 0, exclusive: true }, () => {
            const addr = u.address(), p = typeof addr === 'object' ? addr.port : 0;
            if (p > 0) resolve({ udp: u, port: p });
            else { try { u.close(); } catch { /* ignore */ } resolve(null); }
          });
        } catch { try { u.close(); } catch { /* ignore */ } resolve(null); }
      });
      if (!bound) break;
      const { udp, port } = bound;
      if (!tried.has(port)) {
        tried.add(port);
        if (await isLoopbackTcpPortBindable(port)) {
          await new Promise<void>((resolve) => { try { udp.close(() => resolve()); } catch { resolve(); } });
          return port;
        }
      }
      heldUdp.push(udp);
    }
  } finally {
    await Promise.all(heldUdp.map((u) => new Promise<void>((resolve) => { try { u.close(() => resolve()); } catch { resolve(); } })));
  }

  throw new Error('无法为私有内核分配同时支持 TCP 与 UDP 的可用回环端口');
}

export async function inspectKernelProcessIdentity(
  directory: string,
  executable: string,
  lease: Pick<KernelLease, 'pid' | 'revision' | 'createdMs'>
): Promise<KernelProcessInspection> {
  if (!Number.isInteger(lease.pid) || lease.pid <= 4) {
    return { status: 'foreign-process', executablePath: '', commandLine: '' };
  }
  const { records, queryFailed } = await queryWin32ProcessDetailsBatch([lease.pid]);
  if (queryFailed) return { status: 'query-failed', reason: '无法读取私有内核进程身份，请检查进程访问权限' };
  const identity = records.get(lease.pid);
  if (!identity) return { status: 'exited' };
  if (!identity.executablePath || !identity.commandLine) {
    return { status: 'unreadable', reason: '无法读取私有内核进程身份，请检查进程访问权限' };
  }
  const configuration = path.join(directory, lease.revision, 'config.yaml');
  const cmdLower = identity.commandLine.replace(/\//g, '\\').toLowerCase();
  const rawCfgLower = configuration.replace(/\//g, '\\').toLowerCase();
  const canonCfgLower = canonicalizeWinFsPathLower(configuration);
  const actualExeLower = canonicalizeWinFsPathLower(identity.executablePath);
  const expectedExeLower = canonicalizeWinFsPathLower(executable);
  const exeMatches = actualExeLower === expectedExeLower;
  const cfgMatches = cmdLower.includes(rawCfgLower) || Boolean(canonCfgLower && cmdLower.includes(canonCfgLower));
  const createdMismatch = Boolean(
    lease.createdMs && lease.createdMs > 0 && identity.creationTimeMs > 0 && Math.abs(identity.creationTimeMs - lease.createdMs) > 2000
  );
  if (exeMatches && cfgMatches && !createdMismatch) {
    return { status: 'match', createdMs: identity.creationTimeMs };
  }
  const rawDirLower = directory.replace(/\//g, '\\').toLowerCase();
  const canonDirLower = canonicalizeWinFsPathLower(directory);
  const referencesThisChannel = cmdLower.includes(rawDirLower) || Boolean(canonDirLower && cmdLower.includes(canonDirLower));
  if (path.basename(actualExeLower) === 'guard-mihomo.exe' && referencesThisChannel) {
    return {
      status: 'other-kernel-instance',
      executablePath: identity.executablePath,
      commandLine: identity.commandLine,
      createdMs: identity.creationTimeMs,
    };
  }
  return { status: 'foreign-process', executablePath: identity.executablePath, commandLine: identity.commandLine };
}

export async function verifyKernelProcessIdentity(
  directory: string,
  executable: string,
  lease: Pick<KernelLease, 'pid' | 'revision' | 'createdMs'>
): Promise<number> {
  const res = await inspectKernelProcessIdentity(directory, executable, lease);
  switch (res.status) {
    case 'match': return res.createdMs;
    case 'exited': throw new Error('私有内核进程已退出');
    case 'query-failed':
    case 'unreadable': throw new Error(res.reason);
    case 'foreign-process':
    case 'other-kernel-instance': throw new Error('私有内核进程身份不匹配');
  }
}

export async function getLocalPortOwnerPids(port: number, signal?: AbortSignal): Promise<number[]> {
  if (!(process.env.PATH || process.env.Path || '').trim()) throw new Error('系统 PATH 环境变量为空，无法调用端口归属查询工具');
  signal?.throwIfAborted();
  try {
    const res = await callWin32Helper('portOwners', { port }, { signal, timeoutMs: 8000 });
    return (res.pids || []).filter((pid) => Number.isInteger(pid) && pid > 0);
  } catch (err) {
    if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) throw err;
    const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
    const result = await execute(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-Command', '[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference="Stop"; @(Get-NetTCPConnection -State Listen -LocalPort $env:GUARD_KERNEL_PORT -ErrorAction SilentlyContinue | Select-Object LocalAddress,OwningProcess) | ConvertTo-Json -Compress'],
      { windowsHide: true, env: { ...cleanEnv, GUARD_KERNEL_PORT: String(port) }, timeout: 10000, signal }
    );
    const raw: unknown = result.stdout.trim() ? JSON.parse(result.stdout) : [];
    const rows = (Array.isArray(raw) ? raw : [raw]).filter((item): item is { LocalAddress?: unknown; OwningProcess?: unknown } => Boolean(item && typeof item === 'object'));
    const uniquePids = (items: Array<{ OwningProcess?: unknown }>): number[] => [...new Set(items.map((r) => r.OwningProcess).filter((pid): pid is number => Number.isInteger(pid) && (pid as number) > 0))];
    const exact = uniquePids(rows.filter((r) => String(r.LocalAddress || '').trim() === '127.0.0.1'));
    return exact.length > 0 ? exact : uniquePids(rows.filter((r) => ['0.0.0.0', '::'].includes(String(r.LocalAddress || '').trim())));
  }
}

function matchesMihomoHostPattern(patternRaw: string, hostname: string): boolean {
  const p = patternRaw.trim().toLowerCase().replace(/\.$/, '');
  if (!p) return false;
  if (p === hostname) return true;
  if (p.startsWith('+.')) { const s = p.slice(2); return Boolean(s && (hostname === s || hostname.endsWith(`.${s}`))); }
  if (p.startsWith('*.')) {
    const s = p.slice(2);
    if (!s || !hostname.endsWith(`.${s}`)) return false;
    const prefix = hostname.slice(0, -(s.length + 1));
    return Boolean(prefix && !prefix.includes('.'));
  }
  return p.startsWith('.') ? Boolean(p.slice(1) && hostname.endsWith(p)) : false;
}

export function lookupSnapshotHostsIpv4(hosts: Record<string, unknown> | undefined, hostname: string): { matchedIpEntry: boolean; ips: string[] } {
  if (!hosts || typeof hosts !== 'object' || Array.isArray(hosts)) return { matchedIpEntry: false, ips: [] };
  const entries = Object.entries(hosts);
  const chosen = entries.find(([k]) => k.trim().toLowerCase().replace(/\.$/, '') === hostname) ?? entries.find(([k]) => matchesMihomoHostPattern(k, hostname));
  if (!chosen) return { matchedIpEntry: false, ips: [] };
  const rawVals = Array.isArray(chosen[1]) ? chosen[1] : [chosen[1]];
  const strVals = rawVals.filter((v): v is string => typeof v === 'string').map((v) => v.trim().replace(/^\[|\]$/g, '')).filter(Boolean);
  if (strVals.length === 0 || !strVals.every((v) => net.isIP(v) !== 0)) return { matchedIpEntry: false, ips: [] };
  return { matchedIpEntry: true, ips: [...new Set(strVals.filter((v) => net.isIPv4(v)))] };
}

export async function resolveKernelIpv4ViaDoh(
  saved: SavedChannel | null, lease: KernelLease | null, hostname: string, signal?: AbortSignal, timeoutMs = 6000
): Promise<{ ips: string[]; ttlSec: number }> {
  signal?.throwIfAborted();
  const clean = hostname.trim().replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!clean) throw new Error('目标主机名为空');
  if (net.isIPv6(clean)) throw new Error(`已开启强制 IPv4 出站，禁止直连 IPv6 地址 (${clean})`);
  if (net.isIPv4(clean)) return { ips: [clean], ttlSec: 300 };
  if (clean === 'localhost') return { ips: ['127.0.0.1'], ttlSec: 300 };
  const hostMatch = lookupSnapshotHostsIpv4(saved?.snapshot.hosts, clean);
  if (hostMatch.matchedIpEntry) {
    if (hostMatch.ips.length > 0) return { ips: hostMatch.ips, ttlSec: 300 };
    throw new Error(`域名 ${clean} 在节点 hosts 中仅配置了 IPv6 地址（已开启强制 IPv4 出站）`);
  }
  if (!lease || !isKernelPidAlive(lease.pid)) throw new Error('私有内核尚未就绪');
  const resp = await mihomoRequest<{ Answer?: Array<{ type?: number; TTL?: number; data?: string }> }>(
    lease.endpoint, `/dns/query?name=${encodeURIComponent(clean)}&type=A`, 'GET', undefined, signal, timeoutMs
  );
  const ips: string[] = [], seen = new Set<string>();
  let minTtl = Number.POSITIVE_INFINITY;
  for (const ans of Array.isArray(resp?.Answer) ? resp.Answer : []) {
    if (ans?.type !== 1 || typeof ans.data !== 'string') continue;
    const ip = ans.data.trim();
    if (!net.isIPv4(ip) || seen.has(ip)) continue;
    seen.add(ip); ips.push(ip);
    if (typeof ans.TTL === 'number' && Number.isFinite(ans.TTL) && ans.TTL > 0) minTtl = Math.min(minTtl, ans.TTL);
  }
  if (ips.length === 0) throw new Error(`域名 ${clean} 未解析到可用 IPv4 地址（已开启强制 IPv4 出站）`);
  return { ips, ttlSec: Number.isFinite(minTtl) ? Math.max(15, Math.min(300, Math.round(minTtl))) : 60 };
}

export const getEffectiveMihomoPort = (saved: SavedChannel | null): number | null => (saved ? (saved.ipv4Only ? saved.internalPort ?? null : saved.port) : null);

export function validateSavedChannel(saved: SavedChannel): void {
  if (saved.schema !== 1 || !saved.snapshot || !Number.isInteger(saved.port) || saved.port < 1 || saved.port > 65535) throw new Error('私有节点副本格式无效');
  if (saved.ipv4Only && (!Number.isInteger(saved.internalPort) || saved.internalPort! < 1 || saved.internalPort! > 65535 || saved.internalPort === saved.port)) {
    throw new Error('私有节点副本内部端口无效');
  }
  if (!/^[0-9a-f-]{36}$/.test(saved.revision)) throw new Error('私有节点副本目录标识无效');
  const { fingerprint, ...definition } = saved.snapshot;
  if (snapshotFingerprint(definition) !== fingerprint) throw new Error('私有节点副本校验失败');
}

export const NON_CLAUDE_CHANNEL_REJECT_RULES = [
  'DOMAIN-SUFFIX,claude.ai,REJECT', 'DOMAIN-SUFFIX,anthropic.com,REJECT', 'DOMAIN-SUFFIX,claude.com,REJECT',
  'DOMAIN-SUFFIX,claudeusercontent.com,REJECT', 'DOMAIN-SUFFIX,claudemcpcontent.com,REJECT',
  'IP-CIDR,160.79.104.0/21,REJECT,no-resolve', 'IP-CIDR,153.61.208.0/20,REJECT,no-resolve', 'IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve',
] as const;

export function buildMihomoKernelConfig(saved: SavedChannel, endpoint: MihomoEndpoint, channel: PrivateChannelId = 'claude'): Record<string, unknown> {
  const snapshot = saved.snapshot;
  const policy = snapshot.dns['proxy-server-nameserver-policy'] || (snapshot.dns['proxy-server-nameserver'] ? {} : snapshot.dns['nameserver-policy']) || {};
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error('节点 DNS 策略格式无效');
  if (Object.keys(policy).some((k) => k.toLowerCase().includes('rule-set:') || k.toLowerCase().includes('geosite:'))) {
    throw new Error('节点 DNS 策略包含外部规则集，请将节点域名解析配置为明确域名');
  }
  const resolvers = snapshot.dns['proxy-server-nameserver'] || snapshot.dns.nameserver || ['https://223.5.5.5/dns-query'];
  const names = new Set(snapshot.proxies.map((p) => String(p.name)));
  if (!names.has(snapshot.nodeName)) throw new Error('节点副本缺少选中的代理定义');
  let outbound = 'guard-selected-outbound';
  while (names.has(outbound)) outbound += '-private';
  const ipv4Only = Boolean(saved.ipv4Only), mihomoPort = getEffectiveMihomoPort(saved);
  if (!mihomoPort || !Number.isInteger(mihomoPort) || mihomoPort < 1 || mihomoPort > 65535) throw new Error('私有内核监听端口无效');
  const isClaude = channel === 'claude';
  const proxies = snapshot.proxies.map((p) => {
    const withIp = p['ip-version'] ? { ...p } : { ...p, 'ip-version': 'ipv4-prefer' };
    return isClaude ? { ...withIp, udp: false } : withIp;
  });
  const rejects = !isClaude ? [...NON_CLAUDE_CHANNEL_REJECT_RULES] : [];
  const rules = ipv4Only ? [...rejects, `IP-CIDR6,::1/128,${outbound},no-resolve`, 'IP-CIDR6,::/0,REJECT,no-resolve', `MATCH,${outbound}`] : [...rejects, `MATCH,${outbound}`];

  return {
    'mixed-port': mihomoPort, 'bind-address': '127.0.0.1', 'allow-lan': false, mode: 'rule', ipv6: true,
    'tcp-concurrent': !isClaude, 'log-level': 'warning', 'find-process-mode': 'off',
    'external-controller-pipe': endpoint.pipePath, secret: endpoint.secret, tun: { enable: false },
    ...(!isClaude ? {
      sniffer: {
        enable: true, 'force-dns-mapping': true, 'parse-pure-ip': true, 'override-destination': false,
        sniff: { TLS: { ports: [443, 8443] }, HTTP: { ports: [80, 8080], 'override-destination': false } },
      },
    } : {}),
    profile: { 'store-selected': false, 'store-fake-ip': false },
    dns: {
      enable: true, ipv6: !ipv4Only, 'enhanced-mode': 'redir-host', 'use-system-hosts': false,
      'default-nameserver': ['223.5.5.5'], 'proxy-server-nameserver': resolvers, 'proxy-server-nameserver-policy': policy,
      nameserver: [`https://1.1.1.1/dns-query#${outbound}`, `https://8.8.8.8/dns-query#${outbound}`],
    },
    hosts: snapshot.hosts, proxies,
    'proxy-groups': [{ name: outbound, type: 'select', proxies: [snapshot.nodeName] }],
    rules,
  };
}

export async function prepareKernelRevision(channel: PrivateChannelId, directory: string, executable: string, saved: SavedChannel): Promise<MihomoEndpoint> {
  const revDir = path.join(directory, saved.revision);
  fs.mkdirSync(path.join(revDir, 'assets'), { recursive: true });
  for (const [name, contents] of Object.entries(saved.snapshot.files)) {
    if (path.basename(name) !== name) throw new Error('节点资源文件名无效');
    fs.writeFileSync(path.join(revDir, 'assets', name), Buffer.from(contents, 'base64'), { mode: 0o600 });
  }
  const endpoint: MihomoEndpoint = { pipePath: `\\\\.\\pipe\\proxy-region-guard-${channel}-${randomUUID()}`, secret: randomBytes(32).toString('hex') };
  const cfgPath = path.join(revDir, 'config.yaml');
  fs.writeFileSync(cfgPath, yaml.dump(buildMihomoKernelConfig(saved, endpoint, channel), { noRefs: true, lineWidth: -1 }), { mode: 0o600 });
  await execute(executable, ['-t', '-d', revDir, '-f', cfgPath], { windowsHide: true, timeout: 15000 });
  return endpoint;
}

export async function probeChannelForwarding(
  port: number, transportHosts: readonly string[], registerAbortController: (ctrl: AbortController | null) => void, totalTimeoutMs = 10000, signal?: AbortSignal
): Promise<void> {
  signal?.throwIfAborted();
  const deadlineAt = Date.now() + totalTimeoutMs, activeCandidates = selectProbeEndpointsForTransportHosts(BUILTIN_TRACE_ENDPOINTS, transportHosts);
  if (activeCandidates.length === 0) throw new Error('常规探测源均与当前节点传输层域名重合，无法验证转发');

  const proxyUrl = `http://127.0.0.1:${port}`, instCtrl = new AbortController(), probeCtrl = new AbortController(), gateCtrl = new AbortController();
  registerAbortController(instCtrl);
  const combined = signal ? AbortSignal.any([signal, instCtrl.signal, probeCtrl.signal]) : AbortSignal.any([instCtrl.signal, probeCtrl.signal]);
  const backupDelayMs = Math.min(2500, Math.max(800, Math.round(totalTimeoutMs * 0.25)));
  const probeOne = async (url: string): Promise<void> => {
    combined.throwIfAborted();
    const rem = deadlineAt - Date.now();
    if (rem <= 0) throw new Error('连接超时');
    await requestTextViaProxy(url, proxyUrl, rem, undefined, undefined, false, combined);
  };

  try {
    const primary = probeOne(activeCandidates[0].url).catch((err) => { gateCtrl.abort(); throw err; });
    if (activeCandidates.length === 1) return await primary;
    const gateSig = AbortSignal.any([combined, gateCtrl.signal]);
    const backups = activeCandidates.slice(1).map(async (item) => {
      await delay(backupDelayMs, undefined, { signal: gateSig }).catch(() => undefined);
      combined.throwIfAborted();
      await probeOne(item.url);
    });
    await Promise.any([primary, ...backups]);
  } catch (error) {
    if (signal?.aborted || instCtrl.signal.aborted) {
      throw (signal?.aborted ? signal.reason : instCtrl.signal.reason) ?? Object.assign(new Error('私有内核转发探测已取消'), { name: 'AbortError' });
    }
    if (error instanceof AggregateError) {
      const nonAbort = error.errors.filter((i) => !(i instanceof Error && i.name === 'AbortError'));
      throw nonAbort[nonAbort.length - 1] ?? error.errors[0] ?? error;
    }
    throw error;
  } finally {
    registerAbortController(null);
    gateCtrl.abort(); probeCtrl.abort(); instCtrl.abort();
  }
}
