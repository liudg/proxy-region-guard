import { ChildProcess, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as yaml from 'js-yaml';
import { PrivateChannelId, PrivateChannelState } from '../../src/shared/types';
import { BridgeUpstreamTarget, Ipv4ProxyBridge } from '../bridge';
import { extractSnapshotTransportHosts, isLocalPortListening, MihomoEndpoint, mihomoRequest, NodeSnapshot, readYaml, SubscriptionCatalog } from '../clash';
import { canonicalizeWinFsPathLower, queryWin32ProcessDetailsBatch } from '../system';
import {
  allocateFreeLoopbackPort, atomicWriteJsonSync, buildMihomoKernelConfig, checkKernelPidAlive, errorText, getEffectiveMihomoPort,
  getLocalPortOwnerPids, inspectKernelProcessIdentity, isDualLoopbackPortBindable, isKernelPidAlive, isPersistedLeaseProvenStale,
  KernelLease, NON_CLAUDE_CHANNEL_REJECT_RULES, PortOwnershipError, PortOwnershipLookupError, prepareKernelRevision,
  probeChannelForwarding, resolveKernelIpv4ViaDoh, SavedChannel, validateSavedChannel, verifyCore, verifyKernelProcessIdentity,
} from './kernelConfig';

const REQUIRED_NON_CLAUDE_REJECTS = NON_CLAUDE_CHANNEL_REJECT_RULES.map((r) => r.split(',')[1].trim().toLowerCase());

function hasAllNonClaudeRejectRules(resp: { rules?: Array<{ payload?: unknown; proxy?: unknown }> } | undefined): boolean {
  const active = new Set<string>();
  for (const item of Array.isArray(resp?.rules) ? resp!.rules! : []) {
    if (String(item?.proxy || '').toUpperCase() === 'REJECT' && typeof item?.payload === 'string') active.add(item.payload.trim().toLowerCase());
  }
  return REQUIRED_NON_CLAUDE_REJECTS.every((p) => active.has(p));
}

async function ensureNonClaudeIsolationRules(channel: PrivateChannelId, directory: string, saved: SavedChannel, lease: KernelLease): Promise<void> {
  if (channel === 'claude') return;
  const configPath = path.join(directory, saved.revision, 'config.yaml');
  let diskHasSniffer = false;
  try { diskHasSniffer = Boolean((readYaml(configPath).sniffer as Record<string, unknown> | undefined)?.enable === true); } catch { diskHasSniffer = false; }
  const initialRules = await mihomoRequest<{ rules?: Array<{ payload?: unknown; proxy?: unknown }> }>(lease.endpoint, '/rules', 'GET', undefined, undefined, 3000);
  if (diskHasSniffer && hasAllNonClaudeRejectRules(initialRules)) return;

  const payload = yaml.dump(buildMihomoKernelConfig(saved, lease.endpoint, channel), { noRefs: true, lineWidth: -1 });
  fs.writeFileSync(configPath, payload, { mode: 0o600 });
  await mihomoRequest(lease.endpoint, '/configs?force=true', 'PUT', { payload }, undefined, 10000);
  const reloaded = await mihomoRequest<{ rules?: Array<{ payload?: unknown; proxy?: unknown }> }>(lease.endpoint, '/rules', 'GET', undefined, undefined, 3000);
  if (!hasAllNonClaudeRejectRules(reloaded)) throw new Error('专属代理通道未能加载 Claude 跨通道防泄露拦截规则');
}

async function inspectListeningPortConflict(mihomoPort: number, expectedPid: number, signal?: AbortSignal, avoidProbeFirst = false) {
  if (!avoidProbeFirst && !(await isLocalPortListening(mihomoPort, 800, signal))) return { notListening: true, lookupError: null as unknown, conflictDetected: false };
  let pids: number[] = [];
  try {
    pids = await getLocalPortOwnerPids(mihomoPort, signal);
  } catch (ownerError) {
    if (avoidProbeFirst && !(await isLocalPortListening(mihomoPort, 800, signal))) return { notListening: true, lookupError: null, conflictDetected: false };
    return { notListening: false, lookupError: ownerError, conflictDetected: false };
  }
  if (pids.some((pid) => pid !== expectedPid)) return { notListening: false, lookupError: null, conflictDetected: true };
  if (pids.length === 0) {
    const stillListening = await isLocalPortListening(mihomoPort, 800, signal);
    return { notListening: avoidProbeFirst ? !stillListening : false, lookupError: null, conflictDetected: stillListening };
  }
  return { notListening: false, lookupError: null, conflictDetected: false };
}

async function killPidAndWaitExit(pid: number, timeoutMs: number, timeoutMsg: string): Promise<void> {
  if (isKernelPidAlive(pid)) process.kill(pid);
  const deadline = Date.now() + timeoutMs;
  while (isKernelPidAlive(pid)) {
    if (Date.now() >= deadline) throw new Error(timeoutMsg);
    await delay(45);
  }
}

export class PrivateKernel extends EventEmitter {
  private saved: SavedChannel | null = null;
  private lease: KernelLease | null = null;
  private child: ChildProcess | null = null;
  private queue: Promise<unknown> = Promise.resolve();
  private timer: NodeJS.Timeout | null = null;
  private retryTimer: NodeJS.Timeout | null = null;
  private retries: number[] = [];
  private stopped = false;
  private shuttingDown = false;
  private booting = false;
  private listenerFaultRecoverable = false;
  private listenerOwnershipVerified = false;
  private verifyingForwarding = false;
  private trafficQuarantinedReason: string | null = null;
  private quarantinedMutedMixedPort = false;
  private ipv4Bridge: Ipv4ProxyBridge | null = null;
  private inflightUpstreamCheck: { lease: KernelLease; gen: number; promise: Promise<Record<string, unknown>> } | null = null;
  private recoveryEpoch = 0;
  private forwardingStateSeq = 0;
  private readonly aborts = new Map<'startup' | 'recovery' | 'forwarding' | 'health', AbortController>();
  private readonly state: PrivateChannelState = {
    phase: 'idle', pid: null, port: null, nodeName: null, profileUid: null, profileName: null,
    generation: 0, error: null, verificationError: null, sourceStatus: 'unknown', sourceError: null, restartAttempts: 0, nextRetryAt: null,
  };

  constructor(public readonly channel: PrivateChannelId, private readonly directory: string, private readonly executable: string) {
    super();
    fs.mkdirSync(directory, { recursive: true });
  }

  public getState(): PrivateChannelState { return { ...this.state }; }
  public getSnapshot(): NodeSnapshot | null { return this.saved ? structuredClone(this.saved.snapshot) : null; }
  public getIpv4Only(): boolean { return Boolean(this.saved?.ipv4Only); }
  public getInternalPort(): number | null { return getEffectiveMihomoPort(this.saved); }
  public getBoundTransportHosts(): string[] { return extractSnapshotTransportHosts(this.saved?.snapshot); }
  public hasScheduledHealthTimer(): boolean { return this.timer !== null; }
  public isTrafficQuarantined(): boolean { return this.trafficQuarantinedReason !== null; }

  private resetProbePool(): void {
    this.inflightUpstreamCheck = null;
  }

  private abortKey(key: 'startup' | 'recovery' | 'forwarding' | 'health', reason: string): void {
    const ctrl = this.aborts.get(key);
    if (ctrl) {
      this.aborts.delete(key);
      if (!ctrl.signal.aborted) ctrl.abort(Object.assign(new Error(reason), { name: 'AbortError' }));
    }
  }

  private abortAllOps(reason: string): void {
    for (const k of ['startup', 'recovery', 'forwarding', 'health'] as const) this.abortKey(k, reason);
  }

  public disconnectActiveConnections(reason = '安全策略触发断流保护'): void {
    this.resetProbePool();
    this.ipv4Bridge?.disconnectAll(reason);
    const lease = this.lease;
    if (lease && isKernelPidAlive(lease.pid)) void mihomoRequest(lease.endpoint, '/connections', 'DELETE', undefined, undefined, 1200).catch(() => undefined);
  }

  public async quarantineConnections(reason = '安全策略触发断流封锁'): Promise<void> {
    this.trafficQuarantinedReason = reason;
    this.forwardingStateSeq++;
    this.resetProbePool();
    this.abortKey('recovery', reason);
    this.abortKey('health', reason);
    this.ipv4Bridge?.disconnectAll(reason);
    const lease = this.lease, saved = this.saved;
    if (!lease || !isKernelPidAlive(lease.pid)) return;
    if (saved && !saved.ipv4Only) {
      this.quarantinedMutedMixedPort = true;
      this.listenerOwnershipVerified = false;
      let mutedConfirmed = false;
      try {
        await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 }, undefined, 1000);
        await mihomoRequest(lease.endpoint, '/connections', 'DELETE', undefined, undefined, 800).catch(() => undefined);
        const liveCfg = await mihomoRequest<Record<string, unknown>>(lease.endpoint, '/configs', 'GET', undefined, undefined, 800);
        mutedConfirmed = liveCfg?.['mixed-port'] === 0;
      } catch { mutedConfirmed = false; }
      if (!mutedConfirmed && isKernelPidAlive(lease.pid)) {
        if (this.child?.pid !== lease.pid) await verifyKernelProcessIdentity(this.directory, this.executable, lease);
        await killPidAndWaitExit(lease.pid, 1500, `无法关闭双栈私有内核监听端口且终止内核进程 (PID=${lease.pid}) 超时`);
      }
      return;
    }
    await mihomoRequest(lease.endpoint, '/connections', 'DELETE', undefined, undefined, 800).catch(() => undefined);
  }

  public async releaseQuarantine(): Promise<void> {
    const neededUnmute = this.quarantinedMutedMixedPort;
    this.trafficQuarantinedReason = null;
    this.quarantinedMutedMixedPort = false;
    this.forwardingStateSeq++;
    if (!neededUnmute || this.stopped) return;
    const lease = this.lease, saved = this.saved, mihomoPort = getEffectiveMihomoPort(saved);
    if (lease && saved && mihomoPort && isKernelPidAlive(lease.pid)) {
      this.listenerOwnershipVerified = false;
      try {
        await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': mihomoPort }, undefined, 2000);
        await this.verifyListener(true);
      } catch (err) { this.listenerOwnershipVerified = false; this.fail(err); throw err; }
    }
  }

  public terminateOwnedKernelOnExitSync(): void {
    this.trafficQuarantinedReason = 'AI 专线已退出';
    this.resetProbePool();
    this.closeIpv4Bridge();
    const lease = this.lease;
    if (!lease || !isKernelPidAlive(lease.pid)) return;
    if (this.child?.pid !== lease.pid && path.basename(lease.executable || '').toLowerCase() !== 'guard-mihomo.exe') return;
    try { process.kill(lease.pid); } catch { /* exited */ }
    this.child = null;
    this.lease = null;
    this.state.pid = null;
    try { fs.rmSync(path.join(this.directory, 'runtime.json'), { force: true }); } catch { /* ignore */ }
  }

  private publish(): void { this.emit('state', this.getState()); }
  private closeIpv4Bridge(): void { if (this.ipv4Bridge) { this.ipv4Bridge.close(); this.ipv4Bridge = null; } }

  private async ensureIpv4BridgeStarted(saved: SavedChannel): Promise<void> {
    if (!saved.ipv4Only) return void this.closeIpv4Bridge();
    if (this.ipv4Bridge?.isListening() && this.ipv4Bridge.getPort() === saved.port) { this.ipv4Bridge.clearDnsCache(); return; }
    this.closeIpv4Bridge();
    const bridge = new Ipv4ProxyBridge({
      bindPort: saved.port,
      getUpstreamTarget: (sig) => this.resolveBridgeUpstreamTarget(sig),
      resolveIpv4: (host, sig) => this.resolveIpv4(host, sig),
      onUnexpectedClose: (reason) => {
        if (!this.stopped && this.saved?.ipv4Only && this.state.phase === 'ready') this.markRecoverableListenerFault(new PortOwnershipError(reason), true);
      },
    });
    try { await bridge.ensureStarted(saved.port); } catch (error) {
      bridge.close();
      if ((error as NodeJS.ErrnoException)?.code === 'EADDRINUSE') throw new Error(`专属端口 ${saved.port} 已被其他进程占用`);
      throw error;
    }
    if (this.stopped || this.saved !== saved) {
      bridge.close();
      throw Object.assign(new Error('私有内核已停止或配置已变更'), { name: 'AbortError' });
    }
    this.ipv4Bridge = bridge;
  }

  private async resolveBridgeUpstreamTarget(signal?: AbortSignal): Promise<BridgeUpstreamTarget> {
    signal?.throwIfAborted();
    const saved = this.saved, lease = this.lease, gen = this.state.generation, mihomoPort = getEffectiveMihomoPort(saved);
    if (this.stopped || !saved || !mihomoPort) return { status: 'unavailable', reason: '私有内核已停止或未配置' };
    if (this.trafficQuarantinedReason && !this.verifyingForwarding) return { status: 'blocked', reason: this.trafficQuarantinedReason };
    if (this.state.phase === 'error' && !this.verifyingForwarding) {
      return { status: 'blocked', reason: this.state.error || this.state.verificationError || '专属端口归属异常，已阻断转发' };
    }
    if (!lease || !isKernelPidAlive(lease.pid)) return { status: 'unavailable', reason: '私有内核进程尚未就绪' };
    if (!this.listenerOwnershipVerified) {
      return { status: 'blocked', reason: this.state.verificationError || `专属端口 ${saved.port} 内部监听归属尚未确认，已阻断转发` };
    }

    const isLeaseCur = () => Boolean(!this.stopped && this.lease === lease && this.saved === saved && isKernelPidAlive(lease.pid));
    let config: Record<string, unknown>;
    try {
      let shared = this.inflightUpstreamCheck;
      if (!shared || shared.lease !== lease || shared.gen !== gen) {
        const p = mihomoRequest<Record<string, unknown>>(lease.endpoint, '/configs', 'GET', undefined, undefined, 2000).finally(() => {
          if (this.inflightUpstreamCheck?.promise === p) this.inflightUpstreamCheck = null;
        });
        shared = { lease, gen, promise: p };
        this.inflightUpstreamCheck = shared;
      }
      config = await new Promise<Record<string, unknown>>((resolve, reject) => {
        if (signal?.aborted) return reject(signal.reason ?? Object.assign(new Error('已取消'), { name: 'AbortError' }));
        const onAbort = () => reject(signal?.reason ?? Object.assign(new Error('已取消'), { name: 'AbortError' }));
        signal?.addEventListener('abort', onAbort, { once: true });
        shared!.promise.then(
          (v) => { signal?.removeEventListener('abort', onAbort); resolve(v); },
          (e) => { signal?.removeEventListener('abort', onAbort); reject(e); }
        );
      });
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') throw error;
      if (!isKernelPidAlive(lease.pid) || !isLeaseCur()) return { status: 'unavailable', reason: '私有内核进程已退出' };
      if (this.state.generation === gen) this.listenerOwnershipVerified = false;
      return { status: 'blocked', reason: `无法核验私有内核监听归属：${errorText(error)}` };
    }

    if (!isLeaseCur()) return { status: 'unavailable', reason: '私有内核状态已变更' };
    if (this.state.generation !== gen) return { status: 'blocked', reason: '私有内核监听世代已变更，已阻断旧连接转发' };

    if (config['mixed-port'] !== mihomoPort || config.mode !== 'rule') {
      this.listenerOwnershipVerified = false;
      const pids = await getLocalPortOwnerPids(mihomoPort, signal).catch(() => null);
      if (!isLeaseCur()) return { status: 'unavailable', reason: '私有内核状态已变更' };
      if (this.state.generation !== gen) return { status: 'blocked', reason: '私有内核监听世代已变更，已阻断旧连接转发' };
      if (pids === null) return { status: 'blocked', reason: `专属端口 ${saved.port} 内部监听归属复核失败，已阻断转发` };
      if (pids.some((pid) => pid !== lease.pid)) {
        const err = new PortOwnershipError(`专属端口 ${saved.port} 内部监听 (${mihomoPort}) 归属与当前私有内核进程不匹配`);
        this.markRecoverableListenerFault(err, true);
        return { status: 'blocked', reason: err.message };
      }
      if (pids.length === 0) {
        const stillListening = await isLocalPortListening(mihomoPort, 500, signal);
        if (!isLeaseCur()) return { status: 'unavailable', reason: '私有内核状态已变更' };
        if (this.state.generation !== gen) return { status: 'blocked', reason: '私有内核监听世代已变更，已阻断旧连接转发' };
        if (!stillListening) return { status: 'refused', port: saved.port, reason: `本地私有代理内部监听 127.0.0.1:${mihomoPort} 已关闭` };
        const err = new PortOwnershipError(`专属端口 ${saved.port} 内部监听 (${mihomoPort}) 归属不明，已阻断转发`);
        this.markRecoverableListenerFault(err, true);
        return { status: 'blocked', reason: err.message };
      }
      return { status: 'blocked', reason: `专属端口 ${saved.port} 内部监听配置异常，已阻断转发` };
    }

    if (this.state.generation !== gen || (this.state.phase === 'error' && !this.verifyingForwarding) || !this.listenerOwnershipVerified) {
      return { status: 'blocked', reason: '私有内核监听世代或归属状态已变更，已阻断旧连接转发' };
    }
    return { status: 'ready', port: mihomoPort, generation: gen };
  }

  public resolveIpv4(hostname: string, signal?: AbortSignal, timeoutMs = 6000): Promise<{ ips: string[]; ttlSec: number }> {
    return resolveKernelIpv4ViaDoh(this.saved, this.lease, hostname, signal, timeoutMs);
  }

  private markRecoverableListenerFault(error: Error, isPortConflict = error instanceof PortOwnershipError): void {
    const reason = errorText(error), changed = this.state.phase !== 'error' || this.state.error !== reason;
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    this.abortKey('health', '监听归属异常，停止当前健康检查');
    this.booting = false;
    this.listenerFaultRecoverable = true;
    this.listenerOwnershipVerified = false;
    this.resetProbePool();
    this.ipv4Bridge?.disconnectAll(reason);
    this.forwardingStateSeq++;
    Object.assign(this.state, { phase: 'error', error: reason, verificationError: reason, nextRetryAt: null, generation: this.state.generation + 1 });
    this.publish();
    if (isPortConflict && changed) this.emit('port-conflict', reason);
  }

  public serial<T>(operation: () => Promise<T>): Promise<T> {
    const pending = this.queue.then(operation);
    this.queue = pending.then(() => undefined, () => undefined);
    return pending;
  }

  private setSelection(saved: SavedChannel | null): void {
    this.saved = saved;
    this.trafficQuarantinedReason = null;
    this.quarantinedMutedMixedPort = false;
    this.listenerFaultRecoverable = false;
    this.listenerOwnershipVerified = false;
    this.resetProbePool();
    this.forwardingStateSeq++;
    Object.assign(this.state, {
      nodeName: saved?.snapshot.nodeName || null, profileUid: saved?.snapshot.profileUid || null,
      profileName: saved?.snapshot.profileName || null, port: saved?.port || null,
      error: null, verificationError: null, generation: this.state.generation + 1,
    });
    this.publish();
  }

  private async classifyPersistedLease(
    lease: KernelLease,
    mihomoPort: number | null
  ): Promise<{ kind: 'stale' } | { kind: 'mismatch' } | { kind: 'other-kernel' } | { kind: 'match'; createdMs: number }> {
    if (checkKernelPidAlive(lease.pid) === 'dead') return { kind: 'stale' };
    const inspected = await inspectKernelProcessIdentity(this.directory, lease.executable || this.executable, lease);
    switch (inspected.status) {
      case 'exited':
        return { kind: 'stale' };
      case 'foreign-process':
        return (await isPersistedLeaseProvenStale(lease, mihomoPort)) ? { kind: 'stale' } : { kind: 'mismatch' };
      case 'unreadable':
        if (await isPersistedLeaseProvenStale(lease, mihomoPort)) return { kind: 'stale' };
        throw new Error(inspected.reason);
      case 'query-failed':
        throw new Error(inspected.reason);
      case 'other-kernel-instance':
        return { kind: 'other-kernel' };
      case 'match':
        return { kind: 'match', createdMs: inspected.createdMs };
    }
  }

  private async findExistingLease(): Promise<KernelLease | null> {
    const leasePath = path.join(this.directory, 'runtime.json');
    const mihomoPort = getEffectiveMihomoPort(this.saved);
    if (fs.existsSync(leasePath)) {
      const lease = JSON.parse(fs.readFileSync(leasePath, 'utf8')) as KernelLease;
      if (!Number.isInteger(lease.pid) || lease.pid <= 0) throw new Error('私有内核进程记录无效');
      const verdict = await this.classifyPersistedLease(lease, mihomoPort);
      if (verdict.kind === 'stale') {
        fs.rmSync(leasePath, { force: true });
      } else if (verdict.kind === 'mismatch') {
        throw new Error('私有内核进程身份不匹配');
      } else if (verdict.kind === 'other-kernel') {
        const versionDiff = !this.saved || lease.revision !== this.saved.revision || canonicalizeWinFsPathLower(lease.executable) !== canonicalizeWinFsPathLower(this.executable);
        throw new Error(versionDiff ? '已有私有内核与保存的配置版本不一致' : '私有内核进程身份不匹配');
      } else {
        if (!this.saved || lease.revision !== this.saved.revision || canonicalizeWinFsPathLower(lease.executable) !== canonicalizeWinFsPathLower(this.executable)) {
          throw new Error('已有私有内核与保存的配置版本不一致');
        }
        if (!lease.createdMs && verdict.createdMs > 0) {
          lease.createdMs = verdict.createdMs;
          atomicWriteJsonSync(leasePath, lease);
        }
        return lease;
      }
    }
    if (!this.saved || !mihomoPort || !(await isLocalPortListening(mihomoPort))) return null;
    const pids = await getLocalPortOwnerPids(mihomoPort);
    if (pids.length !== 1) throw new Error('无法确定专属端口的唯一监听进程');
    const createdMs = await verifyKernelProcessIdentity(this.directory, this.executable, { pid: pids[0], revision: this.saved.revision });
    const cfg = readYaml(path.join(this.directory, this.saved.revision, 'config.yaml'));
    const pipePath = cfg['external-controller-pipe'], secret = cfg.secret;
    if (cfg['mixed-port'] !== mihomoPort || typeof pipePath !== 'string' || !pipePath.startsWith(`\\\\.\\pipe\\proxy-region-guard-${this.channel}-`) || typeof secret !== 'string' || !secret) {
      throw new Error('私有内核控制接口配置无效');
    }
    const lease: KernelLease = {
      pid: pids[0], executable: this.executable, revision: this.saved.revision, endpoint: { pipePath, secret },
      ...(createdMs > 0 ? { createdMs } : {}),
    };
    atomicWriteJsonSync(leasePath, lease);
    return lease;
  }

  private async reconcilePendingTransition(): Promise<void> {
    const pendingPath = path.join(this.directory, 'pending.json');
    if (!fs.existsSync(pendingPath)) return;
    const pending = JSON.parse(fs.readFileSync(pendingPath, 'utf8')) as SavedChannel;
    validateSavedChannel(pending);
    const currentPath = path.join(this.directory, 'current.json');
    if (fs.existsSync(currentPath)) {
      try {
        if ((JSON.parse(fs.readFileSync(currentPath, 'utf8')) as SavedChannel)?.revision === pending.revision) {
          fs.rmSync(pendingPath, { force: true });
          return;
        }
      } catch { /* restore handles corrupted current.json */ }
    }
    const leasePath = path.join(this.directory, 'runtime.json');
    if (fs.existsSync(leasePath)) {
      const lease = JSON.parse(fs.readFileSync(leasePath, 'utf8')) as KernelLease;
      if (Number.isInteger(lease.pid) && lease.pid > 0 && lease.revision === pending.revision) {
        const pendingPort = getEffectiveMihomoPort(pending);
        const verdict = await this.classifyPersistedLease(lease, pendingPort);
        if (verdict.kind === 'mismatch' || verdict.kind === 'other-kernel') {
          throw new Error('私有内核进程身份不匹配');
        }
        if (verdict.kind === 'match') {
          if (canonicalizeWinFsPathLower(lease.executable) !== canonicalizeWinFsPathLower(this.executable)) {
            throw new Error('未提交切换内核的可执行路径与当前卫士内核不一致');
          }
          await killPidAndWaitExit(lease.pid, 4000, `清理未提交切换内核 (PID=${lease.pid}) 退出超时`);
          if (pendingPort) {
            const relDeadline = Date.now() + 1500;
            while (Date.now() < relDeadline && (await isLocalPortListening(pendingPort))) await delay(60);
          }
        }
        fs.rmSync(leasePath, { force: true });
      }
    }
    fs.rmSync(pendingPath, { force: true });
  }

  public async restore(options?: { skipForwardingProbe?: boolean }): Promise<void> {
    this.stopped = false;
    this.shuttingDown = false;
    const file = path.join(this.directory, 'current.json');
    try {
      await this.reconcilePendingTransition();
      if (!fs.existsSync(file)) return;
      const saved = JSON.parse(fs.readFileSync(file, 'utf8')) as SavedChannel;
      validateSavedChannel(saved);
      this.setSelection(saved);
      const lease = await this.findExistingLease();
      if (lease) {
        this.lease = lease;
        this.state.pid = lease.pid;
        await ensureNonClaudeIsolationRules(this.channel, this.directory, saved, lease);
        if (!saved.ipv4Only) {
          const liveCfg = await mihomoRequest<Record<string, unknown>>(lease.endpoint, '/configs', 'GET', undefined, undefined, 2000).catch(() => null);
          if (liveCfg?.['mixed-port'] === 0) await mihomoRequest(lease.endpoint, '/configs', 'PATCH', { 'mixed-port': saved.port }, undefined, 2000);
        }
        await this.verifyListener(true);
        await this.ensureIpv4BridgeStarted(saved);
        if (!options?.skipForwardingProbe) await this.verifyForwarding();
        this.state.phase = 'ready';
        this.publish();
        this.emit('ready');
        this.scheduleHealth();
        return;
      }
      await this.startProcess(undefined, options?.skipForwardingProbe);
    } catch (error) { this.fail(error); }
  }

  public select(snapshot: NodeSnapshot | null, port: number, options?: { ipv4Only?: boolean }): Promise<void> {
    this.abortAllOps('切换专属节点');
    return this.serial(async () => {
      let stoppedPrevious = false;
      try {
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('私有代理端口无效');
        const ipv4Only = Boolean(options?.ipv4Only), excludePorts = new Set<number>([port]);
        if (this.saved?.internalPort) excludePorts.add(this.saved.internalPort);
        if (this.saved?.port) excludePorts.add(this.saved.port);
        const internalPort = snapshot && ipv4Only ? await allocateFreeLoopbackPort(excludePorts) : undefined;
        const next: SavedChannel | null = snapshot ? { schema: 1, snapshot, port, ...(ipv4Only ? { ipv4Only: true, internalPort } : {}), revision: randomUUID() } : null;
        const endpoint = next ? await prepareKernelRevision(this.channel, this.directory, this.executable, next) : null;
        if (next && port !== this.state.port && (await isLocalPortListening(port))) throw new Error(`专属端口 ${port} 已被其他进程占用`);
        const previousSaved = this.saved, pendingPath = path.join(this.directory, 'pending.json');
        this.cancelRetry();
        stoppedPrevious = true;
        try {
          await this.reconcilePendingTransition();
          await this.stopProcess();
          this.retries = [];
          this.state.restartAttempts = 0;
          if (next) {
            atomicWriteJsonSync(pendingPath, next);
            this.setSelection(next);
            await this.startProcess(endpoint!);
            try { atomicWriteJsonSync(path.join(this.directory, 'current.json'), next); }
            catch (saveError) { await this.stopProcess().catch(() => undefined); throw saveError; }
            finally { fs.rmSync(pendingPath, { force: true }); }
            this.pruneObsoleteRevisions(next.revision);
          } else {
            fs.rmSync(pendingPath, { force: true });
            fs.rmSync(path.join(this.directory, 'current.json'), { force: true });
            this.setSelection(null);
            this.pruneObsoleteRevisions(null);
            this.state.phase = 'idle';
            this.publish();
          }
        } catch (error) {
          fs.rmSync(pendingPath, { force: true });
          if (previousSaved && next) this.setSelection(previousSaved);
          this.fail(error);
          throw error;
        }
      } finally {
        if (!stoppedPrevious && !this.stopped && this.lease && this.state.phase === 'ready' && !this.timer) this.scheduleHealth();
      }
    });
  }

  public restart(): Promise<void> {
    this.abortAllOps('重启私有内核');
    return this.serial(async () => {
      if (!this.saved) throw new Error('尚未保存专属节点');
      this.cancelRetry();
      this.retries = [];
      this.state.restartAttempts = 0;
      try { await this.reconcilePendingTransition(); await this.stopProcess(); await this.startProcess(); }
      catch (error) { this.fail(error); throw error; }
    });
  }

  public async checkReady(signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    if (this.trafficQuarantinedReason) throw new Error(this.trafficQuarantinedReason);
    if (this.state.phase !== 'ready') throw new Error(this.state.error || '私有内核尚未就绪');
    await this.verifyListener(!this.listenerOwnershipVerified, signal);
  }

  public recoverListenerIfNeeded(signal?: AbortSignal): Promise<'rebound' | 'already-ready' | 'failed'> {
    if (this.stopped || signal?.aborted) return Promise.resolve('failed');
    return this.serial(async () => {
      const canRecover = this.state.phase === 'error' && this.listenerFaultRecoverable && this.lease !== null && !this.booting;
      if (this.stopped || signal?.aborted || !this.saved || this.trafficQuarantinedReason !== null || (this.state.phase !== 'ready' && !canRecover)) return 'failed';
      const savedAtStart = this.saved, genAtStart = this.state.generation;
      const handleDead = (): boolean => {
        if (!this.lease || !isKernelPidAlive(this.lease.pid)) {
          this.child = null; this.lease = null; this.state.pid = null;
          this.unexpectedExit('私有内核进程已退出');
          return true;
        }
        return false;
      };
      if (handleDead()) return 'failed';

      const localAbort = new AbortController();
      this.aborts.set('recovery', localAbort);
      const recSig = signal ? AbortSignal.any([signal, localAbort.signal]) : localAbort.signal;
      const isSuperseded = () => this.stopped || recSig.aborted || this.trafficQuarantinedReason !== null || this.saved !== savedAtStart || this.state.generation !== genAtStart;

      try {
        try {
          await this.verifyListener(true, recSig);
          if (isSuperseded() || handleDead()) return 'failed';
          const wasNotReady = this.state.phase !== 'ready', prevVerifyErr = this.state.verificationError;
          await this.ensureIpv4BridgeStarted(savedAtStart);
          if (isSuperseded()) return 'failed';
          if (wasNotReady || prevVerifyErr !== null) {
            await this.verifyForwarding(recSig);
            if (isSuperseded() || handleDead()) return 'failed';
          }
          this.booting = false;
          this.listenerFaultRecoverable = false;
          let changed = this.state.verificationError !== prevVerifyErr;
          if (wasNotReady) { this.state.phase = 'ready'; this.state.error = null; this.state.generation++; changed = true; }
          if (changed) { this.publish(); if (wasNotReady) this.emit('ready'); this.scheduleHealth(); }
          return 'already-ready';
        } catch (error) {
          if (isSuperseded()) return 'failed';
          if (error instanceof PortOwnershipError) { this.markRecoverableListenerFault(error, true); return 'failed'; }
          if (error instanceof PortOwnershipLookupError) {
            this.listenerOwnershipVerified = false;
            if (handleDead()) return 'failed';
            if (this.state.phase === 'error') this.markRecoverableListenerFault(error, false);
            else { this.state.verificationError = errorText(error); this.publish(); this.scheduleHealth(); }
            return 'failed';
          }
        }

        if (isSuperseded() || handleDead()) return 'failed';
        try {
          const payload = fs.readFileSync(path.join(this.directory, this.saved.revision, 'config.yaml'), 'utf8');
          if (isSuperseded()) return 'failed';
          await mihomoRequest(this.lease!.endpoint, '/configs?force=true', 'PUT', { payload }, recSig, 10000);
          const deadline = Date.now() + 5000;
          let lastErr: unknown = new Error('私有内核专属监听未就绪');
          while (Date.now() < deadline) {
            if (isSuperseded()) return 'failed';
            if (!this.lease || !isKernelPidAlive(this.lease.pid)) throw new Error('私有内核进程已退出');
            try { await this.verifyListener(true, recSig); lastErr = null; break; }
            catch (err) {
              if (isSuperseded()) return 'failed';
              lastErr = err;
              await delay(60, undefined, { signal: recSig }).catch(() => undefined);
            }
          }
          if (isSuperseded()) return 'failed';
          if (lastErr) throw lastErr;
          await this.ensureIpv4BridgeStarted(savedAtStart);
          if (isSuperseded()) return 'failed';
          await this.verifyForwarding(recSig);
          if (isSuperseded() || handleDead()) return 'failed';
          this.booting = false;
          this.listenerFaultRecoverable = false;
          this.state.phase = 'ready';
          this.state.error = null;
          this.state.generation++;
          this.publish();
          this.emit('ready');
          this.scheduleHealth();
          return 'rebound';
        } catch (error) {
          if (isSuperseded() || handleDead()) return 'failed';
          this.listenerOwnershipVerified = false;
          const normErr = error instanceof Error ? error : new Error(errorText(error));
          if (normErr instanceof PortOwnershipError) { this.markRecoverableListenerFault(normErr, true); return 'failed'; }
          if (this.state.phase === 'error') { this.markRecoverableListenerFault(normErr, false); return 'failed'; }
          const leaseAtFault = this.lease!;
          const conflict = await inspectListeningPortConflict(getEffectiveMihomoPort(savedAtStart)!, leaseAtFault.pid, recSig, Boolean(savedAtStart.ipv4Only));
          if (isSuperseded()) return 'failed';
          if (!this.lease || this.lease !== leaseAtFault || !isKernelPidAlive(leaseAtFault.pid)) {
            if (this.lease === leaseAtFault) { this.child = null; this.lease = null; this.state.pid = null; this.unexpectedExit('私有内核进程已退出'); }
            return 'failed';
          }
          if (conflict.conflictDetected) {
            this.markRecoverableListenerFault(new PortOwnershipError(`专属端口 ${savedAtStart.port} 监听归属与当前私有内核进程不匹配`), true);
            return 'failed';
          }
          this.state.verificationError = errorText(normErr);
          this.publish();
          this.scheduleHealth();
          return 'failed';
        }
      } finally {
        if (this.aborts.get('recovery') === localAbort) this.aborts.delete('recovery');
        localAbort.abort();
      }
    });
  }

  private async verifyListener(verifyOwner = false, signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    const lease = this.lease, saved = this.saved, gen = this.state.generation, mihomoPort = getEffectiveMihomoPort(saved);
    const assertCurrent = () => {
      if (this.stopped || this.lease !== lease || this.saved !== saved || this.state.generation !== gen || !lease || !saved || !mihomoPort || !isKernelPidAlive(lease.pid)) {
        throw new Error('私有内核进程已退出');
      }
    };
    assertCurrent();

    const checkOwner = async () => {
      if (!verifyOwner) return;
      let pids: number[];
      try { pids = await getLocalPortOwnerPids(mihomoPort!, signal); }
      catch (err) {
        signal?.throwIfAborted(); assertCurrent(); this.listenerOwnershipVerified = false;
        throw new PortOwnershipLookupError(`专属端口 ${saved!.port} 监听归属复核未完成：${errorText(err)}`);
      }
      signal?.throwIfAborted(); assertCurrent();
      if (pids.length !== 1 || pids[0] !== lease!.pid) {
        const foreign = pids.some((pid) => pid !== lease!.pid);
        const stillListening = !foreign && (await isLocalPortListening(mihomoPort!, 800, signal));
        signal?.throwIfAborted(); assertCurrent(); this.listenerOwnershipVerified = false;
        if (!foreign && !stillListening) throw new Error('私有内核专属监听未就绪');
        throw new PortOwnershipError(`专属端口 ${saved!.port} 监听归属与当前私有内核进程不匹配`);
      }
    };
    const checkTcp = async () => {
      if (!(await isLocalPortListening(mihomoPort!, 800, signal))) {
        signal?.throwIfAborted(); assertCurrent(); this.listenerOwnershipVerified = false;
        throw new Error('私有内核专属监听未就绪');
      }
      signal?.throwIfAborted(); assertCurrent();
    };
    const checkCfg = async () => {
      const cfg = await mihomoRequest<Record<string, unknown>>(lease!.endpoint, '/configs', 'GET', undefined, signal);
      assertCurrent();
      if (cfg['mixed-port'] !== mihomoPort || cfg.mode !== 'rule') {
        this.listenerOwnershipVerified = false;
        throw new Error('私有内核运行配置与保存的副本不一致');
      }
    };

    if (saved!.ipv4Only && !this.booting) { await checkOwner(); await checkCfg(); await checkTcp(); }
    else { await checkTcp(); await checkOwner(); await checkCfg(); }

    const proxyInfo = await mihomoRequest<{ name?: string }>(lease!.endpoint, `/proxies/${encodeURIComponent(saved!.snapshot.nodeName)}`, 'GET', undefined, signal).catch(() => null);
    assertCurrent();
    if (!proxyInfo?.name) { this.listenerOwnershipVerified = false; throw new Error('私有内核专属监听未就绪'); }
    if (verifyOwner) this.listenerOwnershipVerified = true;
    if (saved!.ipv4Only && !this.booting && this.state.phase === 'ready' && (!this.ipv4Bridge?.isListening() || this.ipv4Bridge.getPort() !== saved!.port)) {
      throw new Error('IPv4 强制代理桥接监听未就绪');
    }
  }

  public clearForwardingError(): void {
    if (this.state.phase === 'ready' && this.state.verificationError !== null) {
      this.forwardingStateSeq++;
      this.state.verificationError = null;
      this.publish();
    }
  }

  private async probeForwarding(port: number, totalTimeoutMs = 10000, signal?: AbortSignal): Promise<void> {
    await probeChannelForwarding(port, this.getBoundTransportHosts(), (c) => (c ? this.aborts.set('forwarding', c) : this.aborts.delete('forwarding')), totalTimeoutMs, signal);
  }

  private async verifyForwarding(signal?: AbortSignal): Promise<void> {
    const seq = ++this.forwardingStateSeq, saved = this.saved;
    if (!saved) return;
    this.verifyingForwarding = true;
    try {
      await this.probeForwarding(saved.port, 10000, signal);
      if (!this.stopped && !signal?.aborted && this.forwardingStateSeq === seq) this.state.verificationError = null;
    } catch (error) {
      if (!this.stopped && !signal?.aborted && this.forwardingStateSeq === seq && !(error instanceof Error && error.name === 'AbortError')) {
        this.state.verificationError = `专属代理请求失败：${errorText(error)}`;
      }
    } finally { this.verifyingForwarding = false; }
  }

  private async startProcess(preparedEndpoint?: MihomoEndpoint, skipForwardingProbe = false): Promise<void> {
    if (this.stopped || !this.saved) throw new Error('私有内核管理已停止');
    let saved = this.saved, mihomoPort = getEffectiveMihomoPort(saved);
    if (!mihomoPort) throw new Error('私有内核监听端口无效');
    const bridgeHolding = Boolean(saved.ipv4Only && this.ipv4Bridge?.isListening() && this.ipv4Bridge.getPort() === saved.port);
    if (!bridgeHolding && (await isLocalPortListening(saved.port))) throw new Error(`专属端口 ${saved.port} 已被其他进程占用`);
    if (saved.ipv4Only && !preparedEndpoint && ((await isLocalPortListening(mihomoPort)) || !(await isDualLoopbackPortBindable(mihomoPort)))) {
      const nextInternal = await allocateFreeLoopbackPort(new Set([saved.port, mihomoPort]));
      saved = { ...saved, internalPort: nextInternal };
      this.saved = saved;
      mihomoPort = nextInternal;
      const curFile = path.join(this.directory, 'current.json');
      if (fs.existsSync(curFile)) {
        try {
          if ((JSON.parse(fs.readFileSync(curFile, 'utf8')) as SavedChannel)?.revision === saved.revision) atomicWriteJsonSync(curFile, saved);
        } catch { /* ignore */ }
      }
    }
    if (saved.ipv4Only && (await isLocalPortListening(mihomoPort))) throw new Error(`私有内核内部端口 ${mihomoPort} 已被其他进程占用`);

    const endpoint = preparedEndpoint || (await prepareKernelRevision(this.channel, this.directory, this.executable, saved));
    const revDir = path.join(this.directory, saved.revision);
    this.forwardingStateSeq++;
    this.quarantinedMutedMixedPort = false;
    this.listenerFaultRecoverable = false;
    this.listenerOwnershipVerified = false;
    this.resetProbePool();
    Object.assign(this.state, {
      phase: this.retries.length ? 'recovering' : 'starting', error: null, verificationError: null, nextRetryAt: null, generation: this.state.generation + 1,
    });
    this.publish();

    const logPath = path.join(this.directory, 'kernel.log');
    if (fs.existsSync(logPath) && fs.statSync(logPath).size > 2 * 1024 * 1024) {
      fs.rmSync(path.join(this.directory, 'kernel.previous.log'), { force: true });
      fs.renameSync(logPath, path.join(this.directory, 'kernel.previous.log'));
    }
    const logStartOffset = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;
    const readBootLogTail = (): string => {
      try {
        if (!fs.existsSync(logPath)) return '';
        const size = fs.statSync(logPath).size;
        if (size <= logStartOffset) return '';
        const len = Math.min(2048, size - logStartOffset), buf = Buffer.alloc(len), fd = fs.openSync(logPath, 'r');
        try { fs.readSync(fd, buf, 0, len, size - len); } finally { fs.closeSync(fd); }
        return buf.toString('utf8').trim().replace(/\s+/g, ' ');
      } catch { return ''; }
    };
    const log = fs.openSync(logPath, 'a');
    let child: ChildProcess;
    try { child = spawn(this.executable, ['-d', revDir, '-f', path.join(revDir, 'config.yaml')], { windowsHide: true, detached: true, stdio: ['ignore', log, log] }); }
    finally { fs.closeSync(log); }
    this.child = child;
    this.booting = true;
    const startupCtrl = new AbortController();
    this.aborts.set('startup', startupCtrl);
    const startupSig = startupCtrl.signal;
    let listenerVerified = false;

    try {
      await new Promise<void>((res, rej) => { child.once('spawn', res); child.once('error', rej); });
      child.unref();
      this.lease = { pid: child.pid!, endpoint, executable: this.executable, revision: saved.revision };
      atomicWriteJsonSync(path.join(this.directory, 'runtime.json'), this.lease);
      this.state.pid = child.pid!;
      child.once('exit', (code, sig) => {
        if (this.child !== child) return;
        this.child = null; this.lease = null; this.state.pid = null;
        if (!this.booting) this.unexpectedExit(`私有内核退出：${sig || code}`);
      });

      let lastError: unknown, lastRebindAt = Date.now(), rebindCount = 0, pollIdx = 0;
      const deadline = lastRebindAt + 25000, pollDelays = [15, 30, 60, 100, 150];
      while (Date.now() < deadline) {
        if (this.stopped || startupSig.aborted) throw Object.assign(new Error('私有内核启动已取消'), { name: 'AbortError' });
        if (child.exitCode !== null || child.signalCode !== null) {
          const tail = readBootLogTail();
          throw new Error(tail ? `私有内核在启动期间退出，请查看内核日志（${tail}）` : '私有内核在启动期间退出，请查看内核日志');
        }
        try { await this.verifyListener(true, startupSig); lastError = null; break; }
        catch (error) {
          if (this.stopped || startupSig.aborted) throw Object.assign(new Error('私有内核启动已取消'), { name: 'AbortError' });
          lastError = error;
          const bootTail = readBootLogTail();
          if (bootTail.includes('forbidden by its access permissions')) {
            lastError = new Error(`私有内核专属监听未就绪：端口 ${mihomoPort} 被 Windows 系统保留端口范围占用，请更换其他端口（内核日志：${bootTail}）`);
            break;
          }
          const rebindGapMs = rebindCount === 0 ? 3000 : 4000;
          if (rebindCount < 3 && Date.now() - lastRebindAt >= rebindGapMs && this.lease && !(error instanceof PortOwnershipError) && !(await isLocalPortListening(mihomoPort, 300, startupSig))) {
            const pipeReady = await mihomoRequest(this.lease.endpoint, '/configs', 'GET', undefined, startupSig, 1000).then(() => true, () => false);
            if (pipeReady && this.lease && !this.stopped && !startupSig.aborted && !(await isLocalPortListening(mihomoPort, 200, startupSig))) {
              lastRebindAt = Date.now();
              rebindCount++;
              const payload = fs.readFileSync(path.join(revDir, 'config.yaml'), 'utf8');
              await mihomoRequest(this.lease.endpoint, '/configs?force=true', 'PUT', { payload }, startupSig, 5000).catch(() => undefined);
            }
          }
          await delay(pollDelays[Math.min(pollIdx++, pollDelays.length - 1)], undefined, { signal: startupSig }).catch(() => undefined);
        }
      }
      if (lastError) {
        const tail = readBootLogTail();
        if (tail && lastError instanceof Error && !lastError.message.includes('内核日志')) lastError.message = `${lastError.message}（内核日志：${tail}）`;
        throw lastError;
      }
      try {
        const { records, queryFailed } = await queryWin32ProcessDetailsBatch([child.pid!]);
        const createdMs = !queryFailed ? (records.get(child.pid!)?.creationTimeMs ?? 0) : 0;
        if (createdMs > 0 && !this.stopped && !startupSig.aborted && this.child === child && this.lease?.pid === child.pid && child.exitCode === null) {
          this.lease = { ...this.lease, createdMs };
          atomicWriteJsonSync(path.join(this.directory, 'runtime.json'), this.lease);
        }
      } catch { /* non-fatal: lease remains backwards-compatible without createdMs */ }
      await this.ensureIpv4BridgeStarted(saved);
      listenerVerified = true;
      if (!skipForwardingProbe) await this.verifyForwarding(startupSig);
      if (this.trafficQuarantinedReason !== null && this.lease) {
        this.ipv4Bridge?.disconnectAll(this.trafficQuarantinedReason);
        if (!saved.ipv4Only) {
          this.quarantinedMutedMixedPort = true;
          this.listenerOwnershipVerified = false;
          await mihomoRequest(this.lease.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 }, startupSig, 1500);
          await mihomoRequest(this.lease.endpoint, '/connections', 'DELETE', undefined, startupSig, 800).catch(() => undefined);
        }
      }
      if (this.stopped && !this.shuttingDown && this.child === child && this.lease && isKernelPidAlive(this.lease.pid)) {
        this.booting = false; this.state.phase = 'ready'; this.publish(); return;
      }
      if (this.stopped || startupSig.aborted || this.child !== child || !this.lease) throw new Error('私有内核在启动校验期间退出');
      this.booting = false;
    } catch (error) {
      this.booting = false;
      if (this.stopped && !this.shuttingDown && listenerVerified && this.child === child && this.lease && isKernelPidAlive(this.lease.pid)) {
        this.state.phase = 'ready'; this.publish(); return;
      }
      if (this.child === child || this.lease !== null) {
        try { await this.stopProcess(); } catch (stopError) { throw new Error(`${errorText(error)}；且清理残留内核进程失败：${errorText(stopError)}`); }
      }
      throw error;
    } finally {
      if (this.aborts.get('startup') === startupCtrl) this.aborts.delete('startup');
      startupCtrl.abort();
    }
    this.state.phase = 'ready';
    this.publish();
    this.emit('ready');
    this.scheduleHealth();
  }

  private scheduleHealth(): void {
    if (this.timer) clearTimeout(this.timer);
    if (this.stopped) return;
    this.timer = setTimeout(() => void this.serial(async () => {
      const leaseAtStart = this.lease, savedAtStart = this.saved, genAtStart = this.state.generation;
      if (!leaseAtStart || !savedAtStart || this.state.phase !== 'ready') return;
      if (this.trafficQuarantinedReason !== null) return void this.scheduleHealth();

      const healthCtrl = new AbortController();
      this.aborts.set('health', healthCtrl);
      const healthSig = healthCtrl.signal;
      const abortIfStale = (): boolean => {
        if (this.stopped || healthSig.aborted || this.trafficQuarantinedReason !== null || this.lease !== leaseAtStart || this.saved !== savedAtStart || this.state.phase !== 'ready' || this.state.generation !== genAtStart) return true;
        if (!isKernelPidAlive(leaseAtStart.pid)) {
          this.child = null; this.lease = null; this.state.pid = null;
          this.unexpectedExit('私有内核进程已退出');
          return true;
        }
        return false;
      };

      try {
        if (abortIfStale()) return;
        const mihomoPort = getEffectiveMihomoPort(savedAtStart)!;
        try {
          await this.verifyListener(!this.listenerOwnershipVerified, healthSig);
          if (abortIfStale()) return;
          if (this.state.verificationError) {
            const seq = this.forwardingStateSeq;
            try {
              await this.probeForwarding(savedAtStart.port, 10000, healthSig);
              if (abortIfStale()) return;
              if (this.forwardingStateSeq === seq) { this.forwardingStateSeq++; this.state.verificationError = null; this.publish(); }
            } catch (error) {
              if (abortIfStale()) return;
              if (this.forwardingStateSeq === seq && this.state.verificationError !== null && !(error instanceof Error && error.name === 'AbortError')) {
                this.state.verificationError = `专属代理请求失败：${errorText(error)}`;
                this.publish();
              }
            }
          }
        } catch (error) {
          if (abortIfStale()) return;
          this.listenerOwnershipVerified = false;
          const conflict = await inspectListeningPortConflict(mihomoPort, leaseAtStart.pid, healthSig, Boolean(savedAtStart.ipv4Only));
          if (abortIfStale()) return;
          if (conflict.lookupError !== null) {
            this.state.verificationError = `${errorText(error)}（端口归属复核未完成：${errorText(conflict.lookupError)}）`;
            this.publish(); this.scheduleHealth(); return;
          }
          if (conflict.conflictDetected) {
            this.markRecoverableListenerFault(new PortOwnershipError(`专属端口 ${savedAtStart.port} 监听归属与当前私有内核进程不匹配`), true);
            return;
          }
          this.state.verificationError = errorText(error);
          this.publish();
        }
        if (!abortIfStale()) this.scheduleHealth();
      } finally {
        if (this.aborts.get('health') === healthCtrl) this.aborts.delete('health');
        healthCtrl.abort();
      }
    }), 3000);
  }

  private unexpectedExit(reason: string): void {
    if (this.stopped) return;
    this.abortKey('health', '私有内核意外退出');
    this.booting = false;
    this.listenerFaultRecoverable = false;
    this.listenerOwnershipVerified = false;
    this.resetProbePool();
    this.ipv4Bridge?.disconnectAll(reason);
    Object.assign(this.state, { phase: 'recovering', error: reason, generation: this.state.generation + 1 });
    this.publish();
    this.emit('lost', reason);
    this.scheduleRecovery();
  }

  private scheduleRecovery(): void {
    if (this.stopped || !this.saved || this.retryTimer) return;
    this.retries = this.retries.filter((t) => Date.now() - t < 60000);
    if (this.retries.length >= 3) return void this.fail(new Error('私有内核在 60 秒内连续恢复失败三次，请处理故障后手动重启'));
    const wait = [1000, 3000, 10000][this.retries.length], epoch = this.recoveryEpoch;
    this.state.phase = 'recovering';
    this.state.nextRetryAt = Date.now() + wait;
    this.publish();
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      void this.serial(async () => {
        if (this.stopped || !this.saved || epoch !== this.recoveryEpoch) return;
        this.retries.push(Date.now());
        this.state.restartAttempts = this.retries.length;
        try { await this.startProcess(); }
        catch (error) {
          if (epoch !== this.recoveryEpoch) return;
          this.state.error = errorText(error);
          if (this.child !== null || this.lease !== null) {
            try { await this.stopProcess(); } catch (stopErr) { return void this.fail(stopErr); }
          }
          this.scheduleRecovery();
        }
      });
    }, wait);
  }

  private fail(error: unknown): void {
    this.booting = false;
    this.listenerFaultRecoverable = false;
    this.listenerOwnershipVerified = false;
    this.resetProbePool();
    this.ipv4Bridge?.disconnectAll(errorText(error));
    Object.assign(this.state, { phase: 'error', error: errorText(error), nextRetryAt: null });
    this.publish();
    this.emit('fault', this.state.error);
  }

  public refreshSource(catalog: SubscriptionCatalog): void {
    if (!this.saved) return;
    const prevStatus = this.state.sourceStatus, prevError = this.state.sourceError;
    try {
      const next = catalog.capture(this.saved.snapshot.profileUid, this.saved.snapshot.nodeName);
      this.state.sourceStatus = next.fingerprint === this.saved.snapshot.fingerprint ? 'current' : 'changed';
      this.state.sourceError = null;
    } catch (error) {
      this.state.sourceStatus = catalog.errors.length ? 'unknown' : 'missing';
      this.state.sourceError = errorText(error);
    }
    if (this.state.sourceStatus !== prevStatus || this.state.sourceError !== prevError) this.publish();
  }

  private cancelRetry(): void {
    this.recoveryEpoch++;
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.retryTimer = null;
    this.state.nextRetryAt = null;
  }

  private async stopProcess(): Promise<void> {
    this.abortAllOps('停止私有内核进程');
    this.resetProbePool();
    this.closeIpv4Bridge();
    this.listenerOwnershipVerified = false;
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }

    const lease = this.lease || (await this.findExistingLease()), child = this.child;
    if (lease) {
      if (isKernelPidAlive(lease.pid) && child?.pid !== lease.pid) await verifyKernelProcessIdentity(this.directory, this.executable, lease);
      this.lease = lease;
      this.child = null;
      this.booting = false;
      await killPidAndWaitExit(lease.pid, 4000, `私有内核进程 (PID=${lease.pid}) 退出超时`);
      const mihomoPort = getEffectiveMihomoPort(this.saved);
      if (mihomoPort) {
        const quickDeadline = Date.now() + 500;
        while (Date.now() < quickDeadline && (await isLocalPortListening(mihomoPort))) await delay(50);
        if ((await isLocalPortListening(mihomoPort)) && (await getLocalPortOwnerPids(mihomoPort)).includes(lease.pid)) {
          const portDeadline = Date.now() + 3500;
          while (await isLocalPortListening(mihomoPort)) {
            if (Date.now() >= portDeadline) throw new Error('私有内核专属端口释放超时');
            await delay(60);
          }
        }
      }
    }
    this.child = null;
    this.booting = false;
    this.listenerFaultRecoverable = false;
    this.listenerOwnershipVerified = false;
    this.lease = null;
    this.state.pid = null;
    fs.rmSync(path.join(this.directory, 'runtime.json'), { force: true });
  }

  public stopMonitoring(): void {
    this.stopped = true;
    this.cancelRetry();
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    this.abortAllOps('停止私有内核后台巡检');
    this.resetProbePool();
    this.closeIpv4Bridge();
  }

  private pruneObsoleteRevisions(keepRevision: string | null): void {
    try {
      for (const entry of fs.readdirSync(this.directory, { withFileTypes: true })) {
        if (!entry.isDirectory() || !/^[0-9a-f-]{36}$/i.test(entry.name)) continue;
        if (keepRevision && entry.name.toLowerCase() === keepRevision.toLowerCase()) continue;
        try { fs.rmSync(path.join(this.directory, entry.name), { recursive: true, force: true }); } catch { /* locked */ }
      }
    } catch { /* ignore */ }
  }

  public async shutdown(): Promise<void> {
    this.shuttingDown = true;
    this.stopMonitoring();
    await this.serial(() => this.stopProcess());
    this.state.phase = 'idle';
    this.publish();
  }
}

export class PrivateProxyService extends EventEmitter {
  public readonly channels: Record<PrivateChannelId, PrivateKernel>;
  constructor(directory: string, coreDirectory: string) {
    super();
    const executable = verifyCore(coreDirectory);
    this.channels = {
      claude: new PrivateKernel('claude', path.join(directory, 'claude'), executable),
      antigravity: new PrivateKernel('antigravity', path.join(directory, 'antigravity'), executable),
    };
    for (const ch of ['claude', 'antigravity'] as const) {
      for (const ev of ['state', 'ready', 'lost', 'fault', 'port-conflict']) this.channels[ch].on(ev, (v) => this.emit(ev, ch, v));
    }
  }
  public getState(): Record<PrivateChannelId, PrivateChannelState> {
    return { claude: this.channels.claude.getState(), antigravity: this.channels.antigravity.getState() };
  }
  public async restore(options?: { skipForwardingProbe?: boolean }): Promise<void> {
    await Promise.all(Object.values(this.channels).map((ch) => ch.restore(options)));
  }
  public stopMonitoring(): void { for (const ch of Object.values(this.channels)) ch.stopMonitoring(); }
  public async shutdown(): Promise<void> { await Promise.all(Object.values(this.channels).map((ch) => ch.shutdown())); }
}
