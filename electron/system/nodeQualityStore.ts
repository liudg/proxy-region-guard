import { app } from 'electron';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  makeNodePickerQualityKey,
  makeNodeQualityStorageKey,
  MAX_NODE_QUALITY_SAMPLES,
  NODE_QUALITY_TTL_MS,
  sanitizeNodeQualitySamples,
  summarizeNodeQuality,
  toPickerQualityBadge,
} from '../../src/shared/nodeQuality';
import { normalizeIpAddress } from '../../src/shared/probeValidation';
import {
  NodePickerQualityBadge,
  NodeQualityLevel,
  NodeQualitySample,
  NodeQualitySummary,
  PrivateChannelId,
} from '../../src/shared/types';
import { atomicWriteJsonSync } from './winShell';

const MAX_STORED_ENTRIES = 200;
const FLUSH_DEBOUNCE_MS = 1500;

interface StoredNodeQualityEntry {
  channel: PrivateChannelId;
  profileUid: string | null;
  nodeName: string;
  ipv4Only: boolean;
  fingerprint: string | null;
  samples: NodeQualitySample[];
  updatedAt: number;
}

interface PersistedNodeQualityFile {
  version: 1;
  entries: StoredNodeQualityEntry[];
}

export interface RecordNodeQualitySampleInput {
  channel: PrivateChannelId;
  profileUid: string | null;
  nodeName: string;
  ipv4Only: boolean;
  fingerprint: string | null;
  ip: string;
  latencyMs: number;
  checkedAt?: number;
  splitExitIp?: string | null;
}

export interface RecordNodeQualitySampleResult {
  previousLevel: NodeQualityLevel | null;
  previousIp: string | null;
  ipChanged: boolean;
  summary: NodeQualitySummary;
}

export class NodeQualityStore {
  private readonly filePath: string;
  private readonly entries = new Map<string, StoredNodeQualityEntry>();
  private dirty = false;
  private flushTimer: NodeJS.Timeout | null = null;
  private readonly onWarning?: (message: string) => void;

  constructor(options?: { filePath?: string; onWarning?: (message: string) => void }) {
    this.filePath = options?.filePath ?? path.join(app.getPath('userData'), 'node-quality.json');
    this.onWarning = options?.onWarning;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf-8')) as Partial<PersistedNodeQualityFile>;
      if (!raw || typeof raw !== 'object' || !Array.isArray(raw.entries)) {
        this.onWarning?.('节点质量历史缓存格式无效，已自动重置');
        return;
      }
      const now = Date.now();
      for (const item of raw.entries) {
        if (!item || typeof item !== 'object') continue;
        if (item.channel !== 'claude' && item.channel !== 'antigravity') continue;
        const nodeName = typeof item.nodeName === 'string' ? item.nodeName.trim() : '';
        if (!nodeName) continue;
        const profileUid = typeof item.profileUid === 'string' && item.profileUid.trim() ? item.profileUid.trim() : null;
        const ipv4Only = item.channel === 'claude' ? Boolean(item.ipv4Only) : false;
        const fingerprint = typeof item.fingerprint === 'string' && item.fingerprint.trim() ? item.fingerprint.trim() : null;
        const samples = sanitizeNodeQualitySamples(Array.isArray(item.samples) ? item.samples : [], now, NODE_QUALITY_TTL_MS);
        if (samples.length === 0) continue;
        const updatedAt = samples[samples.length - 1].checkedAt;
        const key = makeNodeQualityStorageKey(item.channel, profileUid, nodeName, ipv4Only);
        this.entries.set(key, { channel: item.channel, profileUid, nodeName, ipv4Only, fingerprint, samples, updatedAt });
      }
      this.pruneOverflow();
    } catch (error) {
      this.onWarning?.(`读取节点质量历史缓存失败，已自动重置：${error instanceof Error ? error.message : String(error)}`);
    }
  }

  private pruneOverflow(): void {
    if (this.entries.size <= MAX_STORED_ENTRIES) return;
    const sorted = [...this.entries.entries()].sort((a, b) => b[1].updatedAt - a[1].updatedAt);
    this.entries.clear();
    for (const [key, value] of sorted.slice(0, MAX_STORED_ENTRIES)) {
      this.entries.set(key, value);
    }
  }

  private scheduleFlush(): void {
    this.dirty = true;
    if (this.flushTimer) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.flush();
    }, FLUSH_DEBOUNCE_MS);
    this.flushTimer.unref?.();
  }

  public flush(): void {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (!this.dirty) return;
    this.dirty = false;
    const now = Date.now();
    const persistedEntries: StoredNodeQualityEntry[] = [];
    for (const [key, entry] of this.entries.entries()) {
      const fresh = sanitizeNodeQualitySamples(entry.samples, now, NODE_QUALITY_TTL_MS);
      if (fresh.length === 0) {
        this.entries.delete(key);
        continue;
      }
      entry.samples = fresh;
      entry.updatedAt = fresh[fresh.length - 1].checkedAt;
      persistedEntries.push(entry);
    }
    persistedEntries.sort((a, b) => b.updatedAt - a.updatedAt);
    const payload: PersistedNodeQualityFile = {
      version: 1,
      entries: persistedEntries.slice(0, MAX_STORED_ENTRIES),
    };
    try {
      atomicWriteJsonSync(this.filePath, payload, true);
    } catch (error) {
      this.onWarning?.(`保存节点质量历史缓存失败：${error instanceof Error ? error.message : String(error)}`);
    }
  }

  public dispose(): void {
    this.flush();
  }

  public recordSample(input: RecordNodeQualitySampleInput): RecordNodeQualitySampleResult | null {
    const cleanNode = input.nodeName.trim();
    const ip = normalizeIpAddress(input.ip);
    if (!cleanNode || !ip) return null;

    const now = input.checkedAt && Number.isFinite(input.checkedAt) && input.checkedAt > 0 ? input.checkedAt : Date.now();
    const profileUid = input.profileUid?.trim() ? input.profileUid.trim() : null;
    const ipv4Only = input.channel === 'claude' ? Boolean(input.ipv4Only) : false;
    const fingerprint = input.fingerprint?.trim() ? input.fingerprint.trim() : null;
    const key = makeNodeQualityStorageKey(input.channel, profileUid, cleanNode, ipv4Only);

    const existing = this.entries.get(key);
    const sameFingerprint = Boolean(existing && (!fingerprint || !existing.fingerprint || existing.fingerprint === fingerprint));
    const prevSamples = sameFingerprint && existing ? sanitizeNodeQualitySamples(existing.samples, now, NODE_QUALITY_TTL_MS) : [];
    const prevSummary = prevSamples.length > 0 ? summarizeNodeQuality(prevSamples, now) : null;
    const previousIp = prevSamples.length > 0 ? prevSamples[prevSamples.length - 1].ip : null;

    const latencyMs = Number.isFinite(input.latencyMs) && input.latencyMs >= 0 ? Math.round(input.latencyMs) : 0;
    const splitRaw = input.splitExitIp ? normalizeIpAddress(input.splitExitIp) : null;
    const splitExitIp = splitRaw && splitRaw !== ip ? splitRaw : undefined;
    const sample: NodeQualitySample = splitExitIp ? { ip, checkedAt: now, latencyMs, splitExitIp } : { ip, checkedAt: now, latencyMs };

    const nextSamples = [...prevSamples, sample];
    const trimmedSamples =
      nextSamples.length > MAX_NODE_QUALITY_SAMPLES ? nextSamples.slice(nextSamples.length - MAX_NODE_QUALITY_SAMPLES) : nextSamples;

    this.entries.set(key, {
      channel: input.channel,
      profileUid,
      nodeName: cleanNode,
      ipv4Only,
      fingerprint: fingerprint ?? existing?.fingerprint ?? null,
      samples: trimmedSamples,
      updatedAt: now,
    });
    this.pruneOverflow();
    this.scheduleFlush();

    const summary = summarizeNodeQuality(trimmedSamples, now);
    return {
      previousLevel: prevSummary?.level ?? null,
      previousIp,
      ipChanged: Boolean(previousIp && previousIp !== ip),
      summary,
    };
  }

  public getSummary(
    channel: PrivateChannelId,
    profileUid: string | null,
    nodeName: string | null,
    ipv4Only: boolean,
    fingerprint?: string | null,
    now = Date.now()
  ): NodeQualitySummary | null {
    const cleanNode = nodeName?.trim() || '';
    if (!cleanNode) return null;
    const key = makeNodeQualityStorageKey(channel, profileUid, cleanNode, ipv4Only);
    const entry = this.entries.get(key);
    if (!entry) return summarizeNodeQuality([], now);
    const cleanFp = fingerprint?.trim() || null;
    if (cleanFp && entry.fingerprint && cleanFp !== entry.fingerprint) {
      return summarizeNodeQuality([], now);
    }
    return summarizeNodeQuality(entry.samples, now);
  }

  public buildPickerIndex(claudeIpv4Only: boolean, now = Date.now()): Record<string, NodePickerQualityBadge> {
    const index: Record<string, NodePickerQualityBadge> = {};
    for (const entry of this.entries.values()) {
      if (entry.channel === 'claude' && entry.ipv4Only !== claudeIpv4Only) continue;
      if (entry.channel === 'antigravity' && entry.ipv4Only) continue;
      const summary = summarizeNodeQuality(entry.samples, now);
      const badge = toPickerQualityBadge(summary);
      if (!badge) continue;
      const pickerKey = makeNodePickerQualityKey(entry.channel, entry.profileUid, entry.nodeName);
      const existing = index[pickerKey];
      if (!existing || badge.lastCheckedAt >= existing.lastCheckedAt) {
        index[pickerKey] = badge;
      }
    }
    return index;
  }
}
