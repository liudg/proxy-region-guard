import { normalizeIpAddress } from './probeValidation';
import {
  NodePickerQualityBadge,
  NodeQualityIpStat,
  NodeQualityLevel,
  NodeQualitySample,
  NodeQualitySummary,
  PrivateChannelId,
} from './types';

export const MAX_NODE_QUALITY_SAMPLES = 10;
export const MIN_STABLE_QUALITY_SAMPLES = 3;
export const NODE_QUALITY_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function makeNodeQualityStorageKey(
  channel: PrivateChannelId,
  profileUid: string | null | undefined,
  nodeName: string,
  ipv4Only: boolean
): string {
  const uid = (profileUid || '').trim();
  const mode = channel === 'claude' ? (ipv4Only ? 'v4' : 'dual') : 'dual';
  return `${channel}:::${mode}:::${uid}:::${nodeName.trim()}`;
}

export function makeNodePickerQualityKey(
  channel: PrivateChannelId,
  profileUid: string | null | undefined,
  nodeName: string
): string {
  return `${channel}:::${(profileUid || '').trim()}:::${nodeName.trim()}`;
}

export function sanitizeNodeQualitySamples(
  rawSamples: readonly NodeQualitySample[],
  now = Date.now(),
  ttlMs = NODE_QUALITY_TTL_MS
): NodeQualitySample[] {
  const cutoff = now - ttlMs;
  const cleaned: NodeQualitySample[] = [];
  for (const item of rawSamples) {
    if (!item || typeof item !== 'object') continue;
    const ip = normalizeIpAddress(item.ip);
    if (!ip) continue;
    const checkedAt = Number(item.checkedAt);
    if (!Number.isFinite(checkedAt) || checkedAt <= 0 || checkedAt < cutoff) continue;
    const rawLatency = Number(item.latencyMs);
    const latencyMs = Number.isFinite(rawLatency) && rawLatency >= 0 ? Math.round(rawLatency) : 0;
    const splitRaw = item.splitExitIp ? normalizeIpAddress(item.splitExitIp) : null;
    const splitExitIp = splitRaw && splitRaw !== ip ? splitRaw : undefined;
    cleaned.push(splitExitIp ? { ip, checkedAt, latencyMs, splitExitIp } : { ip, checkedAt, latencyMs });
  }
  cleaned.sort((a, b) => a.checkedAt - b.checkedAt);
  if (cleaned.length > MAX_NODE_QUALITY_SAMPLES) {
    return cleaned.slice(cleaned.length - MAX_NODE_QUALITY_SAMPLES);
  }
  return cleaned;
}

export function summarizeNodeQuality(rawSamples: readonly NodeQualitySample[], now = Date.now()): NodeQualitySummary {
  const samples = sanitizeNodeQualitySamples(rawSamples, now);
  const sampleCount = samples.length;
  if (sampleCount === 0) {
    return {
      level: 'sampling',
      sampleCount: 0,
      distinctIpCount: 0,
      ipChangeCount: 0,
      avgLatencyMs: null,
      lastCheckedAt: null,
      hasSplitExit: false,
      samples: [],
      ipStats: [],
    };
  }

  const statMap = new Map<string, NodeQualityIpStat>();
  let ipChangeCount = 0;
  let latencySum = 0;
  let latencyCount = 0;
  let hasSplitExit = false;

  for (let i = 0; i < sampleCount; i++) {
    const s = samples[i];
    if (i > 0 && samples[i - 1].ip !== s.ip) ipChangeCount++;
    if (s.splitExitIp && s.splitExitIp !== s.ip) hasSplitExit = true;
    if (Number.isFinite(s.latencyMs) && s.latencyMs > 0) {
      latencySum += s.latencyMs;
      latencyCount++;
    }
    const existing = statMap.get(s.ip);
    if (existing) {
      existing.count += 1;
      if (s.checkedAt > existing.lastSeenAt) existing.lastSeenAt = s.checkedAt;
    } else {
      statMap.set(s.ip, { ip: s.ip, count: 1, lastSeenAt: s.checkedAt });
    }
  }

  const ipStats = [...statMap.values()].sort((a, b) => b.count - a.count || b.lastSeenAt - a.lastSeenAt);
  const distinctIpCount = ipStats.length;

  let level: NodeQualityLevel;
  if (ipChangeCount >= 2) {
    level = 'hopping';
  } else if (ipChangeCount === 1) {
    level = 'changed';
  } else if (sampleCount >= MIN_STABLE_QUALITY_SAMPLES) {
    level = 'stable';
  } else {
    level = 'sampling';
  }

  return {
    level,
    sampleCount,
    distinctIpCount,
    ipChangeCount,
    avgLatencyMs: latencyCount > 0 ? Math.round(latencySum / latencyCount) : null,
    lastCheckedAt: samples[sampleCount - 1].checkedAt,
    hasSplitExit,
    samples,
    ipStats,
  };
}

export function toPickerQualityBadge(summary: NodeQualitySummary): NodePickerQualityBadge | null {
  if (summary.level === 'sampling' || summary.sampleCount === 0 || !summary.lastCheckedAt) return null;
  return {
    level: summary.level,
    sampleCount: summary.sampleCount,
    distinctIpCount: summary.distinctIpCount,
    ipChangeCount: summary.ipChangeCount,
    lastCheckedAt: summary.lastCheckedAt,
  };
}
