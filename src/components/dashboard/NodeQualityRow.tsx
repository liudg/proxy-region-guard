import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { MIN_STABLE_QUALITY_SAMPLES } from '../../shared/nodeQuality';
import { NodeQualityLevel, NodeQualitySummary, PrivateChannelId } from '../../shared/types';
import { formatTime } from './dashboardTypes';

const IP_SERIES_COLORS = [
  'var(--m-green)',
  'var(--m-orange)',
  'var(--m-red)',
  'var(--m-blue)',
  '#af52de',
] as const;

export function getQualityBadgeMeta(level: NodeQualityLevel, sampleCount: number): { label: string; tagClass: string } {
  if (level === 'hopping') return { label: '反复跳 IP', tagClass: 'is-err' };
  if (level === 'changed') return { label: '偶有变动', tagClass: 'is-warn' };
  if (level === 'stable') return { label: 'IP 稳定', tagClass: 'is-ok' };
  return {
    label: sampleCount > 0 ? `观察中 ${sampleCount}/${MIN_STABLE_QUALITY_SAMPLES}` : '待采样',
    tagClass: 'is-muted',
  };
}

export const NodeQualityRow: React.FC<{
  channel: PrivateChannelId;
  quality: NodeQualitySummary | null | undefined;
  heartbeatIntervalSec: number;
  lockExitIpEnabled?: boolean;
}> = React.memo(({ channel, quality, heartbeatIntervalSec, lockExitIpEnabled = false }) => {
  const [expanded, setExpanded] = useState(false);

  const ipColorMap = useMemo(() => {
    const map = new Map<string, string>();
    if (!quality) return map;
    quality.ipStats.forEach((stat, idx) => {
      map.set(stat.ip, IP_SERIES_COLORS[idx % IP_SERIES_COLORS.length]);
    });
    return map;
  }, [quality]);

  if (!quality) return null;

  const { level, sampleCount, distinctIpCount, ipChangeCount, avgLatencyMs, samples, ipStats, hasSplitExit } = quality;
  const badge = getQualityBadgeMeta(level, sampleCount);
  const canExpand = sampleCount > 0;

  let summaryText = '等待首次出口采样';
  if (level === 'hopping') {
    summaryText = `近 ${sampleCount} 次跳变 ${ipChangeCount} 次 · ${distinctIpCount} 个 IP`;
  } else if (level === 'changed') {
    summaryText = `近 ${sampleCount} 次变动 1 次 · ${distinctIpCount} 个 IP`;
  } else if (level === 'stable') {
    summaryText = avgLatencyMs ? `近 ${sampleCount} 次同 IP · 均 ${avgLatencyMs} ms` : `近 ${sampleCount} 次同一出口 IP`;
  } else if (sampleCount > 0) {
    summaryText =
      heartbeatIntervalSec > 0
        ? `已测 ${sampleCount} 次同 IP · 每 ${Math.max(5, heartbeatIntervalSec)} 秒自动复测`
        : `已测 ${sampleCount} 次同 IP · 点刷新继续采样`;
  }

  return (
    <div
      className={`mac-row mac-quality-row ${canExpand ? 'clickable' : ''}`}
      role={canExpand ? 'button' : undefined}
      tabIndex={canExpand ? 0 : undefined}
      aria-expanded={canExpand ? expanded : undefined}
      onClick={() => { if (canExpand) setExpanded((v) => !v); }}
      onKeyDown={(e) => {
        if (canExpand && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          setExpanded((v) => !v);
        }
      }}
    >
      <div className="mac-quality-main">
        <div className="mac-quality-left">
          <span className="mac-row-label mac-row-key">线路质量</span>
          <span className={`mac-pill-tag ${badge.tagClass}`}>{badge.label}</span>
          <span className="mac-quality-summary ellipsis tnum" title={summaryText}>{summaryText}</span>
        </div>

        <div className="mac-quality-right">
          {samples.length > 0 && (
            <div
              className="mac-quality-track"
              title="每个色块代表 1 次检测，颜色切换表示出口 IP 发生跳变"
              aria-label={`最近 ${samples.length} 次出口 IP 变化轨迹`}
            >
              {samples.map((s, idx) => (
                <span
                  key={`${s.checkedAt}-${idx}`}
                  className="mac-quality-cell"
                  style={{ background: ipColorMap.get(s.ip) || 'var(--m-blue)' }}
                  title={`${formatTime(s.checkedAt)} · ${s.ip}${s.latencyMs > 0 ? ` · ${s.latencyMs} ms` : ''}`}
                />
              ))}
            </div>
          )}
          {canExpand && (
            <span className="mac-chevron mac-quality-toggle">
              {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            </span>
          )}
        </div>
      </div>

      {expanded && canExpand && (
        <div className="mac-quality-detail" onClick={(e) => e.stopPropagation()}>
          <div className="mac-quality-detail-hdr">
            <span>近期出口 IP 分布（最近 {sampleCount} 次检测）</span>
            {avgLatencyMs ? <span className="tnum">平均 {avgLatencyMs} ms</span> : null}
          </div>
          <div className="mac-quality-ip-list">
            {ipStats.map((stat) => (
              <span key={stat.ip} className="mac-quality-ip-chip tnum" title={`最近一次：${formatTime(stat.lastSeenAt)}`}>
                <span className="mac-quality-ip-swatch" style={{ background: ipColorMap.get(stat.ip) || 'var(--m-blue)' }} />
                <code>{stat.ip}</code>
                <span className="mac-quality-ip-count">×{stat.count}</span>
              </span>
            ))}
          </div>
          {channel === 'claude' && level === 'hopping' && lockExitIpEnabled && (
            <div className="mac-quality-hint is-warn">
              当前线路出口 IP 反复切换，运行中开启“出口 IP 变化时自动暂停”容易触发暂停，建议更换稳定线路或在保护规则中关闭该项。
            </div>
          )}
          {hasSplitExit && (
            <div className="mac-quality-hint">
              检测到常规出口与访问目标服务时的出口 IP 不同，质量统计以目标服务实际出口为准。
            </div>
          )}
        </div>
      )}
    </div>
  );
});
