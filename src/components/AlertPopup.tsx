import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, ArrowRight, Ban, CheckCircle2, Clock, ShieldAlert, Skull, WifiOff, X } from 'lucide-react';
import { AlertPayload } from '../shared/types';
import { CountryFlag } from './CountryFlag';
import '../styles/alert-popup.css';

let sharedAudioCtx: AudioContext | null = null;

function playAlertChime(type: AlertPayload['alertType']): void {
  if (type === 'recovered') return;
  try {
    if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
      const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!Ctx) return;
      sharedAudioCtx = new Ctx();
    }
    if (sharedAudioCtx.state === 'suspended') void sharedAudioCtx.resume();
    const ctx = sharedAudioCtx, now = ctx.currentTime;
    const notes = type === 'mismatch' || type === 'ip-change' || type === 'locale-mismatch' || type === 'unauthorized-launch' ? [880, 622.25, 880] : [660, 440];
    notes.forEach((freq, idx) => {
      const osc = ctx.createOscillator(), gain = ctx.createGain(), t = now + idx * 0.14;
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(freq, t);
      gain.gain.setValueAtTime(0.001, t);
      gain.gain.exponentialRampToValueAtTime(0.18, t + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.001, t + 0.12);
      osc.connect(gain); gain.connect(ctx.destination);
      osc.onended = () => { osc.disconnect(); gain.disconnect(); };
      osc.start(t); osc.stop(t + 0.13);
    });
  } catch { /* ignore audio errors */ }
}

const CompareSide: React.FC<{ label: string; flag: string | null | undefined; title: string; sub?: string | null; titleAttr?: string; subTitleAttr?: string; variant?: 'danger' | 'ok' }> = ({ label, flag, title, sub, titleAttr, subTitleAttr, variant }) => (
  <div className={`compare-box ${variant ? `actual ${variant}` : ''}`}>
    <span className="compare-label">{label}</span>
    <div className="compare-region-main">
      <CountryFlag code={flag} size="md" />
      <div className="compare-region-text">
        <strong title={titleAttr}>{title}</strong>
        <small title={subTitleAttr}>{sub}</small>
      </div>
    </div>
  </div>
);

const TITLES: Record<AlertPayload['alertType'], string> = {
  'tun-enabled': '检测到 Clash Verge 已开启 TUN',
  'kernel-error': '私有代理内核故障',
  recovered: '代理与时区已恢复正常',
  'unauthorized-launch': '已拦截外部启动 Claude！',
  'verification-unavailable': 'Claude 地区校验持续失败',
  disconnect: '代理连接异常断开警告',
  'locale-mismatch': '代理与系统时区/区域不一致！',
  'ip-change': 'Claude 出口 IP 变更熔断！',
  mismatch: '代理 IP 地区变更警告！',
};

export const AlertPopup: React.FC = () => {
  const [payload, setPayload] = useState<AlertPayload | null>(null);
  const latestTsRef = useRef(0), lastSoundTsRef = useRef(0);

  useEffect(() => {
    const apply = (next: AlertPayload) => {
      if (next.timestamp < latestTsRef.current) return;
      latestTsRef.current = next.timestamp;
      setPayload(next);
      if (next.soundEnabled && next.timestamp !== lastSoundTsRef.current) {
        lastSoundTsRef.current = next.timestamp;
        playAlertChime(next.alertType);
      }
    };
    void window.guardAPI.getAlertData().then((init) => { if (init) apply(init); });
    return window.guardAPI.onAlertData(apply);
  }, []);

  if (!payload) return null;
  const { alertType, source } = payload;
  const isRecovered = alertType === 'recovered', isSystem = source === 'system', isIpChange = alertType === 'ip-change';
  const isDisconnect = alertType === 'disconnect', isVerifyUnavail = alertType === 'verification-unavailable';
  const isLocaleMismatch = alertType === 'locale-mismatch', isUnauthorized = alertType === 'unauthorized-launch';
  const cardClass = isRecovered ? 'alert-recovered' : isDisconnect || isVerifyUnavail || isSystem ? 'alert-disconnect' : 'alert-mismatch';

  return (
    <div className={`alert-popup-card ${cardClass}`}>
      <div className="alert-header drag-region">
        <div className="alert-title-row">
          <span className="alert-pulse-icon">
            {isRecovered ? <CheckCircle2 size={18} /> : isUnauthorized ? <Ban size={18} /> : isDisconnect ? <WifiOff size={18} /> : isLocaleMismatch ? <Clock size={18} /> : <ShieldAlert size={18} />}
          </span>
          <span className="alert-title-text">{TITLES[alertType]}</span>
        </div>
        <button className="icon-close-btn no-drag" onClick={() => window.guardAPI.dismissAlert()} title="关闭提醒"><X size={16} /></button>
      </div>

      <div className="alert-body">
        {isSystem ? (
          <div className="alert-disconnect-box"><div className="disconnect-err-msg"><AlertTriangle size={18} /><span>{payload.errorDetail}</span></div></div>
        ) : isVerifyUnavail ? (
          <div className="alert-disconnect-box">
            <div className="disconnect-expect-line">
              <span>保护地区：</span>
              {payload.expectedCode ? (<><CountryFlag code={payload.expectedCode} size="sm" /><strong>{payload.expectedName} ({payload.expectedCode})</strong></>) : <strong>Claude 专属代理通道</strong>}
            </div>
            <div className="disconnect-err-msg"><AlertTriangle size={15} /><span>Claude 地区校验暂时不可用。</span></div>
          </div>
        ) : isUnauthorized ? (
          <div className="alert-disconnect-box">
            <div className="disconnect-expect-line"><span>安全规则：</span><strong>仅允许经代理地区卫士受管通道运行 Claude</strong></div>
            <div className="disconnect-err-msg"><Ban size={15} /><span>已拦截外部未受管启动，请在卫士【Claude 守护】校验通过或开启 CLI 接管后运行。</span></div>
          </div>
        ) : isDisconnect ? (
          <div className="alert-disconnect-box">
            <div className="disconnect-expect-line"><span>保护地区：</span><CountryFlag code={payload.expectedCode} size="sm" /><strong>{payload.expectedName} ({payload.expectedCode})</strong></div>
            <div className="disconnect-err-msg"><AlertTriangle size={15} /><span>{payload.errorDetail || '无法通过指定代理节点连接网络，请检查 Clash 状态！'}</span></div>
          </div>
        ) : isLocaleMismatch ? (
          <div className="alert-compare-grid">
            <CompareSide label="指定代理地区" flag={payload.expectedCode} title={payload.expectedName || '未设'} sub={payload.expectedCode} />
            <div className="compare-arrow"><ArrowRight size={18} /></div>
            <CompareSide label="当前系统时区/区域" flag={payload.sysRegionCode} title={payload.sysRegionName || '未知'} sub={payload.sysTimeZoneDisplay || payload.sysRegionCode} subTitleAttr={payload.sysTimeZoneDisplay} variant="danger" />
          </div>
        ) : isIpChange ? (
          <div className="alert-compare-grid">
            <CompareSide label="会话锁定 IP" flag={payload.expectedCode} title={payload.expectedIp || '未记录'} titleAttr={payload.expectedIp || undefined} sub={payload.expectedName ? `${payload.expectedName} (${payload.expectedCode})` : payload.expectedCode} />
            <div className="compare-arrow"><ArrowRight size={18} /></div>
            <CompareSide label="当前漂移 IP" flag={payload.actualCode || (payload.actualName ? null : payload.expectedCode)} title={payload.actualIp || '未知'} titleAttr={payload.actualIp || undefined} sub={payload.actualName ? `${payload.actualName}${payload.actualCode ? ` (${payload.actualCode})` : ''}` : payload.actualCode} variant="danger" />
          </div>
        ) : (
          <div className="alert-compare-grid">
            <CompareSide label="期望保护地区" flag={payload.expectedCode} title={payload.expectedName || '未设'} sub={payload.expectedCode} />
            <div className="compare-arrow"><ArrowRight size={18} /></div>
            <CompareSide label={isRecovered ? '当前已恢复' : '当前实际出口'} flag={payload.actualCode} title={payload.actualName || '未知'} sub={payload.actualCode} variant={isRecovered ? 'ok' : 'danger'} />
          </div>
        )}

        {payload.killedProcesses && payload.killedProcesses.length > 0 && (
          <div className="alert-killed-banner">
            <Skull size={14} />
            <span className="alert-detail" title={payload.killedProcesses.join(', ')}>已强杀进程树：{payload.killedProcesses.join(', ')}</span>
          </div>
        )}
        {payload.killError && (
          <div className="alert-kill-error"><AlertTriangle size={13} /><span className="alert-detail" title={payload.killError}>{payload.killError}</span></div>
        )}

        <div className="alert-meta-lines">
          {isIpChange ? (
            <div className="alert-meta-item"><span className="meta-k">IP 漂移：</span><code className="meta-v alert-detail">{payload.expectedIp || '未知'} → {payload.actualIp || '未知'}</code></div>
          ) : payload.actualIp ? (
            <div className="alert-meta-item">
              <span className="meta-k">当前出口 IP：</span><code className="meta-v">{payload.actualIp}</code>
              {payload.edgeLoc && payload.actualCode && payload.edgeLoc !== payload.actualCode && <span className="broadcast-tag">路由点: {payload.edgeLoc}</span>}
            </div>
          ) : null}
          {!isSystem && (
            <div className="alert-meta-item">
              <span className="meta-k">触发原因：</span>
              <span className="meta-v alert-detail" title={payload.triggerReason}>{payload.activeNode ? `[${payload.activeNode}] · ` : ''}{payload.triggerReason}</span>
            </div>
          )}
        </div>
      </div>

      <div className="alert-actions no-drag">
        <button className="btn-alert-ghost" onClick={() => window.guardAPI.openMainFromAlert()}>打开主面板</button>
        <button className="btn-alert-primary" onClick={() => window.guardAPI.dismissAlert()}>我知道了</button>
      </div>
    </div>
  );
};
