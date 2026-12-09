import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, WifiOff, X } from 'lucide-react';
import { AlertPayload, ThemeMode } from '../shared/types';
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

interface FriendlyAlertCopy {
  tone: 'recovered' | 'warning' | 'protect';
  title: string;
  desc: string;
  subHint?: string | null;
  flagCode?: string | null;
  primaryActionLabel?: string;
  dismissLabel: string;
}

function buildFriendlyAlertCopy(payload: AlertPayload): FriendlyAlertCopy {
  const pausedClaude = Boolean(payload.killedProcesses && payload.killedProcesses.length > 0);
  const expected = payload.expectedName || '所选地区';
  const actual = payload.actualName || '其他地区';
  const nodeTag = payload.activeNode ? `当前线路：${payload.activeNode}` : null;

  switch (payload.alertType) {
    case 'recovered':
      return {
        tone: 'recovered',
        title: '线路与时区保护已恢复',
        desc: `${payload.actualName || expected}保护环境已恢复就绪，现在可以继续安全使用 Claude。`,
        flagCode: payload.actualCode || payload.expectedCode,
        dismissLabel: '知道了',
      };
    case 'ip-change':
      return {
        tone: 'protect',
        title: pausedClaude ? '已暂停 Claude 以保护账号' : '线路网络地址发生变化',
        desc: pausedClaude
          ? '代理线路的网络地址发生了中途跳变，为避免触发风控，已安全关闭 Claude。'
          : '当前线路的网络地址发生波动，建议更换更稳定的线路后再使用 Claude。',
        subHint: nodeTag || '建议更换稳定线路后重新打开',
        flagCode: payload.expectedCode,
        primaryActionLabel: '更换稳定线路',
        dismissLabel: '知道了',
      };
    case 'mismatch':
      return {
        tone: 'protect',
        title: pausedClaude ? '已暂停 Claude 以保护账号' : '线路实际地区与设定不一致',
        desc: `检测到线路实际出口变为「${actual}」，与保护地区「${expected}」不一致${pausedClaude ? '，已安全关闭 Claude' : ''}。`,
        subHint: nodeTag,
        flagCode: payload.actualCode || payload.expectedCode,
        primaryActionLabel: '调整线路',
        dismissLabel: '知道了',
      };
    case 'locale-mismatch':
      return {
        tone: 'protect',
        title: '电脑时区与线路地区不一致',
        desc: `当前线路位于「${expected}」，但电脑时区为「${payload.sysRegionName || '本地'}」${pausedClaude ? '；已先暂停 Claude，' : '，'}请对齐电脑时区后再使用。`,
        flagCode: payload.expectedCode,
        primaryActionLabel: '去对齐时区',
        dismissLabel: '知道了',
      };
    case 'unauthorized-launch':
      return {
        tone: 'protect',
        title: '已阻止在未保护状态下打开 Claude',
        desc: '直接从外部打开可能暴露真实地区与时区。请先在 AI 专线中确认环境就绪，或开启终端命令保护后再运行。',
        primaryActionLabel: '打开 AI 专线',
        dismissLabel: '知道了',
      };
    case 'verification-unavailable':
      return {
        tone: 'warning',
        title: '线路短暂波动，正在后台重连',
        desc: '暂时无法完成线路地区复查，后台正每 5 秒自动重试；正在使用的 Claude 会话已保留，无需手动关闭。',
        subHint: nodeTag,
        flagCode: payload.expectedCode,
        primaryActionLabel: '更换线路',
        dismissLabel: '稍后',
      };
    case 'disconnect':
      return {
        tone: pausedClaude ? 'protect' : 'warning',
        title: pausedClaude ? '线路中断，已自动暂停 Claude' : '当前线路连接已中断',
        desc: pausedClaude
          ? '无法通过所选线路连接网络，已安全关闭 Claude 以防直连暴露真实网络。'
          : '无法通过所选线路连接网络，请检查 Clash Verge 或更换其他可用线路。',
        subHint: nodeTag,
        flagCode: payload.expectedCode,
        primaryActionLabel: '检查线路',
        dismissLabel: '知道了',
      };
    case 'tun-enabled':
      return {
        tone: 'warning',
        title: '请先关闭 Clash Verge 虚拟网卡 (TUN)',
        desc: '开启 TUN 模式可能会接管全局流量并干扰固定线路，建议在 Clash Verge 中关闭。',
        primaryActionLabel: '打开主窗口',
        dismissLabel: '知道了',
      };
    case 'kernel-error':
    default:
      return {
        tone: 'warning',
        title: '固定线路连接异常',
        desc: payload.errorDetail || '后台线路服务未能正常连接，请打开 AI 专线重新连接或更换其他线路。',
        primaryActionLabel: '打开修复',
        dismissLabel: '知道了',
      };
  }
}

export const AlertPopup: React.FC = () => {
  const [payload, setPayload] = useState<AlertPayload | null>(null);
  const [themeMode, setThemeMode] = useState<ThemeMode>('system');
  const [systemDark, setSystemDark] = useState<boolean>(() => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false);
  const latestTsRef = useRef(0), lastSoundTsRef = useRef(0);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    const resolved = themeMode === 'system' ? (systemDark ? 'dark' : 'light') : themeMode;
    document.documentElement.dataset.theme = resolved;
  }, [themeMode, systemDark]);

  useEffect(() => {
    void window.guardAPI.getState().then((s) => setThemeMode(s.config.themeMode)).catch(() => {});
    const unsubState = window.guardAPI.onStateChanged((s) => setThemeMode(s.config.themeMode));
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
    const unsubAlert = window.guardAPI.onAlertData(apply);
    return () => { unsubState(); unsubAlert(); };
  }, []);

  if (!payload) return null;
  const copy = buildFriendlyAlertCopy(payload);
  const cardClass = copy.tone === 'recovered' ? 'alert-recovered' : copy.tone === 'warning' ? 'alert-disconnect' : 'alert-mismatch';

  return (
    <div className={`alert-popup-card ${cardClass}`}>
      <div className="alert-header drag-region">
        <div className="alert-title-row">
          <span className="alert-pulse-icon">
            {copy.tone === 'recovered' ? (
              <CheckCircle2 size={16} />
            ) : payload.alertType === 'disconnect' ? (
              <WifiOff size={16} />
            ) : payload.alertType === 'verification-unavailable' ? (
              <Clock size={16} />
            ) : (
              <ShieldAlert size={16} />
            )}
          </span>
          <span className="alert-title-text">{copy.title}</span>
        </div>
        <button type="button" className="icon-close-btn no-drag" onClick={() => window.guardAPI.dismissAlert()} title="关闭提醒">
          <X size={14} />
        </button>
      </div>

      <div className="alert-body">
        <p className="alert-main-desc">{copy.desc}</p>

        {(copy.flagCode || copy.subHint) && (
          <div className="alert-context-pill">
            {copy.flagCode && <CountryFlag code={copy.flagCode} size="sm" />}
            {copy.subHint && <span className="ellipsis" title={copy.subHint}>{copy.subHint}</span>}
          </div>
        )}

        {payload.killError && (
          <div className="alert-kill-error">
            <AlertTriangle size={14} />
            <span className="alert-detail">未能自动关闭 Claude，请立即手动退出 Claude 以防暴露（{payload.killError}）</span>
          </div>
        )}
      </div>

      <div className="alert-actions no-drag">
        <button type="button" className="btn-alert-ghost" onClick={() => window.guardAPI.dismissAlert()}>
          {copy.dismissLabel}
        </button>
        {copy.primaryActionLabel && (
          <button type="button" className="btn-alert-primary" onClick={() => window.guardAPI.openMainFromAlert()}>
            {copy.primaryActionLabel}
          </button>
        )}
      </div>
    </div>
  );
};
