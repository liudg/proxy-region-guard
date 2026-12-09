import { isValidIsoCountryCode } from './countries';
import { ProbeResult } from './types';

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

export function normalizeIpAddress(ip: string | null | undefined): string | null {
  const t = ip?.trim();
  if (!t) return null;
  if (IPV4_RE.test(t)) return t;
  if (!t.includes(':') || !/^[0-9a-fA-F:.]+$/.test(t)) return null;
  try {
    const p = new URL(`http://[${t}]/`);
    return p.hostname.startsWith('[') && p.hostname.endsWith(']') && !p.port && p.pathname === '/' && !p.search && !p.hash ? p.hostname.slice(1, -1) : null;
  } catch { return null; }
}

export const isValidIpAddress = (ip: string | null | undefined): boolean => normalizeIpAddress(ip) !== null;

export function getTargetServiceVerificationError(probe: ProbeResult | null, targetApp: 'claude' | 'antigravity' = 'claude'): string | null {
  if (!probe) return '尚未获取有效出口国家';
  if (targetApp === 'claude' && probe.claudeTraceError) return probe.claudeTraceError;
  if (!isValidIsoCountryCode(probe.countryCode)) return '尚未获取有效出口国家';
  const serviceCountry = targetApp === 'claude' ? probe.claudeTraceLoc : probe.googleCountryCode;
  if (!isValidIsoCountryCode(serviceCountry)) return `${targetApp === 'claude' ? 'Claude' : 'Google'} 地区校验未完成，请重新检测`;
  if (targetApp === 'claude' && !isValidIpAddress(probe.claudeTraceIp)) return 'Claude 出口 IP 校验未完成，请重新检测';
  if (probe.regionMismatchDetail) return probe.regionMismatchDetail;
  if (targetApp === 'antigravity' && probe.googleAiSupported === false) return 'NotebookLM 判定当前节点地区不受支持';
  const country = probe.countryCode.toUpperCase();
  if (targetApp === 'claude') {
    if (!isValidIsoCountryCode(probe.claudeTraceCountryCode)) return 'Claude 出口 IP 的离线国家校验未完成';
    if (probe.claudeTraceCountryCode.toUpperCase() !== country) return 'Claude 出口 IP 的离线归属与节点出口国家不一致';
  }
  return serviceCountry.toUpperCase() !== country ? '目标服务识别地区与出口国家不一致' : null;
}
