export type ActiveTab = 'claude' | 'antigravity' | 'settings';
export type SettingsSubTab = 'general' | 'claude' | 'paths' | 'logs';
export type FeedbackScope = 'ag' | 'claude' | 'global' | 'update';
export interface FeedbackMessage { ok: boolean; text: string; }
export type PendingAgConfirm = 'restart' | 'risky-launch' | 'risky-restart' | 'kill' | null;
export type PendingClaudeConfirm =
  | { type: 'kill' }
  | { type: 'restore-locale' }
  | { type: 'disable-claude-cli' }
  | { type: 'switch-node'; nodeName: string | null; profileUid: string | null }
  | { type: 'change-port'; port: number }
  | { type: 'toggle-ipv4'; enabled: boolean }
  | null;

export const extractErrorMessage = (err: unknown): string =>
  (err instanceof Error ? err.message : String(err || '操作失败')).replace(/^Error invoking remote method '[^']+':\s*(Error:\s*)?/i, '').trim();

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) return '未知大小';
  if (bytes < 1024) return `${bytes} B`;
  return bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`;
}

export function formatReleaseDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970
    ? ''
    : `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export function formatTime(ts: number): string {
  const d = new Date(ts);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`;
}

const CLAUDE_UNSUPPORTED_CODES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP']);

export function humanizeClaudeLineIssue(options: {
  rawError: string | null | undefined;
  detectedCode: string | null;
  detectedName: string | null;
  unexpectedIpv6: boolean;
}): string {
  const { rawError, detectedCode, detectedName, unexpectedIpv6 } = options;
  if (unexpectedIpv6) {
    return '当前返回了 IPv6 地址，建议更换线路或在保护规则中关闭“仅使用 IPv4 连接”';
  }
  if (detectedCode && CLAUDE_UNSUPPORTED_CODES.has(detectedCode.toUpperCase())) {
    return `Claude 暂不支持${detectedName || detectedCode}地区，请更换美国、日本、新加坡或英国线路`;
  }
  const msg = (rawError || '').trim();
  if (!msg) return '线路连通性检查未通过，请点击重测或更换其他线路';
  if (msg.includes('不一致') || msg.includes('分流')) {
    return '访问 Claude 的实际地区与线路所在国不一致，请更换无特殊分流的稳定线路';
  }
  if (msg.includes('超时') || msg.includes('不可达') || msg.includes('ECONN') || msg.includes('socket') || msg.includes('连接')) {
    return '无法通过当前线路连接网络，请检查 Clash Verge 订阅或更换线路';
  }
  if (msg.includes('尚未获取') || msg.includes('未完成')) {
    return '线路地区核验尚未完成，请点击重测或更换其他线路';
  }
  return msg;
}
