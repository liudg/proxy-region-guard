export type ActiveTab = 'claude' | 'dedicated' | 'settings' | 'logs';
export type FeedbackScope = 'ag' | 'claude' | 'global' | 'update';
export interface FeedbackMessage { ok: boolean; text: string; }
export type PendingAgConfirm = 'restart' | 'kill' | null;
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
