import React, { useEffect, useMemo, useState } from 'react';
import { ChevronUp, ScrollText, Trash2 } from 'lucide-react';
import { GuardEventLog } from '../../shared/types';
import { formatTime } from './dashboardTypes';

export const ActivityLogBar: React.FC<{
  logs: GuardEventLog[];
  hasUnreadWarning: boolean;
  isOpen: boolean;
  onToggleOpen: () => void;
}> = React.memo(({ logs, hasUnreadWarning, isOpen, onToggleOpen }) => {
  const latest = logs[0] ?? null;
  const dotClass = !latest
    ? 'is-idle'
    : latest.level === 'danger'
    ? 'is-err'
    : latest.level === 'warn'
    ? 'is-warn'
    : latest.level === 'success'
    ? 'is-ok'
    : 'is-info';

  return (
    <footer
      className={`mac-activity-bar ${isOpen ? 'is-open' : ''}`}
      role="button"
      tabIndex={0}
      onClick={onToggleOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onToggleOpen();
        }
      }}
      title={isOpen ? '收起运行记录' : '查看全部运行记录'}
    >
      <div className="mac-activity-preview">
        <span className={`mac-activity-dot ${dotClass}`} aria-hidden="true" />
        {latest ? (
          <>
            <span className="mac-activity-time tnum">{formatTime(latest.timestamp)}</span>
            <span className={`mac-activity-msg ellipsis level-${latest.level}`}>{latest.message}</span>
          </>
        ) : (
          <span className="mac-activity-empty">暂无运行记录</span>
        )}
      </div>

      <div className="mac-activity-trigger">
        <ScrollText size={12} />
        <span className="tnum">记录{logs.length > 0 ? ` (${logs.length})` : ''}</span>
        {hasUnreadWarning && <span className="mac-activity-unread" aria-label="有未读告警" />}
        <ChevronUp size={13} className={`mac-activity-chevron ${isOpen ? 'is-open' : ''}`} />
      </div>
    </footer>
  );
});

export const ActivityLogSheet: React.FC<{
  open: boolean;
  logs: GuardEventLog[];
  onClearLogs: () => void;
  onClose: () => void;
}> = React.memo(({ open, logs, onClearLogs, onClose }) => {
  const [filter, setFilter] = useState<'all' | 'warn'>('all');

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const warningCount = useMemo(() => logs.filter((item) => item.level === 'warn' || item.level === 'danger').length, [logs]);
  const visibleLogs = useMemo(
    () => (filter === 'warn' ? logs.filter((item) => item.level === 'warn' || item.level === 'danger') : logs),
    [logs, filter]
  );

  if (!open) return null;

  return (
    <div className="mac-sheet-mask bottom" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="mac-node-sheet mac-log-sheet" role="dialog" aria-modal="true" aria-label="运行记录">
        <div className="mac-sheet-header">
          <div className="mac-log-sheet-title">
            <strong>运行记录</strong>
            <div className="mac-seg mac-seg-compact" role="tablist" aria-label="筛选记录">
              <button
                type="button"
                role="tab"
                aria-selected={filter === 'all'}
                className={`mac-seg-item ${filter === 'all' ? 'active' : ''}`}
                onClick={() => setFilter('all')}
              >
                全部{logs.length > 0 ? ` (${logs.length})` : ''}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={filter === 'warn'}
                className={`mac-seg-item ${filter === 'warn' ? 'active' : ''}`}
                onClick={() => setFilter('warn')}
              >
                仅告警{warningCount > 0 ? ` (${warningCount})` : ''}
              </button>
            </div>
          </div>

          <div className="mac-sheet-header-actions">
            {logs.length > 0 && (
              <button type="button" className="mac-link-btn danger" onClick={onClearLogs}>
                <Trash2 size={12} /><span>清空</span>
              </button>
            )}
            <button type="button" className="mac-sheet-done-link" onClick={onClose}>完成</button>
          </div>
        </div>

        <div className="mac-log-sheet-body">
          <section className="mac-group mac-log-sheet-list">
            {visibleLogs.length === 0 ? (
              <div className="mac-logs-empty">{filter === 'warn' ? '暂无告警记录' : '暂无活动记录'}</div>
            ) : (
              visibleLogs.map((item) => (
                <div key={item.id} className={`mac-row mac-log-row level-${item.level}`}>
                  <span className="mac-log-msg">{item.message}</span>
                  <span className="mac-log-time tnum">{formatTime(item.timestamp)}</span>
                </div>
              ))
            )}
          </section>
        </div>
      </div>
    </div>
  );
});
