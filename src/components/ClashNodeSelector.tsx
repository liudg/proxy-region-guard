import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpDown, Check, Crosshair, Layers, Search, X } from 'lucide-react';
import { buildNodeSearchText, getShortCountryNameZh, inferNodeCountryCode, matchesNodeSearchToken } from '../shared/countries';
import { makeNodePickerQualityKey } from '../shared/nodeQuality';
import { ClashProfileGroupOption, ClashProxyNodeOption, ClashRuntimeInfo, NodePickerQualityBadge, PrivateChannelId } from '../shared/types';
import { CountryFlag } from './CountryFlag';

export interface NodePickerSheetProps {
  open: boolean;
  channel: PrivateChannelId;
  appLabel: string;
  appMode?: 'claude' | 'other';
  clashInfo: ClashRuntimeInfo;
  nodeQualityIndex?: Record<string, NodePickerQualityBadge>;
  selectedNode: string | null;
  selectedProfileUid: string | null;
  boundProfileUid: string | null;
  isSwitching: boolean;
  onSelectNode: (nodeName: string | null, profileUid: string | null) => void;
  onClose: () => void;
}

interface EnrichedNodeOption { node: ClashProxyNodeOption; countryCode: string | null; searchText: string; originalIdx: number; }
interface FilteredGroup extends Omit<ClashProfileGroupOption, 'nodes'> { nodes: EnrichedNodeOption[]; filteredNodes: EnrichedNodeOption[]; }

const REGION_PRIO: Record<string, number> = { US: 1, JP: 2, SG: 3, GB: 4, DE: 5, NL: 6, FR: 7, CA: 8, AU: 9, KR: 10, TW: 11, HK: 12 };
const CLAUDE_UNSUPPORTED_REGIONS = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP']);
const delayClass = (d?: number): string => (!d || d <= 0 ? 'delay-none' : d < 180 ? 'delay-fast' : d < 420 ? 'delay-medium' : 'delay-slow');

function cmpByDelay(a: EnrichedNodeOption, b: EnrichedNodeOption): number {
  const aAlive = a.node.alive !== false, bAlive = b.node.alive !== false;
  if (aAlive !== bAlive) return aAlive ? -1 : 1;
  const aHas = Boolean(a.node.delay && a.node.delay > 0), bHas = Boolean(b.node.delay && b.node.delay > 0);
  if (aHas && bHas) return (a.node.delay as number) - (b.node.delay as number) || a.originalIdx - b.originalIdx;
  return aHas !== bHas ? (aHas ? -1 : 1) : a.originalIdx - b.originalIdx;
}

const SheetNodeRow = React.memo<{
  item: EnrichedNodeOption;
  appMode: 'claude' | 'other';
  groupUid: string;
  flatIdx: number;
  isSelected: boolean;
  isHighlighted: boolean;
  sortByDelay: boolean;
  qualityBadge?: NodePickerQualityBadge;
  onChoose: (name: string, uid: string) => void;
}>(({ item, appMode, groupUid, flatIdx, isSelected, isHighlighted, sortByDelay, qualityBadge, onChoose }) => {
  const n = item.node, isDead = n.alive === false;
  const claudeUnsupported = appMode === 'claude' && Boolean(item.countryCode && CLAUDE_UNSUPPORTED_REGIONS.has(item.countryCode));
  const qualityMeta = qualityBadge
    ? qualityBadge.level === 'hopping'
      ? { label: '反复跳 IP', cls: 'is-err', title: `近 ${qualityBadge.sampleCount} 次跳变 ${qualityBadge.ipChangeCount} 次 · ${qualityBadge.distinctIpCount} 个 IP` }
      : qualityBadge.level === 'changed'
      ? { label: '偶有变动', cls: 'is-warn', title: `近 ${qualityBadge.sampleCount} 次变动 ${qualityBadge.ipChangeCount} 次 · ${qualityBadge.distinctIpCount} 个 IP` }
      : qualityBadge.level === 'stable'
      ? { label: 'IP 稳定', cls: 'is-ok', title: `近 ${qualityBadge.sampleCount} 次出口 IP 保持一致` }
      : null
    : null;
  return (
    <div
      data-flat-idx={flatIdx}
      className={`sheet-node-row ${isSelected ? 'selected' : ''} ${isHighlighted ? 'highlighted' : ''} ${isDead || claudeUnsupported ? 'muted-node' : ''}`}
      onClick={() => onChoose(n.name, groupUid)}
    >
      {item.countryCode ? <CountryFlag code={item.countryCode} size="sm" /> : <span className="sheet-flag-spacer" />}
      <span className="sheet-node-name ellipsis" title={n.name}>{n.name}</span>
      <div className="sheet-node-meta">
        {claudeUnsupported && <span className="mac-pill-tag is-warn" title="Claude 官方通常不支持该地区">暂不支持</span>}
        {qualityMeta && <span className={`mac-pill-tag ${qualityMeta.cls}`} title={qualityMeta.title}>{qualityMeta.label}</span>}
        {isDead ? (
          <span className="sheet-delay delay-timeout">超时</span>
        ) : n.delay && n.delay > 0 ? (
          <span className={`sheet-delay ${delayClass(n.delay)}`}>{n.delay} ms</span>
        ) : sortByDelay ? (
          <span className="sheet-delay delay-none">待测速</span>
        ) : null}
        <span className="sheet-check-slot">{isSelected ? <Check size={14} /> : null}</span>
      </div>
    </div>
  );
});

export const NodePickerSheet: React.FC<NodePickerSheetProps> = React.memo(({
  open, channel, appLabel, appMode = 'other', clashInfo, nodeQualityIndex, selectedNode, selectedProfileUid,
  boundProfileUid, isSwitching, onSelectNode, onClose,
}) => {
  const [profileFilter, setProfileFilter] = useState('__all__');
  const [regionFilter, setRegionFilter] = useState('__all__');
  const [sortByDelay, setSortByDelay] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightIndex, setHighlightIndex] = useState(0);
  const [isDraggingPills, setIsDraggingPills] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const pillsBarRef = useRef<HTMLDivElement | null>(null);
  const regionBarRef = useRef<HTMLDivElement | null>(null);
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const pendingLocateRef = useRef(false);
  const dragRef = useRef({ isDown: false, startX: 0, startScrollLeft: 0, moved: false });

  const { profileGroups, availableNodes } = clashInfo;
  const totalNodeCount = availableNodes.length;

  const matchedNodeObj = useMemo(() => {
    if (!selectedNode) return undefined;
    const uid = selectedProfileUid || boundProfileUid;
    return availableNodes.find((n) => n.name === selectedNode && (!uid || n.profileUid === uid));
  }, [availableNodes, selectedNode, selectedProfileUid, boundProfileUid]);

  const effectiveProfileUid = selectedProfileUid || matchedNodeObj?.profileUid || boundProfileUid || null;

  const enrichedGroups = useMemo(() => {
    if (!open) return [];
    return profileGroups.map((g) => ({
      ...g,
      nodes: g.nodes.map((n, idx) => {
        const countryCode = inferNodeCountryCode(n.name);
        return { node: n, countryCode, searchText: buildNodeSearchText(n.name, n.type, g.name, countryCode), originalIdx: idx };
      }),
    }));
  }, [open, profileGroups]);

  const activeFilterUid = profileFilter === '__all__' || profileGroups.some((g) => g.uid === profileFilter) ? profileFilter : '__all__';
  const searchTokens = useMemo(() => (open ? searchQuery.trim().toLowerCase().split(/\s+/).filter(Boolean) : []), [open, searchQuery]);

  const queryFilteredGroups = useMemo(() => {
    if (!open) return [];
    return enrichedGroups.map((g) => ({
      ...g,
      filteredNodes: searchTokens.length === 0 ? g.nodes : g.nodes.filter((it) => searchTokens.every((tok) => matchesNodeSearchToken(it.searchText, it.countryCode, tok))),
    }));
  }, [open, enrichedGroups, searchTokens]);

  const regionOptions = useMemo(() => {
    if (!open) return [];
    const counts = new Map<string, number>();
    for (const g of queryFilteredGroups) {
      if (activeFilterUid !== '__all__' && g.uid !== activeFilterUid) continue;
      for (const it of g.filteredNodes) if (it.countryCode) counts.set(it.countryCode, (counts.get(it.countryCode) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([code, count]) => ({ code, label: getShortCountryNameZh(code), count }))
      .sort((a, b) => (REGION_PRIO[a.code] ?? 99) - (REGION_PRIO[b.code] ?? 99) || b.count - a.count || a.code.localeCompare(b.code));
  }, [open, queryFilteredGroups, activeFilterUid]);

  const activeRegionFilter = regionFilter === '__all__' || regionOptions.some((r) => r.code === regionFilter) ? regionFilter : '__all__';
  const isFiltering = searchTokens.length > 0 || activeRegionFilter !== '__all__';

  const { visibleGroups, matchedCountByUid, totalMatchedCount, flatItems } = useMemo(() => {
    const counts = new Map<string, number>();
    let total = 0;
    const vis: FilteredGroup[] = [];
    const flat: Array<{ groupUid: string; node: ClashProxyNodeOption }> = [];
    for (const g of queryFilteredGroups) {
      const regNodes = activeRegionFilter === '__all__' ? g.filteredNodes : g.filteredNodes.filter((it) => it.countryCode === activeRegionFilter);
      counts.set(g.uid, regNodes.length);
      total += regNodes.length;
      if ((activeFilterUid === '__all__' || g.uid === activeFilterUid) && regNodes.length > 0) {
        const sorted = sortByDelay ? [...regNodes].sort(cmpByDelay) : regNodes;
        vis.push({ ...g, filteredNodes: sorted });
        for (const it of sorted) flat.push({ groupUid: g.uid, node: it.node });
      }
    }
    return { visibleGroups: vis, matchedCountByUid: counts, totalMatchedCount: total, flatItems: flat };
  }, [queryFilteredGroups, activeRegionFilter, activeFilterUid, sortByDelay]);

  const findSelectedIdx = useCallback(
    () => (!selectedNode ? -1 : flatItems.findIndex((it) => it.node.name === selectedNode && (!effectiveProfileUid || it.groupUid === effectiveProfileUid))),
    [flatItems, selectedNode, effectiveProfileUid]
  );

  useEffect(() => {
    if (!open) return;
    setSearchQuery('');
    if (selectedNode) {
      setProfileFilter(effectiveProfileUid || '__all__');
      setRegionFilter('__all__');
    } else {
      setProfileFilter('__all__');
      setRegionFilter('__all__');
    }
    pendingLocateRef.current = false;
    requestAnimationFrame(() => {
      searchInputRef.current?.focus();
      const selIdx = findSelectedIdx();
      setHighlightIndex(selIdx >= 0 ? selIdx : 0);
      (pillsBarRef.current?.querySelector('.sheet-pill.active') as HTMLElement | null)?.scrollIntoView({ block: 'nearest', inline: 'center' });
      if (selIdx >= 0) (listContainerRef.current?.querySelector(`[data-flat-idx="${selIdx}"]`) as HTMLElement | null)?.scrollIntoView({ block: 'center' });
    });
  }, [open, appLabel]);

  useEffect(() => {
    if (!open || !pendingLocateRef.current) return;
    const selIdx = findSelectedIdx();
    if (selIdx >= 0) {
      pendingLocateRef.current = false;
      setHighlightIndex(selIdx);
      requestAnimationFrame(() => (listContainerRef.current?.querySelector(`[data-flat-idx="${selIdx}"]`) as HTMLElement | null)?.scrollIntoView({ behavior: 'smooth', block: 'center' }));
    }
  }, [open, flatItems, findSelectedIdx]);

  useEffect(() => {
    if (!open) return;
    const onEsc = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onEsc);
    const bindWheel = (el: HTMLElement | null) => {
      if (!el) return () => {};
      const onWheel = (e: WheelEvent) => {
        if (el.scrollWidth <= el.clientWidth) return;
        const d = Math.abs(e.deltaY) >= Math.abs(e.deltaX) ? e.deltaY : e.deltaX;
        if (d !== 0) { e.preventDefault(); e.stopPropagation(); el.scrollLeft += d; }
      };
      el.addEventListener('wheel', onWheel, { passive: false });
      return () => el.removeEventListener('wheel', onWheel);
    };
    const c1 = bindWheel(pillsBarRef.current), c2 = bindWheel(regionBarRef.current);
    return () => { window.removeEventListener('keydown', onEsc); c1(); c2(); };
  }, [open, profileGroups.length, regionOptions.length, onClose]);

  useEffect(() => {
    if (!open || pendingLocateRef.current) return;
    const selIdx = findSelectedIdx();
    setHighlightIndex(selIdx >= 0 && searchTokens.length === 0 ? selIdx : 0);
  }, [searchQuery, activeFilterUid, activeRegionFilter, sortByDelay]);

  const handleChooseItem = useCallback((name: string | null, uid: string | null) => {
    if (isSwitching) return;
    onSelectNode(name, uid);
  }, [isSwitching, onSelectNode]);

  const handleLocateSelected = () => {
    if (!selectedNode) return;
    const cur = findSelectedIdx();
    if (cur >= 0) {
      setHighlightIndex(cur);
      (listContainerRef.current?.querySelector(`[data-flat-idx="${cur}"]`) as HTMLElement | null)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      searchInputRef.current?.focus();
      return;
    }
    pendingLocateRef.current = true;
    if (activeFilterUid !== '__all__') setProfileFilter(effectiveProfileUid || '__all__');
    if (activeRegionFilter !== '__all__') setRegionFilter('__all__');
    if (searchQuery) setSearchQuery('');
    searchInputRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && flatItems.length > 0) {
      e.preventDefault();
      const next = (highlightIndex + (e.key === 'ArrowDown' ? 1 : flatItems.length - 1)) % flatItems.length;
      setHighlightIndex(next);
      (listContainerRef.current?.querySelector(`[data-flat-idx="${next}"]`) as HTMLElement | null)?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter' && flatItems[highlightIndex]) {
      e.preventDefault();
      handleChooseItem(flatItems[highlightIndex].node.name, flatItems[highlightIndex].groupUid);
    }
  };

  if (!open) return null;
  let runningFlatIdx = -1;

  return (
    <div className="mac-sheet-mask" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="mac-node-sheet" role="dialog" aria-modal="true" aria-label={`选择 ${appLabel} 线路`}>
        <div className="mac-sheet-header">
          <strong>选择 {appLabel} 线路</strong>
          <div className="mac-sheet-header-actions">
            {selectedNode && (
              <button
                type="button"
                className="mac-sheet-danger-link"
                disabled={isSwitching}
                onClick={() => handleChooseItem(null, null)}
              >
                取消绑定
              </button>
            )}
            <button type="button" className="mac-sheet-done-link" onClick={onClose}>完成</button>
          </div>
        </div>

        <div className="mac-sheet-controls">
          <div className="mac-search-field">
            <Search size={13} className="mac-search-icon" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="搜索国家或线路名称，如 日本 / 美国…"
            />
            {searchQuery && (
              <button type="button" className="mac-search-clear" onClick={() => { setSearchQuery(''); searchInputRef.current?.focus(); }} title="清空">
                <X size={12} />
              </button>
            )}
            <button
              type="button"
              className={`sheet-mini-tool ${sortByDelay ? 'active' : ''}`}
              onClick={() => { setSortByDelay((v) => !v); searchInputRef.current?.focus(); }}
              title="按延迟从低到高排序"
            >
              <ArrowUpDown size={11} /><span>延迟</span>
            </button>
            {selectedNode && (
              <button type="button" className="sheet-mini-tool" onClick={handleLocateSelected} title={`定位当前线路：${selectedNode}`}>
                <Crosshair size={11} /><span>已选</span>
              </button>
            )}
          </div>

          {profileGroups.length > 1 && (
            <div
              ref={pillsBarRef}
              className={`sheet-pills-strip ${isDraggingPills ? 'dragging' : ''}`}
              onMouseDown={(e) => { if (e.button === 0 && pillsBarRef.current) dragRef.current = { isDown: true, startX: e.clientX, startScrollLeft: pillsBarRef.current.scrollLeft, moved: false }; }}
              onMouseMove={(e) => {
                const st = dragRef.current;
                if (!st.isDown || !pillsBarRef.current) return;
                const dx = e.clientX - st.startX;
                if (!st.moved && Math.abs(dx) > 4) { st.moved = true; setIsDraggingPills(true); }
                if (st.moved) { e.preventDefault(); pillsBarRef.current.scrollLeft = st.startScrollLeft - dx; }
              }}
              onMouseUp={() => { if (dragRef.current.isDown) { dragRef.current.isDown = false; setIsDraggingPills(false); } }}
              onMouseLeave={() => { if (dragRef.current.isDown) { dragRef.current.isDown = false; setIsDraggingPills(false); } }}
              onClickCapture={(e) => { if (dragRef.current.moved) { e.preventDefault(); e.stopPropagation(); dragRef.current.moved = false; } }}
            >
              <button
                type="button"
                className={`sheet-pill ${activeFilterUid === '__all__' ? 'active' : ''}`}
                onClick={(e) => { setProfileFilter('__all__'); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
              >
                <Layers size={11} /><span>全部订阅 ({isFiltering ? `${totalMatchedCount}/${totalNodeCount}` : totalNodeCount})</span>
              </button>
              {profileGroups.map((g) => {
                const cnt = matchedCountByUid.get(g.uid) ?? g.nodeCount;
                return (
                  <button
                    type="button"
                    key={g.uid}
                    className={`sheet-pill ${activeFilterUid === g.uid ? 'active' : ''} ${isFiltering && cnt === 0 ? 'zero' : ''}`}
                    onClick={(e) => { setProfileFilter(g.uid); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
                  >
                    <span className="ellipsis">{g.name}</span>
                    <span className="sheet-pill-cnt">{isFiltering ? `${cnt}/${g.nodeCount}` : g.nodeCount}</span>
                  </button>
                );
              })}
            </div>
          )}

          {regionOptions.length > 0 && (
            <div ref={regionBarRef} className="sheet-pills-strip">
              <button
                type="button"
                className={`sheet-pill ${activeRegionFilter === '__all__' ? 'active' : ''}`}
                onClick={(e) => { setRegionFilter('__all__'); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
              >
                <span>全部地区</span>
              </button>
              {regionOptions.map((reg) => (
                <button
                  type="button"
                  key={reg.code}
                  className={`sheet-pill ${activeRegionFilter === reg.code ? 'active' : ''}`}
                  onClick={(e) => { setRegionFilter(activeRegionFilter === reg.code ? '__all__' : reg.code); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
                >
                  <span>{reg.label}</span>
                  <span className="sheet-pill-cnt">{reg.count}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="mac-sheet-list-wrap">
          <div className="mac-group mac-sheet-list" ref={listContainerRef}>
            {totalNodeCount === 0 ? (
              <div className="sheet-empty">暂未读取到 Clash Verge 订阅线路</div>
            ) : visibleGroups.length === 0 ? (
              <div className="sheet-empty">
                <span>未找到匹配线路</span>
                <div className="sheet-empty-actions">
                  {activeRegionFilter !== '__all__' && <button type="button" className="mac-link-btn" onClick={() => setRegionFilter('__all__')}>查看全部地区</button>}
                  {activeFilterUid !== '__all__' && <button type="button" className="mac-link-btn" onClick={() => setProfileFilter('__all__')}>全部订阅 ({totalMatchedCount})</button>}
                </div>
              </div>
            ) : (
              visibleGroups.map((group) => (
                <div key={group.uid} className="sheet-group-block">
                  {profileGroups.length > 1 && (
                    <div className="sheet-group-hdr">
                      <span className="ellipsis">{group.name}</span>
                      <span>{group.filteredNodes.length} 条</span>
                    </div>
                  )}
                  {group.filteredNodes.map((item) => {
                    const flatIdx = ++runningFlatIdx;
                    const isSel = selectedNode === item.node.name && (!effectiveProfileUid || effectiveProfileUid === group.uid);
                    const qualityBadge = nodeQualityIndex?.[makeNodePickerQualityKey(channel, group.uid, item.node.name)];
                    return (
                      <SheetNodeRow
                        key={`${group.uid}:::${item.node.name}`}
                        item={item}
                        appMode={appMode}
                        groupUid={group.uid}
                        flatIdx={flatIdx}
                        isSelected={isSel}
                        isHighlighted={flatIdx === highlightIndex}
                        sortByDelay={sortByDelay}
                        qualityBadge={qualityBadge}
                        onChoose={handleChooseItem}
                      />
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
});
