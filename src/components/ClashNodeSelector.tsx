import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpDown, Check, ChevronDown, ChevronUp, Crosshair, Layers, Search, X } from 'lucide-react';
import { buildNodeSearchText, getShortCountryNameZh, inferNodeCountryCode, matchesNodeSearchToken } from '../shared/countries';
import { ClashProfileGroupOption, ClashProxyNodeOption, ClashRuntimeInfo } from '../shared/types';

export interface ClashNodeSelectorProps {
  appLabel: string;
  clashInfo: ClashRuntimeInfo;
  selectedNode: string | null;
  selectedProfileUid: string | null;
  selectedProfileName: string | null;
  boundProfileUid: string | null;
  boundProfileName: string | null;
  dedicatedPort: number;
  portListening: boolean;
  isSwitching: boolean;
  onSelectNode: (nodeName: string | null, profileUid: string | null) => void;
}

interface EnrichedNodeOption { node: ClashProxyNodeOption; countryCode: string | null; searchText: string; originalIdx: number; }
interface FilteredGroup extends Omit<ClashProfileGroupOption, 'nodes'> { nodes: EnrichedNodeOption[]; filteredNodes: EnrichedNodeOption[]; }

const REGION_PRIO: Record<string, number> = { US: 1, JP: 2, SG: 3, HK: 4, TW: 5, KR: 6, GB: 7, DE: 8, NL: 9, FR: 10, CA: 11, AU: 12 };
const delayClass = (d?: number): string => (!d || d <= 0 ? 'delay-none' : d < 180 ? 'delay-fast' : d < 420 ? 'delay-medium' : 'delay-slow');

function cmpByDelay(a: EnrichedNodeOption, b: EnrichedNodeOption): number {
  const aAlive = a.node.alive !== false, bAlive = b.node.alive !== false;
  if (aAlive !== bAlive) return aAlive ? -1 : 1;
  const aHas = Boolean(a.node.delay && a.node.delay > 0), bHas = Boolean(b.node.delay && b.node.delay > 0);
  if (aHas && bHas) return (a.node.delay as number) - (b.node.delay as number) || a.originalIdx - b.originalIdx;
  return aHas !== bHas ? (aHas ? -1 : 1) : a.originalIdx - b.originalIdx;
}

const NodeRow = React.memo<{
  item: EnrichedNodeOption;
  groupUid: string;
  groupIsActive: boolean;
  flatIdx: number;
  isSelected: boolean;
  isHighlighted: boolean;
  sortByDelay: boolean;
  onChoose: (name: string, uid: string) => void;
}>(({ item, groupUid, groupIsActive, flatIdx, isSelected, isHighlighted, sortByDelay, onChoose }) => {
  const n = item.node, isDead = n.alive === false;
  return (
    <div
      data-flat-idx={flatIdx}
      className={`node-option-item ${isSelected ? 'selected' : ''} ${isHighlighted ? 'highlighted' : ''} ${isDead ? 'dead-node' : ''}`}
      onClick={() => onChoose(n.name, groupUid)}
    >
      <span className="node-check-col">{isSelected ? <Check size={13} /> : null}</span>
      {item.countryCode && <span className="node-region-tag" title={`识别地区: ${getShortCountryNameZh(item.countryCode)} (${item.countryCode})`}>{item.countryCode}</span>}
      <span className="node-option-name ellipsis" title={n.name}>{n.name}</span>
      <div className="node-option-badges">
        <span className="node-proto-pill">{n.type.toUpperCase()}</span>
        {isDead ? (
          <span className="node-delay-pill delay-timeout" title="最近一次 Clash 测速超时或不可用">超时</span>
        ) : n.delay && n.delay > 0 ? (
          <span className={`node-delay-pill ${delayClass(n.delay)}`}>{n.delay}ms</span>
        ) : sortByDelay ? (
          <span className="node-delay-pill delay-untested" title={groupIsActive ? '该节点暂无 Clash 测速记录' : '未激活订阅组节点，绑定后将由专属通道自动测速'}>未测速</span>
        ) : null}
      </div>
    </div>
  );
});

export const ClashNodeSelector: React.FC<ClashNodeSelectorProps> = React.memo(({
  appLabel, clashInfo, selectedNode, selectedProfileUid, selectedProfileName,
  boundProfileUid, boundProfileName, dedicatedPort, portListening, isSwitching, onSelectNode,
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const [profileFilter, setProfileFilter] = useState('__all__');
  const [regionFilter, setRegionFilter] = useState('__all__');
  const [sortByDelay, setSortByDelay] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightIndex, setHighlightIndex] = useState(0);
  const [isDraggingPills, setIsDraggingPills] = useState(false);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const pillsBarRef = useRef<HTMLDivElement | null>(null);
  const regionBarRef = useRef<HTMLDivElement | null>(null);
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const pendingLocateRef = useRef(false);
  const dragRef = useRef({ isDown: false, startX: 0, startScrollLeft: 0, moved: false });

  const { profileGroups, availableNodes } = clashInfo;
  const totalNodeCount = availableNodes.length;
  const isDisabled = isSwitching || (totalNodeCount === 0 && !selectedNode);

  const matchedNodeObj = useMemo(() => {
    if (!selectedNode) return undefined;
    const uid = selectedProfileUid || boundProfileUid;
    return availableNodes.find((n) => n.name === selectedNode && (!uid || n.profileUid === uid));
  }, [availableNodes, selectedNode, selectedProfileUid, boundProfileUid]);

  const effectiveProfileUid = selectedProfileUid || matchedNodeObj?.profileUid || boundProfileUid || null;
  const effectiveProfileName = selectedProfileName || matchedNodeObj?.profileName || boundProfileName || null;
  const isSelectedProfileActive = useMemo(() => {
    if (!effectiveProfileUid) return true;
    const grp = profileGroups.find((g) => g.uid === effectiveProfileUid);
    return grp ? grp.isActive : !clashInfo.activeProfileUid || effectiveProfileUid === clashInfo.activeProfileUid;
  }, [effectiveProfileUid, profileGroups, clashInfo.activeProfileUid]);

  // Gate heavy enrichment & search blob indexing strictly on isOpen!
  const enrichedGroups = useMemo(() => {
    if (!isOpen) return [];
    return profileGroups.map((g) => ({
      ...g,
      nodes: g.nodes.map((n, idx) => {
        const countryCode = inferNodeCountryCode(n.name);
        return { node: n, countryCode, searchText: buildNodeSearchText(n.name, n.type, g.name, countryCode), originalIdx: idx };
      }),
    }));
  }, [isOpen, profileGroups]);

  const activeFilterUid = profileFilter === '__all__' || profileGroups.some((g) => g.uid === profileFilter) ? profileFilter : '__all__';
  const searchTokens = useMemo(() => (isOpen ? searchQuery.trim().toLowerCase().split(/\s+/).filter(Boolean) : []), [isOpen, searchQuery]);

  const queryFilteredGroups = useMemo(() => {
    if (!isOpen) return [];
    return enrichedGroups.map((g) => ({
      ...g,
      filteredNodes: searchTokens.length === 0 ? g.nodes : g.nodes.filter((it) => searchTokens.every((tok) => matchesNodeSearchToken(it.searchText, it.countryCode, tok))),
    }));
  }, [isOpen, enrichedGroups, searchTokens]);

  const regionOptions = useMemo(() => {
    if (!isOpen) return [];
    const counts = new Map<string, number>();
    for (const g of queryFilteredGroups) {
      if (activeFilterUid !== '__all__' && g.uid !== activeFilterUid) continue;
      for (const it of g.filteredNodes) if (it.countryCode) counts.set(it.countryCode, (counts.get(it.countryCode) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([code, count]) => ({ code, label: getShortCountryNameZh(code), count }))
      .sort((a, b) => b.count - a.count || (REGION_PRIO[a.code] ?? 99) - (REGION_PRIO[b.code] ?? 99) || a.code.localeCompare(b.code));
  }, [isOpen, queryFilteredGroups, activeFilterUid]);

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
    if (!isOpen) return;
    const selIdx = findSelectedIdx();
    setHighlightIndex(selIdx >= 0 ? selIdx : 0);
    pendingLocateRef.current = false;
    requestAnimationFrame(() => {
      searchInputRef.current?.focus();
      (pillsBarRef.current?.querySelector('.profile-filter-pill.active') as HTMLElement | null)?.scrollIntoView({ block: 'nearest', inline: 'center' });
      if (selIdx >= 0) (listContainerRef.current?.querySelector(`[data-flat-idx="${selIdx}"]`) as HTMLElement | null)?.scrollIntoView({ block: 'center' });
    });
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen || !pendingLocateRef.current) return;
    const selIdx = findSelectedIdx();
    if (selIdx >= 0) {
      pendingLocateRef.current = false;
      setHighlightIndex(selIdx);
      requestAnimationFrame(() => (listContainerRef.current?.querySelector(`[data-flat-idx="${selIdx}"]`) as HTMLElement | null)?.scrollIntoView({ behavior: 'smooth', block: 'center' }));
    }
  }, [isOpen, flatItems, findSelectedIdx]);

  useEffect(() => {
    if (!isOpen) return;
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
    const onOutside = (e: MouseEvent) => { if (containerRef.current && !containerRef.current.contains(e.target as Node)) setIsOpen(false); };
    document.addEventListener('mousedown', onOutside);
    return () => { c1(); c2(); document.removeEventListener('mousedown', onOutside); };
  }, [isOpen, profileGroups.length, regionOptions.length]);

  useEffect(() => {
    if (!isOpen || pendingLocateRef.current) return;
    const selIdx = findSelectedIdx();
    setHighlightIndex(selIdx >= 0 && searchTokens.length === 0 ? selIdx : 0);
  }, [searchQuery, activeFilterUid, activeRegionFilter, sortByDelay]);

  const handleChooseItem = useCallback((name: string, uid: string | null) => {
    setIsOpen(false); setSearchQuery(''); onSelectNode(name, uid);
  }, [onSelectNode]);

  const handleOpenPanel = () => {
    if (isDisabled) return;
    if (selectedNode) {
      if (profileFilter !== '__all__' && effectiveProfileUid && profileFilter !== effectiveProfileUid) setProfileFilter(effectiveProfileUid);
      if (regionFilter !== '__all__') setRegionFilter('__all__');
    }
    setIsOpen(true);
  };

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
    if (e.key === 'Escape') { e.preventDefault(); setIsOpen(false); }
    else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && flatItems.length > 0) {
      e.preventDefault();
      const next = (highlightIndex + (e.key === 'ArrowDown' ? 1 : flatItems.length - 1)) % flatItems.length;
      setHighlightIndex(next);
      (listContainerRef.current?.querySelector(`[data-flat-idx="${next}"]`) as HTMLElement | null)?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter' && flatItems[highlightIndex]) {
      e.preventDefault();
      handleChooseItem(flatItems[highlightIndex].node.name, flatItems[highlightIndex].groupUid);
    }
  };

  let runningFlatIdx = -1;

  return (
    <div className="clash-node-selector-wrap" ref={containerRef}>
      <div className={`node-combobox ${isOpen ? 'open' : ''} ${isDisabled ? 'disabled' : ''}`}>
        {!isOpen ? (
          <div className="node-combobox-trigger" onClick={handleOpenPanel} role="button" tabIndex={isDisabled ? -1 : 0} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleOpenPanel(); } }}>
            {selectedNode ? (
              <div className="selected-node-summary">
                {effectiveProfileName && (
                  <span className={`selected-profile-pill ${isSelectedProfileActive ? 'active-prof' : 'cross-prof'}`} title={`归属订阅组: ${effectiveProfileName}`}>
                    {isSelectedProfileActive ? '🟢' : '📦'} {effectiveProfileName}
                  </span>
                )}
                <span className="selected-node-name ellipsis" title={selectedNode}>{selectedNode}</span>
                {matchedNodeObj ? <span className="node-proto-pill">{matchedNodeObj.type.toUpperCase()}</span> : <span className="node-proto-pill cached">已缓存定义</span>}
                {matchedNodeObj?.alive === false ? (
                  <span className="node-delay-pill delay-timeout" title="最近一次 Clash 测速超时或不可用">超时</span>
                ) : matchedNodeObj?.delay && matchedNodeObj.delay > 0 ? (
                  <span className={`node-delay-pill ${delayClass(matchedNodeObj.delay)}`}>{matchedNodeObj.delay}ms</span>
                ) : null}
              </div>
            ) : (
              <div className="unselected-node-placeholder">
                <Search size={14} className="placeholder-search-icon" />
                <span>{totalNodeCount > 0 ? '搜索或选择代理节点...' : '未读取到本地订阅节点'}</span>
              </div>
            )}
            <div className="node-combobox-actions">
              {selectedNode && (
                <button type="button" className="btn-inline-clear-node" disabled={isSwitching} onClick={(e) => { e.stopPropagation(); handleChooseItem(null as unknown as string, null); }} title={`取消 ${appLabel} 专属节点绑定`}>
                  <X size={13} />
                </button>
              )}
              <span className="combobox-chevron"><ChevronDown size={15} /></span>
            </div>
          </div>
        ) : (
          <div className="node-combobox-search-header">
            <Search size={14} className="active-search-icon" />
            <input ref={searchInputRef} type="text" className="combobox-live-input" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} onKeyDown={handleKeyDown} placeholder="搜索国家、缩写或协议，如 美国 vless / jp 01..." />
            {searchQuery && <button type="button" className="btn-clear-query" onClick={() => { setSearchQuery(''); searchInputRef.current?.focus(); }} title="清空搜索词"><X size={13} /></button>}
            <div className="search-header-tools">
              <button type="button" className={`btn-header-tool ${sortByDelay ? 'active' : ''}`} onClick={() => { setSortByDelay((v) => !v); searchInputRef.current?.focus(); }} title={sortByDelay ? '当前已按延迟从低到高排序（点击恢复订阅默认顺序）' : '按测速延迟从低到高排序（优先排布低延迟可用节点）'}>
                <ArrowUpDown size={12} /><span>延迟排序</span>
              </button>
              {selectedNode && <button type="button" className="btn-header-tool" onClick={handleLocateSelected} title={`快速定位到当前已选节点: ${selectedNode}`}><Crosshair size={12} /><span>定位已选</span></button>}
            </div>
            <button type="button" className="btn-collapse-dropdown" onClick={() => setIsOpen(false)} title="收起列表 (Esc)"><ChevronUp size={15} /></button>
          </div>
        )}

        {isOpen && (
          <div className="node-dropdown-panel">
            {profileGroups.length > 1 && (
              <div
                ref={pillsBarRef}
                className={`profile-pills-bar ${isDraggingPills ? 'dragging' : ''}`}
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
                <button type="button" className={`profile-filter-pill ${activeFilterUid === '__all__' ? 'active' : ''}`} onClick={(e) => { setProfileFilter('__all__'); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}>
                  <Layers size={12} /><span>全部订阅 ({isFiltering ? `${totalMatchedCount}/${totalNodeCount}` : totalNodeCount})</span>
                </button>
                {profileGroups.map((g) => {
                  const cnt = matchedCountByUid.get(g.uid) ?? g.nodeCount, bound = Boolean(selectedNode) && effectiveProfileUid === g.uid;
                  return (
                    <button
                      type="button" key={g.uid}
                      className={`profile-filter-pill ${activeFilterUid === g.uid ? 'active' : ''} ${isFiltering && cnt === 0 ? 'zero-match' : ''} ${bound ? 'bound-group' : ''}`}
                      onClick={(e) => { setProfileFilter(g.uid); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
                      title={`${g.isActive ? 'Clash 当前激活订阅' : '独立订阅组'}: ${g.name}${bound ? '（含当前已选节点）' : ''}`}
                    >
                      <span className="prof-dot">{g.isActive ? '🟢' : '📦'}</span>
                      <span className="ellipsis">{g.name}</span>
                      <span className="prof-count">{isFiltering ? `${cnt}/${g.nodeCount}` : g.nodeCount}</span>
                    </button>
                  );
                })}
              </div>
            )}

            {regionOptions.length > 0 && (
              <div ref={regionBarRef} className="region-pills-bar">
                <button type="button" className={`region-filter-pill ${activeRegionFilter === '__all__' ? 'active' : ''}`} onClick={(e) => { setRegionFilter('__all__'); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}>
                  <span>全部地区</span>
                </button>
                {regionOptions.map((reg) => (
                  <button
                    type="button" key={reg.code}
                    className={`region-filter-pill ${activeRegionFilter === reg.code ? 'active' : ''}`}
                    onClick={(e) => { setRegionFilter(activeRegionFilter === reg.code ? '__all__' : reg.code); e.currentTarget.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' }); searchInputRef.current?.focus(); }}
                    title={`仅筛选 ${reg.label} (${reg.code}) 节点 · 共 ${reg.count} 个`}
                  >
                    <span className="region-pill-code">{reg.code}</span><span>{reg.label}</span><span className="region-pill-count">{reg.count}</span>
                  </button>
                ))}
              </div>
            )}

            <div className="node-dropdown-list" ref={listContainerRef}>
              {visibleGroups.length === 0 ? (
                <div className="node-dropdown-empty">
                  <span>未找到匹配{searchQuery ? <> “<strong>{searchQuery}</strong>”</> : null}{activeRegionFilter !== '__all__' ? <> [<strong>{getShortCountryNameZh(activeRegionFilter)}</strong>]</> : null} 的节点</span>
                  <div className="empty-filter-actions">
                    {activeRegionFilter !== '__all__' && <button type="button" className="btn-reset-filter" onClick={() => setRegionFilter('__all__')}>清除地区筛选</button>}
                    {activeFilterUid !== '__all__' && <button type="button" className="btn-reset-filter" onClick={() => setProfileFilter('__all__')}>在全部订阅组中搜索 ({totalMatchedCount})</button>}
                  </div>
                </div>
              ) : (
                visibleGroups.map((group) => (
                  <div key={group.uid} className="node-group-section">
                    <div className="node-group-header">
                      <span className="group-status-tag">{group.isActive ? '🟢 Clash当前激活' : '📦 独立订阅组'}</span>
                      <span className="group-title-name ellipsis">{group.name}</span>
                      <span className="group-node-count">{group.filteredNodes.length}{group.filteredNodes.length !== group.nodeCount ? ` / ${group.nodeCount}` : ''} 个节点</span>
                    </div>
                    {group.filteredNodes.map((item) => {
                      const flatIdx = ++runningFlatIdx;
                      const isSel = selectedNode === item.node.name && (!effectiveProfileUid || effectiveProfileUid === group.uid);
                      return (
                        <NodeRow
                          key={`${group.uid}:::${item.node.name}`}
                          item={item} groupUid={group.uid} groupIsActive={group.isActive}
                          flatIdx={flatIdx} isSelected={isSel} isHighlighted={flatIdx === highlightIndex}
                          sortByDelay={sortByDelay} onChoose={handleChooseItem}
                        />
                      );
                    })}
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      {selectedNode && (
        <div className="dedicated-port-status">
          <span className={`port-dot ${portListening ? 'listening' : 'not-listening'}`} />
          <span>专属端口：<code>127.0.0.1:{dedicatedPort}</code></span>
          <span className="port-bind-tag" title={effectiveProfileName ? `${effectiveProfileName} / ${selectedNode}` : selectedNode}>
            {isSwitching ? '正在绑定节点...' : portListening ? `已锁定 [${effectiveProfileName ? `${effectiveProfileName} / ` : ''}${selectedNode}]` : '端口未就绪'}
          </span>
        </div>
      )}
    </div>
  );
});
