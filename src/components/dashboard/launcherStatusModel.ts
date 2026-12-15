import { getCountryNameZh, GOOGLE_RESTRICTED_CODES, isValidIsoCountryCode } from '../../shared/countries';
import { getTargetServiceVerificationError } from '../../shared/probeValidation';
import { AppStateSnapshot, ProbeResult } from '../../shared/types';
import { formatTime, humanizeClaudeLineIssue } from './dashboardTypes';

export type StatusTone = 'idle' | 'ok' | 'warn' | 'err' | 'checking';
export type CheckItemState = 'ok' | 'warn' | 'err' | 'checking' | 'muted';

export interface StatusCheckItem {
  key: string;
  value: string;
  state: CheckItemState;
  title?: string;
}

export interface HeroStatusModel {
  tone: StatusTone;
  badgeText: string;
  title: string;
  description: string;
  flagCode: string | null;
  iconKind: 'flag' | 'brand' | 'checking' | 'fluctuate' | 'error';
  exitIp: string | null;
  exitIpLocked?: boolean;
  hoppingIpAlert?: { sampleCount: number; ipChangeCount: number; distinctIpCount: number } | null;
  checks: [StatusCheckItem, StatusCheckItem, StatusCheckItem];
  actionKind:
    | 'select-node'
    | 'checking'
    | 'align-tz'
    | 'reconnect-kernel'
    | 'replace-or-reprobe'
    | 'launch-ready'
    | 'running'
    | 'running-fluctuate'
    | 'running-unproxied'
    | 'running-unproxied-risky'
    | 'risky-launch'
    | 'no-desktop'
    | 'reprobe-only';
}

export interface AntigravityGoogleIssueDetail {
  severity: 'restricted' | 'unconfirmed' | 'notice';
  badge: string;
  title: string;
  description: string;
  confirmTitle: string;
  confirmMessage: string;
  isMismatch: boolean;
  isAiUnsupported: boolean;
  googleRegionLabel: string;
  googleRegionState: CheckItemState;
  aiServiceLabel: string;
  aiServiceState: CheckItemState;
}

const CLAUDE_UNSUPPORTED_CODES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP']);
const SHORT_TZ_CITY_HINTS = ['北京', '东京', '新加坡', '首尔', '台北', '香港', '伦敦', '巴黎', '柏林', '悉尼', '莫斯科', '新德里', '曼谷', '太平洋', '东部', '中部', '山地'] as const;

export function formatShortTimeZone(displayName: string | null | undefined): string {
  const raw = (displayName || '').trim();
  if (!raw) return '未读取';
  const match = raw.match(/\(UTC([+-]\d{2}):(\d{2})\)\s*(.*)/i);
  if (!match) return raw.length > 14 ? `${raw.slice(0, 13)}…` : raw;

  const sign = match[1][0];
  const hours = String(Number(match[1].slice(1)));
  const mins = match[2];
  const utc = hours === '0' && mins === '00' ? 'UTC+0' : mins === '00' ? `UTC${sign}${hours}` : `UTC${sign}${hours}:${mins}`;
  const rest = match[3].trim();
  if (!rest) return utc;

  const matchedCity = SHORT_TZ_CITY_HINTS.find((city) => rest.includes(city));
  if (matchedCity) return `${matchedCity} (${utc})`;

  const firstPart = rest.split(/[，,、/]/)[0]?.replace(/\s*\([^)]*\)\s*/g, '').trim();
  if (firstPart && firstPart.length <= 6) return `${firstPart} (${utc})`;
  return utc;
}

export function sanitizeUserReason(raw: string | null | undefined, fallback: string): string {
  const text = (raw || '').trim();
  if (!text) return fallback;
  return text
    .replace(/https?:\/\/claude\.ai\/cdn-cgi\/trace[：:]\s*/gi, 'Claude 地区检测失败：')
    .replace(/离线库为/g, '线路出口为')
    .replace(/离线库归属为/g, '归属为')
    .replace(/NotebookLM\s*判定/g, 'Google AI 服务判定')
    .replace(/私有代理内核|私有内核/g, '本地专属通道');
}

export function humanizeKernelError(raw: string | null | undefined): string {
  const cleaned = sanitizeUserReason(raw, '');
  if (!cleaned) return '本地专属通道未能正常启动，请点击重新连接或在设置中检查端口占用。';
  if (cleaned.includes('占用')) return `${cleaned}，请重新连接或在设置中更换本地端口。`;
  return cleaned;
}

export function humanizeAgProbeError(raw: string | null | undefined): string {
  const msg = sanitizeUserReason(raw, '');
  if (!msg) return '无法通过当前线路连接海外网络，请重测或更换其他可用线路。';
  if (msg.includes('超时') || msg.includes('ETIMEDOUT') || msg.includes('Timeout')) {
    return '连接当前线路超时，该节点可能暂时不可用，请重测或更换线路。';
  }
  if (msg.includes('拒绝连接') || msg.includes('ECONNREFUSED')) {
    return '本地专属通道拒绝连接，请尝试重新连接或更换线路。';
  }
  if (msg.includes('DNS') || msg.includes('ENOTFOUND')) {
    return '线路域名解析失败，请检查网络连接或更换其他线路。';
  }
  return msg;
}

export function describeAntigravityGoogleIssue(
  probe: ProbeResult | null | undefined,
  options: { runningProxied?: boolean; isRestart?: boolean } = {}
): AntigravityGoogleIssueDetail | null {
  if (!probe) return null;
  const hasIssue = Boolean(probe.regionMismatchDetail || probe.googleAiSupported === false);
  if (!hasIssue) return null;

  const baseCode = isValidIsoCountryCode(probe.countryCode) ? probe.countryCode.toUpperCase() : null;
  const baseName = probe.countryName || (baseCode ? getCountryNameZh(baseCode) : '当前');
  const googleCode = isValidIsoCountryCode(probe.googleCountryCode) ? probe.googleCountryCode.toUpperCase() : null;
  const googleName = probe.googleCountryName || (googleCode ? getCountryNameZh(googleCode) : null);
  const isMismatch = Boolean(baseCode && googleCode && googleCode !== baseCode);
  const isAiUnsupported = probe.googleAiSupported === false;
  const isCommonRecommended = baseCode === 'JP' || baseCode === 'US' || baseCode === 'SG';
  const verb = options.isRestart ? '重启' : '启动';

  const isGoogleRestricted = Boolean(googleCode && GOOGLE_RESTRICTED_CODES.has(googleCode));
  const googleRegionLabel = isMismatch && googleName
    ? `${googleName}（不一致）`
    : isGoogleRestricted && googleName
    ? `${googleName}（受限）`
    : googleName
    ? `${googleName}（一致）`
    : '未识别';
  const googleRegionState: CheckItemState = isMismatch || isGoogleRestricted ? 'warn' : googleName ? 'ok' : 'muted';
  const aiServiceLabel = isAiUnsupported ? '不受支持' : probe.googleAiSupported === true ? '可用' : '待确认';
  const aiServiceState: CheckItemState = isAiUnsupported ? 'warn' : probe.googleAiSupported === true ? 'ok' : 'muted';

  if (isMismatch && googleName) {
    const aiTail = isAiUnsupported ? '，且 Google AI 服务不支持该地区' : '';
    const isGoogleCn = googleCode === 'CN';
    if (isGoogleCn || isAiUnsupported || isGoogleRestricted) {
      const cnTag = isGoogleCn ? '（疑似送中节点）' : '';
      return {
        severity: 'restricted',
        badge: options.runningProxied ? '运行中 · 地区受限' : '地区受限 · 建议换线',
        title: `${baseName}线路被 Google 识别为${googleName}`,
        description: `线路出口为${baseName}，但 Google 实际识别为${googleName}${aiTail}${cnTag}，建议更换干净线路。`,
        confirmTitle: `仍要使用受限线路${verb}？`,
        confirmMessage: `当前${baseName}线路被 Google 实际识别为${googleName}${aiTail}，强行${verb}可能导致登录失败或服务不可用${options.isRestart ? '（重启前请先保存未保存内容）' : ''}。建议先更换线路。`,
        isMismatch,
        isAiUnsupported,
        googleRegionLabel,
        googleRegionState,
        aiServiceLabel,
        aiServiceState,
      };
    }
    const aiConfirmedOk = probe.googleAiSupported === true;
    return {
      severity: 'notice',
      badge: options.runningProxied ? '运行中 · 地区有差异' : '地区有差异 · 可留意',
      title: `${baseName}线路被 Google 识别为${googleName}`,
      description: `线路出口为${baseName}，Google 实际识别为${googleName}，${aiConfirmedOk ? '当前 AI 服务可用' : '当前 AI 服务状态待确认'}（常见于广播 IP 或跨区路由），如遇异常可更换线路。`,
      confirmTitle: `使用地区有差异的线路${verb}？`,
      confirmMessage: `当前${baseName}线路被 Google 识别为${googleName}（${aiConfirmedOk ? 'AI 服务可用' : 'AI 服务待确认'}），通常来自广播 IP 或跨区路由${options.isRestart ? '（重启前请先保存未保存内容）' : ''}。确认继续${verb}吗？`,
      isMismatch,
      isAiUnsupported,
      googleRegionLabel,
      googleRegionState,
      aiServiceLabel,
      aiServiceState,
    };
  }

  if (isAiUnsupported) {
    const title = isCommonRecommended
      ? `该${baseName}线路不受 Google AI 支持`
      : `${baseName}地区不受 Google AI 支持`;
    const description = isCommonRecommended
      ? `出口${googleName ? `与 Google 识别均为${baseName}` : `位于${baseName}`}，但当前出口 IP 被 Google AI 判定不受支持，建议更换其他节点。`
      : `Google AI 服务不支持${googleName || baseName}地区，建议更换美国、日本或新加坡线路。`;
    return {
      severity: 'restricted',
      badge: options.runningProxied ? '运行中 · 服务受限' : '服务受限 · 建议换线',
      title,
      description,
      confirmTitle: `仍要使用受限线路${verb}？`,
      confirmMessage: `${description}${options.isRestart ? '重启前请先保存未保存内容。' : ''}确认仍要继续${verb}吗？`,
      isMismatch,
      isAiUnsupported,
      googleRegionLabel,
      googleRegionState,
      aiServiceLabel,
      aiServiceState,
    };
  }

  const fallbackDesc = sanitizeUserReason(probe.regionMismatchDetail, 'Google 地区检测未通过，建议更换其他可用海外线路。');
  const regionUnconfirmed = !baseCode && !googleCode;
  return {
    severity: regionUnconfirmed ? 'unconfirmed' : 'restricted',
    badge: regionUnconfirmed
      ? (options.runningProxied ? '运行中 · 地区未确认' : '地区未确认 · 建议重测')
      : (options.runningProxied ? '运行中 · 地区受限' : '地区受限 · 建议换线'),
    title: regionUnconfirmed
      ? '未能确认线路出口与 Google 地区'
      : isGoogleRestricted && googleName ? `${googleName}地区受 Google 限制` : `${baseName}线路地区校验异常`,
    description: fallbackDesc,
    confirmTitle: regionUnconfirmed ? `仍要使用地区未确认的线路${verb}？` : `仍要使用受限线路${verb}？`,
    confirmMessage: `${fallbackDesc}${options.isRestart ? '重启前请先保存未保存内容。' : ''}确认仍要继续${verb}吗？`,
    isMismatch,
    isAiUnsupported,
    googleRegionLabel,
    googleRegionState,
    aiServiceLabel,
    aiServiceState,
  };
}

export function buildClaudeHeroModel(
  state: AppStateSnapshot,
  options: { isSwitchingNode: boolean }
): HeroStatusModel {
  const { config, winLocale, claudeState, privateChannels } = state;
  const kernel = privateChannels.claude;
  const probe = claudeState.nodeProbe;
  const claudeVerificationError = probe ? getTargetServiceVerificationError(probe, 'claude') : null;
  const fallbackCode = probe
    ? [probe.claudeTraceCountryCode, probe.claudeTraceLoc, probe.countryCode].find(isValidIsoCountryCode)?.toUpperCase() ?? null
    : null;
  const unexpectedIpv6 = Boolean(config.claudeForceIpv4 && probe?.claudeTraceIp?.includes(':'));
  const lineVerified = Boolean(claudeState.proxyCountryCode && config.selectedClashNode && !claudeVerificationError && !unexpectedIpv6);
  const needsTimezoneAlign = Boolean(lineVerified && (!claudeState.winRegionMatched || !claudeState.winTimeZoneMatched));
  const isProbingInitial = Boolean(config.selectedClashNode && (claudeState.isProbingNode || options.isSwitchingNode) && !probe && !claudeState.nodeProbeError);
  const desktopInstalled = Boolean(claudeState.detectedExePath || claudeState.desktopRunning);
  const exitIp = claudeState.lockedSessionIp || probe?.claudeTraceIp || probe?.ip || null;
  const exitIpLocked = Boolean(claudeState.running && claudeState.lockedSessionIp);
  const quality = claudeState.nodeQuality;
  const hoppingIpAlert =
    quality && quality.level === 'hopping'
      ? { sampleCount: quality.sampleCount, ipChangeCount: quality.ipChangeCount, distinctIpCount: quality.distinctIpCount }
      : null;
  const winRegionLabel = winLocale.readError ? '读取失败' : (winLocale.regionName || '未知');
  const winTzShort = winLocale.readError ? '读取失败' : formatShortTimeZone(winLocale.timeZoneDisplayName);
  const winTzTitle = winLocale.readError || winLocale.timeZoneDisplayName;
  const latencySuffix = probe ? ` · ${probe.latencyMs} ms` : '';

  if (!config.selectedClashNode) {
    return {
      tone: 'idle',
      badgeText: '待配置 · 尚未选择线路',
      title: '请先选择一条专属海外线路',
      description: '选定美国、日本、新加坡或英国线路后，将自动核验出口并引导对齐电脑时区。',
      flagCode: null,
      iconKind: 'brand',
      exitIp: null,
      checks: [
        { key: '出口与实测', value: '未选择', state: 'muted' },
        { key: '电脑区域', value: winRegionLabel, state: 'muted', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'muted', title: winTzTitle },
      ],
      actionKind: 'select-node',
    };
  }

  if (claudeState.verificationFailure) {
    const startedAt = formatTime(claudeState.verificationFailure.startedAt);
    const lastOk = claudeState.lastVerificationSuccessAt ? ` · 上次通过 ${formatTime(claudeState.lastVerificationSuccessAt)}` : '';
    const detail = sanitizeUserReason(claudeState.verificationFailure.reason, '检测请求短暂超时');
    return {
      tone: 'warn',
      badgeText: '运行中 · 线路波动复核',
      title: '线路短暂波动，当前会话已保留',
      description: `${startedAt} 起每 5 秒自动复核（${detail}${lastOk}），确认违规才会暂停。`,
      flagCode: claudeState.proxyCountryCode || fallbackCode,
      iconKind: 'fluctuate',
      exitIp,
      exitIpLocked,
      checks: [
        { key: '出口复核', value: '每 5 秒重试中', state: 'warn', title: detail },
        { key: '电脑区域', value: winRegionLabel, state: claudeState.winRegionMatched ? 'ok' : 'warn', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: claudeState.winTimeZoneMatched ? 'ok' : 'warn', title: winTzTitle },
      ],
      actionKind: 'running-fluctuate',
    };
  }

  if (!claudeState.running && (isProbingInitial || kernel.phase === 'starting' || kernel.phase === 'recovering')) {
    const recovering = kernel.phase === 'recovering';
    return {
      tone: 'checking',
      badgeText: recovering ? '重连中 · 暂不可启动' : '检测中 · 暂不可启动',
      title: recovering ? '专属通道断开，正在自动重连…' : '正在核验线路与系统环境…',
      description: recovering
        ? `正在尝试自动重连（第 ${kernel.restartAttempts}/3 次），恢复后将自动重新核验出口。`
        : '正在核验出口连通性、Claude 实际识别地区及电脑时区匹配状态。',
      flagCode: null,
      iconKind: 'checking',
      exitIp: null,
      checks: [
        { key: '出口与实测', value: recovering ? '重连中…' : '核验中…', state: 'checking' },
        { key: '电脑区域', value: winRegionLabel, state: 'muted', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'muted', title: winTzTitle },
      ],
      actionKind: 'checking',
    };
  }

  if (!claudeState.running && (kernel.phase === 'error' || Boolean(kernel.verificationError))) {
    const desc = humanizeKernelError(kernel.verificationError || kernel.error || claudeState.guardBlockReason);
    return {
      tone: 'err',
      badgeText: '不可启动 · 专属通道异常',
      title: '本地专属通道未就绪',
      description: desc,
      flagCode: null,
      iconKind: 'error',
      exitIp: null,
      checks: [
        { key: '专属通道', value: '未就绪', state: 'err', title: desc },
        { key: '电脑区域', value: winRegionLabel, state: 'muted', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'muted', title: winTzTitle },
      ],
      actionKind: 'reconnect-kernel',
    };
  }

  if (!claudeState.running && winLocale.readError) {
    const desc = `无法读取电脑区域或时区（${winLocale.readError}），确认前已暂停启动以防跨区暴露。`;
    return {
      tone: 'err',
      badgeText: '不可启动 · 无法读取时区',
      title: '无法读取电脑系统区域或时区',
      description: desc,
      flagCode: claudeState.proxyCountryCode || fallbackCode,
      iconKind: claudeState.proxyCountryCode ? 'flag' : 'error',
      exitIp,
      checks: [
        {
          key: '出口与实测',
          value: lineVerified ? `${claudeState.proxyCountryName || '海外'}（通过）` : '待复核',
          state: lineVerified ? 'ok' : 'muted',
        },
        { key: '电脑区域', value: '读取失败', state: 'err', title: winLocale.readError },
        { key: '电脑时区', value: '读取失败', state: 'err', title: winLocale.readError },
      ],
      actionKind: 'reprobe-only',
    };
  }

  if (!claudeState.running && needsTimezoneAlign) {
    const targetName = claudeState.proxyCountryName || '目标地区';
    return {
      tone: 'warn',
      badgeText: '不可启动 · 时区未对齐',
      title: `需将电脑对齐至${targetName}时区后才可启动`,
      description: `线路核验已通过，但当前电脑为${winRegionLabel}（${winTzShort}）；对齐后桌面版与终端将立即解锁。`,
      flagCode: claudeState.proxyCountryCode,
      iconKind: claudeState.proxyCountryCode ? 'flag' : 'brand',
      exitIp,
      checks: [
        { key: '出口与实测', value: `${targetName}（通过）`, state: 'ok', title: probe ? `${exitIp || ''} · ${probe.latencyMs} ms` : targetName },
        {
          key: '电脑区域',
          value: `${winRegionLabel}${claudeState.winRegionMatched ? '（一致）' : '（不符）'}`,
          state: claudeState.winRegionMatched ? 'ok' : 'warn',
          title: `当前：${winRegionLabel}，要求：${targetName}`,
        },
        {
          key: '电脑时区',
          value: `${winTzShort}${claudeState.winTimeZoneMatched ? '（一致）' : '（不符）'}`,
          state: claudeState.winTimeZoneMatched ? 'ok' : 'warn',
          title: winTzTitle,
        },
      ],
      actionKind: 'align-tz',
    };
  }

  if (!claudeState.envReady && !claudeState.running) {
    const detectedName = claudeState.proxyCountryName || (fallbackCode ? getCountryNameZh(fallbackCode) : null);
    const traceLocCode = isValidIsoCountryCode(probe?.claudeTraceLoc) ? probe!.claudeTraceLoc!.toUpperCase() : null;
    const traceGeoCode = isValidIsoCountryCode(probe?.claudeTraceCountryCode) ? probe!.claudeTraceCountryCode!.toUpperCase() : null;
    const baseCode = isValidIsoCountryCode(probe?.countryCode) ? probe!.countryCode.toUpperCase() : null;
    const claudeActualCode = traceGeoCode && baseCode && traceGeoCode !== baseCode
      ? traceGeoCode
      : traceLocCode && baseCode && traceLocCode !== baseCode
      ? traceLocCode
      : traceGeoCode || traceLocCode || fallbackCode;
    const claudeActualName = claudeActualCode ? getCountryNameZh(claudeActualCode) : detectedName;
    const isUnsupported = Boolean(claudeActualCode && CLAUDE_UNSUPPORTED_CODES.has(claudeActualCode));
    const isSplitMismatch = Boolean(
      probe &&
      (probe.regionMismatchDetail ||
        (baseCode && traceLocCode && baseCode !== traceLocCode) ||
        (baseCode && traceGeoCode && baseCode !== traceGeoCode))
    );

    let badgeText = '不可启动 · 线路连接失败';
    let title = '无法通过当前线路连接 Claude';
    let description = sanitizeUserReason(
      humanizeClaudeLineIssue({
        rawError: claudeVerificationError || claudeState.nodeProbeError || claudeState.guardBlockReason,
        detectedCode: fallbackCode,
        detectedName,
        unexpectedIpv6,
      }),
      '线路连通性检查未通过，请点击重测或更换其他线路。'
    );
    let checkValue = '连接失败';

    if (unexpectedIpv6) {
      badgeText = '不可启动 · 触发 IPv4 限制';
      title = '当前线路返回了 IPv6 出口';
      description = '已开启「仅使用 IPv4 连接」，但访问 Claude 返回了 IPv6 地址，请更换线路或在保护规则中关闭此限制。';
      checkValue = '返回 IPv6（拦截）';
    } else if (isSplitMismatch && isUnsupported && probe && baseCode && claudeActualName) {
      badgeText = '不可启动 · 地区校验未通过';
      title = `访问 Claude 实际落在${claudeActualName}`;
      const splitTag = claudeActualCode === 'CN' ? '疑似分流/送中且 Claude 不支持' : '疑似跨区分流至 Claude 不支持地区';
      description = `节点出口为${probe.countryName}，但访问 Claude 实际落在${claudeActualName}（${splitTag}），已拦截启动保护账号。`;
      checkValue = `实测${claudeActualName}（不支持）`;
    } else if (isUnsupported && claudeActualName) {
      badgeText = '不可启动 · 地区不支持';
      title = `Claude 暂不支持${claudeActualName}地区`;
      description = `当前线路出口位于${claudeActualName}，Claude 暂不支持该地区，请更换美国、日本、新加坡或英国线路。`;
      checkValue = `${claudeActualName}（不支持）`;
    } else if (isSplitMismatch && probe) {
      badgeText = '不可启动 · 出口不一致';
      title = claudeActualName ? `访问 Claude 实际落在${claudeActualName}` : '线路出口与 Claude 识别不一致';
      description = `常规出口为${probe.countryName}，但访问 Claude 实际归属${claudeActualName || '其他地区'}，疑似存在跨区分流，已自动拦截以防风控。`;
      checkValue = claudeActualName ? `实测${claudeActualName}（不符）` : '跨区不一致';
    }

    return {
      tone: 'err',
      badgeText,
      title,
      description,
      flagCode: claudeActualCode || baseCode || fallbackCode,
      iconKind: claudeActualCode || baseCode || fallbackCode ? 'flag' : 'error',
      exitIp,
      checks: [
        { key: '出口与实测', value: checkValue, state: 'err', title: description },
        { key: '电脑区域', value: winRegionLabel, state: 'muted', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'muted', title: winTzTitle },
      ],
      actionKind: 'replace-or-reprobe',
    };
  }

  if (claudeState.running) {
    const countryName = claudeState.proxyCountryName || '海外';
    const runningParts = [
      claudeState.desktopRunning ? '桌面版' : '',
      claudeState.cliSessionCount > 0 ? `${claudeState.cliSessionCount} 个终端` : '',
    ].filter(Boolean);
    const activeSummary = runningParts.length > 0 ? `${runningParts.join(' + ')}运行中` : '受保护会话运行中';
    return {
      tone: 'ok',
      badgeText: exitIpLocked ? '受保护运行中 · IP 已锁定' : '受保护运行中',
      title: `${countryName}专线保护运行中`,
      description: `${activeSummary}；若出口跳区或 IP 漂移将自动暂停保护账号。`,
      flagCode: claudeState.proxyCountryCode,
      iconKind: claudeState.proxyCountryCode ? 'flag' : 'brand',
      exitIp,
      exitIpLocked,
      hoppingIpAlert,
      checks: [
        { key: exitIpLocked ? '出口已锁定' : '出口与实测', value: `${countryName}${latencySuffix}`, state: 'ok', title: exitIp || countryName },
        { key: '电脑区域', value: winRegionLabel, state: 'ok', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'ok', title: winTzTitle },
      ],
      actionKind: 'running',
    };
  }

  const readyCountry = claudeState.proxyCountryName || '海外';
  if (!desktopInstalled) {
    return {
      tone: 'ok',
      badgeText: '环境已就绪 · 仅终端可用',
      title: `${readyCountry}环境已就绪（未检测到桌面版）`,
      description: '三项安全核验均已通过，终端 claude 命令可直接受保护使用；如需启动桌面版请指定程序路径。',
      flagCode: claudeState.proxyCountryCode,
      iconKind: claudeState.proxyCountryCode ? 'flag' : 'brand',
      exitIp,
      hoppingIpAlert,
      checks: [
        { key: '出口与实测', value: `${readyCountry}（一致）${latencySuffix}`, state: 'ok', title: exitIp || readyCountry },
        { key: '电脑区域', value: winRegionLabel, state: 'ok', title: winLocale.regionName },
        { key: '电脑时区', value: winTzShort, state: 'ok', title: winTzTitle },
      ],
      actionKind: 'no-desktop',
    };
  }

  return {
    tone: 'ok',
    badgeText: '检测通过 · 可安全启动',
    title: `${readyCountry}防封环境已就绪`,
    description: '线路出口与 Claude 实测一致，电脑区域与时区已对齐，可安全启动。',
    flagCode: claudeState.proxyCountryCode,
    iconKind: claudeState.proxyCountryCode ? 'flag' : 'brand',
    exitIp,
    hoppingIpAlert,
    checks: [
      { key: '出口与实测', value: `${readyCountry}（一致）${latencySuffix}`, state: 'ok', title: exitIp || readyCountry },
      { key: '电脑区域', value: winRegionLabel, state: 'ok', title: winLocale.regionName },
      { key: '电脑时区', value: winTzShort, state: 'ok', title: winTzTitle },
    ],
    actionKind: 'launch-ready',
  };
}

export function buildAntigravityHeroModel(
  state: AppStateSnapshot,
  options: { isSwitchingNode: boolean }
): HeroStatusModel {
  const { config, antigravityState: ag, privateChannels } = state;
  const kernel = privateChannels.antigravity;
  const probe = ag.nodeProbe;
  const installed = Boolean(ag.detectedExePath || ag.running);
  const exitIp = probe?.ip || null;
  const quality = ag.nodeQuality;
  const hoppingIpAlert =
    quality && quality.level === 'hopping'
      ? { sampleCount: quality.sampleCount, ipChangeCount: quality.ipChangeCount, distinctIpCount: quality.distinctIpCount }
      : null;
  const latencySuffix = probe ? ` · ${probe.latencyMs} ms` : '';
  const validProbeFlag = isValidIsoCountryCode(probe?.countryCode) ? probe!.countryCode.toUpperCase() : null;
  const regionName = validProbeFlag ? (probe?.countryName || '固定') : '固定';
  const googleIssue = describeAntigravityGoogleIssue(probe, { runningProxied: ag.running && ag.proxiedSession });

  if (!config.antigravityClashNode) {
    return {
      tone: 'idle',
      badgeText: '待配置 · 尚未选择线路',
      title: '请先选择一条固定线路',
      description: '选定后将自动核验 Google 地区与 AI 服务可用性，无需修改电脑时区。',
      flagCode: null,
      iconKind: 'brand',
      exitIp: null,
      checks: [
        { key: '出口线路', value: '未选择', state: 'muted' },
        { key: 'Google 识别', value: '待检测', state: 'muted' },
        { key: 'AI 服务', value: '待检测', state: 'muted' },
      ],
      actionKind: 'select-node',
    };
  }

  if (kernel.phase === 'starting' || kernel.phase === 'recovering') {
    const recovering = kernel.phase === 'recovering';
    return {
      tone: 'checking',
      badgeText: recovering ? '重连中 · 暂不可启动' : '连接中 · 暂不可启动',
      title: recovering ? '固定线路断开，正在自动重连…' : '正在建立专属线路通道…',
      description: recovering
        ? `正在尝试自动重连（第 ${kernel.restartAttempts}/3 次），恢复后即可启动。`
        : '正在建立本地专属通道并核验服务地区，无需修改电脑时区。',
      flagCode: null,
      iconKind: 'checking',
      exitIp: null,
      checks: [
        { key: '出口线路', value: recovering ? '重连中…' : '连接中…', state: 'checking' },
        { key: 'Google 识别', value: '待检测', state: 'muted' },
        { key: 'AI 服务', value: '待检测', state: 'muted' },
      ],
      actionKind: 'checking',
    };
  }

  if (kernel.phase === 'error' || Boolean(kernel.verificationError)) {
    const desc = humanizeKernelError(kernel.verificationError || kernel.error || ag.launchHint);
    return {
      tone: 'err',
      badgeText: '不可启动 · 专属通道异常',
      title: '本地专属通道未就绪',
      description: desc,
      flagCode: null,
      iconKind: 'error',
      exitIp: null,
      checks: [
        { key: '专属通道', value: '未就绪', state: 'err', title: desc },
        { key: 'Google 识别', value: '待通道恢复', state: 'muted' },
        { key: 'AI 服务', value: '待通道恢复', state: 'muted' },
      ],
      actionKind: 'reconnect-kernel',
    };
  }

  if ((ag.isProbingNode || options.isSwitchingNode) && !probe && !ag.nodeProbeError) {
    return {
      tone: 'checking',
      badgeText: '检测中 · 请稍候',
      title: '正在检测线路与 Google 地区…',
      description: '核验出口连通性、Google 实际识别地区以及 AI 服务可用性。',
      flagCode: null,
      iconKind: 'checking',
      exitIp: null,
      checks: [
        { key: '出口线路', value: '核验中…', state: 'checking' },
        { key: 'Google 识别', value: '核验中…', state: 'checking' },
        { key: 'AI 服务', value: '核验中…', state: 'checking' },
      ],
      actionKind: 'checking',
    };
  }

  if (ag.nodeProbeError) {
    const desc = humanizeAgProbeError(ag.nodeProbeError);
    return {
      tone: 'err',
      badgeText: '不可启动 · 线路连接失败',
      title: '当前线路无法连通',
      description: desc,
      flagCode: null,
      iconKind: 'error',
      exitIp: null,
      checks: [
        { key: '出口线路', value: '连接失败', state: 'err', title: desc },
        { key: 'Google 识别', value: '未完成', state: 'muted' },
        { key: 'AI 服务', value: '未完成', state: 'muted' },
      ],
      actionKind: 'replace-or-reprobe',
    };
  }

  if (ag.running && !ag.proxiedSession) {
    const desc = googleIssue
      ? `当前窗口从外部直接打开未走固定线路；且${googleIssue.description}`
      : `检测到 Antigravity 是从外部直接打开的，重启后将接入「${regionName}」固定线路。`;
    return {
      tone: 'warn',
      badgeText: '运行中 · 未走固定线路',
      title: '当前窗口未接入固定线路',
      description: desc,
      flagCode: validProbeFlag,
      iconKind: validProbeFlag ? 'flag' : 'brand',
      exitIp,
      checks: [
        { key: '出口线路', value: `${regionName}${latencySuffix}`, state: probe ? 'ok' : 'muted', title: exitIp || regionName },
        {
          key: 'Google 识别',
          value: googleIssue ? googleIssue.googleRegionLabel : probe?.googleCountryName ? `${probe.googleCountryName}（一致）` : '待复核',
          state: googleIssue ? googleIssue.googleRegionState : probe?.googleCountryName ? 'ok' : 'muted',
        },
        { key: '运行通道', value: '未走固定线路', state: 'warn', title: '外部直接打开，需重启生效' },
      ],
      actionKind: googleIssue ? 'running-unproxied-risky' : 'running-unproxied',
    };
  }

  if (googleIssue && probe) {
    return {
      tone: 'warn',
      badgeText: googleIssue.badge,
      title: googleIssue.title,
      description: googleIssue.description,
      flagCode: validProbeFlag,
      iconKind: validProbeFlag ? 'flag' : 'brand',
      exitIp,
      checks: [
        { key: '出口线路', value: validProbeFlag ? `${regionName}${latencySuffix}` : `未确认${latencySuffix}`, state: validProbeFlag ? 'ok' : 'warn', title: exitIp || regionName },
        { key: 'Google 识别', value: googleIssue.googleRegionLabel, state: googleIssue.googleRegionState, title: googleIssue.description },
        { key: 'AI 服务', value: googleIssue.aiServiceLabel, state: googleIssue.aiServiceState, title: googleIssue.description },
      ],
      actionKind: installed && ag.canLaunch ? 'risky-launch' : installed ? 'replace-or-reprobe' : 'no-desktop',
    };
  }

  if (ag.running && ag.proxiedSession) {
    return {
      tone: 'ok',
      badgeText: '固定线路运行中',
      title: `${regionName}固定线路运行中`,
      description: '已绑定独立固定线路，退出 AI 专线后当前窗口依然保持可用。',
      flagCode: validProbeFlag,
      iconKind: validProbeFlag ? 'flag' : 'brand',
      exitIp,
      hoppingIpAlert,
      checks: [
        { key: '出口线路', value: `${regionName}${latencySuffix}`, state: 'ok', title: exitIp || regionName },
        { key: 'Google 识别', value: probe?.googleCountryName ? `${probe.googleCountryName}（一致）` : '正常', state: 'ok' },
        { key: '运行通道', value: '已接入固定线路', state: 'ok', title: '退出 AI 专线后依然保持可用' },
      ],
      actionKind: 'running',
    };
  }

  const aiCheck: StatusCheckItem = {
    key: 'AI 服务',
    value: probe?.googleAiSupported === true ? '可用' : '待确认',
    state: probe?.googleAiSupported === true ? 'ok' : 'muted',
  };

  if (!installed) {
    return {
      tone: 'ok',
      badgeText: '线路已就绪 · 仅终端可用',
      title: `${regionName}线路已就绪（未检测到桌面版）`,
      description: '固定线路核验已通过，终端 agy 命令可直接共用；如需启动桌面版请指定程序路径。',
      flagCode: validProbeFlag,
      iconKind: validProbeFlag ? 'flag' : 'brand',
      exitIp,
      hoppingIpAlert,
      checks: [
        { key: '出口线路', value: `${regionName}${latencySuffix}`, state: probe ? 'ok' : 'muted', title: exitIp || regionName },
        { key: 'Google 识别', value: probe?.googleCountryName ? `${probe.googleCountryName}（一致）` : '待复核', state: probe?.googleCountryName ? 'ok' : 'muted' },
        aiCheck,
      ],
      actionKind: 'no-desktop',
    };
  }

  if (!ag.canLaunch && ag.launchHint) {
    const desc = sanitizeUserReason(ag.launchHint, '当前暂时无法启动 Antigravity，请检查线路或通道状态。');
    return {
      tone: 'err',
      badgeText: '不可启动 · 环境未就绪',
      title: '当前无法启动 Antigravity',
      description: desc,
      flagCode: validProbeFlag,
      iconKind: 'error',
      exitIp,
      checks: [
        { key: '专属通道', value: '未就绪', state: 'err', title: desc },
        { key: 'Google 识别', value: probe?.googleCountryName || '待确认', state: 'muted' },
        aiCheck,
      ],
      actionKind: 'reconnect-kernel',
    };
  }

  const allGoogleVerified = Boolean(probe?.googleCountryName && probe.googleAiSupported === true);
  return {
    tone: 'ok',
    badgeText: probe ? '检测通过 · 可启动' : '固定线路已就绪',
    title: `${regionName}固定线路已就绪`,
    description: allGoogleVerified
      ? '出口归属、Google 地区识别与 AI 服务均已核验通过，无需修改电脑时区。'
      : probe
      ? '固定线路已连通，部分 Google 地区或 AI 服务状态待确认，无需修改电脑时区。'
      : '专属通道已就绪，无需修改电脑时区，点击即可通过固定线路启动。',
    flagCode: validProbeFlag,
    iconKind: validProbeFlag ? 'flag' : 'brand',
    exitIp,
    hoppingIpAlert,
    checks: [
      { key: '出口线路', value: `${regionName}${latencySuffix}`, state: probe ? 'ok' : 'muted', title: exitIp || regionName },
      { key: 'Google 识别', value: probe?.googleCountryName ? `${probe.googleCountryName}（一致）` : '待复核', state: probe?.googleCountryName ? 'ok' : 'muted' },
      aiCheck,
    ],
    actionKind: 'launch-ready',
  };
}
