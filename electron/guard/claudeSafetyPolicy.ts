import { app } from 'electron';
import * as net from 'node:net';
import {
  AlertPayload, AppConfig, ClaudeRuntimeState, ClaudeVerificationFailure, PrivateChannelState, ProbeResult, UpdateStateSnapshot, WindowsLocaleState,
} from '../../src/shared/types';
import { getCountryNameZh, isValidIsoCountryCode } from '../../src/shared/countries';
import { getTargetServiceVerificationError, normalizeIpAddress } from '../../src/shared/probeValidation';
import { isWindowsLocaleMatchingCountry, isWindowsLocaleReadable } from '../../src/shared/timezones';
import { DEFAULT_GITHUB_RELEASES_PAGE_URL } from '../../src/shared/updateManifest';
import { GeoIpService, getLaunchedClaudePort } from '../system';

export interface ClaudeSafetyCheck {
  safe: boolean;
  reason: string;
  alertType: 'mismatch' | 'ip-change' | 'disconnect' | 'locale-mismatch' | 'verification-unavailable';
  expectedIp?: string | null;
  actualIp?: string | null;
}

export interface GuardAlertInput {
  alertType: AlertPayload['alertType'];
  expectedCode: string | null;
  expectedName: string | null;
  expectedIp?: string | null;
  actualIp?: string | null;
  triggerReason: string;
  errorDetail?: string;
  killedProcesses?: string[];
  killError?: string;
  source?: 'claude';
}

export interface VerifiedRegionSnapshot {
  node: string;
  profileUid: string | null;
  port: number;
  countryCode: string;
  countryName: string;
}

export interface ClaudePolicySnapshotInput {
  cfg: AppConfig;
  kernel: PrivateChannelState;
  winLocale: WindowsLocaleState;
  detectedExe: string | null;
  installType: ClaudeRuntimeState['installType'];
  running: boolean;
  processCount: number;
  desktopRunning?: boolean;
  desktopProcessCount?: number;
  cliSessionCount?: number;
  authorizedSession: boolean;
  sessionInitialIp: string | null;
  externalBaselinePending: boolean;
  isProbing: boolean;
  nodeProbe: ProbeResult | null;
  nodeProbeError: string | null;
  lastVerificationSuccessAt: number | null;
  lastVerifiedRegion: VerifiedRegionSnapshot | null;
  verificationFailure: ClaudeVerificationFailure | null;
  effectiveForceIpv4: boolean;
}

export function isProbeRegionMismatched(probe: ProbeResult | null): boolean {
  if (!probe || probe.claudeTraceError) return false;
  if (probe.regionMismatchDetail) return true;
  if (!isValidIsoCountryCode(probe.countryCode) || !isValidIsoCountryCode(probe.claudeTraceCountryCode)) return false;
  const country = probe.countryCode.toUpperCase();
  return probe.claudeTraceCountryCode.toUpperCase() !== country || Boolean(isValidIsoCountryCode(probe.claudeTraceLoc) && probe.claudeTraceLoc.toUpperCase() !== country);
}

export function evaluateClaudeNodeProbeSafety(
  probe: ProbeResult,
  options: {
    claudeRunning: boolean;
    claudeExternalBaselinePending: boolean;
    claudeLockExitIp: boolean;
    claudeForceIpv4?: boolean;
    sessionInitialIp: string | null | undefined;
  }
): ClaudeSafetyCheck | null {
  const proxyCountry = probe.countryCode.toUpperCase(), verificationError = getTargetServiceVerificationError(probe, 'claude');
  if (verificationError && isProbeRegionMismatched(probe)) {
    return { safe: false, reason: `目标服务地区校验未通过：${verificationError}`, alertType: 'mismatch' };
  }

  const probeTraceIp = normalizeIpAddress(probe.claudeTraceIp), lockedSessionIp = normalizeIpAddress(options.sessionInitialIp);
  if (options.claudeRunning && !options.claudeExternalBaselinePending && options.claudeLockExitIp && lockedSessionIp && probeTraceIp && probeTraceIp !== lockedSessionIp) {
    const stackSwitchNote = net.isIPv4(lockedSessionIp) && net.isIPv6(probeTraceIp) ? '，远端节点切至 IPv6 出口' : '';
    return {
      safe: false,
      reason: `Claude 会话出口 IP 发生变更（锁定基线 ${lockedSessionIp} → 当前 ${probeTraceIp}${stackSwitchNote}）`,
      alertType: 'ip-change', expectedIp: lockedSessionIp, actualIp: probeTraceIp,
    };
  }
  if (options.claudeForceIpv4 && probeTraceIp && net.isIPv6(probeTraceIp)) {
    return {
      safe: false,
      reason: `已开启强制仅走 IPv4 出站，但远端节点访问 Claude 返回了 IPv6 出口 (${probeTraceIp})`,
      alertType: 'ip-change', expectedIp: lockedSessionIp ?? null, actualIp: probeTraceIp,
    };
  }
  if (!isValidIsoCountryCode(proxyCountry)) {
    return {
      safe: false,
      reason: probe.claudeTraceError ? `目标服务地区校验未通过：${probe.claudeTraceError}` : '无法识别 Claude 选定节点的有效出口国家/地区',
      alertType: 'verification-unavailable',
    };
  }
  if (verificationError) return { safe: false, reason: `目标服务地区校验未通过：${verificationError}`, alertType: 'verification-unavailable' };
  return null;
}

export function resolveAlertActualMismatchFields(options: {
  isClaudeSource: boolean;
  alertType: AlertPayload['alertType'];
  expectedCode: string | null;
  explicitActualIp?: string | null;
  refProbe: ProbeResult | null;
  claudeSplitGeoCode?: string | null;
}): { actualCode: string | null; actualName: string | null; actualIp: string | null } {
  const { isClaudeSource, alertType, expectedCode, explicitActualIp, refProbe } = options;
  const isDisconnect = alertType === 'disconnect', isUnavailable = alertType === 'verification-unavailable';
  const splitGeoCode = options.claudeSplitGeoCode ?? (isClaudeSource && isValidIsoCountryCode(refProbe?.claudeTraceCountryCode) ? refProbe!.claudeTraceCountryCode!.toUpperCase() : null);

  const candidates: Array<{ code: string | null | undefined; ip: string | null }> = isClaudeSource
    ? [{ code: refProbe?.claudeTraceLoc, ip: refProbe?.claudeTraceIp || null }, { code: splitGeoCode, ip: refProbe?.claudeTraceIp || null }, { code: refProbe?.countryCode, ip: refProbe?.ip || null }]
    : [{ code: refProbe?.googleCountryCode, ip: refProbe?.ip || null }, { code: refProbe?.countryCode, ip: refProbe?.ip || null }];
  const differing = expectedCode ? candidates.find((c) => isValidIsoCountryCode(c.code) && c.code.toUpperCase() !== expectedCode.toUpperCase()) : undefined;

  const fallbackMismatch =
    !isClaudeSource && refProbe?.googleCountryCode && refProbe.googleCountryCode !== refProbe.countryCode
      ? { code: refProbe.googleCountryCode, ip: refProbe.ip || null }
      : refProbe?.claudeTraceLoc && refProbe.claudeTraceLoc !== refProbe.countryCode
        ? { code: refProbe.claudeTraceLoc, ip: refProbe.claudeTraceIp || null }
        : splitGeoCode && splitGeoCode !== refProbe?.countryCode
          ? { code: splitGeoCode, ip: refProbe?.claudeTraceIp || null }
          : { code: refProbe?.countryCode || null, ip: refProbe?.ip || null };

  const selected = differing
    ? { code: differing.code!.toUpperCase(), ip: differing.ip }
    : { code: fallbackMismatch.code ? fallbackMismatch.code.toUpperCase() : null, ip: fallbackMismatch.ip };

  const isUnknownGeoIpChange = isClaudeSource && alertType === 'ip-change' && Boolean(refProbe?.claudeTraceError) && !isValidIsoCountryCode(refProbe?.claudeTraceCountryCode);
  const fallbackValidCountry =
    isClaudeSource && refProbe?.claudeTraceIp && splitGeoCode
      ? splitGeoCode
      : isValidIsoCountryCode(refProbe?.countryCode) ? refProbe!.countryCode.toUpperCase() : splitGeoCode;

  const actualMismatchCode = isUnknownGeoIpChange ? null : refProbe?.regionMismatchDetail ? selected.code : fallbackValidCountry || null;
  const actualMismatchName = isUnknownGeoIpChange ? '归属地未知' : actualMismatchCode ? getCountryNameZh(actualMismatchCode) : refProbe?.countryName || null;
  const resolvedActualIp =
    explicitActualIp !== undefined ? explicitActualIp
      : isDisconnect || isUnavailable ? null
      : isClaudeSource && refProbe?.regionMismatchDetail ? selected.ip
      : isClaudeSource ? refProbe?.claudeTraceIp || refProbe?.ip || null : refProbe?.ip || null;

  return {
    actualCode: isDisconnect || isUnavailable ? null : actualMismatchCode,
    actualName: isUnavailable ? '校验未完成' : isDisconnect ? '连接断开' : actualMismatchName,
    actualIp: resolvedActualIp,
  };
}

export function buildGuardAlertPayload(options: {
  input: GuardAlertInput;
  cfg: AppConfig;
  claudeNodeProbe: ProbeResult | null;
  geoIp: GeoIpService;
  winLocale: WindowsLocaleState;
}): AlertPayload {
  const { input, cfg, claudeNodeProbe: refProbe, geoIp, winLocale } = options;
  const activeNode = cfg.selectedClashNode ? (cfg.selectedClashProfileName ? `${cfg.selectedClashProfileName} / ${cfg.selectedClashNode}` : cfg.selectedClashNode) : null;

  let claudeSplitGeoCode: string | null = null;
  if (refProbe) {
    if (isValidIsoCountryCode(refProbe.claudeTraceCountryCode)) claudeSplitGeoCode = refProbe.claudeTraceCountryCode.toUpperCase();
    else if (refProbe.regionMismatchDetail && refProbe.claudeTraceIp) {
      const g = geoIp.lookup(refProbe.claudeTraceIp);
      claudeSplitGeoCode = isValidIsoCountryCode(g.countryCode) ? g.countryCode.toUpperCase() : null;
    }
  }

  const { actualCode, actualName, actualIp } = resolveAlertActualMismatchFields({
    isClaudeSource: true, alertType: input.alertType, expectedCode: input.expectedCode, explicitActualIp: input.actualIp, refProbe, claudeSplitGeoCode,
  });

  return {
    source: 'claude', alertType: input.alertType,
    expectedCode: input.expectedCode, expectedName: input.expectedName, expectedIp: input.expectedIp ?? null,
    actualCode, actualName, actualIp,
    edgeLoc: refProbe?.edgeLoc, viaChannel: refProbe?.viaChannel, activeNode,
    triggerReason: input.triggerReason, errorDetail: input.errorDetail,
    killedProcesses: input.killedProcesses, killError: input.killError,
    sysRegionCode: winLocale.regionCode, sysRegionName: winLocale.regionName, sysTimeZoneDisplay: winLocale.timeZoneDisplayName,
    soundEnabled: cfg.alertSoundEnabled, timestamp: Date.now(),
  };
}

export function buildSystemAlertPayload(alertType: 'tun-enabled' | 'kernel-error', message: string, soundEnabled: boolean): AlertPayload {
  return {
    source: 'system', alertType, expectedCode: null, expectedName: null, actualCode: null, actualName: null, actualIp: null,
    triggerReason: message, errorDetail: message, soundEnabled, timestamp: Date.now(),
  };
}

export function createFallbackUpdateStateSnapshot(): UpdateStateSnapshot {
  return {
    currentVersion: app.getVersion() || '1.0.0', electronVersion: process.versions.electron || '0.0.0', isPackaged: app.isPackaged,
    status: 'idle', hasUpdate: false, latestVersion: null, publishedAt: null, releaseNotes: null, deliveryMode: null,
    includeMmdbUpdate: false, downloadTotalBytes: null, downloadedBytes: 0, progressPercent: null, signatureVerified: false,
    lastCheckedAt: null, lastSuccessfulCheckAt: null, viaChannel: null, error: null, releasePageUrl: DEFAULT_GITHUB_RELEASES_PAGE_URL,
  };
}

export function hasConfirmedClaudeProbeViolation(
  probe: ProbeResult | null,
  input: Pick<ClaudePolicySnapshotInput, 'cfg' | 'winLocale' | 'running' | 'authorizedSession' | 'sessionInitialIp' | 'externalBaselinePending' | 'effectiveForceIpv4'>
): boolean {
  if (!probe) return false;
  if (isProbeRegionMismatched(probe)) return true;
  const hasBaseline = input.running || input.authorizedSession || input.sessionInitialIp !== null;
  const probeCheck = evaluateClaudeNodeProbeSafety(probe, {
    claudeRunning: hasBaseline, claudeExternalBaselinePending: input.externalBaselinePending,
    claudeLockExitIp: input.cfg.claudeLockExitIp, claudeForceIpv4: input.effectiveForceIpv4, sessionInitialIp: input.sessionInitialIp,
  });
  if (probeCheck && probeCheck.alertType !== 'verification-unavailable') return true;
  return Boolean(
    hasBaseline && isWindowsLocaleReadable(input.winLocale) && isValidIsoCountryCode(probe.claudeTraceCountryCode) &&
    !isWindowsLocaleMatchingCountry(input.winLocale.timeZoneId, input.winLocale.regionCode, probe.claudeTraceCountryCode.toUpperCase())
  );
}

export function resolveExpectedClaudeRegion(
  cfg: AppConfig, nodeProbe: ProbeResult | null, lastVerifiedRegion: VerifiedRegionSnapshot | null
): { countryCode: string; countryName: string } | null {
  if (nodeProbe && isValidIsoCountryCode(nodeProbe.countryCode) && !getTargetServiceVerificationError(nodeProbe, 'claude')) return nodeProbe;
  if (lastVerifiedRegion && lastVerifiedRegion.node === cfg.selectedClashNode && lastVerifiedRegion.profileUid === cfg.selectedClashProfileUid && lastVerifiedRegion.port === cfg.dedicatedProxyPort) {
    return lastVerifiedRegion;
  }
  return nodeProbe && !nodeProbe.claudeTraceError && isValidIsoCountryCode(nodeProbe.countryCode) ? nodeProbe : null;
}

export function evaluateClaudeLocalSafety(requireDedicatedNode: boolean, input: ClaudePolicySnapshotInput): ClaudeSafetyCheck | null {
  const { cfg, kernel, winLocale, authorizedSession, isProbing, nodeProbe, lastVerifiedRegion } = input;
  const launchedPort = getLaunchedClaudePort();
  if (authorizedSession && launchedPort !== null && launchedPort !== cfg.dedicatedProxyPort) {
    return { safe: false, reason: `Claude 运行实例绑定的旧端口 (127.0.0.1:${launchedPort}) 与当前专属端口 (127.0.0.1:${cfg.dedicatedProxyPort}) 不一致，需重新从专栏启动`, alertType: 'disconnect' };
  }
  if (requireDedicatedNode && !cfg.selectedClashNode) return { safe: false, reason: '未指定 Claude 专属节点，禁止运行 Claude', alertType: 'disconnect' };
  if (cfg.selectedClashNode && (kernel.phase !== 'ready' || kernel.nodeName !== cfg.selectedClashNode || kernel.port !== cfg.dedicatedProxyPort || kernel.profileUid !== cfg.selectedClashProfileUid)) {
    return { safe: false, reason: `Claude 专属节点 [${cfg.selectedClashNode}] 代理绑定失效 (127.0.0.1:${cfg.dedicatedProxyPort})${kernel.error ? `：${kernel.error}` : ''}`, alertType: 'disconnect' };
  }
  if (!isWindowsLocaleReadable(winLocale)) return null;

  const confirmedClaudeCountry = nodeProbe && !isProbeRegionMismatched(nodeProbe) && isValidIsoCountryCode(nodeProbe.claudeTraceCountryCode)
    ? nodeProbe.claudeTraceCountryCode.toUpperCase() : null;
  if (confirmedClaudeCountry && !isWindowsLocaleMatchingCountry(winLocale.timeZoneId, winLocale.regionCode, confirmedClaudeCountry)) {
    return {
      safe: false,
      reason: `Claude 实际出口地区 [${getCountryNameZh(confirmedClaudeCountry)} (${confirmedClaudeCountry})] 与系统时区/区域 [${winLocale.regionName} · ${winLocale.timeZoneDisplayName}] 不一致`,
      alertType: 'locale-mismatch',
    };
  }

  const probe = resolveExpectedClaudeRegion(cfg, nodeProbe, lastVerifiedRegion);
  if (!(isProbeRegionMismatched(nodeProbe) && !isProbing) && probe && isValidIsoCountryCode(probe.countryCode) && !isWindowsLocaleMatchingCountry(winLocale.timeZoneId, winLocale.regionCode, probe.countryCode)) {
    return {
      safe: false,
      reason: `Claude 节点地区 [${probe.countryName} (${probe.countryCode})] 与系统时区/区域 [${winLocale.regionName} · ${winLocale.timeZoneDisplayName}] 不一致`,
      alertType: 'locale-mismatch',
    };
  }
  return null;
}

export function evaluateClaudeFullSafety(requireDedicatedNode: boolean, input: ClaudePolicySnapshotInput): ClaudeSafetyCheck {
  const localCheck = evaluateClaudeLocalSafety(requireDedicatedNode, input);
  if (localCheck) return localCheck;
  const { cfg, kernel, winLocale, running, authorizedSession, sessionInitialIp, externalBaselinePending, nodeProbe, nodeProbeError, effectiveForceIpv4 } = input;

  if (nodeProbe) {
    const probeCheck = evaluateClaudeNodeProbeSafety(nodeProbe, {
      claudeRunning: running || authorizedSession || sessionInitialIp !== null,
      claudeExternalBaselinePending: externalBaselinePending,
      claudeLockExitIp: cfg.claudeLockExitIp,
      claudeForceIpv4: effectiveForceIpv4,
      sessionInitialIp,
    });
    if (probeCheck) return probeCheck;
  }

  if (!isWindowsLocaleReadable(winLocale)) {
    return { safe: false, reason: `系统时区/区域校验暂不可用：${winLocale.readError || '尚未获取到有效的系统时区或区域'}`, alertType: 'verification-unavailable' };
  }
  if (cfg.selectedClashNode && kernel.verificationError) return { safe: false, reason: kernel.verificationError, alertType: 'verification-unavailable' };
  if (nodeProbeError || !nodeProbe) return { safe: false, reason: `Claude 专属节点出口不可达 (${nodeProbeError || '连接异常'})`, alertType: 'verification-unavailable' };
  if (!normalizeIpAddress(nodeProbe.claudeTraceIp)) return { safe: false, reason: '尚未获取到有效的 Claude 出口 IP', alertType: 'verification-unavailable' };
  if (running && (externalBaselinePending || (!authorizedSession && !cfg.claudeExclusiveGuard && sessionInitialIp === null))) {
    return { safe: false, reason: '正在实时核验并锁定 Claude 会话初始出口 IP...', alertType: 'verification-unavailable' };
  }
  return { safe: true, reason: '', alertType: 'mismatch' };
}

export function getVerifiedClaudeCountryCode(nodeProbe: ProbeResult | null): string | null {
  return !nodeProbe || !isValidIsoCountryCode(nodeProbe.countryCode) || getTargetServiceVerificationError(nodeProbe, 'claude') ? null : nodeProbe.countryCode.toUpperCase();
}

export function evaluateShouldStopClaudeBeforeLocaleChange(targetCode: string, targetTimeZone: string, input: ClaudePolicySnapshotInput): boolean {
  const { cfg, running, authorizedSession, sessionInitialIp, externalBaselinePending, nodeProbe, lastVerifiedRegion, effectiveForceIpv4 } = input;
  if (isProbeRegionMismatched(nodeProbe)) return true;
  if (nodeProbe) {
    const probeCheck = evaluateClaudeNodeProbeSafety(nodeProbe, {
      claudeRunning: running || authorizedSession || sessionInitialIp !== null,
      claudeExternalBaselinePending: externalBaselinePending,
      claudeLockExitIp: cfg.claudeLockExitIp,
      claudeForceIpv4: effectiveForceIpv4,
      sessionInitialIp,
    });
    if (probeCheck && probeCheck.alertType !== 'verification-unavailable') return true;
  }
  const confirmedClaudeCode =
    getVerifiedClaudeCountryCode(nodeProbe) ||
    (lastVerifiedRegion && lastVerifiedRegion.node === cfg.selectedClashNode && lastVerifiedRegion.profileUid === cfg.selectedClashProfileUid &&
      lastVerifiedRegion.port === cfg.dedicatedProxyPort && isValidIsoCountryCode(lastVerifiedRegion.countryCode)
      ? lastVerifiedRegion.countryCode.toUpperCase() : null);
  if (!confirmedClaudeCode) return true;
  const traceClaudeCode = isValidIsoCountryCode(nodeProbe?.claudeTraceCountryCode) ? nodeProbe!.claudeTraceCountryCode!.toUpperCase() : null;
  return [confirmedClaudeCode, traceClaudeCode].filter((c): c is string => Boolean(c)).some((code) => !isWindowsLocaleMatchingCountry(targetTimeZone, targetCode, code));
}

export function buildClaudeRuntimeStateSnapshot(input: ClaudePolicySnapshotInput): ClaudeRuntimeState {
  const { cfg, kernel, winLocale, detectedExe, installType, running, processCount, authorizedSession, sessionInitialIp, isProbing, nodeProbe, nodeProbeError, lastVerificationSuccessAt, verificationFailure } = input;
  const proxyCountryCode = nodeProbe && isValidIsoCountryCode(nodeProbe.countryCode) ? nodeProbe.countryCode.toUpperCase() : null;
  const proxyCountryName = proxyCountryCode ? nodeProbe?.countryName || null : null;
  const winLocaleReadable = isWindowsLocaleReadable(winLocale);
  const winRegionMatched = Boolean(winLocaleReadable && proxyCountryCode && winLocale.regionCode.toUpperCase() === proxyCountryCode);
  const winTimeZoneMatched = Boolean(winLocaleReadable && proxyCountryCode && isWindowsLocaleMatchingCountry(winLocale.timeZoneId, proxyCountryCode, proxyCountryCode));

  const verificationError = getTargetServiceVerificationError(nodeProbe);
  const normalizedClaudeTraceIp = normalizeIpAddress(nodeProbe?.claudeTraceIp);
  const unexpectedIpv6Exit = Boolean(cfg.claudeForceIpv4 && normalizedClaudeTraceIp && net.isIPv6(normalizedClaudeTraceIp));
  const threeWayMatched = Boolean(proxyCountryCode && !verificationError && !unexpectedIpv6Exit && winRegionMatched && winTimeZoneMatched);

  let guardBlockReason: string | null = null;
  if (!cfg.selectedClashNode) guardBlockReason = '请先选择代理节点';
  else if (kernel.phase !== 'ready') guardBlockReason = kernel.error || '私有代理内核未就绪';
  else if (kernel.verificationError) guardBlockReason = kernel.verificationError;
  else if (isProbing && !nodeProbe && !nodeProbeError) guardBlockReason = '正在校验节点出口与地区...';
  else if (nodeProbeError || !proxyCountryCode) guardBlockReason = `出口探测异常：${nodeProbeError || nodeProbe?.claudeTraceError || '未获取到有效国家'}`;
  else if (verificationError) guardBlockReason = `地区校验未通过：${verificationError}`;
  else if (unexpectedIpv6Exit) guardBlockReason = `已开启强制仅走 IPv4 出站，但远端节点访问 Claude 仍返回 IPv6 (${normalizedClaudeTraceIp})，请更换节点或关闭该开关`;
  else if (!winLocaleReadable) guardBlockReason = `无法读取系统时区或区域：${winLocale.readError || '请稍后重试或检查系统区域设置'}`;
  else if (!winRegionMatched) guardBlockReason = `系统区域（${winLocale.regionName}）与节点地区（${proxyCountryName}）不一致`;
  else if (!winTimeZoneMatched) guardBlockReason = `系统时区与节点地区（${proxyCountryName}）不一致`;

  const envReady = guardBlockReason === null, cliSessionCount = input.cliSessionCount ?? 0;
  return {
    detectedExePath: detectedExe, installType, running, processCount,
    desktopRunning: input.desktopRunning ?? (cliSessionCount === 0 ? running : false),
    desktopProcessCount: input.desktopProcessCount ?? Math.max(0, processCount - cliSessionCount),
    cliSessionCount, authorizedSession, envReady, guardBlockReason,
    canLaunch: envReady && Boolean(detectedExe),
    launchBlockReason: !detectedExe ? '未检测到桌面客户端路径，如需启动桌面版请手动指定 Claude.exe' : guardBlockReason,
    threeWayMatched, proxyCountryCode, proxyCountryName, winRegionMatched, winTimeZoneMatched,
    isProbingNode: isProbing, nodeProbe: nodeProbe ? { ...nodeProbe } : null, nodeProbeError,
    verificationFailure, lastVerificationSuccessAt,
    lockedSessionIp: running && cfg.claudeLockExitIp ? normalizeIpAddress(sessionInitialIp) : null,
  };
}
