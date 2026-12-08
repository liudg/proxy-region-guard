import { LocaleSyncResult, WindowsLocaleState } from '../../src/shared/types';
import { getCountryNameZh, isValidIsoCountryCode } from '../../src/shared/countries';
import { getTargetServiceVerificationError } from '../../src/shared/probeValidation';
import {
  DEFAULT_CHINA_REGION_CODE,
  DEFAULT_CHINA_TIMEZONE_ID,
  hasOfflineTimeZoneMapping,
  isMultiTimeZoneCountry,
  resolveWindowsTimeZoneForCountry,
} from '../../src/shared/timezones';
import {
  applyWindowsTimeZoneAndRegion,
  createUnreadableWindowsLocaleState,
  ProcessKillReport,
  queryExactExitIanaTimeZone,
  readWindowsLocaleState,
} from '../system';
import { ClaudeGuardController } from './claudeGuardController';
import { GuardRuntimeContext } from './guardTypes';

export class LocaleSyncController {
  constructor(
    private readonly ctx: GuardRuntimeContext,
    private readonly claude: ClaudeGuardController
  ) {}

  private async runLocaleChange(
    operation: () => Promise<Omit<LocaleSyncResult, 'state'>>
  ): Promise<LocaleSyncResult> {
    this.ctx.setSyncingLocale(true);
    this.ctx.emitState();
    let result: Omit<LocaleSyncResult, 'state'>;
    try {
      result = await operation();
    } finally {
      this.ctx.setSyncingLocale(false);
      this.ctx.emitState();
    }
    return { ...result, state: this.ctx.getSnapshot() };
  }

  public resolveLocaleSyncTarget():
    | { ok: true; targetCode: string; claudeCode: string }
    | { ok: false; message: string } {
    const claudeCode = this.claude.getVerifiedProbeCountryCode();
    const claudeProbe = this.claude.getNodeProbe();

    if (!claudeCode) {
      const claudeVerifyError = claudeProbe
        ? getTargetServiceVerificationError(claudeProbe, 'claude')
        : null;
      return {
        ok: false,
        message: claudeVerifyError
          ? `Claude 节点地区校验未通过，无法同步系统时区与区域：${claudeVerifyError}`
          : '请先在【Claude 守护】选择代理节点并等待检测出有效出口地区',
      };
    }

    if (!hasOfflineTimeZoneMapping(claudeCode)) {
      return {
        ok: false,
        message: `尚未收录国家 ${claudeCode} 的 Windows 时区映射，无法安全同步`,
      };
    }

    return { ok: true, targetCode: claudeCode, claudeCode };
  }

  private async stopClaudeBeforeLocaleChangeIfRequired(
    targetCode: string,
    targetTimeZone: string,
    reason: string
  ): Promise<ProcessKillReport> {
    const stopClaude = this.claude.shouldStopBeforeLocaleChange(targetCode, targetTimeZone);
    if (!stopClaude) {
      return {
        killedSummary: [],
        killedCount: 0,
        failedSummary: [],
        failedPids: [],
        accessDenied: false,
      };
    }
    this.claude.clearVerificationRecovery();
    const report = await this.claude.terminateAllClaudeSessions(reason);
    await this.claude.assertAllClaudeSessionsStopped(report);
    this.claude.unsetAuthLock();
    if (report.killedCount > 0) {
      this.ctx.logs.add(
        'info',
        `修改系统时区与区域前已关闭 Claude 会话：${report.killedSummary.join(', ')}`
      );
    }
    return report;
  }

  /**
   * 根据 Claude 选定节点的已校验出口国家一键同步 Windows 时区与区域
   */
  public async syncSystemLocaleToClaude(): Promise<LocaleSyncResult> {
    return this.ctx.runApplicationChange(() =>
      this.runLocaleChange(() => this.syncSystemLocaleInternal())
    );
  }

  private async syncSystemLocaleInternal(): Promise<Omit<LocaleSyncResult, 'state'>> {
    const cfg = this.ctx.configStore.get();
    const resolvedTarget = this.resolveLocaleSyncTarget();
    if (!resolvedTarget.ok) {
      return {
        ok: false,
        message: resolvedTarget.message,
        killedProcesses: [],
      };
    }
    const { targetCode } = resolvedTarget;
    const killedProcesses: string[] = [];

    let exactIanaTz: string | null = null;
    const needsCityTzLookup =
      isMultiTimeZoneCountry(targetCode) || !hasOfflineTimeZoneMapping(targetCode);
    const claudeProbe = this.claude.getNodeProbe();

    if (needsCityTzLookup && claudeProbe) {
      const claudeProxyUrl = `http://127.0.0.1:${cfg.dedicatedProxyPort}`;
      const claudeLookupIp =
        claudeProbe.claudeTraceIp && !claudeProbe.claudeTraceIp.includes(':')
          ? claudeProbe.claudeTraceIp
          : claudeProbe.ip;
      exactIanaTz = await queryExactExitIanaTimeZone(
        claudeProxyUrl,
        targetCode,
        claudeLookupIp
      );
    }

    const resolved = resolveWindowsTimeZoneForCountry(targetCode, exactIanaTz);
    let currentLocale: WindowsLocaleState;
    try {
      currentLocale = await readWindowsLocaleState(this.ctx.getLocaleReadOptions());
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.ctx.setWinLocale(
        createUnreadableWindowsLocaleState(detail, this.ctx.getWinLocale())
      );
      const errMsg = `无法读取当前系统时区或区域，已取消同步（${detail}）`;
      this.ctx.logs.add('warn', errMsg);
      return {
        ok: false,
        message: errMsg,
        killedProcesses,
      };
    }
    if (
      currentLocale.regionCode !== targetCode ||
      currentLocale.timeZoneId !== resolved.windowsTimeZoneId
    ) {
      const report = await this.stopClaudeBeforeLocaleChangeIfRequired(
        targetCode,
        resolved.windowsTimeZoneId,
        `同步系统时区与区域至 ${getCountryNameZh(targetCode)}`
      );
      killedProcesses.push(...report.killedSummary);
    }
    const applyRes = await applyWindowsTimeZoneAndRegion(
      resolved.windowsTimeZoneId,
      targetCode
    );
    if (applyRes.updated) {
      this.ctx.setWinLocale(applyRes.updated);
    }

    if (!applyRes.ok || !applyRes.updated) {
      const errMsg = applyRes.error || '修改系统时区或区域失败';
      this.ctx.logs.add('warn', `一键同步时区/区域失败：${errMsg}`);
      return {
        ok: false,
        message: errMsg,
        killedProcesses,
      };
    }

    const detailNote =
      resolved.fromExactIp && exactIanaTz ? `（精确匹配城市时区 ${exactIanaTz}）` : '';
    const okMsg = `已同步 Windows 区域为 [${applyRes.updated.regionName}]，时区为 [${applyRes.updated.timeZoneDisplayName}]${detailNote}`;
    this.ctx.logs.add('success', okMsg);

    return {
      ok: true,
      message: okMsg,
      killedProcesses,
    };
  }

  /**
   * 还原回默认中国时区与区域（UTC+08:00 北京时间 + 区域“中国”）
   * 若当前 Claude 正在运行或节点地区非中国，严格执行“先终止全部 Claude 桌面与 CLI 会话并确认退出后，才切换回中国时区”
   */
  public async restoreDefaultChinaLocale(): Promise<LocaleSyncResult> {
    return this.ctx.runApplicationChange(() =>
      this.runLocaleChange(() => this.restoreDefaultChinaLocaleInternal())
    );
  }

  private async restoreDefaultChinaLocaleInternal(): Promise<Omit<LocaleSyncResult, 'state'>> {
    const killedProcesses: string[] = [];
    const claudeProbe = this.claude.getNodeProbe();
    const claudeCountry =
      claudeProbe?.countryCode && isValidIsoCountryCode(claudeProbe.countryCode)
        ? claudeProbe.countryCode.toUpperCase()
        : null;

    const emitRestoreLocaleAlert = (triggerReason: string, killError?: string) => {
      const expectedCode = claudeCountry || DEFAULT_CHINA_REGION_CODE;
      const expectedName = claudeProbe?.countryName || getCountryNameZh(expectedCode);
      this.ctx.emitGuardAlert({
        source: 'claude',
        alertType: 'locale-mismatch',
        expectedCode,
        expectedName,
        triggerReason,
        killedProcesses: killedProcesses.length > 0 ? killedProcesses : undefined,
        killError,
      });
    };

    this.claude.bumpRoutingEpoch('还原默认中国时区');
    this.claude.clearVerificationRecovery();
    const killReport = await this.claude.terminateAllClaudeSessions(
      '还原中国时区前安全关闭 Claude 会话'
    );
    if (!this.claude.running && killReport.failedPids.length === 0) {
      this.claude.unsetAuthLock();
    }
    if (killReport.killedCount > 0) {
      killedProcesses.push(...killReport.killedSummary);
      this.ctx.logs.add(
        'danger',
        `还原中国时区前已先行关闭 Claude 会话：${killReport.killedSummary.join(', ')}`
      );
    }
    if (killReport.failedPids.length > 0) {
      const abortMsg = `${
        killReport.errorDetail || '部分 Claude 会话无法终止'
      }，已中止还原中国时区以防暴露！`;
      this.ctx.logs.add('danger', abortMsg);
      emitRestoreLocaleAlert('还原中国时区被安全拦截（Claude 会话未能终止）', killReport.errorDetail);
      return {
        ok: false,
        message: abortMsg,
        killedProcesses,
      };
    }
    await this.claude.assertAllClaudeSessionsStopped(killReport);
    this.claude.unsetAuthLock();

    const applyRes = await applyWindowsTimeZoneAndRegion(
      DEFAULT_CHINA_TIMEZONE_ID,
      DEFAULT_CHINA_REGION_CODE
    );
    if (applyRes.updated) {
      this.ctx.setWinLocale(applyRes.updated);
    }

    if (!applyRes.ok || !applyRes.updated) {
      const errMsg = applyRes.error || '还原默认时区失败';
      this.ctx.logs.add('warn', `还原默认时区/区域失败：${errMsg}`);
      return {
        ok: false,
        message: errMsg,
        killedProcesses,
      };
    }

    const killedSuffix =
      killedProcesses.length > 0 ? `（已先行关闭：${killedProcesses.join(', ')}）` : '';
    const okMsg = `已还原为默认时区 [${applyRes.updated.timeZoneDisplayName}] · 区域 [${applyRes.updated.regionName}]${killedSuffix}`;
    this.ctx.logs.add('info', okMsg);

    return {
      ok: true,
      message: okMsg,
      killedProcesses,
    };
  }
}
