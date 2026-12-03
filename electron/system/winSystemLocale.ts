import { execFile } from 'node:child_process';
import * as path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { WindowsLocaleState } from '../../src/shared/types';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import {
  DEFAULT_CHINA_REGION_CODE,
  DEFAULT_CHINA_TIMEZONE_ID,
  getWindowsRegionDisplayNameZh,
  mapIanaToWindowsTimeZone,
} from '../../src/shared/timezones';
import { getRawFs } from '../utils/rawFs';
import { decodeWinConsoleBuffer } from './processGuard';
import { resolveWindowsPowerShellExe } from './winShell';
import { requestJsonViaProxy } from '../net';

const DEFAULT_TZ_REG_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation';
const DEFAULT_GEO_REG_KEY = 'HKCU\\Control Panel\\International\\Geo';

const tzDisplayCache = new Map<string, string>();

/**
 * Windows GeoID (HKCU\Control Panel\International\Geo\Nation) -> ISO 3166-1 alpha-2
 * 仅在 Name 键缺失或异常时作为权威回退解析，绝不静默伪造默认中国区域。
 */
const WINDOWS_GEOID_TO_ISO: Record<string, string> = {
  '2': 'AG', '3': 'AF', '4': 'DZ', '5': 'AZ', '6': 'AL', '7': 'AM', '8': 'AD', '9': 'AO',
  '10': 'AS', '11': 'AR', '12': 'AU', '14': 'AT', '17': 'BH', '18': 'BB', '19': 'BW', '20': 'BM',
  '21': 'BE', '22': 'BS', '23': 'BD', '24': 'BZ', '25': 'BA', '26': 'BO', '27': 'MM', '28': 'BJ',
  '29': 'BY', '30': 'SB', '32': 'BR', '34': 'BT', '35': 'BG', '37': 'BN', '38': 'BI', '39': 'CA',
  '40': 'KH', '41': 'TD', '42': 'LK', '43': 'CG', '44': 'CD', '45': 'CN', '46': 'CL', '49': 'CM',
  '50': 'KM', '51': 'CO', '54': 'CR', '55': 'CF', '56': 'CU', '57': 'CV', '59': 'CY', '61': 'DK',
  '62': 'DJ', '63': 'DM', '65': 'DO', '66': 'EC', '67': 'EG', '68': 'IE', '69': 'GQ', '70': 'EE',
  '71': 'ER', '72': 'SV', '73': 'ET', '75': 'CZ', '77': 'FI', '78': 'FJ', '80': 'FM', '81': 'FO',
  '84': 'FR', '86': 'GM', '87': 'GA', '88': 'GE', '89': 'GH', '90': 'GI', '91': 'GD', '93': 'GL',
  '94': 'DE', '98': 'GR', '99': 'GT', '100': 'GN', '101': 'GY', '103': 'HT', '104': 'HK', '106': 'HN',
  '108': 'HR', '109': 'HU', '110': 'IS', '111': 'ID', '113': 'IN', '114': 'IO', '116': 'IR', '117': 'IL',
  '118': 'IT', '119': 'CI', '121': 'IQ', '122': 'JP', '124': 'JM', '126': 'JO', '129': 'KE', '130': 'KG',
  '131': 'KP', '133': 'KI', '134': 'KR', '136': 'KW', '137': 'KZ', '138': 'LA', '139': 'LB', '140': 'LV',
  '141': 'LT', '142': 'LR', '143': 'SK', '145': 'LI', '146': 'LS', '147': 'LU', '148': 'LY', '149': 'MG',
  '151': 'MO', '152': 'MD', '154': 'MN', '156': 'MW', '157': 'ML', '158': 'MC', '159': 'MA', '160': 'MU',
  '162': 'MR', '163': 'MT', '164': 'OM', '165': 'MV', '166': 'MX', '167': 'MY', '168': 'MZ', '173': 'NE',
  '174': 'VU', '175': 'NG', '176': 'NL', '177': 'NO', '178': 'NP', '180': 'NR', '181': 'SR', '182': 'NI',
  '183': 'NZ', '184': 'PS', '185': 'PY', '187': 'PE', '190': 'PK', '191': 'PL', '192': 'PA', '193': 'PT',
  '194': 'PG', '195': 'PW', '196': 'GW', '197': 'QA', '198': 'RE', '199': 'MH', '200': 'RO', '201': 'PH',
  '202': 'PR', '203': 'RU', '204': 'RW', '205': 'SA', '206': 'PM', '207': 'KN', '208': 'SC', '209': 'ZA',
  '210': 'SN', '212': 'SI', '213': 'SL', '214': 'SM', '215': 'SG', '216': 'SO', '217': 'ES', '218': 'LC',
  '219': 'SD', '220': 'SJ', '221': 'SE', '222': 'SY', '223': 'CH', '224': 'AE', '225': 'TT', '227': 'TH',
  '228': 'TJ', '231': 'TO', '232': 'TG', '233': 'ST', '234': 'TN', '235': 'TR', '236': 'TV', '237': 'TW',
  '238': 'TM', '239': 'TZ', '240': 'UG', '241': 'UA', '242': 'GB', '244': 'US', '245': 'BF', '246': 'UY',
  '247': 'UZ', '248': 'VC', '249': 'VE', '251': 'VN', '252': 'VI', '253': 'VA', '254': 'NA', '259': 'WS',
  '260': 'SZ', '261': 'YE', '263': 'ZM', '264': 'ZW', '270': 'ME', '271': 'RS', '273': 'CW', '276': 'SS',
  '300': 'AI', '302': 'AW', '307': 'KY', '309': 'CX', '311': 'CC', '312': 'CK', '315': 'FK', '317': 'GF',
  '318': 'PF', '321': 'GP', '322': 'GU', '324': 'GG', '328': 'JE', '330': 'MQ', '331': 'YT', '332': 'MS',
  '334': 'NC', '335': 'NU', '336': 'NF', '337': 'MP', '339': 'PN', '343': 'SH', '347': 'TK', '349': 'TC',
  '351': 'VG', '352': 'WF', '15126': 'IM', '19618': 'MK', '30967': 'SX', '31706': 'MF', '7299303': 'TL',
  '9914689': 'XK', '10028789': 'AX', '161832015': 'BL', '161832256': 'UM', '161832258': 'BQ',
};

export interface WindowsLocaleReadOptions {
  signal?: AbortSignal;
  retryAttempts?: number;
  retryDelayMs?: number;
  timeoutMs?: number;
  timeZoneKeyPath?: string;
  geoKeyPath?: string;
}

function resolveWindowsSystemExe(exeName: 'reg.exe' | 'tzutil.exe'): string {
  const rawFs = getRawFs();
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  if (sysRoot) {
    const candidate = path.join(sysRoot, 'System32', exeName);
    if (rawFs.existsSync(candidate)) {
      return candidate;
    }
  }
  return exeName;
}

function createAbortError(signal?: AbortSignal, fallbackMessage = '注册表读取已取消'): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) {
    return reason;
  }
  return Object.assign(new Error(fallbackMessage), { name: 'AbortError' });
}

type RegQueryResult =
  | { ok: true; stdout: string }
  | { ok: false; error: string };

function execRegQuery(
  keyPath: string,
  valueName?: string,
  options?: { timeoutMs?: number; signal?: AbortSignal }
): Promise<RegQueryResult> {
  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') {
      resolve({ ok: false, error: '当前非 Windows 平台' });
      return;
    }
    if (options?.signal?.aborted) {
      reject(createAbortError(options.signal));
      return;
    }
    const args = valueName ? ['query', keyPath, '/v', valueName] : ['query', keyPath];
    execFile(
      resolveWindowsSystemExe('reg.exe'),
      args,
      {
        encoding: 'buffer',
        windowsHide: true,
        timeout: options?.timeoutMs ?? 8_000,
        signal: options?.signal,
      },
      (err, stdout, stderr) => {
        if (options?.signal?.aborted || err?.name === 'AbortError') {
          reject(createAbortError(options?.signal));
          return;
        }
        if (err) {
          const detail = `${decodeWinConsoleBuffer(stderr)} ${decodeWinConsoleBuffer(stdout)}`.trim();
          resolve({ ok: false, error: detail || err.message });
          return;
        }
        resolve({ ok: true, stdout: decodeWinConsoleBuffer(stdout) });
      }
    );
  });
}

export function parseRegSzValue(output: string, valueName: string): string | null {
  const escaped = valueName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // 严格限定水平空白 [ \t]+ 与单行值 [^\r\n]+，防止空值跨行误匹配下一行注册表项
  const re = new RegExp(`^[ \\t]*${escaped}[ \\t]+REG_[A-Z0-9_]+[ \\t]+([^\\r\\n]+)$`, 'im');
  const m = output.match(re);
  const val = m && m[1] ? m[1].trim() : '';
  return val || null;
}

export function parseWindowsGeoRegionCode(geoOutput: string): string | null {
  const rawName = parseRegSzValue(geoOutput, 'Name');
  if (rawName) {
    const upper = rawName.trim().toUpperCase();
    if (isValidIsoCountryCode(upper)) {
      return upper;
    }
  }
  const rawNation = parseRegSzValue(geoOutput, 'Nation');
  if (rawNation) {
    const trimmedNation = rawNation.trim();
    if (/^\d+$/.test(trimmedNation)) {
      const mapped = WINDOWS_GEOID_TO_ISO[trimmedNation];
      if (mapped && isValidIsoCountryCode(mapped)) {
        return mapped;
      }
    }
  }
  return null;
}

export function createUnreadableWindowsLocaleState(
  error: string,
  previous?: WindowsLocaleState | null
): WindowsLocaleState {
  const cleanError = error.trim() || '读取系统时区或区域失败';
  if (
    previous &&
    previous.timeZoneId &&
    previous.timeZoneId.trim() &&
    isValidIsoCountryCode(previous.regionCode)
  ) {
    return {
      timeZoneId: previous.timeZoneId,
      timeZoneDisplayName: previous.timeZoneDisplayName,
      regionCode: previous.regionCode,
      regionName: previous.regionName,
      readError: cleanError,
    };
  }
  return {
    timeZoneId: '',
    timeZoneDisplayName: '读取失败',
    regionCode: '',
    regionName: '读取失败',
    readError: cleanError,
  };
}

async function getTimeZoneDisplayName(tzId: string, signal?: AbortSignal): Promise<string> {
  if (!tzId) return '未知时区';
  const cached = tzDisplayCache.get(tzId);
  if (cached) return cached;

  const res = await execRegQuery(
    `HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\${tzId}`,
    'Display',
    { signal }
  );
  if (res.ok) {
    const parsed = parseRegSzValue(res.stdout, 'Display');
    if (parsed) {
      tzDisplayCache.set(tzId, parsed);
      return parsed;
    }
  }
  return tzId;
}

export async function readWindowsLocaleState(
  options?: WindowsLocaleReadOptions
): Promise<WindowsLocaleState> {
  if (process.platform !== 'win32') {
    return {
      timeZoneId: DEFAULT_CHINA_TIMEZONE_ID,
      timeZoneDisplayName: '(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐',
      regionCode: DEFAULT_CHINA_REGION_CODE,
      regionName: '中国',
    };
  }

  const maxAttempts = Math.max(1, Math.min(5, options?.retryAttempts ?? 2));
  const retryDelayMs = Math.max(0, options?.retryDelayMs ?? 150);
  const timeoutMs = options?.timeoutMs ?? 8_000;
  const tzKeyPath = options?.timeZoneKeyPath || DEFAULT_TZ_REG_KEY;
  const geoKeyPath = options?.geoKeyPath || DEFAULT_GEO_REG_KEY;
  const signal = options?.signal;

  let lastError = '读取 Windows 系统时区或区域失败';

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    signal?.throwIfAborted();

    const [tzRes, geoRes] = await Promise.all([
      execRegQuery(tzKeyPath, 'TimeZoneKeyName', { timeoutMs, signal }),
      execRegQuery(geoKeyPath, undefined, { timeoutMs, signal }),
    ]);

    let attemptError: string | null = null;
    let timeZoneId: string | null = null;
    let regionCode: string | null = null;

    if (!tzRes.ok) {
      attemptError = `无法读取 Windows 系统时区：${tzRes.error}`;
    } else {
      timeZoneId = parseRegSzValue(tzRes.stdout, 'TimeZoneKeyName');
      if (!timeZoneId) {
        attemptError = 'Windows 注册表未返回有效系统时区 (TimeZoneKeyName)';
      }
    }

    if (!attemptError) {
      if (!geoRes.ok) {
        attemptError = `无法读取 Windows 系统区域：${geoRes.error}`;
      } else {
        regionCode = parseWindowsGeoRegionCode(geoRes.stdout);
        if (!regionCode) {
          attemptError = 'Windows 注册表未返回有效系统区域 (Geo Name/Nation)';
        }
      }
    }

    if (!attemptError && timeZoneId && regionCode) {
      const timeZoneDisplayName = await getTimeZoneDisplayName(timeZoneId, signal);
      return {
        timeZoneId,
        timeZoneDisplayName,
        regionCode,
        regionName: getWindowsRegionDisplayNameZh(regionCode),
      };
    }

    lastError = attemptError || lastError;
    if (attempt < maxAttempts) {
      if (retryDelayMs > 0) {
        await sleep(retryDelayMs, undefined, { signal });
      }
    }
  }

  throw new Error(lastError);
}

function runTzUtilSet(windowsTimeZoneId: string): Promise<{ ok: boolean; errText?: string }> {
  return new Promise((resolve) => {
    execFile(
      resolveWindowsSystemExe('tzutil.exe'),
      ['/s', windowsTimeZoneId],
      { encoding: 'buffer', windowsHide: true, timeout: 5000 },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true });
          return;
        }
        const msg = `${decodeWinConsoleBuffer(stdout)} ${decodeWinConsoleBuffer(stderr)}`.trim();
        resolve({ ok: false, errText: msg || err.message });
      }
    );
  });
}

function runSetWinHomeLocation(isoCountryCode: string): Promise<{ ok: boolean; errText?: string }> {
  return new Promise((resolve) => {
    const upper = isoCountryCode.trim().toUpperCase();
    if (!isValidIsoCountryCode(upper)) {
      resolve({ ok: false, errText: `无效的国家/地区代码: ${isoCountryCode}` });
      return;
    }

    const psScript = [
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      `$ErrorActionPreference = 'Stop'`,
      `$r = New-Object System.Globalization.RegionInfo('${upper}')`,
      `Set-WinHomeLocation -GeoId $r.GeoId`,
    ].join('; ');

    execFile(
      resolveWindowsPowerShellExe(),
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
      { encoding: 'buffer', windowsHide: true, timeout: 8000 },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true });
          return;
        }
        const msg = `${decodeWinConsoleBuffer(stdout)} ${decodeWinConsoleBuffer(stderr)}`.trim();
        resolve({ ok: false, errText: msg || err.message });
      }
    );
  });
}

async function isAutoTimeZoneServiceEnabled(): Promise<boolean> {
  const res = await execRegQuery('HKLM\\SYSTEM\\CurrentControlSet\\Services\\tzautoupdate', 'Start');
  if (!res.ok) return false;
  const startVal = parseRegSzValue(res.stdout, 'Start');
  return startVal === '0x3' || startVal === '3' || startVal === '0x2' || startVal === '2';
}

export async function applyWindowsTimeZoneAndRegion(
  windowsTimeZoneId: string,
  isoCountryCode: string
): Promise<{ ok: boolean; error?: string; updated: WindowsLocaleState | null }> {
  const upperCountry = isoCountryCode.trim().toUpperCase();

  let previous: WindowsLocaleState;
  try {
    previous = await readWindowsLocaleState();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `无法读取当前系统时区或区域，已取消修改（${detail}）`,
      updated: null,
    };
  }

  if (!isValidIsoCountryCode(upperCountry)) {
    return {
      ok: false,
      error: `不支持将该地区代码 (${isoCountryCode}) 设置为系统区域`,
      updated: previous,
    };
  }

  // 第一步：先设置系统时区并确认生效，避免出现“时区失败但区域已改”的半残状态
  const tzChanged = previous.timeZoneId.toLowerCase() !== windowsTimeZoneId.toLowerCase();
  if (tzChanged) {
    const tzRes = await runTzUtilSet(windowsTimeZoneId);
    let afterTz: WindowsLocaleState | null = null;
    let afterTzErr: string | null = null;
    try {
      afterTz = await readWindowsLocaleState();
    } catch (err) {
      afterTzErr = err instanceof Error ? err.message : String(err);
    }
    const tzMatched = Boolean(
      afterTz && afterTz.timeZoneId.toLowerCase() === windowsTimeZoneId.toLowerCase()
    );

    if (!tzRes.ok || !tzMatched) {
      const autoTzOn = await isAutoTimeZoneServiceEnabled();
      if (autoTzOn) {
        return {
          ok: false,
          error:
            '系统开启了“自动设置时区”，请先在 Windows 设置 -> 时间和语言 -> 日期和时间 中关闭「自动设置时区」后再试',
          updated: afterTz,
        };
      }
      return {
        ok: false,
        error: `设置系统时区失败 (${tzRes.errText || afterTzErr || '未生效'})`,
        updated: afterTz,
      };
    }
  }

  // 第二步：设置系统国家/区域；若失败则回滚第一步修改过的时区
  const regionChanged = previous.regionCode.toUpperCase() !== upperCountry;
  if (regionChanged) {
    const regionRes = await runSetWinHomeLocation(upperCountry);
    let updated: WindowsLocaleState | null = null;
    let afterRegionErr: string | null = null;
    try {
      updated = await readWindowsLocaleState();
    } catch (err) {
      afterRegionErr = err instanceof Error ? err.message : String(err);
    }
    const regionMatched = Boolean(
      updated && updated.regionCode.toUpperCase() === upperCountry
    );

    if (!regionRes.ok || !regionMatched) {
      if (tzChanged) {
        await runTzUtilSet(previous.timeZoneId);
      }
      let rolledBack: WindowsLocaleState | null = null;
      try {
        rolledBack = await readWindowsLocaleState();
      } catch {
        rolledBack = null;
      }
      return {
        ok: false,
        error: `设置系统区域失败 (${regionRes.errText || afterRegionErr || '未生效'})`,
        updated: rolledBack,
      };
    }

    return { ok: true, updated };
  }

  let updated: WindowsLocaleState;
  try {
    updated = await readWindowsLocaleState();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `无法确认系统时区与区域最终状态（${detail}）`,
      updated: null,
    };
  }
  return { ok: true, updated };
}

interface OnlineTzApiSpec {
  buildUrl: (ip?: string) => string;
  extract: (data: Record<string, unknown>) => { country?: string; ianaTz?: string };
}

const ONLINE_TZ_APIS: OnlineTzApiSpec[] = [
  {
    buildUrl: (ip) => (ip ? `https://ipwho.is/${encodeURIComponent(ip)}` : 'https://ipwho.is/'),
    extract: (d) => {
      if (d['success'] === false) return {};
      const tzObj = d['timezone'] as Record<string, unknown> | undefined;
      return {
        country: typeof d['country_code'] === 'string' ? d['country_code'] : undefined,
        ianaTz: tzObj && typeof tzObj['id'] === 'string' ? tzObj['id'] : undefined,
      };
    },
  },
  {
    buildUrl: (ip) =>
      ip
        ? `https://freeipapi.com/api/json/${encodeURIComponent(ip)}`
        : 'https://freeipapi.com/api/json',
    extract: (d) => {
      const tzs = d['timeZones'];
      const firstTz =
        Array.isArray(tzs) && typeof tzs[0] === 'string'
          ? tzs[0]
          : typeof d['timeZone'] === 'string'
          ? d['timeZone']
          : undefined;
      return {
        country: typeof d['countryCode'] === 'string' ? d['countryCode'] : undefined,
        ianaTz: firstTz,
      };
    },
  },
  {
    buildUrl: (ip) =>
      ip ? `https://ipapi.co/${encodeURIComponent(ip)}/json/` : 'https://ipapi.co/json/',
    extract: (d) => ({
      country: typeof d['country_code'] === 'string' ? d['country_code'] : undefined,
      ianaTz: typeof d['timezone'] === 'string' ? d['timezone'] : undefined,
    }),
  },
];

/**
 * 仅针对多时区大国（美/加/澳/俄等），经由当前代理隧道探测出口 IP 所在的精确城市级 IANA 时区
 */
export async function queryExactExitIanaTimeZone(
  proxyUrl: string | null,
  expectedCountryCode: string,
  knownExitIp?: string | null
): Promise<string | null> {
  const expected = expectedCountryCode.trim().toUpperCase();
  const cleanIp =
    knownExitIp && !knownExitIp.includes(':') ? knownExitIp.trim() : undefined;

  for (const spec of ONLINE_TZ_APIS) {
    try {
      const url = spec.buildUrl(cleanIp);
      const json = await requestJsonViaProxy<Record<string, unknown>>(url, proxyUrl, 3200);
      const { country, ianaTz } = spec.extract(json);
      // 必须明确返回国家代码且与期望国家一致，防止无国家字段或跨国脏数据污染
      if (!country || country.trim().toUpperCase() !== expected) {
        continue;
      }
      if (ianaTz && mapIanaToWindowsTimeZone(ianaTz)) {
        return ianaTz.trim();
      }
    } catch {
      // 自动尝试下一个互备源
    }
  }

  return null;
}
