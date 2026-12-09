import { execFile } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { isValidIsoCountryCode } from '../../src/shared/countries';
import { DEFAULT_CHINA_REGION_CODE, DEFAULT_CHINA_TIMEZONE_ID, getWindowsRegionDisplayNameZh, mapIanaToWindowsTimeZone } from '../../src/shared/timezones';
import { WindowsLocaleState } from '../../src/shared/types';
import { requestTextViaProxy } from '../net';
import { callWin32Helper, decodeWinConsoleBuffer, execRegQueryFallback, resolveWindowsPowerShellExe, resolveWindowsSystemExe, splitWinRegKeyPath } from './winShell';

const DEFAULT_TZ_REG_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation';
const DEFAULT_GEO_REG_KEY = 'HKCU\\Control Panel\\International\\Geo';
const tzDisplayCache = new Map<string, string>();
const WINDOWS_GEOID_TO_ISO: Record<string, string> = Object.fromEntries(
  '2:AG 3:AF 4:DZ 5:AZ 6:AL 7:AM 8:AD 9:AO 10:AS 11:AR 12:AU 14:AT 17:BH 18:BB 19:BW 20:BM 21:BE 22:BS 23:BD 24:BZ 25:BA 26:BO 27:MM 28:BJ 29:BY 30:SB 32:BR 34:BT 35:BG 37:BN 38:BI 39:CA 40:KH 41:TD 42:LK 43:CG 44:CD 45:CN 46:CL 49:CM 50:KM 51:CO 54:CR 55:CF 56:CU 57:CV 59:CY 61:DK 62:DJ 63:DM 65:DO 66:EC 67:EG 68:IE 69:GQ 70:EE 71:ER 72:SV 73:ET 75:CZ 77:FI 78:FJ 80:FM 81:FO 84:FR 86:GM 87:GA 88:GE 89:GH 90:GI 91:GD 93:GL 94:DE 98:GR 99:GT 100:GN 101:GY 103:HT 104:HK 106:HN 108:HR 109:HU 110:IS 111:ID 113:IN 114:IO 116:IR 117:IL 118:IT 119:CI 121:IQ 122:JP 124:JM 126:JO 129:KE 130:KG 131:KP 133:KI 134:KR 136:KW 137:KZ 138:LA 139:LB 140:LV 141:LT 142:LR 143:SK 145:LI 146:LS 147:LU 148:LY 149:MG 151:MO 152:MD 154:MN 156:MW 157:ML 158:MC 159:MA 160:MU 162:MR 163:MT 164:OM 165:MV 166:MX 167:MY 168:MZ 173:NE 174:VU 175:NG 176:NL 177:NO 178:NP 180:NR 181:SR 182:NI 183:NZ 184:PS 185:PY 187:PE 190:PK 191:PL 192:PA 193:PT 194:PG 195:PW 196:GW 197:QA 198:RE 199:MH 200:RO 201:PH 202:PR 203:RU 204:RW 205:SA 206:PM 207:KN 208:SC 209:ZA 210:SN 212:SI 213:SL 214:SM 215:SG 216:SO 217:ES 218:LC 219:SD 220:SJ 221:SE 222:SY 223:CH 224:AE 225:TT 227:TH 228:TJ 231:TO 232:TG 233:ST 234:TN 235:TR 236:TV 237:TW 238:TM 239:TZ 240:UG 241:UA 242:GB 244:US 245:BF 246:UY 247:UZ 248:VC 249:VE 251:VN 252:VI 253:VA 254:NA 259:WS 260:SZ 261:YE 263:ZM 264:ZW 270:ME 271:RS 273:CW 276:SS 300:AI 302:AW 307:KY 309:CX 311:CC 312:CK 315:FK 317:GF 318:PF 321:GP 322:GU 324:GG 328:JE 330:MQ 331:YT 332:MS 334:NC 335:NU 336:NF 337:MP 339:PN 343:SH 347:TK 349:TC 351:VG 352:WF 15126:IM 19618:MK 30967:SX 31706:MF 7299303:TL 9914689:XK 10028789:AX 161832015:BL 161832256:UM 161832258:BQ'
    .split(' ').map((p) => p.split(':'))
);

export interface WindowsLocaleReadOptions {
  signal?: AbortSignal;
  retryAttempts?: number;
  retryDelayMs?: number;
  timeoutMs?: number;
  timeZoneKeyPath?: string;
  geoKeyPath?: string;
}

export function parseRegSzValue(output: string, valueName: string): string | null {
  const escaped = valueName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return output.match(new RegExp(`^[ \\t]*${escaped}[ \\t]+REG_[A-Z0-9_]+[ \\t]+([^\\r\\n]+)$`, 'im'))?.[1]?.trim() || null;
}

function resolveRegionFromGeoValues(rawName: string | null | undefined, rawNation: string | null | undefined): string | null {
  const upperName = (rawName || '').trim().toUpperCase();
  if (upperName && isValidIsoCountryCode(upperName)) return upperName;
  const trimmedNation = (rawNation || '').trim();
  if (/^\d+$/.test(trimmedNation)) {
    const mapped = WINDOWS_GEOID_TO_ISO[trimmedNation];
    if (mapped && isValidIsoCountryCode(mapped)) return mapped;
  }
  return null;
}

export function parseWindowsGeoRegionCode(geoOutput: string): string | null {
  return resolveRegionFromGeoValues(parseRegSzValue(geoOutput, 'Name'), parseRegSzValue(geoOutput, 'Nation'));
}

export function createUnreadableWindowsLocaleState(error: string, previous?: WindowsLocaleState | null): WindowsLocaleState {
  const cleanError = error.trim() || '读取系统时区或区域失败';
  if (previous?.timeZoneId?.trim() && isValidIsoCountryCode(previous.regionCode)) {
    return {
      timeZoneId: previous.timeZoneId, timeZoneDisplayName: previous.timeZoneDisplayName,
      regionCode: previous.regionCode, regionName: previous.regionName, readError: cleanError,
    };
  }
  return { timeZoneId: '', timeZoneDisplayName: '读取失败', regionCode: '', regionName: '读取失败', readError: cleanError };
}

async function readRegPairOnce(tzKeyPath: string, geoKeyPath: string, timeoutMs: number, signal?: AbortSignal) {
  const tzSplit = splitWinRegKeyPath(tzKeyPath), geoSplit = splitWinRegKeyPath(geoKeyPath);
  if (tzSplit && geoSplit) {
    try {
      const res = await callWin32Helper('regRead', {
        regQueries: [{ hive: tzSplit.hive, subKey: tzSplit.subKey, valueName: 'TimeZoneKeyName' }, { hive: geoSplit.hive, subKey: geoSplit.subKey }],
      }, { signal, timeoutMs });
      const [tzItem, geoItem] = res.regResults || [];
      const tzOk = Boolean(tzItem?.found), tzId = tzOk ? (tzItem!.value || '').trim() || null : null, geoOk = Boolean(geoItem?.found);
      let nameVal: string | undefined, nationVal: string | undefined;
      for (const kv of geoItem?.values || []) {
        const kLower = kv.k.toLowerCase();
        if (kLower === 'name') nameVal = kv.v;
        else if (kLower === 'nation') nationVal = kv.v;
      }
      return {
        tzOk, tzId, tzErr: tzItem?.error || '键不存在',
        geoOk, regionCode: geoOk ? resolveRegionFromGeoValues(nameVal, nationVal) : null, geoErr: geoItem?.error || '键不存在',
      };
    } catch (err) { if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) throw err; }
  }
  const [tzRes, geoRes] = await Promise.all([
    execRegQueryFallback(tzKeyPath, 'TimeZoneKeyName', { timeoutMs, signal }),
    execRegQueryFallback(geoKeyPath, undefined, { timeoutMs, signal }),
  ]);
  return {
    tzOk: tzRes.ok, tzId: tzRes.ok ? parseRegSzValue(tzRes.stdout, 'TimeZoneKeyName') : null, tzErr: tzRes.ok ? '' : tzRes.error,
    geoOk: geoRes.ok, regionCode: geoRes.ok ? parseWindowsGeoRegionCode(geoRes.stdout) : null, geoErr: geoRes.ok ? '' : geoRes.error,
  };
}

async function getTimeZoneDisplayName(tzId: string, signal?: AbortSignal): Promise<string> {
  if (!tzId) return '未知时区';
  const cached = tzDisplayCache.get(tzId);
  if (cached) return cached;
  const subKey = `SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\${tzId}`;
  try {
    const res = await callWin32Helper('regRead', { regQueries: [{ hive: 'HKLM', subKey, valueName: 'Display' }] }, { signal, timeoutMs: 2500 });
    const val = res.regResults?.[0]?.value?.trim();
    if (val) { tzDisplayCache.set(tzId, val); return val; }
  } catch (err) {
    if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) throw err;
    const fb = await execRegQueryFallback(`HKLM\\${subKey}`, 'Display', { signal });
    const val = fb.ok ? parseRegSzValue(fb.stdout, 'Display') : null;
    if (val) { tzDisplayCache.set(tzId, val); return val; }
  }
  return tzId;
}

export async function readWindowsLocaleState(options?: WindowsLocaleReadOptions): Promise<WindowsLocaleState> {
  if (process.platform !== 'win32') {
    return {
      timeZoneId: DEFAULT_CHINA_TIMEZONE_ID, timeZoneDisplayName: '(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐',
      regionCode: DEFAULT_CHINA_REGION_CODE, regionName: '中国',
    };
  }
  const maxAttempts = Math.max(1, Math.min(5, options?.retryAttempts ?? 2)), retryDelayMs = Math.max(0, options?.retryDelayMs ?? 150);
  const timeoutMs = options?.timeoutMs ?? 8000, tzKeyPath = options?.timeZoneKeyPath || DEFAULT_TZ_REG_KEY;
  const geoKeyPath = options?.geoKeyPath || DEFAULT_GEO_REG_KEY, signal = options?.signal;
  let lastError = '读取 Windows 系统时区或区域失败';

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    signal?.throwIfAborted();
    const r = await readRegPairOnce(tzKeyPath, geoKeyPath, timeoutMs, signal);
    let err: string | null = null;
    if (!r.tzOk) err = `无法读取 Windows 系统时区：${r.tzErr}`;
    else if (!r.tzId) err = 'Windows 注册表未返回有效系统时区 (TimeZoneKeyName)';
    else if (!r.geoOk) err = `无法读取 Windows 系统区域：${r.geoErr}`;
    else if (!r.regionCode) err = 'Windows 注册表未返回有效系统区域 (Geo Name/Nation)';

    if (!err && r.tzId && r.regionCode) {
      return {
        timeZoneId: r.tzId, timeZoneDisplayName: await getTimeZoneDisplayName(r.tzId, signal),
        regionCode: r.regionCode, regionName: getWindowsRegionDisplayNameZh(r.regionCode),
      };
    }
    lastError = err || lastError;
    if (attempt < maxAttempts && retryDelayMs > 0) await sleep(retryDelayMs, undefined, { signal });
  }
  throw new Error(lastError);
}

function execTool(exe: string, args: string[], timeout: number): Promise<{ ok: boolean; errText?: string }> {
  return new Promise((resolve) => {
    execFile(exe, args, { encoding: 'buffer', windowsHide: true, timeout }, (err, stdout, stderr) => {
      resolve(!err ? { ok: true } : { ok: false, errText: `${decodeWinConsoleBuffer(stdout)} ${decodeWinConsoleBuffer(stderr)}`.trim() || err.message });
    });
  });
}

const tryReadLocale = async (): Promise<{ state: WindowsLocaleState | null; err: string | null }> => {
  try { return { state: await readWindowsLocaleState(), err: null }; }
  catch (e) { return { state: null, err: e instanceof Error ? e.message : String(e) }; }
};

export async function applyWindowsTimeZoneAndRegion(
  windowsTimeZoneId: string, isoCountryCode: string
): Promise<{ ok: boolean; error?: string; updated: WindowsLocaleState | null }> {
  const upperCountry = isoCountryCode.trim().toUpperCase(), prevRead = await tryReadLocale();
  if (!prevRead.state) return { ok: false, error: `无法读取当前系统时区或区域，已取消修改（${prevRead.err}）`, updated: null };
  const previous = prevRead.state;
  if (!isValidIsoCountryCode(upperCountry)) return { ok: false, error: `不支持将该地区代码 (${isoCountryCode}) 设置为系统区域`, updated: previous };

  let latest = previous;
  const tzChanged = previous.timeZoneId.toLowerCase() !== windowsTimeZoneId.toLowerCase();
  if (tzChanged) {
    const tzRes = await execTool(resolveWindowsSystemExe('tzutil.exe'), ['/s', windowsTimeZoneId], 5000);
    const afterTz = await tryReadLocale();
    if (!tzRes.ok || afterTz.state?.timeZoneId.toLowerCase() !== windowsTimeZoneId.toLowerCase()) {
      const autoTz = await callWin32Helper('regRead', {
        regQueries: [{ hive: 'HKLM', subKey: 'SYSTEM\\CurrentControlSet\\Services\\tzautoupdate', valueName: 'Start' }],
      }).catch(() => null);
      const startVal = autoTz?.regResults?.[0]?.value;
      if (startVal === '2' || startVal === '3' || startVal === '0x2' || startVal === '0x3') {
        return {
          ok: false,
          error: '系统开启了“自动设置时区”，请先在 Windows 设置 -> 时间和语言 -> 日期和时间 中关闭「自动设置时区」后再试',
          updated: afterTz.state,
        };
      }
      return { ok: false, error: `设置系统时区失败 (${tzRes.errText || afterTz.err || '未生效'})`, updated: afterTz.state };
    }
    latest = afterTz.state;
  }

  if (previous.regionCode.toUpperCase() !== upperCountry) {
    const psScript = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; $r=New-Object System.Globalization.RegionInfo('${upperCountry}'); Set-WinHomeLocation -GeoId $r.GeoId`;
    const regRes = await execTool(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript], 8000);
    const afterReg = await tryReadLocale();
    if (!regRes.ok || afterReg.state?.regionCode.toUpperCase() !== upperCountry) {
      if (tzChanged) await execTool(resolveWindowsSystemExe('tzutil.exe'), ['/s', previous.timeZoneId], 5000);
      const rolled = await tryReadLocale();
      return { ok: false, error: `设置系统区域失败 (${regRes.errText || afterReg.err || '未生效'})`, updated: rolled.state };
    }
    latest = afterReg.state;
  }
  return { ok: true, updated: latest };
}

export interface OnlineTimeZoneApiSpec {
  url: (ip?: string) => string;
  parse: (d: Record<string, unknown>) => { country?: string; ianaTz?: string };
}

const ONLINE_TZ_APIS: OnlineTimeZoneApiSpec[] = [
  {
    url: (ip) => (ip ? `https://ipwho.is/${encodeURIComponent(ip)}` : 'https://ipwho.is/'),
    parse: (d) => d.success === false ? {} : {
      country: typeof d.country_code === 'string' ? d.country_code : undefined,
      ianaTz: typeof (d.timezone as Record<string, unknown>)?.id === 'string' ? String((d.timezone as Record<string, unknown>).id) : undefined,
    },
  },
  {
    url: (ip) => (ip ? `https://freeipapi.com/api/json/${encodeURIComponent(ip)}` : 'https://freeipapi.com/api/json'),
    parse: (d) => ({
      country: typeof d.countryCode === 'string' ? d.countryCode : undefined,
      ianaTz: Array.isArray(d.timeZones) && typeof d.timeZones[0] === 'string' ? d.timeZones[0] : typeof d.timeZone === 'string' ? d.timeZone : undefined,
    }),
  },
  {
    url: (ip) => (ip ? `https://ipapi.co/${encodeURIComponent(ip)}/json/` : 'https://ipapi.co/json/'),
    parse: (d) => ({ country: typeof d.country_code === 'string' ? d.country_code : undefined, ianaTz: typeof d.timezone === 'string' ? d.timezone : undefined }),
  },
];

export async function queryExactExitIanaTimeZone(
  proxyUrl: string | null,
  expectedCountryCode: string,
  knownExitIp?: string | null,
  apiSpecs: readonly OnlineTimeZoneApiSpec[] = ONLINE_TZ_APIS
): Promise<string | null> {
  const expected = expectedCountryCode.trim().toUpperCase();
  if (!expected) return null;
  const cleanIp = knownExitIp && !knownExitIp.includes(':') ? knownExitIp.trim() || undefined : undefined;
  const ctrl = new AbortController();
  try {
    return await Promise.any(apiSpecs.map(async (api, idx) => {
      if (idx > 0) await sleep(idx * 450, undefined, { signal: ctrl.signal });
      const raw = await requestTextViaProxy(api.url(cleanIp), proxyUrl, 3200, 'application/json', 2, false, ctrl.signal);
      const { country, ianaTz } = api.parse(JSON.parse(raw) as Record<string, unknown>);
      if (!country || country.trim().toUpperCase() !== expected) throw new Error('mismatch');
      const trimmedTz = ianaTz?.trim();
      if (!trimmedTz || !mapIanaToWindowsTimeZone(trimmedTz)) throw new Error('unmapped');
      ctrl.abort();
      return trimmedTz;
    }));
  } catch { return null; } finally { ctrl.abort(); }
}
