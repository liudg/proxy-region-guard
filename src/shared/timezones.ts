import { getCountryNameZh, isValidIsoCountryCode } from './countries';
import type { WindowsLocaleState } from './types';

export const DEFAULT_CHINA_TIMEZONE_ID = 'China Standard Time';
export const DEFAULT_CHINA_REGION_CODE = 'CN';

export function isWindowsLocaleReadable(locale: Pick<WindowsLocaleState, 'timeZoneId' | 'regionCode' | 'readError'> | null | undefined): boolean {
  return Boolean(locale && !locale.readError && locale.timeZoneId?.trim() && isValidIsoCountryCode(locale.regionCode));
}

const IANA_GROUPS: Array<[string, string]> = [
  ['Pacific Standard Time', 'America/Los_Angeles|US/Pacific|America/Vancouver'],
  ['Pacific Standard Time (Mexico)', 'America/Tijuana'],
  ['Mountain Standard Time', 'America/Denver|America/Boise|US/Mountain|America/Edmonton|America/Calgary'],
  ['US Mountain Standard Time', 'America/Phoenix|US/Arizona'],
  ['Mountain Standard Time (Mexico)', 'America/Chihuahua|America/Mazatlan'],
  ['Central Standard Time', 'America/Chicago|US/Central|America/Winnipeg'],
  ['Canada Central Standard Time', 'America/Regina'],
  ['Central Standard Time (Mexico)', 'America/Mexico_City|America/Monterrey'],
  ['Eastern Standard Time (Mexico)', 'America/Cancun'],
  ['Eastern Standard Time', 'America/New_York|America/Detroit|America/Kentucky/Louisville|US/Eastern|America/Toronto|America/Montreal'],
  ['US Eastern Standard Time', 'America/Indiana/Indianapolis'],
  ['Atlantic Standard Time', 'America/Halifax'],
  ['Newfoundland Standard Time', 'America/St_Johns'],
  ['Alaskan Standard Time', 'America/Anchorage|America/Juneau'],
  ['Hawaiian Standard Time', 'Pacific/Honolulu|US/Hawaii'],
  ['Aleutian Standard Time', 'America/Adak'],
  ['Yukon Standard Time', 'America/Whitehorse'],
  ['SA Western Standard Time', 'America/Puerto_Rico|America/Manaus'],
  ['E. South America Standard Time', 'America/Sao_Paulo'],
  ['SA Eastern Standard Time', 'America/Fortaleza|America/Recife'],
  ['Bahia Standard Time', 'America/Bahia'],
  ['Central Brazilian Standard Time', 'America/Cuiaba'],
  ['Argentina Standard Time', 'America/Buenos_Aires|America/Argentina/Buenos_Aires'],
  ['Pacific SA Standard Time', 'America/Santiago'],
  ['SA Pacific Standard Time', 'America/Bogota|America/Lima|America/Panama'],
  ['Venezuela Standard Time', 'America/Caracas'],
  ['Montevideo Standard Time', 'America/Montevideo'],
  ['Paraguay Standard Time', 'America/Asuncion'],
  ['Central America Standard Time', 'America/Guatemala|America/Costa_Rica'],
  ['China Standard Time', 'Asia/Shanghai|Asia/Chongqing|Asia/Harbin|Asia/Urumqi|Asia/Hong_Kong|Asia/Macau'],
  ['Taipei Standard Time', 'Asia/Taipei'],
  ['Tokyo Standard Time', 'Asia/Tokyo|Asia/Jayapura'],
  ['Korea Standard Time', 'Asia/Seoul'],
  ['North Korea Standard Time', 'Asia/Pyongyang'],
  ['Singapore Standard Time', 'Asia/Singapore|Asia/Kuala_Lumpur|Asia/Kuching|Asia/Manila|Asia/Brunei|Asia/Makassar'],
  ['SE Asia Standard Time', 'Asia/Bangkok|Asia/Ho_Chi_Minh|Asia/Saigon|Asia/Jakarta|Asia/Phnom_Penh|Asia/Vientiane'],
  ['Myanmar Standard Time', 'Asia/Yangon|Asia/Rangoon'],
  ['India Standard Time', 'Asia/Kolkata|Asia/Calcutta'],
  ['Sri Lanka Standard Time', 'Asia/Colombo'],
  ['Nepal Standard Time', 'Asia/Kathmandu'],
  ['Bangladesh Standard Time', 'Asia/Dhaka'],
  ['Pakistan Standard Time', 'Asia/Karachi'],
  ['Afghanistan Standard Time', 'Asia/Kabul'],
  ['West Asia Standard Time', 'Asia/Tashkent'],
  ['Central Asia Standard Time', 'Asia/Almaty|Asia/Bishkek'],
  ['Qyzylorda Standard Time', 'Asia/Qyzylorda'],
  ['Ulaanbaatar Standard Time', 'Asia/Ulaanbaatar'],
  ['Arabian Standard Time', 'Asia/Dubai|Asia/Muscat'],
  ['Arab Standard Time', 'Asia/Riyadh|Asia/Qatar|Asia/Kuwait|Asia/Bahrain'],
  ['Arabic Standard Time', 'Asia/Baghdad'],
  ['Iran Standard Time', 'Asia/Tehran'],
  ['Israel Standard Time', 'Asia/Jerusalem|Asia/Tel_Aviv'],
  ['Jordan Standard Time', 'Asia/Amman'],
  ['Middle East Standard Time', 'Asia/Beirut'],
  ['Syria Standard Time', 'Asia/Damascus'],
  ['Azerbaijan Standard Time', 'Asia/Baku'],
  ['Georgian Standard Time', 'Asia/Tbilisi'],
  ['Caucasus Standard Time', 'Asia/Yerevan'],
  ['GMT Standard Time', 'Europe/London|Europe/Dublin|Europe/Lisbon'],
  ['Greenwich Standard Time', 'Atlantic/Reykjavik'],
  ['W. Europe Standard Time', 'Europe/Berlin|Europe/Amsterdam|Europe/Vienna|Europe/Rome|Europe/Zurich|Europe/Stockholm|Europe/Oslo|Europe/Luxembourg'],
  ['Romance Standard Time', 'Europe/Paris|Europe/Madrid|Europe/Brussels|Europe/Copenhagen'],
  ['Central European Standard Time', 'Europe/Warsaw'],
  ['Central Europe Standard Time', 'Europe/Prague|Europe/Budapest|Europe/Belgrade|Europe/Bratislava|Europe/Ljubljana|Europe/Zagreb'],
  ['FLE Standard Time', 'Europe/Helsinki|Europe/Kyiv|Europe/Kiev|Europe/Sofia|Europe/Tallinn|Europe/Riga|Europe/Vilnius'],
  ['GTB Standard Time', 'Europe/Bucharest|Europe/Athens'],
  ['Turkey Standard Time', 'Europe/Istanbul|Asia/Istanbul'],
  ['Belarus Standard Time', 'Europe/Minsk'],
  ['Kaliningrad Standard Time', 'Europe/Kaliningrad'],
  ['Russian Standard Time', 'Europe/Moscow|Europe/Simferopol'],
  ['Volgograd Standard Time', 'Europe/Volgograd'],
  ['Russia Time Zone 3', 'Europe/Samara'],
  ['Ekaterinburg Standard Time', 'Asia/Yekaterinburg'],
  ['Omsk Standard Time', 'Asia/Omsk'],
  ['N. Central Asia Standard Time', 'Asia/Novosibirsk'],
  ['North Asia Standard Time', 'Asia/Krasnoyarsk'],
  ['North Asia East Standard Time', 'Asia/Irkutsk'],
  ['Yakutsk Standard Time', 'Asia/Yakutsk'],
  ['Vladivostok Standard Time', 'Asia/Vladivostok'],
  ['Sakhalin Standard Time', 'Asia/Sakhalin'],
  ['Kamchatka Standard Time', 'Asia/Kamchatka'],
  ['AUS Eastern Standard Time', 'Australia/Sydney|Australia/Melbourne|Australia/Canberra'],
  ['E. Australia Standard Time', 'Australia/Brisbane'],
  ['Cen. Australia Standard Time', 'Australia/Adelaide'],
  ['AUS Central Standard Time', 'Australia/Darwin'],
  ['W. Australia Standard Time', 'Australia/Perth'],
  ['Tasmania Standard Time', 'Australia/Hobart'],
  ['New Zealand Standard Time', 'Pacific/Auckland'],
  ['Fiji Standard Time', 'Pacific/Fiji'],
  ['West Pacific Standard Time', 'Pacific/Guam'],
  ['South Africa Standard Time', 'Africa/Johannesburg'],
  ['Egypt Standard Time', 'Africa/Cairo'],
  ['Morocco Standard Time', 'Africa/Casablanca'],
  ['W. Central Africa Standard Time', 'Africa/Lagos'],
  ['E. Africa Standard Time', 'Africa/Nairobi'],
  ['UTC', 'Etc/UTC|UTC'],
];

export const IANA_TO_WINDOWS_TZ: Record<string, string> = {};
const IANA_LOWER_MAP = new Map<string, string>();
for (const [winTz, ianaList] of IANA_GROUPS) {
  for (const iana of ianaList.split('|')) {
    IANA_TO_WINDOWS_TZ[iana] = winTz;
    IANA_LOWER_MAP.set(iana.toLowerCase(), winTz);
  }
}

export const COUNTRY_DEFAULT_WINDOWS_TZ: Record<string, string> = {};
for (const [winTz, codes] of [
  ['China Standard Time', 'CN|HK|MO'], ['Taipei Standard Time', 'TW'], ['Pacific Standard Time', 'US'], ['Tokyo Standard Time', 'JP'],
  ['Singapore Standard Time', 'SG|MY|PH|BN'], ['Korea Standard Time', 'KR'], ['North Korea Standard Time', 'KP'], ['GMT Standard Time', 'GB|IE|PT'],
  ['Greenwich Standard Time', 'IS'], ['W. Europe Standard Time', 'DE|NL|CH|SE|NO|AT|IT|LU'], ['Romance Standard Time', 'FR|ES|BE|DK'],
  ['Central European Standard Time', 'PL'], ['Central Europe Standard Time', 'CZ|HU|SK|SI|RS|HR'], ['FLE Standard Time', 'FI|UA|EE|LV|LT|BG'],
  ['GTB Standard Time', 'RO|GR'], ['Turkey Standard Time', 'TR'], ['Russian Standard Time', 'RU'], ['Belarus Standard Time', 'BY'],
  ['Eastern Standard Time', 'CA'], ['Central Standard Time (Mexico)', 'MX'], ['SA Pacific Standard Time', 'PA|CO|PE'],
  ['Central America Standard Time', 'CR|GT'], ['Venezuela Standard Time', 'VE'], ['Montevideo Standard Time', 'UY'], ['Paraguay Standard Time', 'PY'],
  ['SA Western Standard Time', 'PR'], ['AUS Eastern Standard Time', 'AU'], ['New Zealand Standard Time', 'NZ'], ['Fiji Standard Time', 'FJ'],
  ['West Pacific Standard Time', 'GU'], ['SE Asia Standard Time', 'TH|VN|ID|KH|LA'], ['Myanmar Standard Time', 'MM'], ['India Standard Time', 'IN'],
  ['Pakistan Standard Time', 'PK'], ['Bangladesh Standard Time', 'BD'], ['Sri Lanka Standard Time', 'LK'], ['Nepal Standard Time', 'NP'],
  ['Afghanistan Standard Time', 'AF'], ['Central Asia Standard Time', 'KZ|KG'], ['West Asia Standard Time', 'UZ'], ['Ulaanbaatar Standard Time', 'MN'],
  ['Arabian Standard Time', 'AE|OM'], ['Arab Standard Time', 'SA|QA|KW|BH'], ['Arabic Standard Time', 'IQ'], ['Iran Standard Time', 'IR'],
  ['Israel Standard Time', 'IL'], ['Jordan Standard Time', 'JO'], ['Middle East Standard Time', 'LB'], ['Syria Standard Time', 'SY'],
  ['Azerbaijan Standard Time', 'AZ'], ['Georgian Standard Time', 'GE'], ['Caucasus Standard Time', 'AM'], ['Egypt Standard Time', 'EG'],
  ['South Africa Standard Time', 'ZA'], ['W. Central Africa Standard Time', 'NG'], ['E. Africa Standard Time', 'KE'], ['Morocco Standard Time', 'MA'],
  ['E. South America Standard Time', 'BR'], ['Argentina Standard Time', 'AR'], ['Pacific SA Standard Time', 'CL'],
] as const) {
  for (const c of codes.split('|')) COUNTRY_DEFAULT_WINDOWS_TZ[c] = winTz;
}

const MULTI_TZ_LOWER: Record<string, Set<string>> = Object.fromEntries(
  Object.entries({
    US: 'Pacific Standard Time|Mountain Standard Time|US Mountain Standard Time|Central Standard Time|Eastern Standard Time|US Eastern Standard Time|Alaskan Standard Time|Hawaiian Standard Time|Aleutian Standard Time',
    CA: 'Pacific Standard Time|Mountain Standard Time|Yukon Standard Time|Central Standard Time|Canada Central Standard Time|Eastern Standard Time|Atlantic Standard Time|Newfoundland Standard Time',
    AU: 'AUS Eastern Standard Time|E. Australia Standard Time|Cen. Australia Standard Time|AUS Central Standard Time|W. Australia Standard Time|Tasmania Standard Time|Aus Central W. Standard Time|Lord Howe Standard Time',
    RU: 'Kaliningrad Standard Time|Russian Standard Time|Volgograd Standard Time|Russia Time Zone 3|Saratov Standard Time|Astrakhan Standard Time|Ekaterinburg Standard Time|Omsk Standard Time|N. Central Asia Standard Time|Altai Standard Time|Tomsk Standard Time|North Asia Standard Time|North Asia East Standard Time|Transbaikal Standard Time|Yakutsk Standard Time|Vladivostok Standard Time|Magadan Standard Time|Sakhalin Standard Time|Russia Time Zone 10|Russia Time Zone 11|Kamchatka Standard Time',
    BR: 'E. South America Standard Time|SA Eastern Standard Time|Bahia Standard Time|SA Western Standard Time|Central Brazilian Standard Time|Tocantins Standard Time',
    MX: 'Central Standard Time (Mexico)|Mountain Standard Time (Mexico)|Pacific Standard Time (Mexico)|Eastern Standard Time (Mexico)',
    ID: 'SE Asia Standard Time|Singapore Standard Time|Tokyo Standard Time',
    KZ: 'Central Asia Standard Time|West Asia Standard Time|Qyzylorda Standard Time',
    MN: 'Ulaanbaatar Standard Time|W. Mongolia Standard Time',
  }).map(([cc, list]) => [cc, new Set(list.split('|').map((z) => z.toLowerCase()))])
);

export const isMultiTimeZoneCountry = (countryCode: string | null | undefined): boolean => Boolean(countryCode && MULTI_TZ_LOWER[countryCode.trim().toUpperCase()]);
export const hasOfflineTimeZoneMapping = (countryCode: string | null | undefined): boolean => Boolean(countryCode && COUNTRY_DEFAULT_WINDOWS_TZ[countryCode.trim().toUpperCase()]);

export function mapIanaToWindowsTimeZone(ianaZone: string | null | undefined): string | null {
  const t = ianaZone?.trim();
  return t ? IANA_TO_WINDOWS_TZ[t] ?? IANA_LOWER_MAP.get(t.toLowerCase()) ?? null : null;
}

export function resolveWindowsTimeZoneForCountry(countryCode: string, ianaZone?: string | null): { windowsTimeZoneId: string; fromExactIp: boolean } {
  const u = countryCode.trim().toUpperCase(), defTz = COUNTRY_DEFAULT_WINDOWS_TZ[u];
  if (!isValidIsoCountryCode(u) || !defTz) throw new Error(`尚未收录国家 ${u} 的 Windows 时区映射，无法安全同步`);
  const mapped = mapIanaToWindowsTimeZone(ianaZone);
  if (mapped) {
    const multi = MULTI_TZ_LOWER[u];
    if (multi ? multi.has(mapped.toLowerCase()) : defTz.toLowerCase() === mapped.toLowerCase()) {
      return { windowsTimeZoneId: mapped, fromExactIp: true };
    }
  }
  return { windowsTimeZoneId: defTz, fromExactIp: false };
}

export function isWindowsLocaleMatchingCountry(winTimeZoneId: string | null | undefined, winRegionCode: string | null | undefined, targetCountryCode: string | null | undefined): boolean {
  if (!isValidIsoCountryCode(targetCountryCode)) return false;
  const target = targetCountryCode.trim().toUpperCase(), curRegion = (winRegionCode || '').trim().toUpperCase(), curTz = (winTimeZoneId || '').trim().toLowerCase();
  if (!curRegion || curRegion !== target || !curTz) return false;
  const multi = MULTI_TZ_LOWER[target];
  return multi ? multi.has(curTz) : COUNTRY_DEFAULT_WINDOWS_TZ[target]?.toLowerCase() === curTz;
}

export function getWindowsRegionDisplayNameZh(code: string | null | undefined): string {
  if (!code) return '未知';
  const u = code.trim().toUpperCase();
  return u === 'CN' ? '中国' : u === 'HK' ? '香港特别行政区' : u === 'MO' ? '澳门特别行政区' : u === 'TW' ? '台湾' : getCountryNameZh(u);
}
