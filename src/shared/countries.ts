export interface CountryMeta { code: string; name: string; accent: string; }
export interface CountryAliasEntry { code: string; shortNameZh: string; zhKeywords: string[]; enKeywords: string[]; }

export const COMMON_COUNTRIES: CountryMeta[] = [
  ['US', '美国', '#3B82F6'], ['JP', '日本', '#F43F5E'], ['SG', '新加坡', '#EC4899'], ['HK', '中国香港', '#E11D48'],
  ['TW', '中国台湾', '#6366F1'], ['KR', '韩国', '#0EA5E9'], ['GB', '英国', '#2563EB'], ['DE', '德国', '#F59E0B'],
  ['NL', '荷兰', '#F97316'], ['FR', '法国', '#3B82F6'], ['CA', '加拿大', '#EF4444'], ['AU', '澳大利亚', '#14B8A6'],
  ['MY', '马来西亚', '#8B5CF6'], ['TH', '泰国', '#06B6D4'], ['VN', '越南', '#EF4444'], ['PH', '菲律宾', '#3B82F6'],
  ['ID', '印度尼西亚', '#F43F5E'], ['IN', '印度', '#F97316'], ['TR', '土耳其', '#E11D48'], ['RU', '俄罗斯', '#2563EB'],
  ['BR', '巴西', '#10B981'], ['AR', '阿根廷', '#38BDF8'], ['CH', '瑞士', '#EF4444'], ['SE', '瑞典', '#EAB308'],
  ['IE', '爱尔兰', '#10B981'], ['AE', '阿联酋', '#14B8A6'], ['CN', '中国大陆', '#EF4444'],
].map(([code, name, accent]) => ({ code, name, accent }));

const COUNTRY_NAME_MAP: Record<string, string> = Object.fromEntries(COMMON_COUNTRIES.map((c) => [c.code, c.name]));
const ACCENT_MAP: Record<string, string> = Object.fromEntries(COMMON_COUNTRIES.map((c) => [c.code, c.accent]));
for (const pair of 'MO:中国澳门|IT:意大利|ES:西班牙|PL:波兰|AT:奥地利|BE:比利时|DK:丹麦|FI:芬兰|NO:挪威|PT:葡萄牙|CZ:捷克|HU:匈牙利|RO:罗马尼亚|UA:乌克兰|IL:以色列|SA:沙特阿拉伯|ZA:南非|MX:墨西哥|CL:智利|CO:哥伦比亚|PE:秘鲁|NZ:新西兰|PK:巴基斯坦|BD:孟加拉国|KH:柬埔寨|MM:缅甸|LA:老挝|KP:朝鲜|MN:蒙古|KZ:哈萨克斯坦'.split('|')) {
  const [k, v] = pair.split(':');
  COUNTRY_NAME_MAP[k] = v;
}

const NON_COUNTRY_CODES = new Set(['UNKNOWN', 'XX', 'T1', 'EU', 'AP', 'A1', 'A2', 'O1', 'ZZ']);
export const GOOGLE_RESTRICTED_CODES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY']);
const ISO_ALPHA3_TO_ALPHA2: Record<string, string> = Object.fromEntries(
  'USA:US|JPN:JP|SGP:SG|HKG:HK|TWN:TW|KOR:KR|GBR:GB|DEU:DE|NLD:NL|FRA:FR|CAN:CA|AUS:AU|MYS:MY|THA:TH|VNM:VN|PHL:PH|IDN:ID|IND:IN|TUR:TR|RUS:RU|BRA:BR|ARG:AR|CHE:CH|SWE:SE|IRL:IE|ARE:AE|CHN:CN|MAC:MO|ITA:IT|ESP:ES|POL:PL|AUT:AT|BEL:BE|DNK:DK|FIN:FI|NOR:NO|PRT:PT|CZE:CZ|HUN:HU|ROU:RO|UKR:UA|ISR:IL|SAU:SA|ZAF:ZA|MEX:MX|CHL:CL|COL:CO|PER:PE|NZL:NZ|PAK:PK|BGD:BD|KHM:KH|MMR:MM|LAO:LA|PRK:KP|MNG:MN|KAZ:KZ'
    .split('|').map((s) => s.split(':') as [string, string])
);

let displayNames: Intl.DisplayNames | null = null;
try { displayNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' }); } catch { displayNames = null; }

export function isValidIsoCountryCode(code: string | null | undefined): code is string {
  if (!code) return false;
  const u = code.trim().toUpperCase();
  return u.length === 2 && /^[A-Z]{2}$/.test(u) && !NON_COUNTRY_CODES.has(u);
}

export function normalizeIsoCountryCode(code: string | null | undefined): string | null {
  if (!code) return null;
  const u = code.trim().toUpperCase();
  if (u === 'UK') return 'GB';
  if (u.length === 3 && ISO_ALPHA3_TO_ALPHA2[u]) return ISO_ALPHA3_TO_ALPHA2[u];
  return isValidIsoCountryCode(u) ? u : null;
}

export function getCountryNameZh(code: string | null | undefined): string {
  if (!code) return '未知地区';
  const u = code.trim().toUpperCase();
  if (!u || u === 'UNKNOWN') return '未知地区';
  if (COUNTRY_NAME_MAP[u]) return COUNTRY_NAME_MAP[u];
  if (displayNames) { try { const n = displayNames.of(u); if (n && n !== u) return n; } catch { /* ignore */ } }
  return u;
}

export function getCountryAccent(code: string | null | undefined): string {
  if (!code) return '#64748B';
  return ACCENT_MAP[code.trim().toUpperCase()] || '#6366F1';
}

const RAW_ALIASES: Array<[string, string, string, string]> = [
  ['HK', '香港', '香港|中国香港|深港|沪港|广港|港线|将军澳|九龙|新界', 'hk|hkg|hongkong|hong kong'],
  ['TW', '台湾', '台湾|中国台湾|台北|台中|高雄|彰化|新北|桃园|新竹|台线', 'tw|twn|taiwan|taipei|tpe|khh'],
  ['JP', '日本', '日本|东京|大阪|名古屋|埼玉|福冈|千叶|横滨|日线', 'jp|jpn|japan|tokyo|osaka|nagoya|nrt|hnd|kix|tyo'],
  ['SG', '新加坡', '新加坡|狮城|星洲|新线', 'sg|sgp|singapore|sin'],
  ['US', '美国', '美国|美西|美东|美中|美南|硅谷|圣何塞|洛杉矶|西雅图|纽约|芝加哥|达拉斯|凤凰城|波特兰|丹佛|亚特兰大|弗吉尼亚|阿什本|迈阿密|旧金山|休斯顿|盐湖城|拉斯维加斯', 'us|usa|america|united states|silicon valley|los angeles|san jose|seattle|new york|chicago|dallas|phoenix|portland|denver|atlanta|ashburn|miami|lax|sjc|sea|ord|jfk|ewr|dfw|iad|phx|pdx'],
  ['KR', '韩国', '韩国|首尔|春川|釜山|仁川|韩线', 'kr|kor|korea|seoul|busan|chuncheon|icn|sel'],
  ['GB', '英国', '英国|伦敦|曼彻斯特|考文垂|伯明翰|苏格兰|英格兰', 'gb|uk|gbr|united kingdom|britain|england|london|manchester|lon|lhr'],
  ['DE', '德国', '德国|法兰克福|慕尼黑|柏林|纽伦堡|杜塞尔多夫', 'de|deu|germany|frankfurt|munich|berlin|fra|muc|ber'],
  ['NL', '荷兰', '荷兰|阿姆斯特丹|鹿特丹', 'nl|nld|netherlands|holland|amsterdam|ams'],
  ['FR', '法国', '法国|巴黎|马赛|里昂', 'fr|france|paris|marseille|cdg|par'],
  ['CA', '加拿大', '加拿大|多伦多|温哥华|蒙特利尔|渥太华', 'ca|can|canada|toronto|vancouver|montreal|yyz|yvr|yul'],
  ['AU', '澳大利亚', '澳大利亚|澳洲|悉尼|墨尔本|珀斯|布里斯班', 'au|aus|australia|sydney|melbourne|perth|syd|mel|per'],
  ['MY', '马来西亚', '马来西亚|大马|吉隆坡|柔佛|槟城', 'my|mys|malaysia|kuala lumpur|kul'],
  ['TH', '泰国', '泰国|曼谷|清迈', 'th|tha|thailand|bangkok|bkk'],
  ['VN', '越南', '越南|河内|胡志明|岘港', 'vn|vnm|vietnam|hanoi|ho chi minh|han|sgn'],
  ['PH', '菲律宾', '菲律宾|马尼拉', 'ph|phl|philippines|manila|mnl'],
  ['ID', '印尼', '印尼|印度尼西亚|雅加达|巴厘岛', 'id|idn|indonesia|jakarta|cgk'],
  ['IN', '印度', '印度|孟买|新德里|金奈|班加罗尔', 'in|ind|india|mumbai|delhi|chennai|bom|del'],
  ['TR', '土耳其', '土耳其|伊斯坦布尔|安卡拉', 'tr|tur|turkey|turkiye|istanbul|ist'],
  ['RU', '俄罗斯', '俄罗斯|莫斯科|圣彼得堡|伯力|新西伯利亚|海参崴', 'ru|rus|russia|moscow|svo|dme'],
  ['BR', '巴西', '巴西|圣保罗|里约', 'br|bra|brazil|sao paulo|gru'],
  ['AR', '阿根廷', '阿根廷|布宜诺斯艾利斯', 'ar|arg|argentina|buenos aires|eze'],
  ['CH', '瑞士', '瑞士|苏黎世|日内瓦', 'ch|che|switzerland|zurich|geneva|zrh'],
  ['SE', '瑞典', '瑞典|斯德哥尔摩', 'se|swe|sweden|stockholm|arn'],
  ['IE', '爱尔兰', '爱尔兰|都柏林', 'ie|irl|ireland|dublin|dub'],
  ['AE', '阿联酋', '阿联酋|迪拜|阿布扎比', 'ae|are|uae|dubai|abu dhabi|dxb'],
  ['MO', '澳门', '澳门|中国澳门', 'mo|mac|macau|macao'],
  ['IT', '意大利', '意大利|米兰|罗马', 'it|ita|italy|milan|rome|mxp|fco'],
  ['ES', '西班牙', '西班牙|马德里|巴塞罗那', 'es|esp|spain|madrid|barcelona|mad|bcn'],
  ['PL', '波兰', '波兰|华沙', 'pl|pol|poland|warsaw|waw'],
  ['AT', '奥地利', '奥地利|维也纳', 'at|aut|austria|vienna|vie'],
  ['FI', '芬兰', '芬兰|赫尔辛基', 'fi|fin|finland|helsinki|hel'],
  ['NO', '挪威', '挪威|奥斯陆', 'no|nor|norway|oslo|osl'],
  ['ZA', '南非', '南非|约翰内斯堡|开普敦', 'za|zaf|south africa|johannesburg|jnb'],
  ['NZ', '新西兰', '新西兰|奥克兰', 'nz|nzl|new zealand|auckland|akl'],
  ['CN', '中国大陆', '中国大陆|深圳|上海|北京|广州|杭州', 'cn|chn|china'],
];

export const COUNTRY_SEARCH_ALIASES: CountryAliasEntry[] = RAW_ALIASES.map(([code, shortNameZh, zh, en]) => ({
  code, shortNameZh, zhKeywords: zh.split('|'), enKeywords: en.split('|'),
}));
const COUNTRY_ALIAS_BY_CODE: Record<string, CountryAliasEntry> = Object.fromEntries(COUNTRY_SEARCH_ALIASES.map((e) => [e.code, e]));
const AMBIGUOUS_EN = new Set(['in', 'it', 'at', 'no', 'id', 'my', 'ie', 'se']);
const escRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const COUNTRY_EN_MATCHERS = COUNTRY_SEARCH_ALIASES.map((e) => {
  const gen = e.enKeywords.filter((k) => !AMBIGUOUS_EN.has(k)).map(escRe);
  const strict = e.enKeywords.filter((k) => AMBIGUOUS_EN.has(k)).map((k) => escRe(k.toUpperCase()));
  return {
    code: e.code,
    generalRegex: new RegExp(`(?<![a-zA-Z])(${gen.join('|')})(?![a-zA-Z])`, 'i'),
    strictShortCodeRegex: strict.length ? new RegExp(`(?<![a-zA-Z])(${strict.join('|')})(?![a-zA-Z.])`) : null,
  };
});

const SEARCH_BLOB_CACHE = new Map<string, string>();
const INFER_CACHE = new Map<string, string | null>();

export function getShortCountryNameZh(code: string | null | undefined): string {
  if (!code) return '未知';
  const u = code.trim().toUpperCase();
  return COUNTRY_ALIAS_BY_CODE[u]?.shortNameZh || getCountryNameZh(u);
}

export function inferNodeCountryCode(nodeName: string): string | null {
  if (!nodeName) return null;
  if (INFER_CACHE.has(nodeName)) return INFER_CACHE.get(nodeName)!;
  let result: string | null = null;
  const flagMatch = nodeName.match(/\uD83C[\uDDE6-\uDDFF]\uD83C[\uDDE6-\uDDFF]/g);
  if (flagMatch) {
    for (const pair of flagMatch) {
      const chars = Array.from(pair);
      if (chars.length === 2) {
        const c1 = (chars[0].codePointAt(0) || 0) - 0x1f1e6 + 65, c2 = (chars[1].codePointAt(0) || 0) - 0x1f1e6 + 65;
        if (c1 >= 65 && c1 <= 90 && c2 >= 65 && c2 <= 90) {
          const raw = String.fromCharCode(c1, c2);
          result = raw === 'UM' ? 'US' : raw === 'UK' ? 'GB' : normalizeIsoCountryCode(raw);
          if (result) break;
        }
      }
    }
  }
  if (!result) {
    outer: for (const e of COUNTRY_SEARCH_ALIASES) {
      for (const kw of e.zhKeywords) if (nodeName.includes(kw)) { result = e.code; break outer; }
    }
  }
  if (!result) for (const m of COUNTRY_EN_MATCHERS) if (m.generalRegex.test(nodeName)) { result = m.code; break; }
  if (!result) for (const m of COUNTRY_EN_MATCHERS) if (m.strictShortCodeRegex?.test(nodeName)) { result = m.code; break; }
  if (INFER_CACHE.size >= 4096) INFER_CACHE.clear();
  INFER_CACHE.set(nodeName, result);
  return result;
}

export function buildNodeSearchText(nodeName: string, nodeType: string, groupName: string, inferredCountryCode: string | null): string {
  const base = `${nodeName.toLowerCase()} ${nodeType.toLowerCase()} ${groupName.toLowerCase()}`;
  if (!inferredCountryCode) return base;
  const u = inferredCountryCode.toUpperCase();
  let blob = SEARCH_BLOB_CACHE.get(u);
  if (blob === undefined) {
    const alias = COUNTRY_ALIAS_BY_CODE[u];
    const parts = [u.toLowerCase(), getCountryNameZh(u).toLowerCase()];
    if (alias) parts.push(alias.shortNameZh.toLowerCase(), ...alias.zhKeywords.map((k) => k.toLowerCase()), ...alias.enKeywords.map((k) => k.toLowerCase()));
    blob = parts.join(' ');
    SEARCH_BLOB_CACHE.set(u, blob);
  }
  return `${base} ${blob}`;
}

export function matchesNodeSearchToken(searchText: string, countryCode: string | null, token: string): boolean {
  const q = normalizeIsoCountryCode(token);
  return q && COUNTRY_NAME_MAP[q] ? countryCode === q : searchText.includes(token);
}
