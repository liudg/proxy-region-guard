export const UPDATE_REPO_SLUG = 'liudg/proxy-region-guard';
export const DEFAULT_GITHUB_RELEASE_LATEST_JSON_URL = `https://github.com/${UPDATE_REPO_SLUG}/releases/latest/download/latest.json`;
export const DEFAULT_GITHUB_RELEASES_PAGE_URL = `https://github.com/${UPDATE_REPO_SLUG}/releases`;
export const DEFAULT_GITHUB_MIRROR_PREFIXES: readonly string[] = ['https://gh-proxy.com/', 'https://ghfast.top/'];

// Ed25519 SPKI DER Base64 公钥（由 npm run keygen 生成并自动同步，用于离线校验 latest.json 数字签名）
export const BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64 =
  'MCowBQYDK2VwAyEAnMyl197782r0IMN76gX6zYuNsLuczhfKtMyfFjBM2U8=';

export interface SignedAssetEntry { name: string; url: string; size: number; sha256: string; uncompressedSize?: number; uncompressedSha256?: string; }
export interface SignedExtractedAssetEntry extends SignedAssetEntry { uncompressedSize: number; uncompressedSha256: string; }
export const CURRENT_UPDATE_MANIFEST_SCHEMA_VERSION = 2;

export interface UpdateReleaseManifest {
  schemaVersion: 2; version: string; publishedAt: string; electronVersion: string; minNativeShellVersion: string;
  mihomo: { version: string; sha256: string }; notes: string;
  /** 可选字段 mmdb 仅保留以兼容 schemaVersion 2 既有客户端签名格式，当前打包已不再下发离线库 */
  asar: SignedExtractedAssetEntry; mmdb?: SignedExtractedAssetEntry; fullZip: SignedAssetEntry; signature: string;
}

export interface ParsedSemver { major: number; minor: number; patch: number; prerelease: string[]; }

export function parseSemver(raw: string | null | undefined): ParsedSemver | null {
  if (typeof raw !== 'string') return null;
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/.exec(raw.trim().replace(/^v/i, ''));
  if (!m || ![m[1], m[2], m[3]].every((p) => /^(0|[1-9]\d*)$/.test(p))) return null;
  const [major, minor, patch] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (![major, minor, patch].every(Number.isSafeInteger)) return null;
  let prerelease: string[] = [];
  if (m[4] !== undefined) {
    prerelease = m[4].split('.');
    for (const p of prerelease) if (!p || !/^[0-9A-Za-z-]+$/.test(p) || (/^\d+$/.test(p) && p.length > 1 && p.startsWith('0'))) return null;
  }
  if (m[5] !== undefined && m[5].split('.').some((p) => !p || !/^[0-9A-Za-z-]+$/.test(p))) return null;
  return { major, minor, patch, prerelease };
}

export function normalizeSemverString(raw: string | null | undefined): string | null {
  const p = parseSemver(raw);
  return p ? `${p.major}.${p.minor}.${p.patch}${p.prerelease.length ? `-${p.prerelease.join('.')}` : ''}` : null;
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a), pb = parseSemver(b);
  if (!pa || !pb) throw new Error(`无效的语义化版本号: "${a}" vs "${b}"`);
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease.length && !pb.prerelease.length) return 0;
  if (!pa.prerelease.length) return 1;
  if (!pb.prerelease.length) return -1;
  for (let i = 0, len = Math.max(pa.prerelease.length, pb.prerelease.length); i < len; i++) {
    const idA = pa.prerelease[i], idB = pb.prerelease[i];
    if (idA === undefined) return -1;
    if (idB === undefined) return 1;
    if (idA === idB) continue;
    const nA = /^\d+$/.test(idA) ? Number(idA) : null, nB = /^\d+$/.test(idB) ? Number(idB) : null;
    if (nA !== null && nB !== null) return nA > nB ? 1 : -1;
    if (nA !== null) return -1;
    if (nB !== null) return 1;
    return idA > idB ? 1 : -1;
  }
  return 0;
}

export const normalizeManifestNotes = (notes: string | undefined | null): string => String(notes ?? '').replace(/\r\n/g, '\n').trim();
export const isValidSha256Hex = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value.trim());

export function buildUpdateSignaturePayload(manifest: Omit<UpdateReleaseManifest, 'signature'>): string {
  const fmtExt = (a: SignedExtractedAssetEntry) => [a.name, a.url, a.size, a.sha256.toLowerCase(), a.uncompressedSize, a.uncompressedSha256.toLowerCase()].join('|');
  return [
    'proxy-region-guard-update-v2',
    `schemaVersion=${manifest.schemaVersion}`,
    `version=${manifest.version.trim()}`,
    `publishedAt=${manifest.publishedAt.trim()}`,
    `electronVersion=${manifest.electronVersion.trim()}`,
    `minNativeShellVersion=${manifest.minNativeShellVersion.trim()}`,
    `mihomo=${manifest.mihomo.version}|${manifest.mihomo.sha256.toLowerCase()}`,
    `asar=${fmtExt(manifest.asar)}`,
    `mmdb=${manifest.mmdb ? fmtExt(manifest.mmdb) : 'none'}`,
    `fullZip=${[manifest.fullZip.name, manifest.fullZip.url, manifest.fullZip.size, manifest.fullZip.sha256.toLowerCase()].join('|')}`,
    `notes=${normalizeManifestNotes(manifest.notes)}`,
  ].join('\n');
}

export function isSafeAssetDownloadUrl(rawUrl: unknown, allowLocalhostForTest = false): rawUrl is string {
  if (typeof rawUrl !== 'string') return false;
  const t = rawUrl.trim();
  if (!t || /[\x00-\x20\x7f|]/.test(t)) return false;
  try {
    const p = new URL(t);
    if (p.username || p.password) return false;
    if (allowLocalhostForTest && p.protocol === 'http:') return p.hostname === '127.0.0.1' || p.hostname === 'localhost';
    return p.protocol === 'https:' && (p.hostname === 'github.com' || p.hostname.endsWith('.githubusercontent.com'));
  } catch { return false; }
}

export function validateUpdateManifestStructure(raw: unknown, allowLocalhostForTest = false): UpdateReleaseManifest {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('更新清单格式无效：根节点不是对象');
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== 2) throw new Error(`不支持的更新清单版本 (schemaVersion=${String(obj.schemaVersion)})，请手动下载最新版`);
  const version = normalizeSemverString(typeof obj.version === 'string' ? obj.version : '');
  if (!version) throw new Error('更新清单缺少合法的版本号 (version)');
  const electronVersion = normalizeSemverString(typeof obj.electronVersion === 'string' ? obj.electronVersion : '');
  if (!electronVersion) throw new Error('更新清单缺少合法的 Electron 基座版本 (electronVersion)');
  const minNativeShellVersion = normalizeSemverString(typeof obj.minNativeShellVersion === 'string' ? obj.minNativeShellVersion : '');
  if (!minNativeShellVersion) throw new Error('更新清单缺少合法的壳版本要求 (minNativeShellVersion)');
  const publishedAt = typeof obj.publishedAt === 'string' && obj.publishedAt.trim() ? obj.publishedAt.trim() : new Date(0).toISOString();
  if (/[\x00-\x20\x7f|]/.test(publishedAt)) throw new Error('更新清单发布时间格式非法 (publishedAt)');

  const checkBase = (entry: unknown, field: string): SignedAssetEntry => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new Error(`更新清单缺少资产字段 ${field}`);
    const e = entry as Record<string, unknown>, name = typeof e.name === 'string' ? e.name.trim() : '';
    if (!name || !/^[A-Za-z0-9._-]+$/.test(name) || name.includes('..')) throw new Error(`更新清单资产文件名非法 (${field}.name)`);
    if (!isSafeAssetDownloadUrl(e.url, allowLocalhostForTest)) throw new Error(`更新清单下载地址不受信任 (${field}.url)`);
    const size = Number(e.size);
    if (!Number.isSafeInteger(size) || size <= 0) throw new Error(`更新清单文件大小无效 (${field}.size)`);
    if (!isValidSha256Hex(e.sha256)) throw new Error(`更新清单 SHA-256 摘要无效 (${field}.sha256)`);
    return { name, url: e.url.trim(), size, sha256: e.sha256.trim().toLowerCase() };
  };
  const checkExt = (entry: unknown, field: string): SignedExtractedAssetEntry => {
    const base = checkBase(entry, field), e = entry as Record<string, unknown>, uncompressedSize = Number(e.uncompressedSize);
    if (!Number.isSafeInteger(uncompressedSize) || uncompressedSize <= 0) throw new Error(`更新清单解压体积无效 (${field}.uncompressedSize)`);
    if (!isValidSha256Hex(e.uncompressedSha256)) throw new Error(`更新清单解压摘要无效 (${field}.uncompressedSha256)`);
    return { ...base, uncompressedSize, uncompressedSha256: e.uncompressedSha256.trim().toLowerCase() };
  };

  const asar = checkExt(obj.asar, 'asar');
  const core = obj.mihomo as { version?: unknown; sha256?: unknown } | undefined;
  const coreVersion = typeof core?.version === 'string' ? normalizeSemverString(core.version) : null;
  if (!coreVersion || !isValidSha256Hex(core?.sha256)) throw new Error('更新清单缺少合法的私有 Mihomo 版本和文件摘要');
  const mmdb = obj.mmdb ? checkExt(obj.mmdb, 'mmdb') : undefined;
  const fullZip = checkBase(obj.fullZip, 'fullZip');
  return {
    schemaVersion: 2, version, publishedAt, electronVersion, minNativeShellVersion,
    mihomo: { version: coreVersion, sha256: core!.sha256!.toString().toLowerCase() },
    notes: normalizeManifestNotes(typeof obj.notes === 'string' ? obj.notes : ''),
    asar, ...(mmdb ? { mmdb } : {}), fullZip,
    signature: typeof obj.signature === 'string' ? obj.signature.trim() : '',
  };
}
