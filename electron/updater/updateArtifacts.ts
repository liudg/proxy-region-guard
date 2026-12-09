import * as crypto from 'node:crypto';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { GuardEventLog, UpdateDeliveryMode } from '../../src/shared/types';
import {
  buildUpdateSignaturePayload, BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64, compareSemver, CURRENT_UPDATE_MANIFEST_SCHEMA_VERSION,
  DEFAULT_GITHUB_MIRROR_PREFIXES, normalizeSemverString, UpdateReleaseManifest, validateUpdateManifestStructure,
} from '../../src/shared/updateManifest';
import { downloadFileViaProxy, requestTextViaProxy } from '../net';
import { getRawFs } from '../utils/rawFs';
import { buildEncodedPowerShellLaunch, launchDetachedWindowsUpdater } from './windowsPowerShellUpdater';

export { getRawFs };

const rawFs = getRawFs();
const MANIFEST_FETCH_TIMEOUT_MS = 12000;
const ASAR_DOWNLOAD_TIMEOUT_MS = 180000;
const FULL_ZIP_DOWNLOAD_TIMEOUT_MS = 15 * 60 * 1000;

export function parseEd25519PrivateKey(rawKey: string): crypto.KeyObject {
  const trimmed = rawKey.trim();
  if (!trimmed) throw new Error('Ed25519 私钥为空');
  const keyObj = trimmed.includes('BEGIN PRIVATE KEY')
    ? crypto.createPrivateKey({ key: trimmed, format: 'pem' })
    : crypto.createPrivateKey({ key: Buffer.from(trimmed.replace(/\s+/g, ''), 'base64'), format: 'der', type: 'pkcs8' });
  if (keyObj.asymmetricKeyType !== 'ed25519') throw new Error(`不受支持的私钥算法 (${String(keyObj.asymmetricKeyType)})，必须为 ed25519`);
  return keyObj;
}

export function parseEd25519PublicKey(rawKey: string): crypto.KeyObject {
  const trimmed = rawKey.trim();
  if (!trimmed) throw new Error('Ed25519 公钥为空');
  const keyObj = trimmed.includes('BEGIN PUBLIC KEY')
    ? crypto.createPublicKey({ key: trimmed, format: 'pem' })
    : crypto.createPublicKey({ key: Buffer.from(trimmed.replace(/\s+/g, ''), 'base64'), format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType !== 'ed25519') throw new Error(`不受支持的公钥算法 (${String(keyObj.asymmetricKeyType)})，必须为 ed25519`);
  return keyObj;
}

export function signUpdateManifest(manifestWithoutSig: Omit<UpdateReleaseManifest, 'signature'>, privateKeyText: string): string {
  return crypto.sign(null, Buffer.from(buildUpdateSignaturePayload(manifestWithoutSig), 'utf-8'), parseEd25519PrivateKey(privateKeyText)).toString('base64');
}

export function verifyUpdateManifestSignature(manifest: UpdateReleaseManifest, publicKeyText: string = BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64): boolean {
  if (!manifest.signature || typeof manifest.signature !== 'string') return false;
  const sigClean = manifest.signature.trim();
  if (!sigClean || !/^[A-Za-z0-9+/=]+$/.test(sigClean)) return false;
  try {
    const pubKey = parseEd25519PublicKey(publicKeyText), sigBuf = Buffer.from(sigClean, 'base64');
    return sigBuf.length === 64 && crypto.verify(null, Buffer.from(buildUpdateSignaturePayload(manifest), 'utf-8'), pubKey, sigBuf);
  } catch { return false; }
}

export async function computeFileSha256(filePath: string): Promise<{ sha256: string; size: number }> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let size = 0;
    const stream = rawFs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    stream.on('data', (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buf.length;
      hash.update(buf);
    });
    stream.on('error', reject);
    stream.on('end', () => resolve({ sha256: hash.digest('hex').toLowerCase(), size }));
  });
}

export async function validateAsarArchiveHeader(asarPath: string): Promise<void> {
  const fh = await rawFs.promises.open(asarPath, 'r');
  try {
    const stat = await fh.stat();
    if (stat.size < 32) throw new Error('ASAR 包体积异常过小');
    const headerBuf = Buffer.alloc(32);
    const { bytesRead } = await fh.read(headerBuf, 0, 32, 0);
    if (bytesRead < 26) throw new Error('ASAR 包头部读取不完整');
    if (headerBuf.readUInt32LE(0) !== 4 || headerBuf.readUInt32LE(12) < 10 || !headerBuf.subarray(16, 26).toString('utf-8').startsWith('{"files":')) {
      throw new Error('文件不是合法的 Electron ASAR 归档结构');
    }
  } finally { await fh.close(); }
}

export interface StagedReadyMetadata {
  version: string;
  deliveryMode: UpdateDeliveryMode;
  includeMmdbUpdate: boolean;
  asarSha256?: string;
  mmdbSha256?: string;
  zipSha256?: string;
  verifiedAt: number;
}

export interface UpdateDownloadAttempt { url: string; proxyUrl: string | null; label: string; isMirror: boolean; }

export async function gunzipFileWithVerification(
  gzFilePath: string,
  destFilePath: string,
  expectedUncompressedSize: number,
  expectedUncompressedSha256: string
): Promise<void> {
  await rawFs.promises.mkdir(path.dirname(destFilePath), { recursive: true });
  return new Promise<void>((resolve, reject) => {
    let settled = false, writtenBytes = 0;
    const hash = crypto.createHash('sha256'), maxAllowedBytes = expectedUncompressedSize + 1024;
    const rs = rawFs.createReadStream(gzFilePath, { highWaterMark: 512 * 1024 });
    const gunzip = zlib.createGunzip({ chunkSize: 512 * 1024 });
    const ws = rawFs.createWriteStream(destFilePath, { flags: 'w' });
    const removeDest = () => { try { if (rawFs.existsSync(destFilePath)) rawFs.rmSync(destFilePath, { force: true }); } catch { /* ignore */ } };
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      rs.destroy(); gunzip.destroy();
      ws.once('close', removeDest); ws.destroy();
      reject(err);
    };

    gunzip.on('data', (chunk: Buffer) => {
      writtenBytes += chunk.length;
      if (writtenBytes > maxAllowedBytes) return fail(new Error('解压数据超出签名声明体积，已终止解压'));
      hash.update(chunk);
    });
    rs.on('error', fail);
    gunzip.on('error', (err) => fail(new Error(`解压更新包失败: ${err.message}`)));
    ws.on('error', fail);
    ws.on('close', () => {
      if (settled) return;
      settled = true;
      if (writtenBytes !== expectedUncompressedSize) {
        removeDest();
        return reject(new Error(`解压后体积不匹配 (实际 ${writtenBytes} 字节，预期 ${expectedUncompressedSize} 字节)`));
      }
      if (hash.digest('hex').toLowerCase() !== expectedUncompressedSha256.toLowerCase()) {
        removeDest();
        return reject(new Error('解压后文件 SHA-256 校验不一致，已拦截损坏文件'));
      }
      resolve();
    });
    rs.pipe(gunzip).pipe(ws);
  });
}

export function buildUpdateDownloadAttempts(
  rawUrl: string,
  proxies: ReadonlyArray<{ proxyUrl: string | null; label: string }>,
  useMirror: boolean,
  appendCacheBuster = false
): UpdateDownloadAttempt[] {
  const withCacheBust = (u: string): string => appendCacheBuster ? `${u}${u.includes('?') ? '&' : '?'}_t=${Math.floor(Date.now() / 30000)}` : u;
  const attempts: UpdateDownloadAttempt[] = proxies.map((p) => ({ url: withCacheBust(rawUrl), proxyUrl: p.proxyUrl, label: p.label, isMirror: false }));
  if (useMirror && rawUrl.startsWith('https://github.com/')) {
    const firstLocalProxy = proxies.find((p) => p.proxyUrl !== null) || null;
    for (const prefix of DEFAULT_GITHUB_MIRROR_PREFIXES) {
      const mirroredUrl = withCacheBust(`${prefix}${rawUrl}`), host = new URL(prefix).host;
      attempts.push({ url: mirroredUrl, proxyUrl: null, label: `GitHub 加速镜像 (${host})`, isMirror: true });
      if (firstLocalProxy) attempts.push({ url: mirroredUrl, proxyUrl: firstLocalProxy.proxyUrl, label: `GitHub 加速镜像经代理 (${host})`, isMirror: true });
    }
  }
  return attempts;
}

export async function decideDeliveryAndMmdb(options: {
  manifest: UpdateReleaseManifest;
  isPackaged: boolean;
  electronVersion: string;
  nativeShellVersion: string;
  resourcesDir: string;
}): Promise<{ deliveryMode: UpdateDeliveryMode; includeMmdbUpdate: boolean; expectedBytes: number }> {
  const { manifest, isPackaged, electronVersion, nativeShellVersion, resourcesDir } = options;
  let localAsarExists = false;
  try { localAsarExists = rawFs.statSync(path.join(resourcesDir, 'app.asar')).isFile(); } catch { localAsarExists = false; }
  const mihomoPath = path.join(resourcesDir, 'mihomo', 'guard-mihomo.exe');
  const canUseAsarHotUpdate =
    isPackaged && localAsarExists && manifest.electronVersion === electronVersion &&
    compareSemver(nativeShellVersion, manifest.minNativeShellVersion) >= 0 &&
    rawFs.existsSync(mihomoPath) && (await computeFileSha256(mihomoPath)).sha256 === manifest.mihomo.sha256;

  if (!canUseAsarHotUpdate && isPackaged) return { deliveryMode: 'full-zip', includeMmdbUpdate: false, expectedBytes: manifest.fullZip.size };
  if (!isPackaged) {
    const mode: UpdateDeliveryMode = manifest.electronVersion === electronVersion ? 'asar' : 'full-zip';
    return { deliveryMode: mode, includeMmdbUpdate: false, expectedBytes: mode === 'asar' ? manifest.asar.size : manifest.fullZip.size };
  }

  let needMmdb = false;
  if (manifest.mmdb) {
    const localMmdbPath = path.join(resourcesDir, 'geolite2-country.mmdb');
    if (!rawFs.existsSync(localMmdbPath)) needMmdb = true;
    else { try { needMmdb = (await computeFileSha256(localMmdbPath)).sha256 !== manifest.mmdb.uncompressedSha256.toLowerCase(); } catch { needMmdb = true; } }
  }
  return { deliveryMode: 'asar', includeMmdbUpdate: needMmdb, expectedBytes: manifest.asar.size + (needMmdb && manifest.mmdb ? manifest.mmdb.size : 0) };
}

export async function isStagedUpdateAlreadyVerified(
  stageDir: string,
  manifest: UpdateReleaseManifest,
  deliveryMode: UpdateDeliveryMode,
  includeMmdbUpdate: boolean
): Promise<boolean> {
  const readyFile = path.join(stageDir, 'ready.json');
  if (!rawFs.existsSync(readyFile)) return false;
  try {
    const meta = JSON.parse(await rawFs.promises.readFile(readyFile, 'utf-8')) as StagedReadyMetadata;
    if (meta.version !== manifest.version || meta.deliveryMode !== deliveryMode) return false;
    if (deliveryMode === 'asar') {
      const stagedAsar = path.join(stageDir, 'app-payload.bin');
      if (!rawFs.existsSync(stagedAsar)) return false;
      const asarHash = await computeFileSha256(stagedAsar);
      if (asarHash.size !== manifest.asar.uncompressedSize || asarHash.sha256 !== manifest.asar.uncompressedSha256.toLowerCase()) return false;
      await validateAsarArchiveHeader(stagedAsar);
      if (includeMmdbUpdate && manifest.mmdb) {
        const stagedMmdb = path.join(stageDir, 'geolite2-country.mmdb.staged');
        if (!rawFs.existsSync(stagedMmdb)) return false;
        const mmdbHash = await computeFileSha256(stagedMmdb);
        if (mmdbHash.size !== manifest.mmdb.uncompressedSize || mmdbHash.sha256 !== manifest.mmdb.uncompressedSha256.toLowerCase()) return false;
      }
      return true;
    }
    const stagedZip = path.join(stageDir, 'release.zip.staged');
    if (!rawFs.existsSync(stagedZip)) return false;
    const zipHash = await computeFileSha256(stagedZip);
    return zipHash.size === manifest.fullZip.size && zipHash.sha256 === manifest.fullZip.sha256.toLowerCase();
  } catch { return false; }
}

export async function cleanupObsoleteStagingDirs(stagingRootDir: string, currentVersion: string): Promise<void> {
  try {
    if (!rawFs.existsSync(stagingRootDir)) return;
    const entries = await rawFs.promises.readdir(stagingRootDir, { withFileTypes: true }), now = Date.now();
    for (const entry of entries) {
      const fullEntryPath = path.join(stagingRootDir, entry.name);
      if (entry.isDirectory() && entry.name.startsWith('v-')) {
        const ver = normalizeSemverString(entry.name.slice(2));
        if (!ver || compareSemver(ver, currentVersion) <= 0) await rawFs.promises.rm(fullEntryPath, { recursive: true, force: true });
      } else if (entry.isFile() && entry.name.startsWith('boot-ready-') && entry.name.endsWith('.ok')) {
        try { if (now - (await rawFs.promises.stat(fullEntryPath)).mtimeMs > 60_000) await rawFs.promises.rm(fullEntryPath, { force: true }); } catch { /* ignore */ }
      }
    }
  } catch { /* ignore */ }
}

export interface ManifestFetchOutcome {
  manifest: UpdateReleaseManifest | null;
  usedChannel: string;
  sawSecurityRejection: boolean;
  securityRejectionText: string;
  sawStaleMirrorOnly: boolean;
  lastErrText: string;
}

export async function fetchVerifiedUpdateManifest(params: {
  attempts: UpdateDownloadAttempt[];
  publicKey: string;
  allowLocalhostForTest: boolean;
  prevVerifiedManifest: UpdateReleaseManifest | null;
  recordLog: (level: GuardEventLog['level'], message: string, emitImmediately?: boolean) => void;
}): Promise<ManifestFetchOutcome> {
  const { attempts, publicKey, allowLocalhostForTest, prevVerifiedManifest, recordLog } = params;
  let verifiedManifest: UpdateReleaseManifest | null = null, usedChannel = '', sawSecurityRejection = false;
  let securityRejectionText = '', sawStaleMirrorOnly = false, lastErrText = '无法连接更新服务器';

  for (let idx = 0; idx < attempts.length; idx++) {
    const attempt = attempts[idx];
    try {
      const rawText = await requestTextViaProxy(attempt.url, attempt.proxyUrl, MANIFEST_FETCH_TIMEOUT_MS, 'application/json, text/plain, */*', 5, allowLocalhostForTest);
      const parsedJson = JSON.parse(rawText) as unknown;
      const rec = parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson) ? (parsedJson as Record<string, unknown>) : null;
      const looksLikeManifest = Boolean(rec && ('schemaVersion' in rec || 'mihomo' in rec || 'asar' in rec || 'fullZip' in rec || 'signature' in rec));

      let manifest: UpdateReleaseManifest;
      try {
        manifest = validateUpdateManifestStructure(parsedJson, allowLocalhostForTest);
      } catch (structErr) {
        const structMsg = structErr instanceof Error ? structErr.message : String(structErr);
        const isFutureSchema = typeof rec?.schemaVersion === 'number' && rec.schemaVersion > CURRENT_UPDATE_MANIFEST_SCHEMA_VERSION;
        if (looksLikeManifest && !isFutureSchema) {
          sawSecurityRejection = true;
          securityRejectionText = `更新清单安全校验未通过，已拦截可疑数据（${structMsg}）`;
          lastErrText = securityRejectionText;
          if (idx < attempts.length - 1) recordLog('warn', `通道 [${attempt.label}] 返回异常更新清单已被安全拦截（${structMsg}），正在切换备用通道`, false);
          continue;
        }
        throw structErr;
      }

      if (!verifyUpdateManifestSignature(manifest, publicKey)) {
        sawSecurityRejection = true;
        securityRejectionText = '更新清单 Ed25519 数字签名校验失败，已拒绝加载以防篡改';
        lastErrText = securityRejectionText;
        if (idx < attempts.length - 1) recordLog('warn', `通道 [${attempt.label}] 更新清单 Ed25519 签名校验失败，已拦截并切换备用通道`, false);
        continue;
      }

      if (attempt.isMirror && prevVerifiedManifest && compareSemver(manifest.version, prevVerifiedManifest.version) < 0) {
        sawStaleMirrorOnly = true;
        lastErrText = `镜像节点缓存尚未刷新 (镜像返回 v${manifest.version} < 已发现 v${prevVerifiedManifest.version})`;
        continue;
      }

      verifiedManifest = manifest;
      usedChannel = attempt.label;
      break;
    } catch (err) { lastErrText = err instanceof Error ? err.message : String(err); }
  }
  return { manifest: verifiedManifest, usedChannel, sawSecurityRejection, securityRejectionText, sawStaleMirrorOnly, lastErrText };
}

async function downloadSingleVerifiedFile(params: {
  attempts: UpdateDownloadAttempt[];
  destPath: string;
  expectedSize: number;
  expectedSha256: string;
  timeoutMs: number;
  progressOffsetBytes: number;
  overallTotalBytes: number;
  allowLocalhostForTest: boolean;
  onProgress: (downloadedBytes: number, progressPercent: number | null) => void;
}): Promise<string> {
  const { attempts, destPath, expectedSize, expectedSha256, timeoutMs, progressOffsetBytes, overallTotalBytes, allowLocalhostForTest, onProgress } = params;
  let lastErr = '下载连接失败';
  for (let idx = 0; idx < attempts.length; idx++) {
    const attempt = attempts[idx], attemptTmpPath = `${destPath}.attempt-${idx}-${Date.now()}.tmp`;
    try {
      const res = await downloadFileViaProxy({
        targetUrl: attempt.url, proxyUrl: attempt.proxyUrl, destFilePath: attemptTmpPath, timeoutMs, maxBytes: expectedSize + 4096, allowLocalhost: allowLocalhostForTest,
        onProgress: (curBytes) => {
          const downloadedBytes = Math.min(overallTotalBytes, progressOffsetBytes + curBytes);
          onProgress(downloadedBytes, overallTotalBytes > 0 ? Math.min(99, Math.round((downloadedBytes / overallTotalBytes) * 100)) : null);
        },
      });
      if (res.size !== expectedSize) throw new Error(`文件字节数不匹配 (${res.size} != ${expectedSize})`);
      if (res.sha256 !== expectedSha256.toLowerCase()) throw new Error('下载文件 SHA-256 哈希与签名清单不一致');
      if (rawFs.existsSync(destPath)) await rawFs.promises.rm(destPath, { force: true });
      await rawFs.promises.rename(attemptTmpPath, destPath);
      return attempt.label;
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
      try { if (rawFs.existsSync(attemptTmpPath)) await rawFs.promises.rm(attemptTmpPath, { force: true }); } catch { /* ignore */ }
    }
  }
  throw new Error(lastErr);
}

export async function downloadAndStageVerifiedUpdate(params: {
  manifest: UpdateReleaseManifest;
  deliveryMode: UpdateDeliveryMode;
  includeMmdbUpdate: boolean;
  expectedBytes: number;
  stageDir: string;
  initialChannel: string;
  allowLocalhostForTest: boolean;
  buildDownloadAttempts: (rawUrl: string) => Promise<UpdateDownloadAttempt[]>;
  onProgress: (downloadedBytes: number, progressPercent: number | null) => void;
}): Promise<{ channelUsed: string }> {
  const { manifest, deliveryMode, includeMmdbUpdate, expectedBytes, stageDir, initialChannel, allowLocalhostForTest, buildDownloadAttempts, onProgress } = params;
  await rawFs.promises.rm(stageDir, { recursive: true, force: true });
  await rawFs.promises.mkdir(stageDir, { recursive: true });
  let channelUsed = initialChannel;

  if (deliveryMode === 'asar') {
    const asarGzPath = path.join(stageDir, 'app-payload.gz.part'), stagedAsarPath = path.join(stageDir, 'app-payload.bin');
    channelUsed = await downloadSingleVerifiedFile({
      attempts: await buildDownloadAttempts(manifest.asar.url), destPath: asarGzPath, expectedSize: manifest.asar.size, expectedSha256: manifest.asar.sha256,
      timeoutMs: ASAR_DOWNLOAD_TIMEOUT_MS, progressOffsetBytes: 0, overallTotalBytes: expectedBytes, allowLocalhostForTest, onProgress,
    });
    await gunzipFileWithVerification(asarGzPath, stagedAsarPath, manifest.asar.uncompressedSize, manifest.asar.uncompressedSha256);
    await rawFs.promises.rm(asarGzPath, { force: true });
    await validateAsarArchiveHeader(stagedAsarPath);

    if (includeMmdbUpdate && manifest.mmdb) {
      const mmdbGzPath = path.join(stageDir, 'mmdb.gz.part'), stagedMmdbPath = path.join(stageDir, 'geolite2-country.mmdb.staged');
      channelUsed = await downloadSingleVerifiedFile({
        attempts: await buildDownloadAttempts(manifest.mmdb.url), destPath: mmdbGzPath, expectedSize: manifest.mmdb.size, expectedSha256: manifest.mmdb.sha256,
        timeoutMs: ASAR_DOWNLOAD_TIMEOUT_MS, progressOffsetBytes: manifest.asar.size, overallTotalBytes: expectedBytes, allowLocalhostForTest, onProgress,
      });
      await gunzipFileWithVerification(mmdbGzPath, stagedMmdbPath, manifest.mmdb.uncompressedSize, manifest.mmdb.uncompressedSha256);
      await rawFs.promises.rm(mmdbGzPath, { force: true });
    }

    const readyMeta: StagedReadyMetadata = {
      version: manifest.version, deliveryMode: 'asar', includeMmdbUpdate,
      asarSha256: manifest.asar.uncompressedSha256,
      mmdbSha256: includeMmdbUpdate && manifest.mmdb ? manifest.mmdb.uncompressedSha256 : undefined,
      verifiedAt: Date.now(),
    };
    await rawFs.promises.writeFile(path.join(stageDir, 'ready.json'), JSON.stringify(readyMeta, null, 2), 'utf-8');
  } else {
    channelUsed = await downloadSingleVerifiedFile({
      attempts: await buildDownloadAttempts(manifest.fullZip.url), destPath: path.join(stageDir, 'release.zip.staged'),
      expectedSize: manifest.fullZip.size, expectedSha256: manifest.fullZip.sha256,
      timeoutMs: FULL_ZIP_DOWNLOAD_TIMEOUT_MS, progressOffsetBytes: 0, overallTotalBytes: expectedBytes, allowLocalhostForTest, onProgress,
    });
    const readyMeta: StagedReadyMetadata = {
      version: manifest.version, deliveryMode: 'full-zip', includeMmdbUpdate: false, zipSha256: manifest.fullZip.sha256, verifiedAt: Date.now(),
    };
    await rawFs.promises.writeFile(path.join(stageDir, 'ready.json'), JSON.stringify(readyMeta, null, 2), 'utf-8');
  }
  return { channelUsed };
}

export async function launchStagedWindowsUpdater(params: {
  manifest: UpdateReleaseManifest;
  mode: UpdateDeliveryMode;
  includeMmdb: boolean;
  stageDir: string;
  stagingRootDir: string;
  appDir: string;
  resourcesDir: string;
  exePath: string;
  currentVersion: string;
  targetPid: number;
  bootHandshakeTimeoutMs: number;
  waitExitAttemptsOverride?: number;
  prepareForUpdate: () => Promise<void>;
  resumeAfterUpdateFailure: () => Promise<void>;
}): Promise<void> {
  const {
    manifest, mode, includeMmdb, stageDir, stagingRootDir, appDir, resourcesDir, exePath, currentVersion,
    targetPid, bootHandshakeTimeoutMs, waitExitAttemptsOverride, prepareForUpdate, resumeAfterUpdateFailure,
  } = params;
  const readyHandshakeFile = path.join(stagingRootDir, `boot-ready-${manifest.version}-${targetPid}.ok`);
  const diagnosticFile = path.join(stagingRootDir, `update-${manifest.version}-${crypto.randomUUID()}.jsonl`);
  rawFs.writeFileSync(diagnosticFile, '', { encoding: 'utf8', flag: 'wx' });

  const { encodedCommand, scriptGzB64 } = buildEncodedPowerShellLaunch();
  const updaterEnv: Record<string, string> = {
    GUARD_UPD_SCRIPT_GZ: scriptGzB64,
    GUARD_UPD_PID: String(targetPid),
    GUARD_UPD_MODE: mode,
    GUARD_UPD_APP_DIR: appDir,
    GUARD_UPD_RES_DIR: resourcesDir,
    GUARD_UPD_EXE_PATH: exePath,
    GUARD_UPD_FROM_VER: currentVersion,
    GUARD_UPD_TO_VER: manifest.version,
    GUARD_UPD_STAGED_ASAR: path.join(stageDir, 'app-payload.bin'),
    GUARD_UPD_STAGED_MMDB: includeMmdb && manifest.mmdb ? path.join(stageDir, 'geolite2-country.mmdb.staged') : '',
    GUARD_UPD_STAGED_ZIP: path.join(stageDir, 'release.zip.staged'),
    GUARD_UPD_ASAR_SHA256: mode === 'asar' ? manifest.asar.uncompressedSha256.toLowerCase() : '',
    GUARD_UPD_MMDB_SHA256: mode === 'asar' && includeMmdb && manifest.mmdb ? manifest.mmdb.uncompressedSha256.toLowerCase() : '',
    GUARD_UPD_ZIP_SHA256: mode === 'full-zip' ? manifest.fullZip.sha256.toLowerCase() : '',
    GUARD_UPD_STAGE_DIR: stageDir,
    GUARD_UPD_READY_FILE: readyHandshakeFile,
    GUARD_UPD_DIAGNOSTIC_FILE: diagnosticFile,
    GUARD_UPD_BOOT_CHECK_MS: String(bootHandshakeTimeoutMs),
    ...(waitExitAttemptsOverride !== undefined ? { GUARD_UPD_WAIT_EXIT_ATTEMPTS: String(waitExitAttemptsOverride) } : {}),
  };

  try {
    await prepareForUpdate();
    await launchDetachedWindowsUpdater(encodedCommand, updaterEnv);
  } catch (error) {
    await resumeAfterUpdateFailure();
    throw error;
  }
}
