import { execFile, execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as zlib from 'node:zlib';
import { build as viteBuild } from 'vite';
import { buildElectronMain } from './build-electron.mjs';
import { buildCleanPowerShellEnv, getArgValue, loadUpdateManifestModuleSync, resolveWindowsPowerShellExe, rootDir, scriptsDir } from './script-utils.mjs';

const execFileAsync = promisify(execFile);
const gzipAsync = promisify(zlib.gzip);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const APP_DIST_DIR_NAME = 'ProxyRegionGuard-win32-x64';
const APP_EXE_NAME = 'AI 专线.exe';

function resolveInnoSetupCompiler() {
  const fromArg = getArgValue('--iscc');
  const fromEnv = (process.env.INNO_SETUP_ISCC || '').trim();
  const directCandidates = [
    fromArg,
    fromEnv,
    'C:\\Program Files (x86)\\Inno Setup 6\\ISCC.exe',
    'C:\\Program Files\\Inno Setup 6\\ISCC.exe',
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Programs', 'Inno Setup 6', 'ISCC.exe') : '',
  ].filter(Boolean);
  for (const candidate of directCandidates) {
    if (fs.existsSync(candidate)) return path.resolve(candidate);
  }
  if (process.platform === 'win32') {
    try {
      const out = execFileSync('where.exe', ['iscc.exe'], { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 4000 });
      const first = out.split(/\r?\n/).map((s) => s.trim()).find((s) => s && fs.existsSync(s));
      if (first) return path.resolve(first);
    } catch { /* not on PATH */ }
  }
  return '';
}

async function buildWindowsInstallerAsync({ isccExe, issPath, icoPath, sourceDir, outputDir, outputBaseName, appVersion, windowsNumericVersion }) {
  const args = [
    `/DAppVersion=${appVersion}`,
    `/DWinNumericVersion=${windowsNumericVersion}`,
    `/DSourceDir=${sourceDir}`,
    `/DOutputDir=${outputDir}`,
    `/DOutputBaseFilename=${outputBaseName}`,
    `/DIconFile=${icoPath}`,
    issPath,
  ];
  await execFileAsync(isccExe, args, { windowsHide: true, maxBuffer: 8 * 1024 * 1024 });
  const exePath = path.join(outputDir, `${outputBaseName}.exe`);
  if (!fs.existsSync(exePath)) throw new Error(`Inno Setup 编译完成但未生成安装包: ${exePath}`);
  return exePath;
}
const { parseSemver: parseSemverRaw, buildUpdateSignaturePayload, validateUpdateManifestStructure, BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64 } = loadUpdateManifestModuleSync();

function parseVersionStrict(raw) {
  const p = parseSemverRaw(String(raw || ''));
  if (!p) throw new Error(`无效的语义化版本号: "${raw}"`);
  const base = `${p.major}.${p.minor}.${p.patch}`;
  return { normalized: p.prerelease.length ? `${base}-${p.prerelease.join('.')}` : base, windowsNumericVersion: base };
}

function computeFileSha256Sync(filePath) {
  const hash = crypto.createHash('sha256'), fd = fs.openSync(filePath, 'r'), buf = Buffer.allocUnsafe(1048576);
  let size = 0;
  try {
    for (let n = 0; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; size += n) hash.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return { size, sha256: hash.digest('hex').toLowerCase() };
}

async function gzipFileAsync(srcPath, destGzPath) {
  const rawBuf = await fs.promises.readFile(srcPath);
  const uncompressedSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex').toLowerCase();
  const gzBuf = await gzipAsync(rawBuf, { level: 9 });
  await fs.promises.writeFile(destGzPath, gzBuf);
  return { size: gzBuf.length, sha256: crypto.createHash('sha256').update(gzBuf).digest('hex').toLowerCase(), uncompressedSize: rawBuf.length, uncompressedSha256 };
}

function resolveSigningPrivateKey() {
  const envKey = (process.env.UPDATE_SIGNING_PRIVATE_KEY || '').trim();
  if (envKey) return envKey;
  const localKey = path.join(rootDir, '.keys', 'update-signing-private.key');
  return fs.existsSync(localKey) ? fs.readFileSync(localKey, 'utf-8').trim() : '';
}

function parseEd25519Key(rawKey, isPrivate) {
  const keyObj = isPrivate
    ? (rawKey.includes('BEGIN PRIVATE KEY') ? crypto.createPrivateKey({ key: rawKey, format: 'pem' }) : crypto.createPrivateKey({ key: Buffer.from(rawKey.replace(/\s+/g, ''), 'base64'), format: 'der', type: 'pkcs8' }))
    : (rawKey.includes('BEGIN PUBLIC KEY') ? crypto.createPublicKey({ key: rawKey, format: 'pem' }) : crypto.createPublicKey({ key: Buffer.from(rawKey.replace(/\s+/g, ''), 'base64'), format: 'der', type: 'spki' }));
  if (keyObj.asymmetricKeyType !== 'ed25519') throw new Error(`签名密钥算法必须为 ed25519，实际为 ${String(keyObj.asymmetricKeyType)}`);
  return keyObj;
}

async function createUtf8ZipArchiveAsync(appOutDir, zipPath) {
  fs.rmSync(zipPath, { force: true });
  try {
    const ps = '$ErrorActionPreference = "Stop"; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory($env:GUARD_ZIP_SRC, $env:GUARD_ZIP_DEST, [System.IO.Compression.CompressionLevel]::Optimal, $true, [System.Text.Encoding]::UTF8)';
    await execFileAsync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', ps], {
      windowsHide: true, env: buildCleanPowerShellEnv({ GUARD_ZIP_SRC: appOutDir, GUARD_ZIP_DEST: zipPath }),
    });
  } catch {
    fs.rmSync(zipPath, { force: true });
    await execFileAsync('tar.exe', ['-a', '--options', 'zip:hdrcharset=UTF-8', '-cf', path.basename(zipPath), path.basename(appOutDir)], {
      cwd: path.dirname(zipPath), windowsHide: true,
    });
  }
}

async function stampExeResourcesWithRetry(destExe, icoPath, winNumericVersion, productVersion) {
  const rceditMod = await import('rcedit');
  const rcedit = rceditMod.rcedit || rceditMod.default;
  if (typeof rcedit !== 'function') throw new Error('rcedit 模块未正确导出可执行函数');
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await rcedit(destExe, {
        icon: icoPath, 'requested-execution-level': 'requireAdministrator',
        'version-string': { ProductName: 'AI 专线', FileDescription: 'AI 专线 - Claude 与 Antigravity 专属线路与区域管理', CompanyName: 'AI Lane', InternalName: 'ProxyRegionGuard', OriginalFilename: 'AI 专线.exe' },
        'file-version': winNumericVersion, 'product-version': productVersion,
      });
      return;
    } catch (err) {
      if (attempt === 3) throw err;
      await sleep(350 * attempt);
    }
  }
}

function isFileLocked(filePath) {
  if (!fs.existsSync(filePath)) return false;
  try { const fd = fs.openSync(filePath, 'r+'); fs.closeSync(fd); return false; } catch { return true; }
}

const CLAUDE_NAMES = new Set(['claude.exe', 'claude-desktop.exe', 'claude-ssh-proxy.exe', 'claude-ssh-broker.exe', 'claude-ssh-askpass.exe', 'claude-make-data-folder.exe', 'cowork-svc.exe']);
function isClaudeDesktopRunning() {
  if (process.platform !== 'win32') return false;
  try {
    const out = execFileSync('tasklist.exe', ['/FO', 'CSV', '/NH'], { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 4000 });
    return out.split(/\r?\n/).some((line) => { const m = /^"([^"]+)"/.exec(line.trim()); return Boolean(m && CLAUDE_NAMES.has(m[1].trim().toLowerCase())); });
  } catch { return false; }
}

function findPidsInDirectory(targetDir) {
  if (process.platform !== 'win32' || !fs.existsSync(targetDir)) return [];
  try {
    const ps = '$prefix = (Get-Item -LiteralPath $env:GUARD_TARGET_DIR -Force).FullName.TrimEnd("\\") + "\\"; Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ([System.IO.Path]::GetFullPath($_.Path)).StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Id }';
    const out = execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', ps], {
      encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 5000, env: buildCleanPowerShellEnv({ GUARD_TARGET_DIR: targetDir }),
    });
    return out.split(/\r?\n/).map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n > 0 && n !== process.pid);
  } catch { return []; }
}

async function stopGuardInDirectory(appOutDir, destExe) {
  for (const pid of findPidsInDirectory(appOutDir)) {
    try { execFileSync('taskkill.exe', ['/F', '/T', '/PID', String(pid)], { stdio: 'ignore', windowsHide: true, timeout: 4000 }); } catch { /* ignore */ }
  }
  for (let i = 0; i < 12; i++) {
    if (!isFileLocked(destExe) && findPidsInDirectory(appOutDir).length === 0) return;
    await sleep(200);
  }
  if (isFileLocked(destExe)) {
    try {
      const inner = `$prefix = ([System.IO.Path]::GetFullPath('${appOutDir.replace(/'/g, "''")}')).TrimEnd('\\') + '\\'; Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ([System.IO.Path]::GetFullPath($_.Path)).StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { & taskkill.exe /F /T /PID $_.Id *> $null; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }`;
      const enc = Buffer.from(inner, 'utf16le').toString('base64');
      execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-Command', `Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-EncodedCommand','${enc}') -Verb RunAs -WindowStyle Hidden -Wait`], {
        stdio: 'ignore', windowsHide: true, timeout: 15000, env: buildCleanPowerShellEnv(),
      });
    } catch { /* verify lock below */ }
    for (let i = 0; i < 12; i++) { if (!isFileLocked(destExe)) return; await sleep(200); }
  }
  if (isFileLocked(destExe)) throw new Error(`无法释放原目录中的「${destExe}」文件占用，请先在托盘退出 AI 专线后重试。`);
}

async function renameWithRetry(src, dest, max = 10, delayMs = 200) {
  for (let i = 1; i <= max; i++) {
    try { fs.renameSync(src, dest); return; } catch (err) { if (i === max) throw err; await sleep(delayMs); }
  }
}

const KEEP_LOCALES = new Set(['zh-CN.pak', 'en-US.pak']);
function copyDirFiltered(src, dest, inLocales = false) {
  fs.mkdirSync(dest, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    if (e.name.endsWith('.pdb') || e.name === 'LICENSES.chromium.html' || e.name === 'default_app.asar') continue;
    if (inLocales && !KEEP_LOCALES.has(e.name)) continue;
    const s = path.join(src, e.name), d = path.join(dest, e.name);
    if (e.isDirectory()) copyDirFiltered(s, d, e.name === 'locales');
    else fs.copyFileSync(s, d);
  }
}

async function main() {
  const requireSignature = process.argv.includes('--require-signature');
  const noKillRunning = process.argv.includes('--no-kill-running');
  const allowKillClaude = process.argv.includes('--allow-kill-claude');
  const noRelaunch = process.argv.includes('--no-relaunch');
  const skipInstaller = process.argv.includes('--skip-installer');
  const isCiEnv = process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' || process.env.GUARD_CI === '1';

  const installerScriptPath = path.join(rootDir, 'build', 'installer', 'setup.iss');
  const installerOpsPath = path.join(rootDir, 'build', 'installer', 'guard-installer-ops.ps1');
  if (!fs.existsSync(installerOpsPath)) throw new Error(`未找到安装/卸载运维脚本: ${installerOpsPath}`);
  let isccExe = '';
  if (!skipInstaller) {
    if (!fs.existsSync(installerScriptPath)) throw new Error(`未找到 Inno Setup 安装脚本: ${installerScriptPath}`);
    isccExe = resolveInnoSetupCompiler();
    if (!isccExe) throw new Error('未找到 Inno Setup 6 编译器 (ISCC.exe)，请安装 Inno Setup 6（如 winget install JRSoftware.InnoSetup）或通过 --iscc / INNO_SETUP_ISCC 指定路径');
  }

  const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf-8'));
  const { normalized: appVersion, windowsNumericVersion } = parseVersionStrict(getArgValue('--version') || rootPkg.version);
  const { normalized: minNativeShellVersion } = parseVersionStrict(getArgValue('--min-shell-version') || rootPkg.minNativeShellVersion || '1.0.0');
  const repoSlug = getArgValue('--repo') || process.env.GITHUB_REPOSITORY || 'liudg/proxy-region-guard';
  const outDirArg = getArgValue('--out-dir');
  const releaseRoot = outDirArg ? path.resolve(outDirArg) : path.join(rootDir, 'release');
  fs.mkdirSync(releaseRoot, { recursive: true });

  const notesFileArg = getArgValue('--notes-file');
  const resolvedNotesFile = notesFileArg ? path.resolve(notesFileArg) : '';
  let releaseNotes = resolvedNotesFile && fs.existsSync(resolvedNotesFile) ? fs.readFileSync(resolvedNotesFile, 'utf-8') : (process.env.RELEASE_NOTES || '');

  const icoPath = path.join(rootDir, 'build', 'icon.ico');
  if (!fs.existsSync(icoPath)) throw new Error(`未找到应用图标资源: ${icoPath}`);

  const electronDistDir = path.join(rootDir, 'node_modules', 'electron', 'dist');
  const electronVersionFile = path.join(electronDistDir, 'version');
  const electronVersion = parseVersionStrict(
    fs.existsSync(electronVersionFile) ? fs.readFileSync(electronVersionFile, 'utf-8') : (rootPkg.devDependencies?.electron?.replace(/^[^\d]*/, '') || '33.2.1')
  ).normalized;

  const buildStagingRoot = path.join(releaseRoot, `.build-staging-${process.pid}`);
  fs.rmSync(buildStagingRoot, { recursive: true, force: true });
  fs.mkdirSync(buildStagingRoot, { recursive: true });

  try {
    if (!releaseNotes) {
      const autoNotes = path.join(buildStagingRoot, 'auto-release-notes.md');
      try {
        execFileSync(process.execPath, [path.join(scriptsDir, 'generate-release-notes.mjs'), '--tag', `v${appVersion}`, '--out', autoNotes], { cwd: rootDir, stdio: 'ignore', windowsHide: true });
        if (fs.existsSync(autoNotes)) releaseNotes = fs.readFileSync(autoNotes, 'utf-8');
      } catch { /* fallback empty */ }
    }

    console.log(`1/7 正在并行编译前后端生产代码 (v${appVersion}, Electron ${electronVersion})...`);
    await Promise.all([
      buildElectronMain(),
      viteBuild({ root: rootDir, configFile: path.join(rootDir, 'vite.config.ts') }),
    ]);

    console.log('2/7 正在暂存区组装 Windows x64 正式发布目录...');
    const stagedAppDir = path.join(buildStagingRoot, APP_DIST_DIR_NAME);
    copyDirFiltered(electronDistDir, stagedAppDir);

    console.log('3/7 正在打包应用核心代码 (app.asar) 与离线 GeoIP 数据库...');
    const stageAsarSrcDir = path.join(buildStagingRoot, '.stage-app');
    fs.mkdirSync(path.join(stageAsarSrcDir, 'dist-electron'), { recursive: true });
    fs.writeFileSync(path.join(stageAsarSrcDir, 'package.json'), JSON.stringify({
      name: rootPkg.name || 'proxy-region-guard', version: appVersion,
      description: rootPkg.description || 'AI 专线 - Claude 与 Antigravity 专属线路与区域管理', main: 'dist-electron/main.js',
    }, null, 2), 'utf-8');

    const shimSrc = path.join(rootDir, 'dist-electron', 'guard-cli-shim.exe');
    if (!fs.existsSync(shimSrc)) throw new Error(`未找到编译后的 CLI 命令垫片模板: ${shimSrc}`);
    for (const f of ['main.js', 'preload.js', 'guard-cli-shim.exe']) {
      fs.copyFileSync(path.join(rootDir, 'dist-electron', f), path.join(stageAsarSrcDir, 'dist-electron', f));
    }
    copyDirFiltered(path.join(rootDir, 'dist'), path.join(stageAsarSrcDir, 'dist'));

    const targetResourcesDir = path.join(stagedAppDir, 'resources');
    const coreDir = path.join(rootDir, 'resources', 'mihomo');
    const coreManifest = JSON.parse(fs.readFileSync(path.join(coreDir, 'manifest.json'), 'utf8'));
    if (computeFileSha256Sync(path.join(coreDir, 'guard-mihomo.exe')).sha256 !== coreManifest.sha256) {
      throw new Error('私有 Mihomo 文件校验失败，请执行 npm run prepare:core');
    }
    const bundledCoreDir = path.join(targetResourcesDir, 'mihomo');
    fs.mkdirSync(bundledCoreDir, { recursive: true });
    for (const f of ['guard-mihomo.exe', 'manifest.json']) fs.copyFileSync(path.join(coreDir, f), path.join(bundledCoreDir, f));

    const asarOutPath = path.join(targetResourcesDir, 'app.asar');
    const asar = await import('@electron/asar');
    await asar.createPackage(stageAsarSrcDir, asarOutPath);
    fs.rmSync(stageAsarSrcDir, { recursive: true, force: true });

    const mmdbSrc = path.join(rootDir, 'resources', 'geolite2-country.mmdb');
    if (!fs.existsSync(mmdbSrc)) throw new Error(`未找到离线 GeoIP 数据库: ${mmdbSrc}`);
    const mmdbOutPath = path.join(targetResourcesDir, 'geolite2-country.mmdb');
    fs.copyFileSync(mmdbSrc, mmdbOutPath);
    fs.copyFileSync(installerOpsPath, path.join(targetResourcesDir, 'guard-installer-ops.ps1'));
    fs.writeFileSync(path.join(targetResourcesDir, 'shell-meta.json'), JSON.stringify({ shellVersion: appVersion, electronVersion }, null, 2), 'utf-8');

    console.log('4/7 正在写入可执行文件名称与图标元数据...');
    const stagedDestExe = path.join(stagedAppDir, APP_EXE_NAME);
    fs.renameSync(path.join(stagedAppDir, 'electron.exe'), stagedDestExe);
    await stampExeResourcesWithRetry(stagedDestExe, icoPath, windowsNumericVersion, appVersion);

    const zipName = `ProxyRegionGuard-v${appVersion}-win32-x64.zip`, asarGzName = `app-v${appVersion}.asar.gz`, mmdbGzName = 'geolite2-country.mmdb.gz';
    const installerBaseName = `ProxyRegionGuard-Setup-v${appVersion}-win32-x64`, installerExeName = `${installerBaseName}.exe`;
    const stagedZipPath = path.join(buildStagingRoot, zipName), stagedAsarGzPath = path.join(buildStagingRoot, asarGzName), stagedMmdbGzPath = path.join(buildStagingRoot, mmdbGzName);
    console.log(`5/7 正在并行构建安装程序 (${skipInstaller ? '已跳过' : installerExeName})、全量更新包 (${zipName}) 与增量热更包...`);
    const [, asarStats, mmdbStats, stagedInstallerPath] = await Promise.all([
      createUtf8ZipArchiveAsync(stagedAppDir, stagedZipPath),
      gzipFileAsync(asarOutPath, stagedAsarGzPath),
      gzipFileAsync(mmdbOutPath, stagedMmdbGzPath),
      skipInstaller
        ? Promise.resolve('')
        : buildWindowsInstallerAsync({
          isccExe, issPath: installerScriptPath, icoPath, sourceDir: stagedAppDir, outputDir: buildStagingRoot,
          outputBaseName: installerBaseName, appVersion, windowsNumericVersion,
        }),
    ]);
    const zipStats = computeFileSha256Sync(stagedZipPath);
    const installerStats = stagedInstallerPath ? computeFileSha256Sync(stagedInstallerPath) : null;

    console.log('6/7 正在生成更新元数据清单 (latest.json) 与 Ed25519 数字签名...');
    const dlBase = `https://github.com/${repoSlug}/releases/download/v${appVersion}`;
    const unsignedManifest = {
      schemaVersion: 2, version: appVersion, publishedAt: new Date().toISOString(), electronVersion, minNativeShellVersion,
      mihomo: coreManifest, notes: String(releaseNotes || '').replace(/\r\n/g, '\n').trim(),
      asar: { name: asarGzName, url: `${dlBase}/${asarGzName}`, ...asarStats },
      mmdb: { name: mmdbGzName, url: `${dlBase}/${mmdbGzName}`, ...mmdbStats },
      fullZip: { name: zipName, url: `${dlBase}/${zipName}`, size: zipStats.size, sha256: zipStats.sha256 },
    };
    validateUpdateManifestStructure({ ...unsignedManifest, signature: '' });

    let signature = '';
    const privateKeyText = resolveSigningPrivateKey();
    if (privateKeyText) {
      const privKey = parseEd25519Key(privateKeyText, true);
      signature = crypto.sign(null, Buffer.from(buildUpdateSignaturePayload(unsignedManifest), 'utf-8'), privKey).toString('base64');
      if (!BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64) throw new Error('未在 src/shared/updateManifest.ts 中找到内置公钥常量');
      const sigBuf = Buffer.from(signature, 'base64');
      if (sigBuf.length !== 64 || !crypto.verify(null, Buffer.from(buildUpdateSignaturePayload(JSON.parse(JSON.stringify({ ...unsignedManifest, signature }))), 'utf-8'), parseEd25519Key(BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64, false), sigBuf)) {
        throw new Error('Ed25519 签名自检不匹配：私钥与 src/shared/updateManifest.ts 内置公钥不一致！');
      }
      console.log('🔒 已完成 Ed25519 签名并通过内置公钥闭环自检！');
    } else if (requireSignature) {
      throw new Error('未配置 UPDATE_SIGNING_PRIVATE_KEY 私钥，无法生成签名更新清单！');
    } else {
      console.warn('⚠️ 未检测到签名私钥，latest.json 未签名（仅供本地测试）。');
    }

    const stagedLatestPath = path.join(buildStagingRoot, 'latest.json');
    fs.writeFileSync(stagedLatestPath, JSON.stringify({ ...unsignedManifest, signature }, null, 2) + '\n', 'utf-8');

    const appOutDir = path.join(releaseRoot, APP_DIST_DIR_NAME), destExe = path.join(appOutDir, APP_EXE_NAME);
    console.log('7/7 正在原地原子切换正式发布目录并清理旧产物...');
    const wasGuardRunning = isFileLocked(destExe) || findPidsInDirectory(appOutDir).length > 0;
    if (wasGuardRunning) {
      if (noKillRunning) throw new Error(`目标输出目录中的「${destExe}」正在运行被占用（已传 --no-kill-running 禁止自动关停）。`);
      if (isClaudeDesktopRunning() && !allowKillClaude) throw new Error('检测到 Claude Desktop 当前正在运行！已取消替换原目录。');
      await stopGuardInDirectory(appOutDir, destExe);
    }

    const backupDir = path.join(releaseRoot, `${APP_DIST_DIR_NAME}.old-${process.pid}`);
    fs.rmSync(backupDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    const hadExisting = fs.existsSync(appOutDir);
    if (hadExisting) await renameWithRetry(appOutDir, backupDir);
    try { await renameWithRetry(stagedAppDir, appOutDir); }
    catch (err) {
      if (hadExisting && fs.existsSync(backupDir) && !fs.existsSync(appOutDir)) { try { await renameWithRetry(backupDir, appOutDir, 5, 150); } catch { /* ignore */ } }
      throw err;
    }

    const publishAssets = [
      [stagedZipPath, zipName],
      [stagedAsarGzPath, asarGzName],
      [stagedMmdbGzPath, mmdbGzName],
      [stagedLatestPath, 'latest.json'],
      ...(stagedInstallerPath ? [[stagedInstallerPath, installerExeName]] : []),
    ];
    for (const [src, name] of publishAssets) {
      const dst = path.join(releaseRoot, name);
      fs.rmSync(dst, { force: true, maxRetries: 3, retryDelay: 100 });
      fs.renameSync(src, dst);
    }
    fs.rmSync(backupDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });

    if (!outDirArg) {
      const keep = new Set([APP_DIST_DIR_NAME, zipName, asarGzName, mmdbGzName, 'latest.json', path.basename(buildStagingRoot), ...(stagedInstallerPath ? [installerExeName] : [])]);
      if (resolvedNotesFile && path.dirname(resolvedNotesFile).toLowerCase() === releaseRoot.toLowerCase()) keep.add(path.basename(resolvedNotesFile));
      for (const entry of fs.readdirSync(releaseRoot)) {
        if (!keep.has(entry)) fs.rmSync(path.join(releaseRoot, entry), { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      }
    }

    let relaunched = false;
    if (wasGuardRunning && !outDirArg && !noRelaunch && !isCiEnv) {
      try {
        execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', "Start-Process -FilePath $env:GUARD_RELAUNCH_EXE -WorkingDirectory $env:GUARD_RELAUNCH_CWD -ArgumentList @('--silent-tray')"], {
          stdio: 'ignore', windowsHide: true, timeout: 10000, env: buildCleanPowerShellEnv({ GUARD_RELAUNCH_EXE: destExe, GUARD_RELAUNCH_CWD: appOutDir }),
        });
        await sleep(600);
        relaunched = true;
      } catch (e) { console.warn('⚠️ 自动重新拉起 AI 专线失败:', e); }
    }

    console.log(`\n✅ 正式发布包构建完成！\n   程序目录: ${appOutDir}${relaunched ? ' (已重开至托盘)' : ''}${installerStats ? `\n   安装程序: ${path.join(releaseRoot, installerExeName)} (${(installerStats.size / 1048576).toFixed(2)} MB)` : ''}\n   全量包:   ${path.join(releaseRoot, zipName)} (${(zipStats.size / 1048576).toFixed(2)} MB)\n   热更包:   ${path.join(releaseRoot, asarGzName)} (${(asarStats.size / 1024).toFixed(1)} KB)\n   清单:     ${path.join(releaseRoot, 'latest.json')}`);
  } finally {
    fs.rmSync(buildStagingRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
  }
}

main().catch((err) => { console.error('\n❌ 打包失败:', err); process.exit(1); });
