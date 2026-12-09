import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { buildEncodedPowerShellLaunch, decideDeliveryAndMmdb, readUpdateFailureReason, resolveWindowsPowerShellExe, WINDOWS_INSTALLER_APP_ID, writeUpdateReadyFile } from '../electron/updater';
import { getRawFs } from '../electron/utils/rawFs';
import { normalizeSemverString, UpdateReleaseManifest, validateUpdateManifestStructure } from '../src/shared/updateManifest';
import { regAddValue, regDeleteTree, regQueryRaw, root, stageElectronShellFast, until } from './consensus/testHarness';

const fs = getRawFs();
const children: ChildProcess[] = [];
const trackedPids = new Set<number>();

function alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; }
  catch (err) { if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false; throw err; }
}

function processRecords(directory: string): Array<{ pid: number; child: number; updated: boolean; rolledBack: boolean; exeName?: string }> {
  return fs.readdirSync(directory).filter((f) => f.startsWith('process-')).map((file) => {
    const rec = JSON.parse(fs.readFileSync(path.join(directory, file), 'utf8'));
    trackedPids.add(rec.pid); trackedPids.add(rec.child);
    return rec;
  });
}

async function runCase(name: string, fixture: string, shellDirectory: string): Promise<void> {
  const directory = path.join(root, name), appDirectory = path.join(directory, '卫士 安装目录 [集成]');
  stageElectronShellFast(fs, shellDirectory, appDirectory);
  const resources = path.join(appDirectory, 'resources'), exe = path.join(appDirectory, 'electron.exe');
  const stage = path.join(directory, 'stage'), source = path.join(directory, 'source');
  fs.mkdirSync(stage, { recursive: true }); fs.mkdirSync(source, { recursive: true });
  fs.copyFileSync(fixture, path.join(source, 'main.cjs'));

  const asar = await import(pathToFileURL(path.join(process.cwd(), 'node_modules', '@electron', 'asar', 'lib', 'asar.js')).href);
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'guard-update-integration', version: '1.0.0', main: 'main.cjs' }));
  await asar.createPackage(source, path.join(resources, 'app.asar'));
  const oldHash = createHash('sha256').update(fs.readFileSync(path.join(resources, 'app.asar'))).digest('hex');
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'guard-update-integration', version: '2.0.0', main: 'main.cjs' }));
  const payload = path.join(stage, 'payload.bin');
  await asar.createPackage(source, payload);
  const hash = createHash('sha256').update(fs.readFileSync(payload)).digest('hex');
  const diagnostic = path.join(directory, 'diagnostic.jsonl');
  fs.writeFileSync(diagnostic, '');

  const env = { ...process.env, GUARD_UPDATER_TEST_ROOT: directory, GUARD_UPDATER_TEST_CASE: name };
  const old = spawn(exe, [], { env, stdio: 'ignore', windowsHide: true });
  children.push(old);
  await until(() => processRecords(directory).length > 0, 15000, 60, '等待超时：旧版本启动');
  const original = processRecords(directory)[0];
  if (name === 'launch-failure') {
    old.kill();
    await until(() => !alive(original.pid), 15000, 60, '等待超时：旧进程退出');
    fs.renameSync(exe, `${exe}.unavailable`);
  }

  const testRegSubKey = (name === 'success' || name === 'timeout') ? `Software\\ProxyRegionGuardUpdaterRegTest-${process.pid}-${name}-${randomUUID().slice(0, 8)}` : '';
  const testRegFull = testRegSubKey ? `HKCU\\${testRegSubKey}` : '';
  if (testRegFull) {
    regAddValue(testRegFull, 'DisplayVersion', '1.0.0');
    regAddValue(testRegFull, 'InstallLocation', name === 'timeout' ? `${appDirectory}\\` : `${path.join(root, 'unrelated-install-dir')}\\`);
  }

  try {
    const { encodedCommand, scriptGzB64 } = buildEncodedPowerShellLaunch();
    const updater = spawn(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedCommand], {
      env: {
        ...env, GUARD_UPD_SCRIPT_GZ: scriptGzB64, GUARD_UPD_PID: String(name === 'wrong-process' ? original.child : name === 'launch-failure' ? 0 : original.pid),
        GUARD_UPD_MODE: 'asar', GUARD_UPD_APP_DIR: appDirectory, GUARD_UPD_RES_DIR: resources, GUARD_UPD_EXE_PATH: exe,
        GUARD_UPD_FROM_VER: '1.0.0', GUARD_UPD_TO_VER: '2.0.0', GUARD_UPD_STAGED_ASAR: payload, GUARD_UPD_ASAR_SHA256: hash,
        GUARD_UPD_STAGE_DIR: stage, GUARD_UPD_READY_FILE: path.join(directory, 'ready.ok'), GUARD_UPD_DIAGNOSTIC_FILE: diagnostic,
        GUARD_UPD_BOOT_CHECK_MS: name === 'timeout' ? '2200' : '8000', GUARD_UPD_WAIT_EXIT_ATTEMPTS: '1',
        ...(testRegSubKey ? { GUARD_UPD_UNINSTALL_REG_KEY: `HKCU:\\${testRegSubKey}` } : {}),
      },
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    children.push(updater);
    let output = '';
    updater.stdout?.on('data', (d) => { output += d; });
    updater.stderr?.on('data', (d) => { output += d; });
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      const timer = setTimeout(() => { updater.kill(); reject(new Error(`更新脚本超时：${output}`)); }, 40000);
      updater.once('error', reject);
      updater.once('exit', (code) => { clearTimeout(timer); resolve(code); });
    });

    const events = fs.readFileSync(diagnostic, 'utf8').trim().split(/\r?\n/).map((line) => JSON.parse(line));
    const records = processRecords(directory);
    if (name === 'wrong-process') {
      assert.equal(exitCode, 1);
      assert.equal(alive(original.pid), true);
      assert.equal(alive(original.child), true);
      assert.equal(createHash('sha256').update(fs.readFileSync(path.join(resources, 'app.asar'))).digest('hex'), oldHash);
      assert.ok(events.some((e) => e.phase === 'updater-failed' && e.message.includes('路径不匹配')));
      return console.log('通过：拒绝终止路径不匹配的真实进程，应用包保持完整');
    }
    assert.equal(alive(original.pid), false, '旧版本必须退出');
    assert.equal(alive(original.child), true, '旧版本启动的外部进程必须保留');
    assert.equal(exitCode, name === 'success' ? 0 : 2, `${output}\n${JSON.stringify(events)}`);
    const installedHash = createHash('sha256').update(fs.readFileSync(path.join(resources, 'app.asar'))).digest('hex');
    if (name === 'success') {
      assert.equal(installedHash, hash);
      assert.ok(events.some((e) => e.phase === 'complete'));
      if (testRegFull) assert.match(regQueryRaw(testRegFull, 'DisplayVersion'), /REG_SZ\s+1\.0\.0/, 'InstallLocation 不匹配时绝不可篡改卸载项版本号');
    } else {
      assert.equal(installedHash, oldHash);
      assert.ok(events.some((e) => e.phase === (name === 'timeout' ? 'boot-timeout' : name === 'launch-failure' ? 'launch-failed' : 'boot-failed')));
      assert.ok(events.some((e) => e.phase === 'rollback-complete'));
      if (testRegFull) assert.match(regQueryRaw(testRegFull, 'DisplayVersion'), /REG_SZ\s+1\.0\.0/, '更新回滚时绝不可篡改卸载项版本号');
      if (name === 'launch-failure') {
        assert.ok(events.find((e) => e.phase === 'launch-failed').message.length > 20);
        return console.log('通过：可执行文件缺失时保留系统启动异常并恢复应用包');
      }
      const updated = records.find((r) => r.updated)!;
      assert.ok(updated);
      assert.equal(alive(updated.child), true, '回滚后新版启动的外部进程必须保留');
      await until(() => fs.existsSync(path.join(directory, 'rollback-reason.txt')), 15000, 60, '等待超时：回滚原因显示');
      assert.match(fs.readFileSync(path.join(directory, 'rollback-reason.txt'), 'utf8'), name === 'timeout' ? /超时/ : /EISDIR|EPERM|EACCES/);
    }
    console.log(`通过：${name}，实际替换应用包，验证诊断结果及外部子进程存活`);
  } finally {
    if (testRegFull) regDeleteTree(testRegFull);
  }
}

const APP_EXE_NAME = 'AI 专线.exe';

async function verifyNativeShellDeliveryGate(): Promise<void> {
  const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')) as { minNativeShellVersion?: string };
  assert.ok(normalizeSemverString(pkg.minNativeShellVersion), 'package.json 必须声明合法的 minNativeShellVersion');

  const deliveryDir = path.join(root, 'delivery-check'), resDir = path.join(deliveryDir, 'resources'), mihomoDir = path.join(resDir, 'mihomo');
  fs.mkdirSync(mihomoDir, { recursive: true });
  fs.writeFileSync(path.join(resDir, 'app.asar'), Buffer.from('placeholder-asar'));
  const fakeMihomo = Buffer.from('mihomo-binary-bytes');
  fs.writeFileSync(path.join(mihomoDir, 'guard-mihomo.exe'), fakeMihomo);
  const mihomoSha = createHash('sha256').update(fakeMihomo).digest('hex');
  const manifest: UpdateReleaseManifest = {
    schemaVersion: 2, version: '2.1.1', publishedAt: new Date().toISOString(), electronVersion: '33.4.11', minNativeShellVersion: '2.1.0',
    mihomo: { version: '1.19.34', sha256: mihomoSha }, notes: 'shell gate test',
    asar: { name: 'app-v2.1.1.asar.gz', url: 'https://github.com/liudg/proxy-region-guard/releases/download/v2.1.1/app-v2.1.1.asar.gz', size: 100, sha256: 'a'.repeat(64), uncompressedSize: 200, uncompressedSha256: 'b'.repeat(64) },
    fullZip: { name: 'ProxyRegionGuard-v2.1.1-win32-x64.zip', url: 'https://github.com/liudg/proxy-region-guard/releases/download/v2.1.1/ProxyRegionGuard-v2.1.1-win32-x64.zip', size: 5000, sha256: 'c'.repeat(64) },
    signature: '',
  };
  const missingShellVer = { ...manifest } as Record<string, unknown>;
  delete missingShellVer.minNativeShellVersion;
  assert.throws(() => validateUpdateManifestStructure(missingShellVer), /minNativeShellVersion/, '缺失 minNativeShellVersion 的更新清单必须被 Fail-Closed 拒绝');
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '1.0.18', resourcesDir: resDir })).deliveryMode, 'full-zip');
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '2.0.0', resourcesDir: resDir })).deliveryMode, 'full-zip');
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '2.1.0', resourcesDir: resDir })).deliveryMode, 'asar');
  console.log('通过：minNativeShellVersion 必填校验与 full-zip/asar 投递门槛准确无误');
}

async function runFullZipUpdateCase(fixture: string, shellDirectory: string): Promise<void> {
  const directory = path.join(root, 'full-zip-update'), appDirectory = path.join(directory, 'ProxyRegionGuard-win32-x64');
  stageElectronShellFast(fs, shellDirectory, appDirectory, undefined, APP_EXE_NAME);
  const resources = path.join(appDirectory, 'resources'), appExe = path.join(appDirectory, APP_EXE_NAME);
  const stage = path.join(directory, 'stage'), source = path.join(directory, 'source'), zipSrcDir = path.join(directory, 'zip-src', 'ProxyRegionGuard-win32-x64');
  for (const d of [stage, source, path.join(zipSrcDir, 'resources')]) fs.mkdirSync(d, { recursive: true });
  fs.copyFileSync(fixture, path.join(source, 'main.cjs'));

  const asar = await import(pathToFileURL(path.join(process.cwd(), 'node_modules', '@electron', 'asar', 'lib', 'asar.js')).href);
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'proxy-region-guard', version: '2.1.0', main: 'main.cjs' }));
  await asar.createPackage(source, path.join(resources, 'app.asar'));
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'proxy-region-guard', version: '2.1.1', main: 'main.cjs' }));
  await asar.createPackage(source, path.join(zipSrcDir, 'resources', 'app.asar'));
  const expectedAsarHash = createHash('sha256').update(fs.readFileSync(path.join(zipSrcDir, 'resources', 'app.asar'))).digest('hex');
  fs.writeFileSync(path.join(zipSrcDir, 'resources', 'shell-meta.json'), JSON.stringify({ shellVersion: '2.1.1', electronVersion: process.versions.electron }));
  fs.copyFileSync(appExe, path.join(zipSrcDir, APP_EXE_NAME));

  const zipPath = path.join(stage, 'release.zip.staged');
  const psEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  execFileSync(resolveWindowsPowerShellExe(), [
    '-NoProfile', '-NonInteractive', '-Command',
    'Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory($env:ZIP_SRC, $env:ZIP_DEST, [System.IO.Compression.CompressionLevel]::NoCompression, $true, [System.Text.Encoding]::UTF8)',
  ], { windowsHide: true, timeout: 60000, env: { ...psEnv, ZIP_SRC: zipSrcDir, ZIP_DEST: zipPath } });
  const zipHash = createHash('sha256').update(fs.readFileSync(zipPath)).digest('hex');

  const diagnostic = path.join(directory, 'diagnostic.jsonl');
  fs.writeFileSync(diagnostic, '');
  const env = { ...process.env, GUARD_UPDATER_TEST_ROOT: directory, GUARD_UPDATER_TEST_CASE: 'success' };
  const old = spawn(appExe, [], { env, stdio: 'ignore', windowsHide: true });
  children.push(old);
  await until(() => processRecords(directory).length > 0, 15000, 60, '等待超时：旧版本启动');
  const original = processRecords(directory)[0];
  assert.equal(original.exeName, APP_EXE_NAME);

  const matchedRegSubKey = `Software\\ProxyRegionGuardUpdaterRegTest-${process.pid}-fullzip-${randomUUID().slice(0, 8)}`;
  const matchedRegFull = `HKCU\\${matchedRegSubKey}`;
  regAddValue(matchedRegFull, 'DisplayVersion', '2.1.0');
  regAddValue(matchedRegFull, 'InstallLocation', `${appDirectory}\\`);

  try {
    const { encodedCommand, scriptGzB64 } = buildEncodedPowerShellLaunch();
    const updater = spawn(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedCommand], {
      env: {
        ...env, GUARD_UPD_SCRIPT_GZ: scriptGzB64, GUARD_UPD_PID: String(original.pid),
        GUARD_UPD_MODE: 'full-zip', GUARD_UPD_APP_DIR: appDirectory, GUARD_UPD_RES_DIR: resources, GUARD_UPD_EXE_PATH: appExe,
        GUARD_UPD_FROM_VER: '2.1.0', GUARD_UPD_TO_VER: '2.1.1', GUARD_UPD_STAGED_ZIP: zipPath, GUARD_UPD_ZIP_SHA256: zipHash,
        GUARD_UPD_STAGE_DIR: stage, GUARD_UPD_READY_FILE: path.join(directory, 'ready.ok'), GUARD_UPD_DIAGNOSTIC_FILE: diagnostic,
        GUARD_UPD_BOOT_CHECK_MS: '12000', GUARD_UPD_WAIT_EXIT_ATTEMPTS: '1',
        GUARD_UPD_UNINSTALL_REG_KEY: `HKCU:\\${matchedRegSubKey}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    children.push(updater);
    let output = '';
    updater.stdout?.on('data', (d) => { output += d; });
    updater.stderr?.on('data', (d) => { output += d; });
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      const timer = setTimeout(() => { updater.kill(); reject(new Error(`full-zip 更新脚本超时：${output}`)); }, 90000);
      updater.once('error', reject);
      updater.once('exit', (code) => { clearTimeout(timer); resolve(code); });
    });
    const events = fs.readFileSync(diagnostic, 'utf8').trim().split(/\r?\n/).map((line) => JSON.parse(line));
    assert.equal(exitCode, 0, `${output}\n${JSON.stringify(events)}`);
    assert.equal(alive(original.pid), false);
    assert.equal(alive(original.child), true);
    assert.equal(fs.existsSync(appExe), true);
    assert.equal(createHash('sha256').update(fs.readFileSync(path.join(resources, 'app.asar'))).digest('hex'), expectedAsarHash);
    const relaunched = processRecords(directory).find((r) => r.updated);
    assert.equal(relaunched?.exeName, APP_EXE_NAME);
    assert.ok(events.some((e) => e.phase === 'reg-version-synced'), '匹配安装路径的卸载项必须同步 DisplayVersion');
    assert.match(regQueryRaw(matchedRegFull, 'DisplayVersion'), /REG_SZ\s+2\.1\.1/);
    console.log('通过：full-zip 全量更新成功覆盖安装、重新拉起 AI 专线.exe 并同步卸载项版本号');
  } finally {
    regDeleteTree(matchedRegFull);
  }
}

async function verifyInstallerOpsAndMetadata(): Promise<void> {
  const installerDir = path.join(process.cwd(), 'build', 'installer');
  const issPath = path.join(installerDir, 'setup.iss');
  const islPath = path.join(installerDir, 'ChineseSimplified.isl');
  const opsPath = path.join(installerDir, 'guard-installer-ops.ps1');
  for (const file of [issPath, islPath, opsPath]) {
    const buf = fs.readFileSync(file);
    assert.ok(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf, `${path.basename(file)} 必须携带 UTF-8 BOM 以兼容英文系统`);
  }
  const issText = fs.readFileSync(issPath, 'utf8');
  assert.ok(issText.includes(`AppId={${WINDOWS_INSTALLER_APP_ID}\r\n`) || issText.includes(`AppId={${WINDOWS_INSTALLER_APP_ID}\n`), 'setup.iss 的 AppId 必须与更新器卸载键常量一致');
  assert.ok(issText.includes('DefaultDirName={autopf}\\ProxyRegionGuard'), '默认安装目录必须为纯英文 ProxyRegionGuard');
  assert.ok(issText.includes('UninstallDisplayName=AI 专线'));
  assert.ok(issText.includes('PrivilegesRequired=admin'));

  const nodeBin = process.env.GUARD_TEST_NODE!;
  assert.ok(nodeBin && fs.existsSync(nodeBin));
  const instRoot = path.join(root, '安装卸载 [中文 路径]');
  const fakeAppDir = path.join(instRoot, 'ProxyRegionGuard');
  const fakeUserData = path.join(instRoot, 'user-data', 'proxy-region-guard');
  const fakeShimsDir = path.join(fakeUserData, 'shims');
  const fakeBinDir = path.join(fakeUserData, 'bin');
  const fakeUpdatesDir = path.join(fakeUserData, 'updates');
  const externalDir = path.join(instRoot, 'external-dir');
  for (const d of [fakeAppDir, fakeShimsDir, fakeBinDir, fakeUpdatesDir, externalDir]) fs.mkdirSync(d, { recursive: true });

  const fakeMainExe = path.join(fakeAppDir, APP_EXE_NAME);
  const fakeHelperExe = path.join(fakeBinDir, '.guard-win32-helper.exe');
  const externalExe = path.join(externalDir, 'external-worker.exe');
  fs.copyFileSync(nodeBin, fakeMainExe);
  fs.copyFileSync(nodeBin, fakeHelperExe);
  fs.copyFileSync(nodeBin, externalExe);

  const spawnedChildPidFile = path.join(instRoot, 'spawned-external-child.pid');
  const psEnvBase = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  const regRootSubKey = `Software\\ProxyRegionGuardInstallTest-${process.pid}-${randomUUID().slice(0, 8)}`;
  const regRootFull = `HKCU\\${regRootSubKey}`, envSubKey = `${regRootSubKey}\\Environment`, runSubKey = `${regRootSubKey}\\Run`;
  const envFull = `HKCU\\${envSubKey}`, runFull = `HKCU\\${runSubKey}`;

  const localProcs: ChildProcess[] = [];
  let externalChildPid = 0;
  try {
    const fakeMain = spawn(fakeMainExe, [
      '-e',
      `const fs = require('node:fs'); const { spawn } = require('node:child_process'); const c = spawn(process.argv[1], ['-e', 'setTimeout(()=>{}, 60000)'], { detached: true, stdio: 'ignore', windowsHide: true }); c.unref(); fs.writeFileSync(process.argv[2], String(c.pid)); setTimeout(()=>{}, 60000);`,
      externalExe,
      spawnedChildPidFile,
    ], { stdio: 'ignore', windowsHide: true });
    const fakeHelper = spawn(fakeHelperExe, ['-e', 'setTimeout(()=>{}, 60000)'], { stdio: 'ignore', windowsHide: true });
    const externalProc = spawn(externalExe, ['-e', 'setTimeout(()=>{}, 60000)'], { stdio: 'ignore', windowsHide: true });
    localProcs.push(fakeMain, fakeHelper, externalProc);
    await until(() => fs.existsSync(spawnedChildPidFile), 10000, 50, '等待模拟主进程拉起外部子进程');
    externalChildPid = Number(fs.readFileSync(spawnedChildPidFile, 'utf8').trim());
    assert.ok(externalChildPid > 4 && alive(externalChildPid));
    trackedPids.add(externalChildPid);

    execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', opsPath], {
      windowsHide: true, timeout: 25000,
      env: { ...psEnvBase, GUARD_INST_ACTION: 'stop-processes', GUARD_INST_APP_DIR: fakeAppDir, GUARD_INST_USER_DATA_DIR: fakeUserData },
    });
    assert.equal(alive(fakeMain.pid!), false, '目标安装目录下的 AI 专线.exe 必须被精确停止');
    assert.equal(alive(fakeHelper.pid!), false, '目标数据目录下的 .guard-win32-helper.exe 必须被精确停止');
    assert.equal(alive(externalProc.pid!), true, '外部目录进程必须毫发无损');
    assert.equal(alive(externalChildPid), true, '由应用拉起的外部子进程必须保持存活（严禁 taskkill /T 误杀）');

    regAddValue(envFull, 'Path', `%USERPROFILE%\\Tools;${fakeShimsDir};C:\\OtherBin`, 'REG_EXPAND_SZ');
    regAddValue(runFull, 'ProxyRegionGuard', `"${fakeMainExe}" --autostart`, 'REG_SZ');
    fs.writeFileSync(path.join(fakeUserData, 'guard-config.json'), JSON.stringify({ themeMode: 'light' }), 'utf8');
    fs.writeFileSync(path.join(fakeUserData, 'cli-session-endpoint.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(fakeUserData, 'lockfile'), '', 'utf8');
    fs.writeFileSync(path.join(fakeShimsDir, 'claude.exe'), 'shim', 'utf8');
    fs.writeFileSync(path.join(fakeUpdatesDir, 'stale.bin'), 'upd', 'utf8');

    // 模式 A：卸载时保留用户配置（仍必须清除 PATH、Run 项、shims、bin、updates、锁文件）
    execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', opsPath], {
      windowsHide: true, timeout: 25000,
      env: {
        ...psEnvBase, GUARD_INST_ACTION: 'cleanup-uninstall', GUARD_INST_APP_DIR: fakeAppDir, GUARD_INST_USER_DATA_DIR: fakeUserData,
        GUARD_INST_PURGE_DATA: '0', GUARD_INST_ENV_REG_SUBKEY: envSubKey, GUARD_INST_RUN_REG_SUBKEY: runSubKey,
        GUARD_INST_SKIP_BROADCAST: '1', GUARD_INST_SKIP_TASK_DELETE: '1',
      },
    });
    const pathQuery = regQueryRaw(envFull, 'Path');
    assert.match(pathQuery, /REG_EXPAND_SZ/, '清理用户 PATH 后必须保持 REG_EXPAND_SZ 类型不破坏环境变量');
    assert.ok(!pathQuery.toLowerCase().includes(fakeShimsDir.toLowerCase()), '旧 shims 目录必须从用户 PATH 移除');
    assert.ok(pathQuery.includes('%USERPROFILE%\\Tools') && pathQuery.includes('C:\\OtherBin'), '其他用户 PATH 条目必须完整保留');
    assert.throws(() => regQueryRaw(runFull, 'ProxyRegionGuard'), '自启 Run 注册表值必须被清除');
    assert.equal(fs.existsSync(fakeShimsDir), false, '保留配置模式仍必须清除 shims 垫片目录');
    assert.equal(fs.existsSync(fakeBinDir), false, '保留配置模式仍必须清除 bin 目录');
    assert.equal(fs.existsSync(fakeUpdatesDir), false, '保留配置模式仍必须清除 updates 目录');
    assert.equal(fs.existsSync(path.join(fakeUserData, 'cli-session-endpoint.json')), false);
    assert.equal(fs.existsSync(path.join(fakeUserData, 'lockfile')), false);
    assert.equal(fs.existsSync(path.join(fakeUserData, 'guard-config.json')), true, '保留配置模式下 guard-config.json 必须保留');

    // 模式 B：卸载时彻底清空用户数据目录（零残留）
    execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', opsPath], {
      windowsHide: true, timeout: 25000,
      env: {
        ...psEnvBase, GUARD_INST_ACTION: 'cleanup-uninstall', GUARD_INST_APP_DIR: fakeAppDir, GUARD_INST_USER_DATA_DIR: fakeUserData,
        GUARD_INST_PURGE_DATA: '1', GUARD_INST_ENV_REG_SUBKEY: envSubKey, GUARD_INST_RUN_REG_SUBKEY: runSubKey,
        GUARD_INST_SKIP_BROADCAST: '1', GUARD_INST_SKIP_TASK_DELETE: '1',
      },
    });
    assert.equal(fs.existsSync(fakeUserData), false, '彻底清除模式必须完全删除用户数据目录');
    console.log('通过：安装/卸载脚本 UTF-8 BOM、AppId 同步、精确路径进程停机隔离、PATH/自启清理及保留/清空双模式卸载全部验证通过');
  } finally {
    regDeleteTree(regRootFull);
    for (const p of localProcs) if (p.exitCode === null) try { p.kill(); } catch { /* ignore */ }
    if (externalChildPid > 4 && alive(externalChildPid)) try { process.kill(externalChildPid); } catch { /* ignore */ }
  }
}

async function run(): Promise<void> {
  await app.whenReady();
  await verifyInstallerOpsAndMetadata();
  await verifyNativeShellDeliveryGate();
  const readyFile = path.join(root, 'atomic-ready.ok'), readyArgs = [`--update-ready-file=${readyFile}`];
  writeUpdateReadyFile(readyArgs);
  assert.match(fs.readFileSync(readyFile, 'utf8'), new RegExp(`^${process.pid}:\\d+\\n$`));
  fs.unlinkSync(readyFile); fs.mkdirSync(readyFile);
  assert.throws(() => writeUpdateReadyFile(readyArgs), /EISDIR|EPERM|EACCES/);
  assert.ok(!fs.readdirSync(root).some((f) => f.endsWith('.tmp')));
  const brokenDiagnostic = path.join(root, 'broken-diagnostic.jsonl'), diagnosticArgs = [`--update-diagnostic-file=${brokenDiagnostic}`];
  fs.writeFileSync(brokenDiagnostic, '{"phase":');
  assert.match(readUpdateFailureReason(diagnosticArgs), /诊断文件读取或解析失败/);
  assert.ok(readUpdateFailureReason(diagnosticArgs).includes(brokenDiagnostic));
  fs.unlinkSync(brokenDiagnostic);
  assert.match(readUpdateFailureReason(diagnosticArgs), /ENOENT/);
  console.log('通过：就绪标记完整发布、失败清理临时文件，损坏或缺失的诊断文件提供明确提示');

  const fixture = process.env.GUARD_UPDATER_TEST_APP!;
  assert.ok(fixture);
  for (const name of ['success', 'timeout', 'write-failure', 'launch-failure', 'wrong-process']) {
    await runCase(name, fixture, path.dirname(process.execPath));
  }
  await runFullZipUpdateCase(fixture, path.dirname(process.execPath));
}

let resultCode = 0;
run().catch((err) => { console.error(err); resultCode = 1; }).finally(async () => {
  for (const d of fs.readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith('.'))) {
    processRecords(path.join(root, d.name));
  }
  for (const child of children) if (child.exitCode === null) child.kill();
  for (const pid of trackedPids) if (alive(pid)) process.kill(pid);
  await delay(300);
  app.exit(resultCode);
});
