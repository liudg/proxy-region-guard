import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { CURRENT_APP_EXE_NAME, LEGACY_APP_EXE_NAME, migrateLegacyInstallShortcutsAndExe } from '../electron/system';
import { buildEncodedPowerShellLaunch, decideDeliveryAndMmdb, readUpdateFailureReason, resolveWindowsPowerShellExe, writeUpdateReadyFile } from '../electron/updater';
import { getRawFs } from '../electron/utils/rawFs';
import { UpdateReleaseManifest } from '../src/shared/updateManifest';
import { root, stageElectronShellFast, until } from './consensus/testHarness';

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

  const { encodedCommand, scriptGzB64 } = buildEncodedPowerShellLaunch();
  const updater = spawn(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedCommand], {
    env: {
      ...env, GUARD_UPD_SCRIPT_GZ: scriptGzB64, GUARD_UPD_PID: String(name === 'wrong-process' ? original.child : name === 'launch-failure' ? 0 : original.pid),
      GUARD_UPD_MODE: 'asar', GUARD_UPD_APP_DIR: appDirectory, GUARD_UPD_RES_DIR: resources, GUARD_UPD_EXE_PATH: exe,
      GUARD_UPD_FROM_VER: '1.0.0', GUARD_UPD_TO_VER: '2.0.0', GUARD_UPD_STAGED_ASAR: payload, GUARD_UPD_ASAR_SHA256: hash,
      GUARD_UPD_STAGE_DIR: stage, GUARD_UPD_READY_FILE: path.join(directory, 'ready.ok'), GUARD_UPD_DIAGNOSTIC_FILE: diagnostic,
      GUARD_UPD_BOOT_CHECK_MS: name === 'timeout' ? '2200' : '8000', GUARD_UPD_WAIT_EXIT_ATTEMPTS: '1',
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
  } else {
    assert.equal(installedHash, oldHash);
    assert.ok(events.some((e) => e.phase === (name === 'timeout' ? 'boot-timeout' : name === 'launch-failure' ? 'launch-failed' : 'boot-failed')));
    assert.ok(events.some((e) => e.phase === 'rollback-complete'));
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
}

async function verifyBrandShellMigrationAndDelivery(): Promise<void> {
  const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')) as { minNativeShellVersion?: string };
  assert.equal(pkg.minNativeShellVersion, '2.1.0', 'package.json 必须声明 minNativeShellVersion=2.1.0 以触发旧壳全量替换');

  const deliveryDir = path.join(root, 'delivery-check'), resDir = path.join(deliveryDir, 'resources'), mihomoDir = path.join(resDir, 'mihomo');
  fs.mkdirSync(mihomoDir, { recursive: true });
  fs.writeFileSync(path.join(resDir, 'app.asar'), Buffer.from('placeholder-asar'));
  const fakeMihomo = Buffer.from('mihomo-binary-bytes');
  fs.writeFileSync(path.join(mihomoDir, 'guard-mihomo.exe'), fakeMihomo);
  const mihomoSha = createHash('sha256').update(fakeMihomo).digest('hex');
  const manifest: UpdateReleaseManifest = {
    schemaVersion: 2, version: '2.1.1', publishedAt: new Date().toISOString(), electronVersion: '33.4.11', minNativeShellVersion: '2.1.0',
    mihomo: { version: '1.19.34', sha256: mihomoSha }, notes: 'brand upgrade',
    asar: { name: 'app-v2.1.1.asar.gz', url: 'https://github.com/liudg/proxy-region-guard/releases/download/v2.1.1/app-v2.1.1.asar.gz', size: 100, sha256: 'a'.repeat(64), uncompressedSize: 200, uncompressedSha256: 'b'.repeat(64) },
    fullZip: { name: 'ProxyRegionGuard-v2.1.1-win32-x64.zip', url: 'https://github.com/liudg/proxy-region-guard/releases/download/v2.1.1/ProxyRegionGuard-v2.1.1-win32-x64.zip', size: 5000, sha256: 'c'.repeat(64) },
    signature: '',
  };
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '1.0.18', resourcesDir: resDir })).deliveryMode, 'full-zip');
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '2.0.0', resourcesDir: resDir })).deliveryMode, 'full-zip');
  assert.equal((await decideDeliveryAndMmdb({ manifest, isPackaged: true, electronVersion: '33.4.11', nativeShellVersion: '2.1.0', resourcesDir: resDir })).deliveryMode, 'asar');

  const migRoot = path.join(root, '品牌迁移 [快捷方式]'), appDir = path.join(migRoot, 'install dir');
  const desktopDir = path.join(migRoot, 'desktop'), startDir = path.join(migRoot, 'start-menu'), otherDir = path.join(migRoot, 'other');
  for (const d of [appDir, desktopDir, startDir, otherDir]) fs.mkdirSync(d, { recursive: true });
  const oldExe = path.join(appDir, LEGACY_APP_EXE_NAME), newExe = path.join(appDir, CURRENT_APP_EXE_NAME), otherExe = path.join(otherDir, 'other.exe');
  fs.writeFileSync(oldExe, 'legacy-exe'); fs.writeFileSync(newExe, 'new-exe'); fs.writeFileSync(otherExe, 'other-exe');

  const psEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  const createLnkScript = Buffer.from([
    '$shell = New-Object -ComObject WScript.Shell',
    '$s1 = $shell.CreateShortcut($env:LNK1); $s1.TargetPath = $env:OLD_EXE; $s1.WorkingDirectory = $env:APP_DIR; $s1.IconLocation = "$env:OLD_EXE,0"; $s1.Save()',
    '$s2 = $shell.CreateShortcut($env:LNK2); $s2.TargetPath = $env:OLD_EXE; $s2.WorkingDirectory = $env:APP_DIR; $s2.Save()',
    '$s3 = $shell.CreateShortcut($env:LNK3); $s3.TargetPath = $env:OTHER_EXE; $s3.WorkingDirectory = $env:OTHER_DIR; $s3.Save()',
  ].join('\r\n'), 'utf16le').toString('base64');
  const lnk1 = path.join(desktopDir, '代理地区卫士.lnk'), lnk2 = path.join(startDir, '代理地区卫士 - 快捷方式.lnk'), lnk3 = path.join(desktopDir, '其他应用.lnk');
  execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', createLnkScript], {
    windowsHide: true, timeout: 15000,
    env: { ...psEnv, LNK1: lnk1, LNK2: lnk2, LNK3: lnk3, OLD_EXE: oldExe, APP_DIR: appDir, OTHER_EXE: otherExe, OTHER_DIR: otherDir },
  });

  const res = await migrateLegacyInstallShortcutsAndExe({ appDir, currentExePath: newExe, shortcutDirs: [desktopDir, startDir], notifyShell: false });
  assert.equal(res.removedLegacyExe, true);
  assert.equal(fs.existsSync(oldExe), false);
  assert.equal(fs.existsSync(newExe), true);
  assert.equal(res.migratedShortcuts.length, 2);
  const newLnk1 = path.join(desktopDir, 'AI 专线.lnk'), newLnk2 = path.join(startDir, 'AI 专线.lnk');
  assert.equal(fs.existsSync(lnk1), false);
  assert.equal(fs.existsSync(lnk2), false);
  assert.equal(fs.existsSync(newLnk1), true);
  assert.equal(fs.existsSync(newLnk2), true);
  assert.equal(fs.existsSync(lnk3), true);

  const inspectScript = Buffer.from([
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$shell = New-Object -ComObject WScript.Shell',
    '$a = $shell.CreateShortcut($env:NEW1); $b = $shell.CreateShortcut($env:NEW2); $c = $shell.CreateShortcut($env:OTHER)',
    '@{ a = @{ target = $a.TargetPath; icon = $a.IconLocation; desc = $a.Description }; b = @{ target = $b.TargetPath; icon = $b.IconLocation }; c = @{ target = $c.TargetPath } } | ConvertTo-Json -Compress',
  ].join('\r\n'), 'utf16le').toString('base64');
  const inspected = JSON.parse(execFileSync(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', inspectScript], {
    encoding: 'utf8', windowsHide: true, timeout: 15000, env: { ...psEnv, NEW1: newLnk1, NEW2: newLnk2, OTHER: lnk3 },
  }).trim()) as { a: { target: string; icon: string; desc: string }; b: { target: string; icon: string }; c: { target: string } };
  assert.equal(inspected.a.target.toLowerCase(), newExe.toLowerCase());
  assert.equal(inspected.a.icon.toLowerCase(), `${newExe},0`.toLowerCase());
  assert.equal(inspected.a.desc, 'AI 专线');
  assert.equal(inspected.b.target.toLowerCase(), newExe.toLowerCase());
  assert.equal(inspected.c.target.toLowerCase(), otherExe.toLowerCase());
  console.log('通过：minNativeShellVersion 强制旧壳走 full-zip，且真实 Windows 快捷方式重命名与旧 exe 清理准确无误');
}

async function runFullZipBrandRenameCase(fixture: string, shellDirectory: string): Promise<void> {
  const directory = path.join(root, 'full-zip-rename'), appDirectory = path.join(directory, '代理地区卫士-win32-x64');
  stageElectronShellFast(fs, shellDirectory, appDirectory);
  const resources = path.join(appDirectory, 'resources'), oldExe = path.join(appDirectory, LEGACY_APP_EXE_NAME), newExe = path.join(appDirectory, CURRENT_APP_EXE_NAME);
  fs.renameSync(path.join(appDirectory, 'electron.exe'), oldExe);
  const stage = path.join(directory, 'stage'), source = path.join(directory, 'source'), zipSrcDir = path.join(directory, 'zip-src', 'AI 专线-win32-x64');
  for (const d of [stage, source, path.join(zipSrcDir, 'resources')]) fs.mkdirSync(d, { recursive: true });
  fs.copyFileSync(fixture, path.join(source, 'main.cjs'));

  const asar = await import(pathToFileURL(path.join(process.cwd(), 'node_modules', '@electron', 'asar', 'lib', 'asar.js')).href);
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'guard-update-integration', version: '2.0.0', main: 'main.cjs' }));
  await asar.createPackage(source, path.join(resources, 'app.asar'));
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'guard-update-integration', version: '2.1.1', main: 'main.cjs' }));
  await asar.createPackage(source, path.join(zipSrcDir, 'resources', 'app.asar'));
  fs.writeFileSync(path.join(zipSrcDir, 'resources', 'shell-meta.json'), JSON.stringify({ shellVersion: '2.1.1', electronVersion: process.versions.electron }));
  fs.copyFileSync(oldExe, path.join(zipSrcDir, CURRENT_APP_EXE_NAME));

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
  const old = spawn(oldExe, [], { env, stdio: 'ignore', windowsHide: true });
  children.push(old);
  await until(() => processRecords(directory).length > 0, 15000, 60, '等待超时：旧壳启动');
  const original = processRecords(directory)[0];
  assert.equal(original.exeName, LEGACY_APP_EXE_NAME);

  const { encodedCommand, scriptGzB64 } = buildEncodedPowerShellLaunch();
  const updater = spawn(resolveWindowsPowerShellExe(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedCommand], {
    env: {
      ...env, GUARD_UPD_SCRIPT_GZ: scriptGzB64, GUARD_UPD_PID: String(original.pid),
      GUARD_UPD_MODE: 'full-zip', GUARD_UPD_APP_DIR: appDirectory, GUARD_UPD_RES_DIR: resources, GUARD_UPD_EXE_PATH: oldExe,
      GUARD_UPD_FROM_VER: '2.0.0', GUARD_UPD_TO_VER: '2.1.1', GUARD_UPD_STAGED_ZIP: zipPath, GUARD_UPD_ZIP_SHA256: zipHash,
      GUARD_UPD_STAGE_DIR: stage, GUARD_UPD_READY_FILE: path.join(directory, 'ready.ok'), GUARD_UPD_DIAGNOSTIC_FILE: diagnostic,
      GUARD_UPD_BOOT_CHECK_MS: '12000', GUARD_UPD_WAIT_EXIT_ATTEMPTS: '1',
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
  assert.equal(fs.existsSync(newExe), true);
  assert.equal(fs.existsSync(oldExe), false, 'full-zip 切换至 AI 专线.exe 并启动就绪后应清理旧壳 代理地区卫士.exe');
  const relaunched = processRecords(directory).find((r) => r.updated);
  assert.equal(relaunched?.exeName, CURRENT_APP_EXE_NAME);
  console.log('通过：full-zip 全量更名升级成功拉起 AI 专线.exe 并自动清理旧壳 代理地区卫士.exe');
}

async function run(): Promise<void> {
  await verifyBrandShellMigrationAndDelivery();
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
  await runFullZipBrandRenameCase(fixture, path.dirname(process.execPath));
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
