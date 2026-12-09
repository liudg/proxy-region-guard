import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { buildEncodedPowerShellLaunch, readUpdateFailureReason, resolveWindowsPowerShellExe, writeUpdateReadyFile } from '../electron/updater';
import { getRawFs } from '../electron/utils/rawFs';
import { root, stageElectronShellFast, until } from './consensus/testHarness';

const fs = getRawFs();
const children: ChildProcess[] = [];
const trackedPids = new Set<number>();

function alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; }
  catch (err) { if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false; throw err; }
}

function processRecords(directory: string): Array<{ pid: number; child: number; updated: boolean; rolledBack: boolean }> {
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

async function run(): Promise<void> {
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
