import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { inspectClaudeProcesses, isDesktopEmbeddedClaudeCodePath, isPidAlive } from '../electron/system';

const root = process.env.GUARD_TEST_DATA || '';
if (!root) throw new Error('内置 Claude Code 识别测试需要独立数据目录');
const nodeBin = process.env.GUARD_TEST_NODE;
if (!nodeBin || !fs.existsSync(nodeBin)) throw new Error('内置 Claude Code 识别测试需要真实 node.exe (GUARD_TEST_NODE)');
fs.mkdirSync(root, { recursive: true });
app.setPath('appData', root);
app.setPath('userData', path.join(root, 'proxy-region-guard'));

const children: ChildProcess[] = [];
const extraPids = new Set<number>();

function stageExe(dest: string): string {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(nodeBin!, dest);
  return dest;
}

function readLineFrom(child: ChildProcess, timeoutMs = 15000): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = '';
    const finish = (err: Error | null, line?: string) => {
      clearTimeout(timer); child.stdout?.off('data', onData); child.off('exit', onExit);
      err ? reject(err) : resolve(line!);
    };
    const onData = (c: Buffer) => {
      buf += c.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx >= 0) finish(null, buf.slice(0, idx).trim());
    };
    const onExit = (code: number | null) => finish(new Error(`进程提前退出：${code}`));
    const timer = setTimeout(() => finish(new Error('等待子进程输出超时')), timeoutMs);
    child.stdout?.on('data', onData);
    child.once('exit', onExit);
  });
}

async function waitInspect(
  predicate: (r: Awaited<ReturnType<typeof inspectClaudeProcesses>>) => boolean,
  opts: Parameters<typeof inspectClaudeProcesses>[0]
): Promise<Awaited<ReturnType<typeof inspectClaudeProcesses>>> {
  let last: Awaited<ReturnType<typeof inspectClaudeProcesses>> | null = null;
  for (let i = 0; i < 40; i++) {
    last = await inspectClaudeProcesses({ ...opts, forceFresh: true });
    if (!last.lookupFailed && predicate(last)) return last;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`进程巡检结果未达预期：${JSON.stringify(last)}`);
}

async function run(): Promise<void> {
  // 1) 路径识别：只接受桌面端内置版本目录，拒绝 npm/本地安装/伪装路径
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\AppData\\Local\\Claude-Data\\claude_pzs8sxrjxfjjc\\claude-code\\2.1.330\\9424831ad51c\\claude.exe'), true);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\AppData\\Roaming\\Claude\\claude-code\\2.1.330\\claude.exe'), true);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\.local\\bin\\claude.exe'), false);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe'), false);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\AppData\\Local\\Claude-Data\\claude_pzs8sxrjxfjjc\\claude-code\\latest\\claude.exe'), false);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\.claude\\claude-code\\2.1.330\\claude.exe'), false);
  assert.equal(isDesktopEmbeddedClaudeCodePath('C:\\Users\\u\\AppData\\Local\\Claude-Data\\claude_pzs8sxrjxfjjc\\claude-code\\2.1.330\\9424831ad51c\\claude-helper.exe'), false);
  console.log('通过：Claude Desktop 内置 Claude Code 路径精确识别（排除 npm / ~/.local / 伪装目录）');

  // 2) 真实进程：仿真桌面主进程（AnthropicClaude\claude.exe）拉起内置 Claude Code（Claude-Data\...\claude-code\<ver>\<hash>\claude.exe）
  const desktopExe = stageExe(path.join(root, 'AnthropicClaude', 'claude.exe'));
  const embeddedExe = stageExe(path.join(root, 'Claude-Data', 'claude_pzs8sxrjxfjjc', 'claude-code', '2.1.330', '9424831ad51c', 'claude.exe'));
  const keepAlive = 'setInterval(() => {}, 1 << 30)';
  const desktopScript = [
    "const { spawn } = require('node:child_process');",
    `const child = spawn(${JSON.stringify(embeddedExe)}, ['-e', ${JSON.stringify(keepAlive)}], { stdio: 'ignore', windowsHide: true });`,
    "process.stdout.write(String(child.pid) + '\\n');",
    "process.on('SIGTERM', () => { try { child.kill(); } catch {} process.exit(0); });",
    keepAlive,
  ].join('\n');
  const desktop = spawn(desktopExe, ['-e', desktopScript], { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
  children.push(desktop);
  const embeddedPid = Number(await readLineFrom(desktop));
  assert.ok(Number.isInteger(embeddedPid) && embeddedPid > 4, '未拿到内置 Claude Code 子进程 PID');
  extraPids.add(embeddedPid);
  const desktopPid = desktop.pid!;

  const authorized = await waitInspect(
    (r) => r.desktopUiPids.includes(desktopPid) && r.desktopEmbeddedCliPids.includes(embeddedPid),
    { scanNodeUnmanagedCli: true, desktopSessionAuthorized: true }
  );
  assert.ok(!authorized.unmanagedCliPids.some((t) => t.pid === embeddedPid), '已授权桌面会话拉起的内置 Claude Code 不应被判为未受管 CLI');
  assert.ok(!authorized.desktopUiPids.includes(embeddedPid), '内置 Claude Code 不应被误识别为桌面 UI 进程');
  console.log('通过：已授权 Claude Desktop 直接拉起的内置 Claude Code 随桌面会话受管，不再被当作外部 CLI 拦截');

  const unauthorized = await waitInspect(
    (r) => r.desktopUiPids.includes(desktopPid) && r.unmanagedCliPids.some((t) => t.pid === embeddedPid),
    { scanNodeUnmanagedCli: true, desktopSessionAuthorized: false }
  );
  assert.deepEqual(unauthorized.desktopEmbeddedCliPids, []);
  console.log('通过：桌面会话未经卫士放行时，其内置 Claude Code 仍按未受管 CLI 处置（fail-closed）');

  // 3) 同一内置路径但并非由桌面进程拉起（由测试进程直接启动）：即便桌面会话已授权，也必须判为未受管
  const orphan = spawn(embeddedExe, ['-e', keepAlive], { stdio: 'ignore', windowsHide: true });
  children.push(orphan);
  const orphanPid = orphan.pid!;
  const mixed = await waitInspect(
    (r) => r.desktopEmbeddedCliPids.includes(embeddedPid) && r.unmanagedCliPids.some((t) => t.pid === orphanPid),
    { scanNodeUnmanagedCli: true, desktopSessionAuthorized: true }
  );
  assert.ok(!mixed.desktopEmbeddedCliPids.includes(orphanPid), '非桌面进程拉起的同路径 claude.exe 不得放行');
  console.log('通过：伪装成内置路径但父进程不是已授权桌面进程的 claude.exe 仍被判为未受管 CLI');

  // 4) 桌面主进程退出后，残留的内置 Claude Code 失去可信父进程，必须回落为未受管
  desktop.kill();
  await new Promise<void>((resolve) => { if (desktop.exitCode !== null || desktop.signalCode !== null) resolve(); else desktop.once('exit', () => resolve()); });
  if (isPidAlive(embeddedPid)) {
    const afterExit = await waitInspect(
      (r) => !r.desktopUiPids.includes(desktopPid) && r.unmanagedCliPids.some((t) => t.pid === embeddedPid),
      { scanNodeUnmanagedCli: true, desktopSessionAuthorized: true }
    );
    assert.ok(!afterExit.desktopEmbeddedCliPids.includes(embeddedPid));
  }
  console.log('通过：桌面主进程退出后残留的内置 Claude Code 回落为未受管 CLI');
}

async function cleanup(): Promise<void> {
  for (const c of children) { if (c.exitCode === null && c.signalCode === null) { try { c.kill(); } catch { /* already exited */ } } }
  for (const pid of extraPids) { if (isPidAlive(pid)) { try { process.kill(pid); } catch { /* already exited */ } } }
  for (let i = 0; i < 40; i++) {
    const alive = [...children.map((c) => c.pid ?? 0), ...extraPids].filter((pid) => pid > 4 && isPidAlive(pid));
    if (alive.length === 0) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('测试进程未能全部退出');
}

app.whenReady()
  .then(run)
  .then(cleanup, async (err) => { await cleanup().catch((cleanupErr) => console.error('[cleanup]', cleanupErr)); throw err; })
  .then(() => app.exit(0))
  .catch((err) => { console.error(err); app.exit(1); });
