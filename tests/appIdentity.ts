import { app } from 'electron';
import assert from 'node:assert/strict';
import { ChildProcess, spawn } from 'node:child_process';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as path from 'node:path';

const root = process.env.GUARD_TEST_DATA;
if (!root) throw new Error('实例测试需要独立数据目录');
fs.mkdirSync(root, { recursive: true });
app.setPath('appData', root);

const role = process.env.GUARD_IDENTITY_ROLE;
if (role) {
  app.setName('proxy-region-guard');
  app.setPath('userData', path.join(root, app.getName()));
  assert.equal(app.getPath('userData'), path.join(root, 'proxy-region-guard'));
  const locked = app.requestSingleInstanceLock();
  process.send?.({ locked });
  if (!locked) app.exit(0);
  else {
    app.on('second-instance', () => process.send?.({ secondInstance: true }));
    process.on('message', (msg) => { assert.equal(msg, 'quit'); app.quit(); });
    app.whenReady().then(() => process.send?.({ ready: true }));
  }
} else {
  const children: ChildProcess[] = [];
  const launch = (name: string): ChildProcess => {
    const child = spawn(process.execPath, [__filename], { env: { ...process.env, GUARD_IDENTITY_ROLE: name }, stdio: ['ignore', 'inherit', 'inherit', 'ipc'], windowsHide: true });
    return (children.push(child), child);
  };
  const message = (child: ChildProcess, key: string): Promise<unknown> => new Promise((resolve, reject) => {
    const finish = (err: Error | null, val?: unknown) => {
      clearTimeout(timer); child.off('message', onMsg); child.off('exit', onExit); child.off('error', onErr);
      err ? reject(err) : resolve(val);
    };
    const timer = setTimeout(() => finish(new Error(`等待实例消息超时：${key}`)), 15000);
    const onMsg = (v: Record<string, unknown>) => { if (key in v) finish(null, v[key]); };
    const onExit = (code: number | null) => finish(new Error(`实例提前退出：${code}`));
    const onErr = (err: Error) => finish(err);
    child.on('message', onMsg); child.once('exit', onExit); child.once('error', onErr);
  });

  (async () => {
    const rootPkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')) as { name?: string; productName?: string };
    assert.equal(rootPkg.name, 'proxy-region-guard');
    assert.equal(rootPkg.productName, undefined, '根目录 package.json 不应声明中文 productName');

    const pkgReleaseSrc = fs.readFileSync(path.join(process.cwd(), 'scripts', 'package-release.mjs'), 'utf8');
    assert.ok(pkgReleaseSrc.includes("APP_DIST_DIR_NAME = 'ProxyRegionGuard-win32-x64'"), '发布目录名必须为纯英文 ProxyRegionGuard-win32-x64');
    assert.ok(!/productName\s*:\s*['"]/.test(pkgReleaseSrc), 'app.asar 的 package.json 不应写入中文 productName');

    const customDir = path.join(root, 'desktop-acceptance');
    app.setPath('userData', customDir);
    assert.equal(app.getPath('userData'), customDir);

    const first = launch('development'), firstReady = message(first, 'ready');
    assert.equal(await message(first, 'locked'), true);
    await firstReady;

    const notified = message(first, 'secondInstance'), second = launch('packaged'), secondExit = once(second, 'exit');
    assert.equal(await message(second, 'locked'), false);
    assert.equal((await secondExit)[0], 0);
    assert.equal(await notified, true);

    const firstExit = once(first, 'exit');
    first.send('quit');
    assert.equal((await firstExit)[0], 0);

    const third = launch('packaged'), thirdReady = message(third, 'ready');
    assert.equal(await message(third, 'locked'), true);
    await thirdReady;
    const thirdExit = once(third, 'exit');
    third.send('quit');
    assert.equal((await thirdExit)[0], 0);
    console.log('通过：英文默认数据目录 proxy-region-guard 一致、无中文打包目录、重复启动通知已有实例、退出释放实例锁');
  })().then(() => app.exit(0)).catch((err) => {
    console.error(err);
    for (const c of children) if (c.exitCode === null) c.kill();
    app.exit(1);
  });
}
