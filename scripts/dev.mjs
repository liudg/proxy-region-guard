import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import * as esbuild from 'esbuild';
import { createServer } from 'vite';
import { getElectronEsbuildOptions, syncBundledMmdb } from './build-electron.mjs';
import { compileGuardCliShim } from './compile-cli-shim.mjs';
import { rootDir } from './script-utils.mjs';

const electronExePath = createRequire(import.meta.url)('electron');

async function startDev() {
  const viteServer = await createServer({ root: rootDir, configFile: path.join(rootDir, 'vite.config.ts') });
  await viteServer.listen();
  const addr = viteServer.httpServer?.address();
  const devUrl = `http://localhost:${typeof addr === 'object' && addr ? addr.port : 5179}`;
  console.log(`[Dev] Vite renderer ready at ${devUrl}`);

  syncBundledMmdb();
  compileGuardCliShim(path.join(rootDir, 'dist-electron'));
  const esbuildCtx = await esbuild.context(getElectronEsbuildOptions());
  await esbuildCtx.watch();

  const env = { ...process.env, VITE_DEV_SERVER_URL: devUrl };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(electronExePath, ['.'], { cwd: rootDir, env, stdio: 'inherit', shell: false });
  child.on('exit', async (code) => {
    await esbuildCtx.dispose();
    await viteServer.close();
    process.exit(code ?? 0);
  });
}

startDev().catch((err) => { console.error(err); process.exit(1); });
