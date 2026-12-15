import * as esbuild from 'esbuild';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileGuardCliShim } from './compile-cli-shim.mjs';
import { rootDir } from './script-utils.mjs';

export function getElectronEsbuildOptions() {
  const outDir = path.join(rootDir, 'dist-electron');
  fs.mkdirSync(outDir, { recursive: true });
  for (const f of ['main.js.map', 'preload.js.map']) fs.rmSync(path.join(outDir, f), { force: true });
  return {
    entryPoints: [path.join(rootDir, 'electron', 'main.ts'), path.join(rootDir, 'electron', 'preload.ts')],
    bundle: true, platform: 'node', target: 'node20', format: 'cjs', outdir: outDir,
    external: ['electron', 'original-fs'], minify: true, sourcemap: false, logLevel: 'info',
  };
}

export async function buildElectronMain() {
  await esbuild.build(getElectronEsbuildOptions());
  compileGuardCliShim(path.join(rootDir, 'dist-electron'));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildElectronMain().catch((err) => { console.error(err); process.exit(1); });
}
