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

export function syncBundledMmdb() {
  const src = path.join(rootDir, 'node_modules', '@ip-location-db', 'geolite2-country-mmdb', 'geolite2-country.mmdb');
  const destDir = path.join(rootDir, 'resources');
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(destDir, { recursive: true });
  for (const obs of ['geolite2-country-ipv4.mmdb', 'geolite2-country-ipv6.mmdb']) fs.rmSync(path.join(destDir, obs), { force: true });
  const dest = path.join(destDir, 'geolite2-country.mmdb'), s = fs.statSync(src);
  if (!fs.existsSync(dest) || s.size !== fs.statSync(dest).size || s.mtimeMs > fs.statSync(dest).mtimeMs) fs.copyFileSync(src, dest);
}

export async function buildElectronMain() {
  await esbuild.build(getElectronEsbuildOptions());
  compileGuardCliShim(path.join(rootDir, 'dist-electron'));
  syncBundledMmdb();
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildElectronMain().catch((err) => { console.error(err); process.exit(1); });
}
