import * as esbuild from 'esbuild';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
export const rootDir = path.resolve(scriptsDir, '..');

export function getArgValue(flag) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : '';
}

export function resolveWindowsPowerShellExe() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const cand = sysRoot ? path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : '';
  return cand && fs.existsSync(cand) ? cand : 'powershell.exe';
}

export function buildCleanPowerShellEnv(extra = {}) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  return { ...env, ...extra };
}

let cachedManifestModule = null;
export function loadUpdateManifestModuleSync() {
  if (cachedManifestModule) return cachedManifestModule;
  const entry = path.join(rootDir, 'src', 'shared', 'updateManifest.ts');
  const res = esbuild.buildSync({ entryPoints: [entry], bundle: true, platform: 'node', format: 'cjs', write: false });
  const mod = { exports: {} };
  const req = createRequire(import.meta.url);
  new Function('exports', 'require', 'module', '__filename', '__dirname', res.outputFiles[0].text)(mod.exports, req, mod, entry, path.dirname(entry));
  cachedManifestModule = mod.exports;
  return cachedManifestModule;
}
