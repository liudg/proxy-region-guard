import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { rootDir } from './script-utils.mjs';

function claudeStarburstPath(color, scale, tx, ty) {
  const rays = [
    [0, -13.2, 2.4], [32, -11.4, 2.1], [60, -12.6, 2.2],
    [92, -11.8, 2.3], [122, -13.0, 2.2], [150, -11.2, 2.1],
    [180, -13.2, 2.4], [212, -11.4, 2.1], [240, -12.6, 2.2],
    [272, -11.8, 2.3], [302, -13.0, 2.2], [330, -11.2, 2.1],
  ];
  const parts = rays
    .map(([deg, len, w]) => `<rect x="${(-w / 2).toFixed(2)}" y="${len}" width="${w}" height="${Math.abs(len) + 2.2}" rx="${(w / 2).toFixed(2)}" transform="rotate(${deg})" />`)
    .join('');
  return `<g transform="translate(${tx},${ty}) scale(${scale})" fill="${color}">${parts}<circle cx="0" cy="0" r="3.5" /></g>`;
}

function buildDualTilesSvg({ compactTray = false, status = null } = {}) {
  const badgeColors = {
    ok: '#34C759',
    checking: '#007AFF',
    mismatch: '#FF9500',
    error: '#FF3B30',
    unset: '#8E8E93',
  };
  const inset = compactTray ? 2 : 4;
  const span = 100 - inset * 2;
  const rx = compactTray ? 22 : 22;

  const badge = status
    ? `<circle cx="78" cy="78" r="21" fill="#FFFFFF" opacity="0.96"/>
       <circle cx="78" cy="78" r="15.5" fill="${badgeColors[status] || '#8E8E93'}"/>`
    : '';

  const staticDot = compactTray
    ? ''
    : '<circle cx="26" cy="74" r="6.5" fill="#34C759" stroke="#FFFFFF" stroke-width="2.6"/>';

  const shadowFilter = compactTray
    ? ''
    : `<filter id="tileSh" x="-20%" y="-20%" width="140%" height="150%">
         <feDropShadow dx="0" dy="3" stdDeviation="3" flood-color="#000000" flood-opacity="0.16"/>
       </filter>`;
  const shadowAttr = compactTray ? '' : 'filter="url(#tileSh)"';

  return `<svg width="256" height="256" viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="bg" x1="50" y1="0" x2="50" y2="100" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FAFBFC"/>
      <stop offset="100%" stop-color="#E2E6EE"/>
    </linearGradient>
    <linearGradient id="clTile" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#E48464"/>
      <stop offset="100%" stop-color="#CA6645"/>
    </linearGradient>
    <linearGradient id="agGrad" x1="-11" y1="10" x2="11" y2="-10" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#4285F4"/>
      <stop offset="38%" stop-color="#34A853"/>
      <stop offset="72%" stop-color="#FBBC05"/>
      <stop offset="100%" stop-color="#EA4335"/>
    </linearGradient>
    ${shadowFilter}
  </defs>
  <rect x="${inset}" y="${inset}" width="${span}" height="${span}" rx="${rx}" fill="url(#bg)" stroke="rgba(0,0,0,0.11)" stroke-width="${compactTray ? 2 : 1.5}"/>
  ${compactTray ? '' : '<rect x="5.2" y="5.2" width="89.6" height="89.6" rx="20.8" stroke="rgba(255,255,255,0.88)" stroke-width="1"/>'}
  <g ${shadowAttr}>
    <rect x="${compactTray ? 12 : 16}" y="${compactTray ? 14 : 18}" width="${compactTray ? 48 : 44}" height="${compactTray ? 48 : 44}" rx="${compactTray ? 13 : 12}" fill="url(#clTile)"/>
    ${claudeStarburstPath('#FFFFFF', compactTray ? 1.24 : 1.16, compactTray ? 36 : 38, compactTray ? 38 : 40)}
  </g>
  <g ${shadowAttr}>
    <rect x="${compactTray ? 38 : 40}" y="${compactTray ? 36 : 38}" width="${compactTray ? 48 : 44}" height="${compactTray ? 48 : 44}" rx="${compactTray ? 13 : 12}" fill="#FFFFFF" stroke="rgba(0,0,0,0.08)" stroke-width="1.2"/>
    <g transform="translate(${compactTray ? 62 : 62},${compactTray ? 60.5 : 60.5}) scale(${compactTray ? 1.4 : 1.32})">
      <path d="M -9.2 9.4 C -5.4 -1.2, -3.1 -9.8, 0 -9.8 C 3.1 -9.8, 5.4 -1.2, 9.2 9.4" fill="none" stroke="url(#agGrad)" stroke-width="4.6" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M -5.4 3.4 Q 0 -1.0 5.4 3.4" fill="none" stroke="url(#agGrad)" stroke-width="2.8" stroke-linecap="round" opacity="0.85"/>
    </g>
  </g>
  ${staticDot}
  ${badge}
</svg>`;
}

function packPngsToIco(frames) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(frames.length, 4);

  const entries = [];
  let offset = 6 + frames.length * 16;
  for (const { size, png } of frames) {
    const e = Buffer.alloc(16);
    e.writeUInt8(size >= 256 ? 0 : size, 0);
    e.writeUInt8(size >= 256 ? 0 : size, 1);
    e.writeUInt8(0, 2);
    e.writeUInt8(0, 3);
    e.writeUInt16LE(1, 4);
    e.writeUInt16LE(32, 6);
    e.writeUInt32LE(png.length, 8);
    e.writeUInt32LE(offset, 12);
    entries.push(e);
    offset += png.length;
  }
  return Buffer.concat([header, ...entries, ...frames.map((f) => f.png)]);
}

const statuses = ['ok', 'mismatch', 'error', 'unset', 'checking'];
const jobs = [
  ...[16, 24, 32, 48, 64, 128, 256].map((size) => ({ key: `ico:${size}`, size, svg: buildDualTilesSvg({ compactTray: size <= 24, status: null }) })),
  ...statuses.flatMap((status) => [16, 24, 32].map((size) => ({ key: `tray:${status}:${size}`, size, svg: buildDualTilesSvg({ compactTray: true, status }) }))),
];

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-lane-icons-'));
const jobFile = path.join(tmpDir, 'jobs.json');
const outFile = path.join(tmpDir, 'rendered.json');
const runnerFile = path.join(tmpDir, 'runner.cjs');

fs.writeFileSync(jobFile, JSON.stringify(jobs), 'utf8');
fs.writeFileSync(
  runnerFile,
  `
const { app, BrowserWindow } = require('electron');
const fs = require('node:fs');
app.disableHardwareAcceleration();
app.whenReady().then(async () => {
  const jobs = JSON.parse(fs.readFileSync(${JSON.stringify(jobFile)}, 'utf8'));
  const win = new BrowserWindow({ width: 320, height: 320, show: false, webPreferences: { offscreen: true, contextIsolation: false, nodeIntegration: false } });
  await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent('<!doctype html><html><body></body></html>'));
  const results = {};
  for (const job of jobs) {
    const b64 = await win.webContents.executeJavaScript(\`
      new Promise((resolve, reject) => {
        const img = new Image();
        img.onload = () => {
          const c = document.createElement('canvas');
          c.width = \${job.size};
          c.height = \${job.size};
          const ctx = c.getContext('2d');
          ctx.imageSmoothingEnabled = true;
          ctx.imageSmoothingQuality = 'high';
          ctx.drawImage(img, 0, 0, \${job.size}, \${job.size});
          resolve(c.toDataURL('image/png').split(',')[1]);
        };
        img.onerror = () => reject(new Error('SVG load failed'));
        img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(\${JSON.stringify(job.svg)});
      })
    \`);
    results[job.key] = b64;
  }
  fs.writeFileSync(${JSON.stringify(outFile)}, JSON.stringify(results), 'utf8');
  win.destroy();
  app.exit(0);
}).catch((err) => { console.error(err); app.exit(1); });
`,
  'utf8'
);

try {
  const electronBin = createRequire(import.meta.url)('electron');
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  const code = await new Promise((resolve, reject) => {
    const child = spawn(electronBin, [runnerFile], { env, stdio: 'inherit', windowsHide: true });
    child.once('error', reject);
    child.once('exit', (c) => resolve(c ?? 1));
  });
  if (code !== 0) throw new Error(`Electron icon renderer exited with code ${code}`);

  const rendered = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  const icoSizes = [16, 24, 32, 48, 64, 128, 256];
  const icoBuf = packPngsToIco(icoSizes.map((size) => ({ size, png: Buffer.from(rendered[`ico:${size}`], 'base64') })));
  const icoPath = path.join(rootDir, 'build', 'icon.ico');
  fs.mkdirSync(path.dirname(icoPath), { recursive: true });
  fs.writeFileSync(icoPath, icoBuf);

  const trayMap = {};
  for (const status of statuses) {
    trayMap[status] = {
      16: rendered[`tray:${status}:16`],
      24: rendered[`tray:${status}:24`],
      32: rendered[`tray:${status}:32`],
    };
  }
  const tsLines = [
    '// Auto-generated by scripts/generate-icons.mjs (Dual Tiles Dock - AI 专线)',
    "import { GuardStatus } from '../../src/shared/types';",
    '',
    `export const WINDOW_APP_ICON_64_B64 = ${JSON.stringify(rendered['ico:64'])};`,
    '',
    `export const TRAY_STATUS_ICON_B64: Record<GuardStatus, Record<16 | 24 | 32, string>> = ${JSON.stringify(trayMap, null, 2)};`,
    '',
  ];
  const dataTsPath = path.join(rootDir, 'electron', 'ui', 'appIconData.ts');
  fs.writeFileSync(dataTsPath, tsLines.join('\n'), 'utf8');
  console.log(`Generated ${icoPath} (${icoBuf.length} bytes) and ${dataTsPath}`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
