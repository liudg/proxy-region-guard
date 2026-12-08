import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function resolveWindowsCscExe() {
  const windir = process.env.WINDIR || process.env.SystemRoot || 'C:\\Windows';
  const candidates = [
    path.join(windir, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'),
    path.join(windir, 'Microsoft.NET', 'Framework', 'v4.0.30319', 'csc.exe'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error('未找到 Windows 内置 .NET Framework C# 编译器 (csc.exe)');
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export function compileGuardCliShim(outDir = path.join(rootDir, 'dist-electron')) {
  if (process.platform !== 'win32') return null;

  const csPath = path.join(rootDir, 'electron', 'cli', 'GuardCliShim.cs');
  const manifestPath = path.join(rootDir, 'electron', 'cli', 'GuardCliShim.manifest');
  fs.mkdirSync(outDir, { recursive: true });

  const outExe = path.join(outDir, 'guard-cli-shim.exe');
  const stampFile = path.join(outDir, 'guard-cli-shim.sha256.json');
  const sourceHash = crypto
    .createHash('sha256')
    .update(fs.readFileSync(csPath))
    .update('\0')
    .update(fs.readFileSync(manifestPath))
    .digest('hex');

  if (fs.existsSync(outExe) && fs.existsSync(stampFile)) {
    try {
      const stamp = JSON.parse(fs.readFileSync(stampFile, 'utf-8'));
      if (stamp.sourceHash === sourceHash && sha256File(outExe) === stamp.binaryHash) {
        return outExe;
      }
    } catch {
      // recompile on invalid stamp
    }
  }

  const tmpExe = path.join(outDir, `guard-cli-shim.${process.pid}.tmp.exe`);
  try {
    const cscExe = resolveWindowsCscExe();
    execFileSync(
      cscExe,
      [
        '/nologo',
        '/target:exe',
        '/platform:x64',
        '/optimize+',
        '/debug-',
        '/r:System.dll',
        '/r:System.Core.dll',
        '/r:System.Runtime.Serialization.dll',
        '/r:System.Xml.dll',
        `/win32manifest:${manifestPath}`,
        `/out:${tmpExe}`,
        csPath,
      ],
      {
        cwd: rootDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        timeout: 20000,
      }
    );
    const binaryHash = sha256File(tmpExe);
    if (fs.existsSync(outExe)) {
      fs.rmSync(outExe, { force: true });
    }
    fs.renameSync(tmpExe, outExe);
    fs.writeFileSync(
      stampFile,
      JSON.stringify({ sourceHash, binaryHash }, null, 2) + '\n',
      'utf-8'
    );
    return outExe;
  } finally {
    if (fs.existsSync(tmpExe)) {
      fs.rmSync(tmpExe, { force: true });
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = compileGuardCliShim();
  console.log(`Compiled CLI shim: ${out}`);
}
