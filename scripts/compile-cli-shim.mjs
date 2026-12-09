import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

function resolveWindowsCscExe() {
  const windir = process.env.WINDIR || process.env.SystemRoot || 'C:\\Windows';
  for (const arch of ['Framework64', 'Framework']) {
    const c = path.join(windir, 'Microsoft.NET', arch, 'v4.0.30319', 'csc.exe');
    if (fs.existsSync(c)) return c;
  }
  throw new Error('未找到 Windows 内置 .NET Framework C# 编译器 (csc.exe)');
}

export function compileGuardCliShim(outDir = path.join(rootDir, 'dist-electron')) {
  if (process.platform !== 'win32') return null;
  const csPath = path.join(rootDir, 'electron', 'cli', 'GuardCliShim.cs');
  const manifestPath = path.join(rootDir, 'electron', 'cli', 'GuardCliShim.manifest');
  fs.mkdirSync(outDir, { recursive: true });
  const outExe = path.join(outDir, 'guard-cli-shim.exe'), stampFile = path.join(outDir, 'guard-cli-shim.sha256.json');
  const sourceHash = crypto.createHash('sha256').update(fs.readFileSync(csPath)).update('\0').update(fs.readFileSync(manifestPath)).digest('hex');

  if (fs.existsSync(outExe) && fs.existsSync(stampFile)) {
    try {
      const stamp = JSON.parse(fs.readFileSync(stampFile, 'utf-8'));
      if (stamp.sourceHash === sourceHash && sha256File(outExe) === stamp.binaryHash) return outExe;
    } catch { /* recompile */ }
  }

  const tmpExe = path.join(outDir, `guard-cli-shim.${process.pid}.tmp.exe`);
  try {
    execFileSync(
      resolveWindowsCscExe(),
      ['/nologo', '/target:exe', '/platform:x64', '/optimize+', '/debug-', '/r:System.dll', '/r:System.Core.dll', '/r:System.Runtime.Serialization.dll', '/r:System.Xml.dll', `/win32manifest:${manifestPath}`, `/out:${tmpExe}`, csPath],
      { cwd: rootDir, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 20000 }
    );
    const binaryHash = sha256File(tmpExe);
    fs.rmSync(outExe, { force: true });
    fs.renameSync(tmpExe, outExe);
    fs.writeFileSync(stampFile, JSON.stringify({ sourceHash, binaryHash }, null, 2) + '\n', 'utf-8');
    return outExe;
  } finally {
    fs.rmSync(tmpExe, { force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(`Compiled CLI shim: ${compileGuardCliShim()}`);
}
