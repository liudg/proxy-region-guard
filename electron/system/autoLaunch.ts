import { app } from 'electron';
import { execFile, execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
export const AUTOSTART_ARG = '--autostart';
export const SILENT_TRAY_ARG = '--silent-tray';
export const AUTOSTART_LOGON_DELAY = 'PT5S';
const REG_NAME = 'ProxyRegionGuard';
const TASK_NAME = 'ProxyRegionGuard';
const RUN_REG_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';

export interface LaunchTarget { execPath: string; args: string[]; workingDir: string; }

export const isLaunchedFromAutoStart = (argv: readonly string[] = process.argv): boolean => argv.includes(AUTOSTART_ARG);
export const shouldStartSilentlyInTray = (argv: readonly string[] = process.argv): boolean => argv.includes(SILENT_TRAY_ARG) || isLaunchedFromAutoStart(argv);

const escXml = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');

function getLaunchTarget(): LaunchTarget {
  const execPath = process.execPath;
  if (app.isPackaged) return { execPath, args: [AUTOSTART_ARG], workingDir: path.dirname(execPath) };
  const appDir = path.resolve(app.getAppPath());
  return { execPath, args: [appDir.includes(' ') ? `"${appDir}"` : appDir, AUTOSTART_ARG], workingDir: appDir };
}

export function buildScheduledTaskXml(target: LaunchTarget, userPrincipalOverride?: string): string {
  const domain = (process.env.USERDOMAIN || '').trim(), username = (process.env.USERNAME || os.userInfo().username || '').trim();
  const principal = userPrincipalOverride !== undefined ? userPrincipalOverride.trim() : domain && username ? `${domain}\\${username}` : username;
  const uid = principal ? `<UserId>${escXml(principal)}</UserId>` : '';
  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    `  <Triggers><LogonTrigger><Enabled>true</Enabled>${uid}<Delay>${AUTOSTART_LOGON_DELAY}</Delay></LogonTrigger></Triggers>`,
    `  <Principals><Principal id="Author">${uid}<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>`,
    '  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>',
    `  <Actions Context="Author"><Exec><Command>${escXml(`"${target.execPath}"`)}</Command><Arguments>${escXml(target.args.join(' '))}</Arguments><WorkingDirectory>${escXml(target.workingDir)}</WorkingDirectory></Exec></Actions>`,
    '</Task>',
  ].join('\r\n');
}

function decodeTaskXml(rawBuf: Buffer): string {
  if (rawBuf.length >= 2 && rawBuf[0] === 0xff && rawBuf[1] === 0xfe) return rawBuf.subarray(2).toString('utf16le');
  if (rawBuf.length >= 3 && rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf) return rawBuf.subarray(3).toString('utf8');
  let nulCount = 0;
  for (let i = 1; i < Math.min(rawBuf.length, 64); i += 2) if (rawBuf[i] === 0) nulCount++;
  return nulCount > 8 ? rawBuf.toString('utf16le') : rawBuf.toString('utf8');
}

function parseTaskXmlSummary(rawBuf: Buffer): { state: 'enabled' | 'disabled'; matchesTarget: (t: LaunchTarget) => boolean } {
  const xml = decodeTaskXml(rawBuf);
  if (/<Settings>[\s\S]*?<Enabled>\s*false\s*<\/Enabled>[\s\S]*?<\/Settings>/i.test(xml)) return { state: 'disabled', matchesTarget: () => false };
  return {
    state: 'enabled',
    matchesTarget: (t) => xml.includes(`<Command>${escXml(`"${t.execPath}"`)}</Command>`) && xml.includes(`<Arguments>${escXml(t.args.join(' '))}</Arguments>`) && xml.includes(`<WorkingDirectory>${escXml(t.workingDir)}</WorkingDirectory>`),
  };
}

function removeRegistryRunValueSync(): void {
  try { app.setLoginItemSettings({ openAtLogin: false, name: REG_NAME }); } catch { /* ignore */ }
  try { execFileSync('reg.exe', ['delete', RUN_REG_KEY, '/v', REG_NAME, '/f'], { windowsHide: true, stdio: 'ignore', timeout: 3000 }); } catch { /* absent */ }
}

export function applyAutoLaunchSetting(enable: boolean): boolean {
  if (process.platform !== 'win32') return false;
  try {
    if (!enable) {
      try { execFileSync('schtasks.exe', ['/Delete', '/TN', TASK_NAME, '/F'], { windowsHide: true, stdio: 'ignore', timeout: 5000 }); } catch { /* absent */ }
      removeRegistryRunValueSync();
      return false;
    }
    const target = getLaunchTarget();
    const tmpXml = path.join(os.tmpdir(), `proxy-region-guard-task-${process.pid}-${Date.now()}.xml`);
    try {
      fs.writeFileSync(tmpXml, Buffer.from('\uFEFF' + buildScheduledTaskXml(target), 'utf16le'));
      execFileSync('schtasks.exe', ['/Create', '/TN', TASK_NAME, '/XML', tmpXml, '/F'], { windowsHide: true, stdio: 'ignore', timeout: 6000 });
      removeRegistryRunValueSync();
      return true;
    } catch {
      try {
        execFileSync('reg.exe', ['add', RUN_REG_KEY, '/v', REG_NAME, '/t', 'REG_SZ', '/d', `"${target.execPath}" ${target.args.join(' ')}`.trim(), '/f'], { windowsHide: true, stdio: 'ignore', timeout: 3000 });
        return true;
      } catch { return false; }
    } finally {
      if (fs.existsSync(tmpXml)) fs.rmSync(tmpXml, { force: true });
    }
  } catch { return readSystemAutoLaunchEnabled(); }
}

export function readSystemAutoLaunchEnabled(): boolean {
  if (process.platform !== 'win32') return false;
  try {
    const out = execFileSync('schtasks.exe', ['/Query', '/TN', TASK_NAME, '/XML'], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], timeout: 4000 });
    return parseTaskXmlSummary(out).state === 'enabled';
  } catch {
    try {
      execFileSync('reg.exe', ['query', RUN_REG_KEY, '/v', REG_NAME], { windowsHide: true, stdio: 'ignore', timeout: 2500 });
      return true;
    } catch { return false; }
  }
}

export async function reconcileAutoLaunchOnStartup(configuredAutoLaunch: boolean): Promise<boolean> {
  if (process.platform !== 'win32') return false;
  try {
    const target = getLaunchTarget();
    try {
      const { stdout } = await execFileAsync('schtasks.exe', ['/Query', '/TN', TASK_NAME, '/XML'], { encoding: 'buffer', windowsHide: true, timeout: 4000 });
      const summary = parseTaskXmlSummary(stdout);
      if (summary.state === 'disabled' || !configuredAutoLaunch) return false;
      if (summary.matchesTarget(target)) return true;
    } catch {
      if (!configuredAutoLaunch) return false;
    }
    return applyAutoLaunchSetting(true);
  } catch { return false; }
}
