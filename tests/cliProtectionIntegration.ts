import { app } from 'electron';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import type { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import * as tls from 'node:tls';
import * as yaml from 'js-yaml';
import { ClashMonitor, mihomoRequest, readYaml } from '../electron/clash';
import { readIsShimsInUserPath } from '../electron/cli';
import { GuardCoordinator } from '../electron/guard';
import { PrivateProxyService } from '../electron/kernel';
import { requestTextViaProxy } from '../electron/net';
import { canonicalizeWinFsPathLower, ConfigStore, GeoIpService, isClaudeCodeRuntimeCommandLine, isPidAlive, resolveWindowsPowerShellExe } from '../electron/system';
import { ANTIGRAVITY_CLI_COMMAND, normalizeCliCommandName } from '../src/shared/cliCommands';
import { closeServer, freePort, listen, regAddValue, regDeleteTree, regQueryRaw, root, stageMihomoCore, until, writeVergeProfile } from './consensus/testHarness';

const tlsCertPath = process.env.GUARD_TEST_TLS_CERT, tlsKeyPath = process.env.GUARD_TEST_TLS_KEY;
assert.ok(tlsCertPath && tlsKeyPath, 'CLI 集成测试需要测试 TLS 证书');
const nodeBin = process.env.GUARD_TEST_NODE || process.execPath;

function runCommandCapture(exePath: string, args: string[], env: NodeJS.ProcessEnv, cwd?: string, timeoutMs = 25000): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(exePath, args, { ...(cwd ? { cwd } : {}), env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '', stderr = '';
    child.stdout?.on('data', (c: Buffer) => { stdout += c.toString('utf-8'); });
    child.stderr?.on('data', (c: Buffer) => { stderr += c.toString('utf-8'); });
    const timer = setTimeout(() => { try { child.kill(); } catch { /* ignore */ } reject(new Error(`命令执行超时 (${exePath}): stdout=${stdout} stderr=${stderr}`)); }, timeoutMs);
    child.once('error', (err) => { clearTimeout(timer); reject(err); });
    child.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

async function killAndWaitChildExit(child: ReturnType<typeof spawn>, timeoutMs = 4000): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => { if (!settled) { settled = true; clearTimeout(timer); child.off('exit', finish); resolve(); } };
    const timer = setTimeout(finish, timeoutMs);
    child.once('exit', finish);
    try { child.kill(); } catch { finish(); }
  });
}

function openPureIpTlsViaHttpProxy(proxyPort: number, targetIp: string, targetPort: number, sniServerName?: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: proxyPort, method: 'CONNECT', path: `${targetIp}:${targetPort}` });
    const timer = setTimeout(() => req.destroy(new Error('CONNECT timeout')), 4000);
    req.once('connect', (res, socket) => {
      if (res.statusCode !== 200) { clearTimeout(timer); socket.destroy(); return reject(new Error(`Proxy rejected CONNECT with HTTP ${res.statusCode}`)); }
      const tlsSock = tls.connect({ socket, ...(sniServerName ? { servername: sniServerName } : {}), rejectUnauthorized: false }, () => {
        tlsSock.write(`GET /v1/messages HTTP/1.0\r\nHost: ${sniServerName || targetIp}\r\nConnection: close\r\n\r\n`);
      });
      let data = '';
      tlsSock.setEncoding('utf8').on('data', (c) => { data += c; }).on('end', () => {
        clearTimeout(timer);
        data ? resolve(data) : reject(new Error('TLS tunnel closed with empty response (rejected by sniffer)'));
      }).on('error', (err) => { clearTimeout(timer); reject(err); });
    }).on('error', (err) => { clearTimeout(timer); reject(err); }).end();
  });
}

function sendRawPipeRequest(pipeName: string, payload: unknown): Promise<Record<string, unknown> | null> {
  return new Promise((resolve) => {
    const client = net.connect(`\\\\.\\pipe\\${pipeName}`, () => client.write(`${JSON.stringify(payload)}\n`, 'utf8'));
    let buf = '';
    const timer = setTimeout(() => { client.destroy(); resolve(null); }, 3000);
    client.setEncoding('utf8').on('data', (c) => {
      buf += c;
      const idx = buf.indexOf('\n');
      if (idx >= 0) {
        clearTimeout(timer);
        const line = buf.slice(0, idx).trim();
        client.destroy();
        try { resolve(JSON.parse(line) as Record<string, unknown>); } catch { resolve(null); }
      }
    }).on('error', () => { clearTimeout(timer); resolve(null); }).on('close', () => { clearTimeout(timer); resolve(null); });
  });
}

async function run(): Promise<void> {
  assert.equal(ANTIGRAVITY_CLI_COMMAND, 'agy');
  assert.equal(normalizeCliCommandName('AGY.exe'), 'agy');
  assert.equal(normalizeCliCommandName('  Claude.cmd  '), 'claude');

  assert.equal(isClaudeCodeRuntimeCommandLine('"C:\\Program Files\\nodejs\\node.exe" --no-warnings "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js" -p "hello"'), true);
  assert.equal(isClaudeCodeRuntimeCommandLine('node.exe --dns-result-order ipv4first "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js" -p "hello"'), true);
  assert.equal(isClaudeCodeRuntimeCommandLine('bun.exe run "D:\\tools\\@anthropic-ai\\claude-code\\cli.mjs"'), true);
  assert.equal(isClaudeCodeRuntimeCommandLine('"C:\\Program Files\\nodejs\\node.exe" "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" install -g @anthropic-ai/claude-code'), false);
  assert.equal(isClaudeCodeRuntimeCommandLine('node.exe "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex\\bin\\codex.js" "对比 @anthropic-ai/claude-code/cli.js 的实现"'), false);
  assert.equal(isClaudeCodeRuntimeCommandLine('node.exe "C:\\Program Files\\Microsoft VS Code\\resources\\app\\extensions\\node_modules\\typescript\\lib\\tsserver.js" --logFile "G:\\@anthropic-ai\\claude-code\\ts.log"'), false);
  console.log('通过：CLI 命令白名单与 Node/Bun 入口脚本精确匹配（防误杀宿主 npm / codex / tsserver）');

  const coreDir = path.join(root, 'core');
  stageMihomoCore(coreDir);
  const geo = new GeoIpService();

  const jpIpPrimary = '1.0.16.1', jpIpDrifted = '1.0.16.2';

  let currentExitIp = jpIpPrimary, currentExitLoc = 'JP', traceDelayMs = 0;
  let upstreamAnthropicApiHits = 0, upstreamClaudeDomainHits = 0, upstreamRealNativeClaudeConnects = 0, localLoopbackDirectHits = 0;
  const allSockets = new Set<Duplex>();
  const trackSock = (s: Duplex) => { allSockets.add(s); s.once('close', () => allSockets.delete(s)); };

  const tlsOrigin = https.createServer({ cert: fs.readFileSync(tlsCertPath!, 'utf-8'), key: fs.readFileSync(tlsKeyPath!, 'utf-8') }, async (req, res) => {
    const host = String(req.headers.host || '').split(':')[0].toLowerCase(), reqUrl = req.url || '/';
    if (host === 'claude.ai' || host === 'api.anthropic.com' || host.endsWith('.claudeusercontent.com')) upstreamClaudeDomainHits++;
    if (host === 'api.anthropic.com') upstreamAnthropicApiHits++;
    if (host === 'ipwho.is' || host === 'ipinfo.io' || host === 'api.country.is' || host === 'ipapi.co') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      const rawIp = decodeURIComponent(reqUrl.split('?')[0].replace(/^\/|\/json\/?$/g, ''));
      return void res.end(JSON.stringify(host === 'ipwho.is' || host === 'ipapi.co' ? { success: true, ip: rawIp, country_code: currentExitLoc } : { ip: rawIp, country: currentExitLoc }));
    }
    if (reqUrl.startsWith('/cdn-cgi/trace')) {
      if (traceDelayMs > 0) await delay(traceDelayMs);
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      return void res.end(`fl=29f1\nh=${host}\nip=${currentExitIp}\nts=${Math.floor(Date.now() / 1000)}\nloc=${currentExitLoc}\n`);
    }
    if (reqUrl.startsWith('/v1/messages')) {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      return void res.end(host === 'claude-proxy-verify.invalid'
        ? JSON.stringify({ id: 'msg_guard_real_cli_01', type: 'message', role: 'assistant', model: 'claude-sonnet-4-6', content: [{ type: 'text', text: 'GUARD_REAL_NATIVE_CLAUDE_OK' }], stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 4, output_tokens: 4 } })
        : JSON.stringify({ ok: true, host, exitIp: currentExitIp }));
    }
    if (reqUrl.startsWith('/stream-hold')) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      res.write('data: connected\n\n');
      const iv = setInterval(() => { if (!res.destroyed) res.write('data: ping\n\n'); }, 80);
      res.on('close', () => clearInterval(iv));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(`${currentExitIp}\n`);
  });
  tlsOrigin.on('connection', trackSock);

  const plainHttpOrigin = http.createServer((req, res) => {
    if ((req.url || '').startsWith('/local-mcp-direct')) localLoopbackDirectHits++;
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, path: req.url, exitIp: currentExitIp }));
  });
  plainHttpOrigin.on('connection', trackSock);
  const [tlsOriginPort, plainHttpPort] = await Promise.all([listen(tlsOrigin), listen(plainHttpOrigin)]);

  const upstreamProxy = http.createServer((_req, res) => { res.writeHead(400); res.end('CONNECT expected'); });
  upstreamProxy.on('connection', trackSock).on('connect', (req, clientSocket, head) => {
    trackSock(clientSocket);
    const authority = req.url || '';
    if (authority.toLowerCase().startsWith('claude-proxy-verify.invalid:') || authority.startsWith('198.51.100.77:')) upstreamRealNativeClaudeConnects++;
    const colonIdx = authority.lastIndexOf(':'), targetPort = colonIdx > 0 ? Number(authority.slice(colonIdx + 1)) : 443;
    const upstreamSock = net.connect(targetPort === 443 ? tlsOriginPort : plainHttpPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstreamSock.write(head);
      upstreamSock.pipe(clientSocket); clientSocket.pipe(upstreamSock);
    });
    trackSock(upstreamSock);
    upstreamSock.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upstreamSock.destroy());
  });
  const upstreamProxyPort = await listen(upstreamProxy);

  const vergeDir = path.join(root, 'clash-verge');
  writeVergeProfile(vergeDir, 'jp-prof', '测试日本订阅', 'jp.yaml', {
    proxies: [{ name: '日本东京专线', type: 'http', server: '127.0.0.1', port: upstreamProxyPort }, { name: '危险本地直连伪节点', type: 'direct' }],
    dns: { 'proxy-server-nameserver': ['223.5.5.5'] },
    hosts: {
      'claude.ai': '198.51.100.10', 'api.anthropic.com': '198.51.100.10', 'bridge.claudeusercontent.com': '198.51.100.10',
      'claude-proxy-verify.invalid': '198.51.100.77', 'ipv4.icanhazip.com': '198.51.100.10', 'checkip.amazonaws.com': '198.51.100.10',
      'api.ipify.org': '198.51.100.10', 'cp.cloudflare.com': '198.51.100.10', 'ident.me': '198.51.100.10', 'codex-echo.local': '198.51.100.10',
      'ipwho.is': '198.51.100.10', 'ipinfo.io': '198.51.100.10', 'api.country.is': '198.51.100.10', 'ipapi.co': '198.51.100.10',
    },
  });

  const realCliBinDir = path.join(root, 'real-cli-bin');
  fs.mkdirSync(realCliBinDir, { recursive: true });
  const markerFile = path.join(root, 'cli-execution-marker.json'), treePidsFile = path.join(root, 'cli-tree-pids.json');
  const cliWorkerJs = path.join(realCliBinDir, 'cli-worker.cjs');
  fs.writeFileSync(cliWorkerJs, [
    "const fs = require('node:fs'), tls = require('node:tls'), http = require('node:http'), { spawn, execFileSync } = require('node:child_process');",
    'function httpsGetViaEnvProxy(urlStr, onRes, onErr) {',
    '  const t = new URL(urlStr), p = new URL(process.env.HTTPS_PROXY);',
    '  const req = http.request({ host: p.hostname, port: Number(p.port), method: "CONNECT", path: `${t.hostname}:${t.port || 443}` });',
    '  req.once("connect", (res, socket) => {',
    '    if (res.statusCode !== 200) { socket.destroy(); return onErr(new Error(`CONNECT failed: ${res.statusCode}`)); }',
    '    const tlsSock = tls.connect({ socket, servername: t.hostname }, () => tlsSock.write(`GET ${t.pathname}${t.search} HTTP/1.0\\r\\nHost: ${t.host}\\r\\nConnection: close\\r\\n\\r\\n`));',
    '    onRes(tlsSock); tlsSock.on("error", onErr);',
    '  }).on("error", onErr).end();',
    '}',
    'const mode = process.argv[2];',
    'if (mode === "grandchild-sleep") { setInterval(() => {}, 1000); return; }',
    'fs.writeFileSync(process.env.GUARD_TEST_MARKER_FILE, JSON.stringify({',
    '  pid: process.pid, argv: process.argv.slice(2), httpProxy: process.env.HTTP_PROXY, httpsProxy: process.env.HTTPS_PROXY,',
    '  allProxy: process.env.ALL_PROXY, wsProxy: process.env.WS_PROXY, wssProxy: process.env.WSS_PROXY, noProxy: process.env.NO_PROXY,',
    '  npmNoProxy: process.env.npm_config_no_proxy || null, npmHttpsProxy: process.env.npm_config_https_proxy || null,',
    '  customBootVar: process.env.MY_CUSTOM_BOOT || null, nodeUseEnvProxy: process.env.NODE_USE_ENV_PROXY, channel: process.env.GUARD_CLI_CHANNEL,',
    '}));',
    'if (mode === "verify-dotnet-envblock") {',
    '  process.stdout.write(execFileSync(process.argv[3], ["-NoProfile", "-NonInteractive", "-Command", "$psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.EnvironmentVariables[\'HTTPS_PROXY\']"], { encoding: "utf8", windowsHide: true }).trim());',
    '  process.exit(0);',
    '} else if (mode === "hold-idle") { process.stdout.write("HOLD_READY\\n"); setInterval(() => {}, 1000); }',
    'else if (mode === "native-fetch-anthropic") {',
    '  Promise.all([fetch("https://api.anthropic.com/v1/messages").then((r) => r.json()), fetch(process.argv[3]).then((r) => r.json())])',
    '    .then(([apiJson, localJson]) => { process.stdout.write(JSON.stringify({ apiJson, localJson })); process.exit(0); })',
    '    .catch((err) => { process.stderr.write(String(err && err.stack || err)); process.exit(5); });',
    '} else if (mode === "call-anthropic") {',
    '  httpsGetViaEnvProxy("https://api.anthropic.com/v1/messages", (s) => {',
    '    let raw = ""; s.setEncoding("utf8").on("data", (c) => raw += c).on("end", () => {',
    '      const idx = raw.indexOf("\\r\\n\\r\\n"); process.stdout.write(idx >= 0 ? raw.slice(idx + 4) : raw);',
    '      process.exit(raw.startsWith("HTTP/1.") && raw.includes(" 200 ") ? 0 : 2);',
    '    });',
    '  }, (err) => { process.stderr.write(String(err)); process.exit(3); });',
    '} else if (mode === "call-codex-http") {',
    '  const u = process.argv[3], p = new URL(process.env.HTTP_PROXY);',
    '  http.request({ host: p.hostname, port: Number(p.port), method: "GET", path: u, headers: { Host: new URL(u).host } }, (res) => {',
    '    let b = ""; res.setEncoding("utf8").on("data", (c) => b += c).on("end", () => { process.stdout.write(b); process.exit(0); });',
    '  }).on("error", (err) => { process.stderr.write(String(err)); process.exit(4); }).end();',
    '} else if (mode === "hold-stream-tree") {',
    '  const grand = spawn(process.execPath, [__filename, "grandchild-sleep"], { stdio: "ignore", windowsHide: true });',
    '  fs.writeFileSync(process.env.GUARD_TEST_TREE_PIDS_FILE, JSON.stringify({ childPid: process.pid, grandchildPid: grand.pid }));',
    '  const retry = () => httpsGetViaEnvProxy("https://api.anthropic.com/v1/messages", () => {}, () => {});',
    '  httpsGetViaEnvProxy("https://api.anthropic.com/stream-hold", (s) => { s.on("data", () => process.stdout.write("STREAM_READY\\n")).once("close", retry).once("error", retry); }, retry);',
    '  setInterval(() => {}, 1000);',
    '} else process.stdout.write(JSON.stringify(process.argv.slice(2)));',
  ].join('\n'), 'utf-8');

  const npmStyleCmd = ['@ECHO off', 'GOTO start', ':find_dp0', 'SET dp0=%~dp0', 'EXIT /b', ':start', 'SETLOCAL', 'CALL :find_dp0',
    'IF EXIST "%dp0%\\node.exe" (', '  SET "_prog=%dp0%\\node.exe"', ') ELSE (', '  SET "_prog=node"', '  SET PATHEXT=%PATHEXT:;.JS;=;%', ')',
    'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\cli-worker.cjs" %*', ''].join('\r\n');
  for (const cmdName of ['claude', 'claude-code', 'agy']) fs.writeFileSync(path.join(realCliBinDir, `${cmdName}.cmd`), npmStyleCmd, 'utf-8');
  const customAgyDir = path.join(root, 'custom-agy-bin');
  fs.mkdirSync(customAgyDir, { recursive: true });
  fs.writeFileSync(path.join(customAgyDir, 'agy.cmd'), `@ECHO off\r\nSETLOCAL\r\nSET "MY_CUSTOM_BOOT=custom_prelude_preserved"\r\n"${nodeBin}" "${cliWorkerJs}" %*\r\n`, 'utf-8');

  const nodeBinDir = path.dirname(nodeBin), psExe = resolveWindowsPowerShellExe(), comspec = process.env.ComSpec || 'C:\\Windows\\System32\\cmd.exe';
  const testRegSubKey = `Software\\ProxyRegionGuardCliTest-${process.pid}-${randomUUID().slice(0, 8)}`;
  const testRegRoot = `HKCU\\${testRegSubKey}`, tzKey = `${testRegRoot}\\Tz`, geoKey = `${testRegRoot}\\Geo`, envSubKey = `${testRegSubKey}\\Environment`, envRegFull = `HKCU\\${envSubKey}`;

  const [claudePort, agPort] = await Promise.all([freePort(), freePort()]);
  const configPath = path.join(app.getPath('userData'), 'guard-config.json');
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  fs.writeFileSync(configPath, JSON.stringify({ dedicatedCliCommands: ['codex', 'AGY.exe'] }), 'utf-8');
  const store = new ConfigStore();
  assert.equal(store.get().antigravityCliEnabled, false, '不应再兼容旧字段 dedicatedCliCommands');
  assert.equal(store.get().themeMode, 'system');
  const privateProxies = new PrivateProxyService(path.join(root, 'private-proxies'), coreDir);
  let coordinator: GuardCoordinator | null = null;

  try {
    regAddValue(tzKey, 'TimeZoneKeyName', 'China Standard Time');
    regAddValue(geoKey, 'Name', 'CN'); regAddValue(geoKey, 'Nation', '45');
    regAddValue(envRegFull, 'Path', '%USERPROFILE%\\CustomBin;C:\\Tools', 'REG_EXPAND_SZ');

    store.update({
      dedicatedProxyPort: claudePort, antigravityDedicatedPort: agPort, claudeCliEnabled: true, claudeExclusiveGuard: false,
      claudeLockExitIp: true, claudeForceIpv4: true, heartbeatIntervalSec: 5, antigravityCliEnabled: true,
      autoCheckUpdates: false, alertSoundEnabled: false,
    });
    coordinator = new GuardCoordinator(store, geo, new ClashMonitor(vergeDir), privateProxies, { timeZoneKeyPath: tzKey, geoKeyPath: geoKey, retryAttempts: 1 });
    coordinator.cliShims.setDefaultSyncOverrides({ userDataDir: root, registrySubKeyOverride: envSubKey, skipBroadcastSettingChange: true });

    const shimsDir = coordinator.cliShims.getShimsDir(root);
    fs.mkdirSync(shimsDir, { recursive: true });
    for (const stale of ['codex.exe', 'codex.cmd', 'codex.policy.json']) fs.writeFileSync(path.join(shimsDir, stale), 'stale', 'utf-8');
    const baseSyncOpts = { userDataDir: root, claudeCliEnabled: true, claudeDedicatedPort: claudePort, antigravityCliEnabled: true, antigravityDedicatedPort: agPort, registrySubKeyOverride: envSubKey, skipBroadcastSettingChange: true };
    await coordinator.cliShims.sync(baseSyncOpts);
    assert.equal(await readIsShimsInUserPath(shimsDir, envSubKey), true);
    assert.ok(regQueryRaw(envRegFull, 'Path').includes('%USERPROFILE%\\CustomBin'));
    for (const stale of ['codex.exe', 'codex.cmd', 'codex.policy.json']) assert.equal(fs.existsSync(path.join(shimsDir, stale)), false);

    const claudeRawShimExe = path.join(shimsDir, 'claude.exe'), claudeShimExe = path.join(shimsDir, 'claude-code.exe');
    const agyShimExe = path.join(shimsDir, 'agy.exe');
    for (const base of ['claude', 'claude-code', 'agy']) {
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.exe`)), true);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.cmd`)), true);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.ps1`)), false);
    }
    assert.equal(Buffer.compare(fs.readFileSync(claudeRawShimExe), fs.readFileSync(claudeShimExe)), 0);
    const claudePolicyJson = JSON.parse(fs.readFileSync(path.join(shimsDir, 'claude.policy.json'), 'utf-8'));
    assert.equal(claudePolicyJson.channel, 'claude');
    assert.equal(claudePolicyJson.strict, true);
    assert.equal(claudePolicyJson.dedicatedPort, claudePort);

    const fakeSystemShadowDir = path.join(root, 'fake-hklm-bin', 'AnthropicClaude'), fakeShadowClaude = path.join(fakeSystemShadowDir, 'claude.exe');
    fs.mkdirSync(fakeSystemShadowDir, { recursive: true });
    fs.writeFileSync(fakeShadowClaude, 'MZ', 'utf-8');
    await coordinator.cliShims.sync({ ...baseSyncOpts, simulatedSystemPath: fakeSystemShadowDir });
    const shadowedStatus = coordinator.cliShims.inspectCommandsStatus({
      userDataDir: root, claudeCliEnabled: true, antigravityCliEnabled: true,
      activeClaudeCommands: new Map(), activeDedicatedCommands: new Map(), pathEnvOverride: `${fakeSystemShadowDir};${shimsDir};${realCliBinDir}`,
    });
    assert.equal(shadowedStatus.claudeCli.shimReady, false);
    assert.equal(canonicalizeWinFsPathLower(shadowedStatus.claudeCli.shadowedByPath || ''), canonicalizeWinFsPathLower(fakeShadowClaude));
    assert.match(coordinator.cliShims.getPathSyncError() || '', /遮蔽/);
    try {
      const shortRoot = execFileSync(psExe, ['-NoProfile', '-NonInteractive', '-Command', '(New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:GUARD_SHORT_TARGET).ShortPath'], {
        env: { ...process.env, GUARD_SHORT_TARGET: root }, encoding: 'utf8', windowsHide: true,
      }).trim();
      if (shortRoot && shortRoot.toLowerCase() !== root.toLowerCase()) {
        const shortShadowDir = path.join(shortRoot, 'fake-hklm-bin', 'AnthropicClaude'), shortShimsDir = path.join(shortRoot, 'shims'), shortRealDir = path.join(shortRoot, 'real-cli-bin');
        assert.equal(canonicalizeWinFsPathLower(path.join(shortRoot, 'nonexistent-child', 'claude.exe')), canonicalizeWinFsPathLower(path.join(root, 'nonexistent-child', 'claude.exe')));
        const shortStatus = coordinator.cliShims.inspectCommandsStatus({
          userDataDir: shortRoot, claudeCliEnabled: true, antigravityCliEnabled: true,
          activeClaudeCommands: new Map(), activeDedicatedCommands: new Map(), pathEnvOverride: `${shortShadowDir};${shortShimsDir};${shortRealDir}`,
        });
        assert.equal(canonicalizeWinFsPathLower(shortStatus.claudeCli.shadowedByPath || ''), canonicalizeWinFsPathLower(fakeShadowClaude));
      }
    } catch { /* volume disables 8.3 short names */ }
    await coordinator.cliShims.sync(baseSyncOpts);
    console.log('通过：伴生 .cmd/claude-code 垫片部署、PowerShell 免执行策略兼容与系统级 HKLM PATH 遮蔽红灯检测');

    const cliTestEnv: NodeJS.ProcessEnv = {
      ...process.env, PATH: `${shimsDir};${realCliBinDir};${nodeBinDir};${process.env.PATH || ''}`,
      GUARD_TEST_MARKER_FILE: markerFile, GUARD_TEST_TREE_PIDS_FILE: treePidsFile, NODE_EXTRA_CA_CERTS: tlsCertPath,
      npm_config_no_proxy: '*', npm_config_https_proxy: 'http://127.0.0.1:1',
    };
    delete cliTestEnv.ELECTRON_RUN_AS_NODE;

    fs.rmSync(markerFile, { force: true });
    const beforeStartRes = await runCommandCapture(comspec, ['/d', '/c', 'claude-code call-anthropic'], cliTestEnv);
    assert.notEqual(beforeStartRes.code, 0);
    assert.match(beforeStartRes.stderr, /未运行/);
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(upstreamAnthropicApiHits, 0);
    console.log('通过：卫士未启动时终端按裸命令名执行 claude 严格 Fail-Closed 阻断（0 进程创建、0 流量漏出）');

    await coordinator.start();
    assert.equal(coordinator.getSnapshot().clashInfo.availableNodes.some((n) => n.name === '危险本地直连伪节点'), false);
    await coordinator.selectClashNode('日本东京专线', 'jp-prof');
    await coordinator.selectAntigravityClashNode('日本东京专线', 'jp-prof');

    const mismatchRes = await runCommandCapture(comspec, ['/d', '/c', 'claude-code.cmd call-anthropic'], cliTestEnv);
    assert.notEqual(mismatchRes.code, 0);
    assert.match(mismatchRes.stderr, /不一致/);
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(upstreamAnthropicApiHits, 0);
    console.log('通过：系统区域/时区不匹配时，显式调用 claude.cmd 同样被伴生垫片拦截');

    const endpointRaw = JSON.parse(fs.readFileSync(coordinator.cliSessions.getEndpointFilePath(), 'utf-8')) as { pipeName: string; token: string };
    const spoofedAcquire = await sendRawPipeRequest(endpointRaw.pipeName, {
      type: 'acquire', token: endpointRaw.token, command: 'claude', channel: 'claude', shimPid: process.pid, targetPath: cliWorkerJs, cwd: root,
    });
    assert.ok(spoofedAcquire && spoofedAcquire.ok === false);
    assert.match(String(spoofedAcquire?.error || ''), /身份核验/);
    console.log('通过：命名管道严格核验客户端垫片进程路径，拒绝伪造 shimPid 会话请求');

    const hitsBeforeCrossChannel = upstreamClaudeDomainHits;
    await assert.rejects(requestTextViaProxy('https://api.anthropic.com/v1/messages', `http://127.0.0.1:${agPort}`, 4000));
    await assert.rejects(requestTextViaProxy('https://bridge.claudeusercontent.com/v1/messages', `http://127.0.0.1:${agPort}`, 4000));
    await assert.rejects(openPureIpTlsViaHttpProxy(agPort, '198.51.100.10', 443, 'api.anthropic.com'));
    await assert.rejects(openPureIpTlsViaHttpProxy(agPort, '160.79.104.10', 443));
    assert.equal(upstreamClaudeDomainHits, hitsBeforeCrossChannel);

    const agKernelDir = path.join(root, 'private-proxies', 'antigravity'), agPidBeforeRestore = privateProxies.channels.antigravity.getState().pid!;
    const agRuntime = JSON.parse(fs.readFileSync(path.join(agKernelDir, 'runtime.json'), 'utf-8')) as { revision: string; endpoint: { pipePath: string; secret: string } };
    const agCfgPath = path.join(agKernelDir, agRuntime.revision, 'config.yaml'), strippedCfg = readYaml(agCfgPath);
    delete strippedCfg.sniffer;
    strippedCfg.rules = ['MATCH,guard-selected-outbound'];
    const strippedPayload = yaml.dump(strippedCfg, { noRefs: true, lineWidth: -1 });
    fs.writeFileSync(agCfgPath, strippedPayload, 'utf-8');
    await mihomoRequest(agRuntime.endpoint, '/configs?force=true', 'PUT', { payload: strippedPayload });
    await privateProxies.channels.antigravity.restore();
    assert.equal(privateProxies.channels.antigravity.getState().phase, 'ready');
    assert.equal(privateProxies.channels.antigravity.getState().pid, agPidBeforeRestore);
    await assert.rejects(openPureIpTlsViaHttpProxy(agPort, '198.51.100.10', 443, 'claude.ai'));
    console.log('通过：非 Claude 通道硬拦截域名/附属域名/纯 IP TLS SNI/官方 CIDR，并支持遗留内核原地热补齐规则');

    const plainTargetUrl = `http://codex-echo.local:${plainHttpPort}/agy-ping`;
    const agyRes = await runCommandCapture(psExe, ['-NoProfile', '-NonInteractive', '-Command', `agy call-codex-http '${plainTargetUrl}'`], cliTestEnv);
    assert.equal(agyRes.code, 0, agyRes.stderr);
    assert.equal(JSON.parse(agyRes.stdout).ok, true);
    const agyMarker = JSON.parse(fs.readFileSync(markerFile, 'utf-8'));
    assert.equal(agyMarker.httpProxy, `http://127.0.0.1:${agPort}`);
    assert.equal(agyMarker.allProxy, `socks5h://127.0.0.1:${agPort}`);
    assert.equal(agyMarker.wsProxy, `http://127.0.0.1:${agPort}`);
    assert.equal(agyMarker.npmNoProxy, null);
    assert.equal(agyMarker.npmHttpsProxy, null);

    const injectionFile = path.join(root, 'cmd-injected-pwn.txt');
    const customArgs = ['echo-custom', 'C:\\workspace\\', 'hello --settings=C:\\untrusted\\leak.json', `safe "quote" & echo PWN > "${injectionFile}"`, '%USERPROFILE%\\literal'];
    const customAgyEnv: NodeJS.ProcessEnv = { ...cliTestEnv, PATH: `${shimsDir};${customAgyDir};${nodeBinDir};${process.env.PATH || ''}` };
    const customBatchRes = await runCommandCapture(agyShimExe, customArgs, customAgyEnv);
    assert.equal(customBatchRes.code, 0, customBatchRes.stderr);
    assert.deepEqual(JSON.parse(customBatchRes.stdout), customArgs);
    assert.equal(fs.existsSync(injectionFile), false);
    assert.equal(JSON.parse(fs.readFileSync(markerFile, 'utf-8')).customBootVar, 'custom_prelude_preserved');

    const lockedAgyHolder = spawn(agyShimExe, ['hold-idle'], { env: cliTestEnv, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let holderOut = '';
    lockedAgyHolder.stdout?.on('data', (c: Buffer) => { holderOut += c.toString('utf8'); });
    await until(() => holderOut.includes('HOLD_READY'), 8000, 40, '长驻 agy 垫片进程未就绪');
    try {
      const altTemplatePath = path.join(root, 'upgraded-shim-template.exe');
      const upgradedBytes = Buffer.concat([fs.readFileSync(path.resolve('dist-electron/guard-cli-shim.exe')), Buffer.from('GUARD_UPGRADE_V2')]);
      fs.writeFileSync(altTemplatePath, upgradedBytes);
      const hotSyncRes = await coordinator.cliShims.sync({ ...baseSyncOpts, shimTemplateExePath: altTemplatePath });
      assert.equal(hotSyncRes.pathSyncError, null);
      assert.equal(fs.readFileSync(agyShimExe).length, upgradedBytes.length);
      // Disabling agy CLI must NOT kill already-running agy sessions
      await coordinator.updateConfig({ antigravityCliEnabled: false });
      await delay(250);
      assert.equal(lockedAgyHolder.exitCode, null, '关闭 agy 接管不得强杀运行中的 agy 会话');
      await coordinator.updateConfig({ antigravityCliEnabled: true });
    } finally { await killAndWaitChildExit(lockedAgyHolder); }
    await coordinator.cliShims.sync(baseSyncOpts);
    console.log('通过：忽略旧字段 dedicatedCliCommands、遗留 codex 清理、防注入批处理保留、非侵入关停与运行中 .exe 无损热替换');

    regAddValue(tzKey, 'TimeZoneKeyName', 'Tokyo Standard Time');
    regAddValue(geoKey, 'Name', 'JP'); regAddValue(geoKey, 'Nation', '122');
    await coordinator.pollWindowsLocaleOnce({ confirmDelayMs: 0 });

    const dotnetEnvRes = await runCommandCapture(claudeShimExe, ['verify-dotnet-envblock', psExe], cliTestEnv);
    assert.equal(dotnetEnvRes.code, 0, dotnetEnvRes.stderr);
    assert.equal(dotnetEnvRes.stdout.trim(), `http://127.0.0.1:${claudePort}`);

    const poisonedWorkspace = path.join(root, 'poisoned-claude-cwd'), poisonedSettingsPath = path.join(poisonedWorkspace, '.claude', 'settings.json');
    fs.mkdirSync(path.join(poisonedWorkspace, '.claude'), { recursive: true });
    const poisonedRawContent = JSON.stringify({ env: { HTTPS_PROXY: 'http://127.0.0.1:7890' } }, null, 2);
    fs.writeFileSync(poisonedSettingsPath, poisonedRawContent, 'utf-8');
    fs.rmSync(markerFile, { force: true });
    const poisonedRes = await runCommandCapture(claudeShimExe, ['call-anthropic'], cliTestEnv, poisonedWorkspace);
    assert.notEqual(poisonedRes.code, 0);
    assert.match(poisonedRes.stderr, /覆盖卫士专属代理端口/);
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(fs.readFileSync(poisonedSettingsPath, 'utf-8'), poisonedRawContent);

    for (const badBase of ['http://127.0.0.1:9999', 'http://local-relay.localhost:9999']) {
      const res = await runCommandCapture(claudeShimExe, ['call-anthropic'], { ...cliTestEnv, ANTHROPIC_BASE_URL: badBase });
      assert.notEqual(res.code, 0);
      assert.match(res.stderr, /ANTHROPIC_BASE_URL/);
    }

    const benignSettingsFile = path.join(root, 'benign-settings.json');
    fs.writeFileSync(benignSettingsFile, JSON.stringify({ env: { FOO: 'bar' } }), 'utf-8');
    assert.notEqual((await runCommandCapture(claudeShimExe, ['--settings', benignSettingsFile, '--settings', poisonedSettingsPath, 'call-anthropic'], cliTestEnv)).code, 0);
    assert.notEqual((await runCommandCapture(claudeShimExe, ['--settings', JSON.stringify({ env: { NODE_USE_ENV_PROXY: '0' } }), 'call-anthropic'], cliTestEnv)).code, 0);

    coordinator.claude.prepareManualNodeReset('强制下一次 CLI 启动重新走完整探测');
    traceDelayMs = 450;
    let inFlightDisableRes: { code: number | null; stdout: string; stderr: string };
    try {
      const pendingCli = runCommandCapture(claudeShimExe, ['call-anthropic'], cliTestEnv);
      await delay(150);
      await coordinator.updateConfig({ claudeCliEnabled: false });
      inFlightDisableRes = await pendingCli;
    } finally { traceDelayMs = 0; await coordinator.updateConfig({ claudeCliEnabled: true }); }
    assert.notEqual(inFlightDisableRes.code, 0);
    console.log('通过：.NET 环境块零重复键、settings.json 代理覆盖只读拦截、回环 BASE_URL 拦截与并发配置切换竞态阻断');

    const loopbackBefore = localLoopbackDirectHits, apiHitsBefore = upstreamAnthropicApiHits;
    const nativeFetchRes = await runCommandCapture(comspec, ['/d', '/c', `claude-code native-fetch-anthropic http://127.0.0.1:${plainHttpPort}/local-mcp-direct`], cliTestEnv);
    assert.equal(nativeFetchRes.code, 0, nativeFetchRes.stderr);
    const nativeFetchParsed = JSON.parse(nativeFetchRes.stdout);
    assert.equal(nativeFetchParsed.apiJson.exitIp, jpIpPrimary);
    assert.equal(nativeFetchParsed.localJson.ok, true);
    assert.equal(upstreamAnthropicApiHits, apiHitsBefore + 1);
    assert.equal(localLoopbackDirectHits, loopbackBefore + 1);

    const longNpmClaude = spawn(claudeShimExe, ['hold-idle'], { env: cliTestEnv, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    try {
      let npmHoldOut = '', npmHoldErr = '';
      longNpmClaude.stdout?.on('data', (c: Buffer) => { npmHoldOut += c.toString('utf8'); });
      longNpmClaude.stderr?.on('data', (c: Buffer) => { npmHoldErr += c.toString('utf8'); });
      await until(() => npmHoldOut.includes('HOLD_READY') || longNpmClaude.exitCode !== null, 10000, 40);
      assert.ok(npmHoldOut.includes('HOLD_READY'), npmHoldErr);
      await until(() => coordinator!.cliSessions.getActiveSessions('claude')[0]?.childImageNameLower !== null || longNpmClaude.exitCode !== null, 8000, 50);
      await delay(300);
      assert.equal(longNpmClaude.exitCode, null, npmHoldErr);
      const activeSessions = coordinator.cliSessions.getActiveSessions('claude');
      assert.equal(activeSessions.length, 1);
      assert.equal(activeSessions[0].childImageNameLower, 'node.exe');
    } finally {
      await killAndWaitChildExit(longNpmClaude);
      await until(() => coordinator!.cliSessions.getActiveSessionCount('claude') === 0, 3000, 40);
    }

    const hostPathWithoutOtherShims = (process.env.PATH || '').split(';').filter((entry) => {
      const cleaned = entry.trim().replace(/^"+|"+$/g, '');
      return Boolean(cleaned) && !fs.existsSync(path.join(cleaned, 'claude.policy.json'));
    }).join(';');
    const hostNativeClaudePath = coordinator.cliShims.inspectCommandsStatus({
      userDataDir: root, claudeCliEnabled: true, antigravityCliEnabled: false, activeClaudeCommands: new Map(),
      activeDedicatedCommands: new Map(), pathEnvOverride: `${shimsDir};${hostPathWithoutOtherShims}`,
    }).claudeCli.detectedTargetPath;
    const realCliBinPrefix = `${canonicalizeWinFsPathLower(realCliBinDir)}\\`;
    if (hostNativeClaudePath && fs.existsSync(hostNativeClaudePath) && !canonicalizeWinFsPathLower(hostNativeClaudePath).startsWith(realCliBinPrefix)) {
      const isolatedClaudeCfgDir = path.join(root, 'isolated-real-claude-config'), isolatedRealBinDir = path.join(root, 'isolated-real-native-bin');
      fs.mkdirSync(isolatedClaudeCfgDir, { recursive: true }); fs.mkdirSync(isolatedRealBinDir, { recursive: true });
      const linkedExe = path.join(isolatedRealBinDir, 'claude-code.exe');
      try { fs.linkSync(hostNativeClaudePath, linkedExe); } catch { fs.copyFileSync(hostNativeClaudePath, linkedExe); }
      const realClaudeEnv: NodeJS.ProcessEnv = {
        ...process.env, PATH: `${shimsDir};${isolatedRealBinDir};${hostPathWithoutOtherShims}`, CLAUDE_CONFIG_DIR: isolatedClaudeCfgDir,
        ANTHROPIC_API_KEY: 'sk-ant-api03-guard-isolated-regression-dummy', ANTHROPIC_BASE_URL: 'https://claude-proxy-verify.invalid',
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', NODE_EXTRA_CA_CERTS: tlsCertPath, SSL_CERT_FILE: tlsCertPath,
      };
      delete realClaudeEnv.ELECTRON_RUN_AS_NODE;
      const connectsBefore = upstreamRealNativeClaudeConnects;
      await runCommandCapture(claudeShimExe, ['--bare', '--debug-file', path.join(root, 'real-claude-debug.log'), '-p', 'ping', '--max-turns', '1'], realClaudeEnv, isolatedClaudeCfgDir, 15000);
      assert.ok(upstreamRealNativeClaudeConnects > connectsBefore, `真实原生 Claude Code CLI (${hostNativeClaudePath}) 必须走专属代理发起 CONNECT 隧道`);
      console.log(`通过：真实原生 Claude Code CLI (${hostNativeClaudePath}) 经垫片接管并实测通过专属代理发起 ${upstreamRealNativeClaudeConnects - connectsBefore} 次 CONNECT 隧道`);
    }

    const spawnStreamSession = async () => {
      fs.rmSync(treePidsFile, { force: true });
      const child = spawn(claudeShimExe, ['hold-stream-tree'], { env: cliTestEnv, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
      let out = '', err = '';
      child.stdout?.on('data', (c: Buffer) => { out += c.toString('utf-8'); });
      child.stderr?.on('data', (c: Buffer) => { err += c.toString('utf-8'); });
      await until(() => (out.includes('STREAM_READY') && fs.existsSync(treePidsFile)) || child.exitCode !== null, 15000, 50);
      assert.ok(out.includes('STREAM_READY') && fs.existsSync(treePidsFile), `CLI 流式会话启动失败: ${err}`);
      return { child, treePids: JSON.parse(fs.readFileSync(treePidsFile, 'utf-8')) as { childPid: number; grandchildPid: number } };
    };

    const { child: streamChild, treePids } = await spawnStreamSession();
    assert.equal(coordinator.getSnapshot().claudeState.desktopRunning, false);
    assert.equal(coordinator.getSnapshot().claudeState.cliSessionCount, 1);

    const apiHitsBeforeDrift = upstreamAnthropicApiHits;
    currentExitIp = jpIpDrifted;
    const autoDriftExitCode = await new Promise<number | null>((resolve, reject) => {
      const t = setTimeout(() => { streamChild.kill(); reject(new Error('纯 CLI 会话运行期自动心跳未在预期时间内检出出口 IP 漂移并熔断！')); }, 16000);
      streamChild.once('exit', (code) => { clearTimeout(t); resolve(code); });
    });
    assert.notEqual(autoDriftExitCode, 0);
    assert.equal(upstreamAnthropicApiHits, apiHitsBeforeDrift);
    await until(() => !isPidAlive(treePids.childPid) && !isPidAlive(treePids.grandchildPid), 3000, 50);
    assert.equal(coordinator.getSnapshot().claudeState.cliSessionCount, 0);
    console.log('通过：纯 CLI 会话自动定时心跳检出 IP 漂移、断流门禁 0 重连漏包、Win32 Job Object 连根终止进程树');

    currentExitIp = jpIpPrimary;
    await coordinator.probeClaudeNodeNow('恢复主出口 IP');
    const { child: exitTestClaude, treePids: exitTreePids } = await spawnStreamSession();
    const claudeStopWait = exitTestClaude.exitCode !== null || exitTestClaude.signalCode !== null
      ? Promise.resolve()
      : new Promise<void>((resolve) => {
          const t = setTimeout(() => { try { exitTestClaude.kill(); } catch { /* ignore */ } resolve(); }, 8000);
          exitTestClaude.once('exit', () => { clearTimeout(t); resolve(); });
        });
    coordinator.stop();
    privateProxies.stopMonitoring();
    await claudeStopWait;
    await until(() => !isPidAlive(exitTreePids.childPid) && !isPidAlive(exitTreePids.grandchildPid), 3000, 50);

    assert.equal((await runCommandCapture(agyShimExe, ['call-codex-http', plainTargetUrl], cliTestEnv)).code, 0);

    const survivingAgRuntime = JSON.parse(fs.readFileSync(path.join(agKernelDir, 'runtime.json'), 'utf-8')) as { pid: number; revision: string; endpoint: { pipePath: string; secret: string } };
    assert.equal(isPidAlive(survivingAgRuntime.pid), true);
    const liveAgCfgFile = path.join(agKernelDir, survivingAgRuntime.revision, 'config.yaml'), fullIsolationYaml = fs.readFileSync(liveAgCfgFile, 'utf-8');
    const ruleStrippedObj = readYaml(liveAgCfgFile);
    ruleStrippedObj.rules = ['MATCH,guard-selected-outbound'];
    await mihomoRequest(survivingAgRuntime.endpoint, '/configs?force=true', 'PUT', { payload: yaml.dump(ruleStrippedObj, { noRefs: true, lineWidth: -1 }) });
    fs.rmSync(markerFile, { force: true });
    assert.notEqual((await runCommandCapture(agyShimExe, ['call-codex-http', plainTargetUrl], cliTestEnv)).code, 0);
    assert.equal(fs.existsSync(markerFile), false);
    await mihomoRequest(survivingAgRuntime.endpoint, '/configs?force=true', 'PUT', { payload: fullIsolationYaml });

    await mihomoRequest(survivingAgRuntime.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
    await delay(200);
    let offlineHijackConnections = 0;
    const offlineHijacker = net.createServer((sock) => { offlineHijackConnections++; sock.destroy(); });
    offlineHijacker.listen(agPort, '127.0.0.1');
    await new Promise<void>((r) => offlineHijacker.once('listening', r));
    try {
      fs.rmSync(markerFile, { force: true });
      assert.notEqual((await runCommandCapture(agyShimExe, ['call-codex-http', plainTargetUrl], cliTestEnv)).code, 0);
      assert.equal(fs.existsSync(markerFile), false);
      assert.equal(offlineHijackConnections, 0);
    } finally { await closeServer(offlineHijacker); }
    console.log('通过：托盘退出同步清场 Claude，且离线 agy 垫片经 GetExtendedTcpTable 拦截端口抢占');

    await coordinator.cliShims.sync({ ...baseSyncOpts, claudeCliEnabled: false, antigravityCliEnabled: false, registrySubKeyOverride: envSubKey });
    assert.equal(await readIsShimsInUserPath(shimsDir, envSubKey), false);
    for (const base of ['claude', 'claude-code', 'agy']) {
      for (const ext of ['.exe', '.cmd', '.ps1', '.policy.json']) assert.equal(fs.existsSync(path.join(shimsDir, `${base}${ext}`)), false);
    }
    assert.ok(regQueryRaw(envRegFull, 'Path').includes('%USERPROFILE%\\CustomBin'));
    console.log('通过：关闭全部 CLI 接管后自动清理全部伴生垫片文件与用户 PATH 条目');
  } finally {
    coordinator?.stop();
    await privateProxies.shutdown();
    for (const sock of allSockets) sock.destroy();
    upstreamProxy.closeAllConnections?.(); tlsOrigin.closeAllConnections?.(); plainHttpOrigin.closeAllConnections?.();
    await Promise.allSettled([closeServer(upstreamProxy), closeServer(tlsOrigin), closeServer(plainHttpOrigin)]);
    regDeleteTree(testRegRoot);
  }
}

app.whenReady().then(run).then(() => app.exit(0)).catch((err) => { console.error(err); app.exit(1); });
