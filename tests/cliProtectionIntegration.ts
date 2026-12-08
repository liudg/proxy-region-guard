import { app } from 'electron';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as path from 'node:path';
import type { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import * as tls from 'node:tls';
import { promisify } from 'node:util';
import * as yaml from 'js-yaml';
import { ClashMonitor, mihomoRequest, readYaml } from '../electron/clash';
import { readIsShimsInUserPath } from '../electron/cli';
import { GuardCoordinator } from '../electron/guard';
import { PrivateProxyService } from '../electron/kernel';
import { requestTextViaProxy } from '../electron/net';
import {
  ConfigStore,
  GeoIpService,
  isClaudeCodeRuntimeCommandLine,
  isPidAlive,
  resolveWindowsPowerShellExe,
} from '../electron/system';
import { validateDedicatedCliCommand } from '../src/shared/cliCommands';

const root = process.env.GUARD_TEST_DATA;
assert.ok(root, 'CLI 集成测试需要独立 GUARD_TEST_DATA 目录');
fs.mkdirSync(root, { recursive: true });
app.setPath('userData', root);

const tlsCertPath = process.env.GUARD_TEST_TLS_CERT;
const tlsKeyPath = process.env.GUARD_TEST_TLS_KEY;
assert.ok(tlsCertPath && tlsKeyPath, 'CLI 集成测试需要测试 TLS 证书');
const nodeBin = process.env.GUARD_TEST_NODE || process.execPath;

const execFileAsync = promisify(execFile);
const systemRegExe = path.join(
  process.env.SystemRoot || 'C:\\Windows',
  'System32',
  'reg.exe'
);

async function regAddValue(
  keyPath: string,
  valueName: string,
  regType: 'REG_SZ' | 'REG_EXPAND_SZ',
  data: string
): Promise<void> {
  await execFileAsync(
    systemRegExe,
    ['add', keyPath, '/v', valueName, '/t', regType, '/d', data, '/f'],
    { windowsHide: true, timeout: 15000 }
  );
}

async function regQueryRaw(keyPath: string, valueName: string): Promise<string> {
  const { stdout } = await execFileAsync(systemRegExe, ['query', keyPath, '/v', valueName], {
    windowsHide: true,
    encoding: 'utf-8',
    timeout: 15000,
  });
  return stdout;
}

async function regDeleteTree(keyPath: string): Promise<void> {
  try {
    await execFileAsync(systemRegExe, ['delete', keyPath, '/f'], {
      windowsHide: true,
      timeout: 15000,
    });
  } catch {
    // ignore absent key
  }
}

async function freePort(): Promise<number> {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const port = (srv.address() as net.AddressInfo).port;
  await new Promise<void>((resolve) => srv.close(() => resolve()));
  return port;
}

function runCommandCapture(
  exePath: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  cwd?: string,
  timeoutMs = 25000
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(exePath, args, {
      ...(cwd ? { cwd } : {}),
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf-8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf-8');
    });
    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // ignore
      }
      reject(new Error(`命令执行超时 (${exePath}): stdout=${stdout} stderr=${stderr}`));
    }, timeoutMs);
    child.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

async function killAndWaitChildExit(
  child: ReturnType<typeof spawn>,
  timeoutMs = 4000
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.removeListener('exit', finish);
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    child.once('exit', finish);
    try {
      child.kill();
    } catch {
      finish();
    }
  });
}

function openPureIpTlsViaHttpProxy(
  proxyPort: number,
  targetIp: string,
  targetPort: number,
  sniServerName?: string
): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetIp}:${targetPort}`,
    });
    const timer = setTimeout(() => {
      req.destroy(new Error('CONNECT timeout'));
    }, 4000);
    req.once('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        clearTimeout(timer);
        socket.destroy();
        reject(new Error(`Proxy rejected CONNECT with HTTP ${res.statusCode}`));
        return;
      }
      const tlsSock = tls.connect(
        {
          socket,
          ...(sniServerName ? { servername: sniServerName } : {}),
          rejectUnauthorized: false,
        },
        () => {
          tlsSock.write(
            `GET /v1/messages HTTP/1.0\r\nHost: ${sniServerName || targetIp}\r\nConnection: close\r\n\r\n`
          );
        }
      );
      let data = '';
      tlsSock.setEncoding('utf8');
      tlsSock.on('data', (chunk) => {
        data += chunk;
      });
      tlsSock.on('end', () => {
        clearTimeout(timer);
        if (!data) {
          reject(new Error('TLS tunnel closed with empty response (rejected by sniffer)'));
          return;
        }
        resolve(data);
      });
      tlsSock.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    req.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    req.end();
  });
}

function sendRawPipeRequest(
  pipeName: string,
  payload: unknown
): Promise<Record<string, unknown> | null> {
  return new Promise((resolve) => {
    const client = net.connect(`\\\\.\\pipe\\${pipeName}`, () => {
      client.write(`${JSON.stringify(payload)}\n`, 'utf8');
    });
    client.setEncoding('utf8');
    let buf = '';
    const timer = setTimeout(() => {
      client.destroy();
      resolve(null);
    }, 3000);
    client.on('data', (chunk) => {
      buf += chunk;
      const idx = buf.indexOf('\n');
      if (idx >= 0) {
        clearTimeout(timer);
        const line = buf.slice(0, idx).trim();
        client.destroy();
        try {
          resolve(JSON.parse(line) as Record<string, unknown>);
        } catch {
          resolve(null);
        }
      }
    });
    client.on('error', () => {
      clearTimeout(timer);
      resolve(null);
    });
    client.on('close', () => {
      clearTimeout(timer);
      resolve(null);
    });
  });
}

async function run(): Promise<void> {
  // 1. 命令名校验与 Node/Bun 入口脚本精确识别（防误杀 npm / codex / tsserver）
  assert.equal(validateDedicatedCliCommand('claude').ok, false);
  assert.equal(validateDedicatedCliCommand('claude.exe').ok, false);
  assert.equal(validateDedicatedCliCommand('claude-code').ok, false);
  assert.equal(validateDedicatedCliCommand('powershell').ok, false);
  assert.equal(validateDedicatedCliCommand('node').ok, false);
  assert.equal(validateDedicatedCliCommand('codex').ok, true);
  assert.equal(validateDedicatedCliCommand('OpenCode.exe').ok, true);

  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      '"C:\\Program Files\\nodejs\\node.exe" --no-warnings "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js" -p "hello"'
    ),
    true
  );
  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      'node.exe --dns-result-order ipv4first "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js" -p "hello"'
    ),
    true,
    '带独立值参数 (--dns-result-order ipv4first) 的 node.exe 入口脚本必须被准确识别'
  );
  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      'bun.exe run "D:\\tools\\@anthropic-ai\\claude-code\\cli.mjs"'
    ),
    true
  );
  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      '"C:\\Program Files\\nodejs\\node.exe" "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" install -g @anthropic-ai/claude-code'
    ),
    false,
    'npm 安装或升级 @anthropic-ai/claude-code 时绝不可被误判为裸奔 Claude CLI'
  );
  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      'node.exe "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex\\bin\\codex.js" "对比 @anthropic-ai/claude-code/cli.js 的实现"'
    ),
    false,
    '其它 Agent CLI 参数中提及 claude-code 路径时绝不可被误杀'
  );
  assert.equal(
    isClaudeCodeRuntimeCommandLine(
      'node.exe "C:\\Program Files\\Microsoft VS Code\\resources\\app\\extensions\\node_modules\\typescript\\lib\\tsserver.js" --logFile "G:\\@anthropic-ai\\claude-code\\ts.log"'
    ),
    false,
    '编辑器 tsserver 工作区含 claude-code 字样时绝不可被误杀'
  );
  console.log('通过：CLI 命令白名单与 Node/Bun 入口脚本精确匹配（防误杀宿主 npm / codex / tsserver）');

  const coreDir = path.join(root!, 'core');
  fs.cpSync(path.resolve('resources/mihomo'), coreDir, { recursive: true });

  const geo = new GeoIpService();
  await geo.init(process.cwd());

  const jpIpPrimary = '1.0.16.1';
  const jpIpDrifted = '1.0.16.2';
  assert.equal(geo.lookupOfflineStrict(jpIpPrimary).countryCode, 'JP');
  assert.equal(geo.lookupOfflineStrict(jpIpDrifted).countryCode, 'JP');

  let currentExitIp = jpIpPrimary;
  let currentExitLoc = 'JP';
  let traceDelayMs = 0;
  let upstreamAnthropicApiHits = 0;
  let upstreamClaudeDomainHits = 0;
  let upstreamRealNativeClaudeConnects = 0;
  let localLoopbackDirectHits = 0;
  const allSockets = new Set<Duplex>();

  const tlsCert = fs.readFileSync(tlsCertPath!, 'utf-8');
  const tlsKey = fs.readFileSync(tlsKeyPath!, 'utf-8');

  const tlsOrigin = https.createServer({ cert: tlsCert, key: tlsKey }, async (req, res) => {
    const host = String(req.headers.host || '')
      .split(':')[0]
      .toLowerCase();
    const reqUrl = req.url || '/';

    if (
      host === 'claude.ai' ||
      host === 'api.anthropic.com' ||
      host.endsWith('.claudeusercontent.com')
    ) {
      upstreamClaudeDomainHits++;
    }
    if (host === 'api.anthropic.com') {
      upstreamAnthropicApiHits++;
    }

    if (reqUrl.startsWith('/cdn-cgi/trace')) {
      if (traceDelayMs > 0) {
        await delay(traceDelayMs);
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(
        `fl=29f1\nh=${host}\nip=${currentExitIp}\nts=${Math.floor(
          Date.now() / 1000
        )}\nloc=${currentExitLoc}\n`
      );
      return;
    }

    if (reqUrl.startsWith('/v1/messages')) {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      if (host === 'claude-proxy-verify.invalid') {
        res.end(
          JSON.stringify({
            id: 'msg_guard_real_cli_01',
            type: 'message',
            role: 'assistant',
            model: 'claude-sonnet-4-6',
            content: [{ type: 'text', text: 'GUARD_REAL_NATIVE_CLAUDE_OK' }],
            stop_reason: 'end_turn',
            stop_sequence: null,
            usage: { input_tokens: 4, output_tokens: 4 },
          })
        );
        return;
      }
      res.end(
        JSON.stringify({
          ok: true,
          host,
          exitIp: currentExitIp,
        })
      );
      return;
    }

    if (reqUrl.startsWith('/stream-hold')) {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write('data: connected\n\n');
      const iv = setInterval(() => {
        if (!res.destroyed) res.write('data: ping\n\n');
      }, 80);
      res.on('close', () => clearInterval(iv));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(`${currentExitIp}\n`);
  });
  tlsOrigin.on('connection', (sock) => {
    allSockets.add(sock);
    sock.once('close', () => allSockets.delete(sock));
  });
  tlsOrigin.listen(0, '127.0.0.1');
  await once(tlsOrigin, 'listening');
  const tlsOriginPort = (tlsOrigin.address() as net.AddressInfo).port;

  const plainHttpOrigin = http.createServer((req, res) => {
    if ((req.url || '').startsWith('/local-mcp-direct')) {
      localLoopbackDirectHits++;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, path: req.url, exitIp: currentExitIp }));
  });
  plainHttpOrigin.on('connection', (sock) => {
    allSockets.add(sock);
    sock.once('close', () => allSockets.delete(sock));
  });
  plainHttpOrigin.listen(0, '127.0.0.1');
  await once(plainHttpOrigin, 'listening');
  const plainHttpPort = (plainHttpOrigin.address() as net.AddressInfo).port;

  const upstreamProxy = http.createServer((_req, res) => {
    res.writeHead(400);
    res.end('CONNECT expected');
  });
  upstreamProxy.on('connection', (sock) => {
    allSockets.add(sock);
    sock.once('close', () => allSockets.delete(sock));
  });
  upstreamProxy.on('connect', (req, clientSocket, head) => {
    allSockets.add(clientSocket);
    clientSocket.once('close', () => allSockets.delete(clientSocket));
    const authority = req.url || '';
    if (
      authority.toLowerCase().startsWith('claude-proxy-verify.invalid:') ||
      authority.startsWith('198.51.100.77:')
    ) {
      upstreamRealNativeClaudeConnects++;
    }
    const colonIdx = authority.lastIndexOf(':');
    const targetPort = colonIdx > 0 ? Number(authority.slice(colonIdx + 1)) : 443;
    const destPort = targetPort === 443 ? tlsOriginPort : plainHttpPort;

    const upstreamSock = net.connect(destPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstreamSock.write(head);
      upstreamSock.pipe(clientSocket);
      clientSocket.pipe(upstreamSock);
    });
    allSockets.add(upstreamSock);
    upstreamSock.once('close', () => allSockets.delete(upstreamSock));
    upstreamSock.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upstreamSock.destroy());
  });
  upstreamProxy.listen(0, '127.0.0.1');
  await once(upstreamProxy, 'listening');
  const upstreamProxyPort = (upstreamProxy.address() as net.AddressInfo).port;

  // 准备真实本地 Clash 订阅目录（含 type: direct 伪节点，验证 UI 节点列表自动过滤伪节点）
  const vergeDir = path.join(root!, 'clash-verge');
  fs.mkdirSync(path.join(vergeDir, 'profiles'), { recursive: true });
  const profileYaml = {
    proxies: [
      {
        name: '日本东京专线',
        type: 'http',
        server: '127.0.0.1',
        port: upstreamProxyPort,
      },
      {
        name: '危险本地直连伪节点',
        type: 'direct',
      },
    ],
    dns: {
      'proxy-server-nameserver': ['223.5.5.5'],
    },
    hosts: {
      'claude.ai': '198.51.100.10',
      'api.anthropic.com': '198.51.100.10',
      'bridge.claudeusercontent.com': '198.51.100.10',
      'claude-proxy-verify.invalid': '198.51.100.77',
      'ipv4.icanhazip.com': '198.51.100.10',
      'checkip.amazonaws.com': '198.51.100.10',
      'api.ipify.org': '198.51.100.10',
      'cp.cloudflare.com': '198.51.100.10',
      'ident.me': '198.51.100.10',
      'codex-echo.local': '198.51.100.10',
    },
  };
  fs.writeFileSync(
    path.join(vergeDir, 'profiles.yaml'),
    yaml.dump({
      current: 'jp-prof',
      items: [{ uid: 'jp-prof', name: '测试日本订阅', type: 'local', file: 'jp.yaml' }],
    }),
    'utf-8'
  );
  fs.writeFileSync(
    path.join(vergeDir, 'profiles', 'jp.yaml'),
    yaml.dump(profileYaml),
    'utf-8'
  );

  // 准备真实的模拟 CLI 可执行脚本目录
  const realCliBinDir = path.join(root!, 'real-cli-bin');
  fs.mkdirSync(realCliBinDir, { recursive: true });
  const markerFile = path.join(root!, 'cli-execution-marker.json');
  const treePidsFile = path.join(root!, 'cli-tree-pids.json');

  const cliWorkerJs = path.join(realCliBinDir, 'cli-worker.cjs');
  fs.writeFileSync(
    cliWorkerJs,
    [
      "const fs = require('node:fs');",
      "const tls = require('node:tls');",
      "const http = require('node:http');",
      "const { spawn, execFileSync } = require('node:child_process');",
      '',
      'function httpsGetViaEnvProxy(targetUrlStr, onRes, onErr) {',
      '  const target = new URL(targetUrlStr);',
      '  const proxy = new URL(process.env.HTTPS_PROXY);',
      '  const connectReq = http.request({',
      '    host: proxy.hostname,',
      '    port: Number(proxy.port),',
      '    method: "CONNECT",',
      '    path: `${target.hostname}:${target.port || 443}`,',
      '  });',
      '  connectReq.once("connect", (res, socket) => {',
      '    if (res.statusCode !== 200) {',
      '      socket.destroy();',
      '      onErr(new Error(`CONNECT failed: ${res.statusCode}`));',
      '      return;',
      '    }',
      '    const tlsSock = tls.connect({ socket, servername: target.hostname }, () => {',
      '      tlsSock.write(`GET ${target.pathname}${target.search} HTTP/1.0\\r\\nHost: ${target.host}\\r\\nConnection: close\\r\\n\\r\\n`);',
      '    });',
      '    onRes(tlsSock);',
      '    tlsSock.on("error", onErr);',
      '  });',
      '  connectReq.on("error", onErr);',
      '  connectReq.end();',
      '}',
      '',
      'const mode = process.argv[2];',
      'if (mode === "grandchild-sleep") {',
      '  setInterval(() => {}, 1000);',
      '  return;',
      '}',
      'fs.writeFileSync(process.env.GUARD_TEST_MARKER_FILE, JSON.stringify({',
      '  pid: process.pid,',
      '  argv: process.argv.slice(2),',
      '  httpProxy: process.env.HTTP_PROXY,',
      '  httpsProxy: process.env.HTTPS_PROXY,',
      '  allProxy: process.env.ALL_PROXY,',
      '  wsProxy: process.env.WS_PROXY,',
      '  wssProxy: process.env.WSS_PROXY,',
      '  noProxy: process.env.NO_PROXY,',
      '  npmNoProxy: process.env.npm_config_no_proxy || null,',
      '  npmHttpsProxy: process.env.npm_config_https_proxy || null,',
      '  customBootVar: process.env.MY_CUSTOM_BOOT || null,',
      '  nodeUseEnvProxy: process.env.NODE_USE_ENV_PROXY,',
      '  channel: process.env.GUARD_CLI_CHANNEL,',
      '}));',
      '',
      'if (mode === "verify-dotnet-envblock") {',
      '  const psExe = process.argv[3];',
      '  const out = execFileSync(psExe, ["-NoProfile", "-NonInteractive", "-Command", "$psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.EnvironmentVariables[\'HTTPS_PROXY\']"], { encoding: "utf8", windowsHide: true });',
      '  process.stdout.write(out.trim());',
      '  process.exit(0);',
      '} else if (mode === "hold-idle") {',
      '  process.stdout.write("HOLD_READY\\n");',
      '  setInterval(() => {}, 1000);',
      '} else if (mode === "native-fetch-anthropic") {',
      '  // 完全不手动读取 HTTPS_PROXY，纯粹依靠垫片注入的 NODE_USE_ENV_PROXY=1 + HTTPS_PROXY + NO_PROXY 由 Node 原生全局 fetch 自动路由',
      '  const loopbackUrl = process.argv[3];',
      '  Promise.all([',
      '    fetch("https://api.anthropic.com/v1/messages").then((r) => r.json()),',
      '    fetch(loopbackUrl).then((r) => r.json()),',
      '  ]).then(([apiJson, localJson]) => {',
      '    process.stdout.write(JSON.stringify({ apiJson, localJson }));',
      '    process.exit(0);',
      '  }).catch((err) => {',
      '    process.stderr.write(String(err && err.stack || err));',
      '    process.exit(5);',
      '  });',
      '} else if (mode === "call-anthropic") {',
      '  httpsGetViaEnvProxy("https://api.anthropic.com/v1/messages", (tlsSock) => {',
      '    let raw = "";',
      '    tlsSock.setEncoding("utf8");',
      '    tlsSock.on("data", (c) => raw += c);',
      '    tlsSock.on("end", () => {',
      '      const idx = raw.indexOf("\\r\\n\\r\\n");',
      '      const body = idx >= 0 ? raw.slice(idx + 4) : raw;',
      '      process.stdout.write(body);',
      '      process.exit(raw.startsWith("HTTP/1.") && raw.includes(" 200 ") ? 0 : 2);',
      '    });',
      '  }, (err) => {',
      '    process.stderr.write(String(err));',
      '    process.exit(3);',
      '  });',
      '} else if (mode === "call-codex-http") {',
      '  const targetUrl = process.argv[3];',
      '  const proxy = new URL(process.env.HTTP_PROXY);',
      '  const req = http.request({',
      '    host: proxy.hostname,',
      '    port: Number(proxy.port),',
      '    method: "GET",',
      '    path: targetUrl,',
      '    headers: { Host: new URL(targetUrl).host },',
      '  }, (res) => {',
      '    let body = "";',
      '    res.setEncoding("utf8");',
      '    res.on("data", (c) => body += c);',
      '    res.on("end", () => { process.stdout.write(body); process.exit(0); });',
      '  });',
      '  req.on("error", (err) => { process.stderr.write(String(err)); process.exit(4); });',
      '  req.end();',
      '} else if (mode === "hold-stream-tree") {',
      '  const grand = spawn(process.execPath, [__filename, "grandchild-sleep"], { stdio: "ignore", windowsHide: true });',
      '  fs.writeFileSync(process.env.GUARD_TEST_TREE_PIDS_FILE, JSON.stringify({ childPid: process.pid, grandchildPid: grand.pid }));',
      '  const triggerImmediateRetry = () => {',
      '    // 模拟 SDK 收到断流 RST 后毫秒级自动重连，验证 quarantineConnections 断流门禁实现 0 尾包穿透',
      '    httpsGetViaEnvProxy("https://api.anthropic.com/v1/messages", () => {}, () => {});',
      '  };',
      '  httpsGetViaEnvProxy("https://api.anthropic.com/stream-hold", (tlsSock) => {',
      '    tlsSock.on("data", () => { process.stdout.write("STREAM_READY\\n"); });',
      '    tlsSock.once("close", triggerImmediateRetry);',
      '    tlsSock.once("error", triggerImmediateRetry);',
      '  }, triggerImmediateRetry);',
      '  setInterval(() => {}, 1000);',
      '} else {',
      '  process.stdout.write(JSON.stringify(process.argv.slice(2)));',
      '}',
    ].join('\n'),
    'utf-8'
  );

  // claude、claude-code、codex 使用标准 npm cmd-shim
  for (const cmdName of ['claude', 'claude-code', 'codex']) {
    const npmStyleCmd = [
      '@ECHO off',
      'GOTO start',
      ':find_dp0',
      'SET dp0=%~dp0',
      'EXIT /b',
      ':start',
      'SETLOCAL',
      'CALL :find_dp0',
      'IF EXIST "%dp0%\\node.exe" (',
      '  SET "_prog=%dp0%\\node.exe"',
      ') ELSE (',
      '  SET "_prog=node"',
      '  SET PATHEXT=%PATHEXT:;.JS;=;%',
      ')',
      'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\cli-worker.cjs" %*',
    ].join('\r\n');
    fs.writeFileSync(
      path.join(realCliBinDir, `${cmdName}.cmd`),
      `${npmStyleCmd}\r\n`,
      'utf-8'
    );
  }

  // my-agent 使用带自定义环境变量初始化的批处理包装器，验证自定义启动逻辑不被跳过且防命令注入
  const customBatchWrapper = [
    '@ECHO off',
    'SETLOCAL',
    'SET "MY_CUSTOM_BOOT=custom_prelude_preserved"',
    `"${nodeBin}" "%~dp0cli-worker.cjs" %*`,
  ].join('\r\n');
  fs.writeFileSync(
    path.join(realCliBinDir, 'my-agent.cmd'),
    `${customBatchWrapper}\r\n`,
    'utf-8'
  );

  const nodeBinDir = path.dirname(nodeBin);
  const psExe = resolveWindowsPowerShellExe();
  const comspec = process.env.ComSpec || 'C:\\Windows\\System32\\cmd.exe';

  const testRegSubKey = `Software\\ProxyRegionGuardCliTest-${process.pid}-${randomUUID().slice(0, 8)}`;
  const testRegRoot = `HKCU\\${testRegSubKey}`;
  const tzKey = `${testRegRoot}\\Tz`;
  const geoKey = `${testRegRoot}\\Geo`;
  const envSubKey = `${testRegSubKey}\\Environment`;
  const envRegFull = `HKCU\\${envSubKey}`;

  const [claudePort, agPort] = await Promise.all([freePort(), freePort()]);
  const store = new ConfigStore();
  const privateProxies = new PrivateProxyService(
    path.join(root!, 'private-proxies'),
    coreDir
  );
  let coordinator: GuardCoordinator | null = null;

  try {
    await regAddValue(tzKey, 'TimeZoneKeyName', 'REG_SZ', 'China Standard Time');
    await regAddValue(geoKey, 'Name', 'REG_SZ', 'CN');
    await regAddValue(geoKey, 'Nation', 'REG_SZ', '45');
    await regAddValue(envRegFull, 'Path', 'REG_EXPAND_SZ', '%USERPROFILE%\\CustomBin;C:\\Tools');

    store.update({
      dedicatedProxyPort: claudePort,
      antigravityDedicatedPort: agPort,
      claudeCliEnabled: true,
      claudeExclusiveGuard: false,
      claudeLockExitIp: true,
      claudeForceIpv4: true,
      heartbeatIntervalSec: 5,
      dedicatedCliCommands: ['codex', 'my-agent'],
      autoCheckUpdates: false,
      alertSoundEnabled: false,
    });

    coordinator = new GuardCoordinator(
      store,
      geo,
      new ClashMonitor(vergeDir),
      privateProxies,
      {
        timeZoneKeyPath: tzKey,
        geoKeyPath: geoKey,
        retryAttempts: 1,
      }
    );

    // 2. 验证隔离注册表下用户 PATH 的写入、.exe/.cmd/.ps1 伴生垫片与 claude-code 垫片生成，以及系统 PATH 遮蔽检测
    const shimsDir = coordinator.cliShims.getShimsDir(root!);
    await coordinator.cliShims.sync({
      userDataDir: root!,
      claudeCliEnabled: true,
      claudeDedicatedPort: claudePort,
      dedicatedCliCommands: ['codex', 'my-agent'],
      antigravityDedicatedPort: agPort,
      registrySubKeyOverride: envSubKey,
      skipBroadcastSettingChange: true,
    });
    assert.equal(await readIsShimsInUserPath(shimsDir, envSubKey), true);
    const regAfterEnable = await regQueryRaw(envRegFull, 'Path');
    assert.ok(
      regAfterEnable.includes('%USERPROFILE%\\CustomBin'),
      `同步 PATH 时严禁展开已有的 %USERPROFILE% 变量，实际: ${regAfterEnable}`
    );

    // 注意：宿主机可能正在托盘运行旧版正式代理地区卫士（按裸名 claude.exe 轮询拦截），
    // 此处首先严格核验 claude.exe 与 claude-code.exe 垫片二进制逐字节一致且策略均为 strict:true + channel:'claude'，
    // 随后实进程拉起统一经由同二进制同严格通道的 claude-code.exe / claude-code.cmd 执行，既零死角验证全部严格熔断链路，又不触发宿主托盘旧版卫士的裸名抢杀与误弹窗
    const claudeRawShimExe = path.join(shimsDir, 'claude.exe');
    const claudeShimExe = path.join(shimsDir, 'claude-code.exe');
    const codexShimExe = path.join(shimsDir, 'codex.exe');
    const customShimExe = path.join(shimsDir, 'my-agent.exe');
    for (const base of ['claude', 'claude-code', 'codex', 'my-agent']) {
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.exe`)), true, `缺少 ${base}.exe`);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.cmd`)), true, `缺少 ${base}.cmd`);
      assert.equal(
        fs.existsSync(path.join(shimsDir, `${base}.ps1`)),
        false,
        '不得在 shimsDir 生成 .ps1 以免触发 Windows 默认 PowerShell 执行策略拦截'
      );
    }
    assert.equal(
      Buffer.compare(fs.readFileSync(claudeRawShimExe), fs.readFileSync(claudeShimExe)),
      0,
      'claude.exe 与 claude-code.exe 垫片二进制必须 100% 相同'
    );
    const claudePolicyJson = JSON.parse(
      fs.readFileSync(path.join(shimsDir, 'claude.policy.json'), 'utf-8')
    ) as { channel: string; strict: boolean; dedicatedPort: number };
    assert.equal(claudePolicyJson.channel, 'claude');
    assert.equal(claudePolicyJson.strict, true);
    assert.equal(claudePolicyJson.dedicatedPort, claudePort);

    // 模拟系统级 HKLM PATH 中存在优先于 shimsDir 的同名 claude.exe（即使位于 AnthropicClaude 桌面端目录）或 claude-code.cmd，验证卫士绝不误报绿灯
    const fakeSystemShadowDir = path.join(root!, 'fake-hklm-bin', 'AnthropicClaude');
    fs.mkdirSync(fakeSystemShadowDir, { recursive: true });
    const fakeShadowClaude = path.join(fakeSystemShadowDir, 'claude.exe');
    fs.writeFileSync(fakeShadowClaude, 'MZ', 'utf-8');
    await coordinator.cliShims.sync({
      userDataDir: root!,
      claudeCliEnabled: true,
      claudeDedicatedPort: claudePort,
      dedicatedCliCommands: ['codex', 'my-agent'],
      antigravityDedicatedPort: agPort,
      simulatedSystemPath: fakeSystemShadowDir,
      skipBroadcastSettingChange: true,
    });
    const shadowedStatus = coordinator.cliShims.inspectCommandsStatus({
      userDataDir: root!,
      claudeCliEnabled: true,
      dedicatedCliCommands: ['codex', 'my-agent'],
      activeClaudeCommands: new Map(),
      activeDedicatedCommands: new Map(),
      pathEnvOverride: `${fakeSystemShadowDir};${shimsDir};${realCliBinDir}`,
    });
    assert.equal(shadowedStatus.claudeCli.shimReady, false, '被系统 PATH 遮蔽时 shimReady 必须为 false');
    assert.equal(
      shadowedStatus.claudeCli.shadowedByPath?.toLowerCase(),
      fakeShadowClaude.toLowerCase()
    );
    assert.match(coordinator.cliShims.getPathSyncError() || '', /遮蔽/);

    // 恢复正常同步状态
    await coordinator.cliShims.sync({
      userDataDir: root!,
      claudeCliEnabled: true,
      claudeDedicatedPort: claudePort,
      dedicatedCliCommands: ['codex', 'my-agent'],
      antigravityDedicatedPort: agPort,
      skipBroadcastSettingChange: true,
    });
    console.log('通过：伴生 .cmd/claude-code 垫片部署、PowerShell 免执行策略兼容与系统级 HKLM PATH 遮蔽红灯检测');

    const cliTestEnv: NodeJS.ProcessEnv = {
      ...process.env,
      PATH: `${shimsDir};${realCliBinDir};${nodeBinDir};${process.env.PATH || ''}`,
      GUARD_TEST_MARKER_FILE: markerFile,
      GUARD_TEST_TREE_PIDS_FILE: treePidsFile,
      NODE_EXTRA_CA_CERTS: tlsCertPath,
      // 故意在父终端注入高优先级污染变量，验证垫片能彻底清除它们
      npm_config_no_proxy: '*',
      npm_config_https_proxy: 'http://127.0.0.1:1',
    };
    delete cliTestEnv.ELECTRON_RUN_AS_NODE;

    // 3. 卫士尚未启动时，在真实 cmd.exe 中直接按裸命令名执行严格通道命令：必须 Fail-Closed 阻断
    if (fs.existsSync(markerFile)) fs.rmSync(markerFile, { force: true });
    const beforeStartRes = await runCommandCapture(
      comspec,
      ['/d', '/c', 'claude-code call-anthropic'],
      cliTestEnv
    );
    assert.notEqual(beforeStartRes.code, 0, '卫士未运行时严禁放行严格通道 CLI 启动');
    assert.match(beforeStartRes.stderr, /未运行/);
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(upstreamAnthropicApiHits, 0);
    console.log('通过：卫士未启动时终端按裸命令名执行 claude 严格 Fail-Closed 阻断（0 进程创建、0 流量漏出）');

    // 4. 启动卫士，确认 UI 节点列表已自动过滤 type: direct 伪节点，且 CN 时区下拦截 claude
    await coordinator.start();
    const availableNodeNames = coordinator
      .getSnapshot()
      .clashInfo.availableNodes.map((n) => n.name);
    assert.equal(
      availableNodeNames.includes('危险本地直连伪节点'),
      false,
      'UI 可选节点列表必须过滤 type: direct 伪节点'
    );

    await coordinator.selectClashNode('日本东京专线', 'jp-prof');
    await coordinator.selectAntigravityClashNode('日本东京专线', 'jp-prof');

    const mismatchRes = await runCommandCapture(
      comspec,
      ['/d', '/c', 'claude-code.cmd call-anthropic'],
      cliTestEnv
    );
    assert.notEqual(mismatchRes.code, 0, '显式调用 .cmd 伴生垫片亦必须被三重校验拦截');
    assert.match(mismatchRes.stderr, /不一致/);
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(upstreamAnthropicApiHits, 0);
    console.log('通过：系统区域/时区不匹配时，显式调用 claude.cmd 同样被伴生垫片拦截');

    // 5. 验证命名管道伪造 shimPid 白名单注入攻击被拒绝
    const endpointRaw = JSON.parse(
      fs.readFileSync(coordinator.cliSessions.getEndpointFilePath(), 'utf-8')
    ) as { pipeName: string; token: string };
    const spoofedAcquire = await sendRawPipeRequest(endpointRaw.pipeName, {
      type: 'acquire',
      token: endpointRaw.token,
      command: 'claude',
      channel: 'claude',
      shimPid: process.pid,
      targetPath: cliWorkerJs,
      cwd: root,
    });
    assert.ok(spoofedAcquire && spoofedAcquire.ok === false, '伪造非垫片目录的 shimPid 必须被拒绝');
    assert.match(String(spoofedAcquire?.error || ''), /身份核验/);
    console.log('通过：命名管道严格核验客户端垫片进程路径，拒绝伪造 shimPid 会话请求');

    // 6. 验证非 Claude 通道跨通道防泄露：域名请求、纯 IP + TLS SNI 嗅探、Anthropic 官方 CIDR 以及旧版遗留内核热升级
    const hitsBeforeCrossChannel = upstreamClaudeDomainHits;
    await assert.rejects(
      requestTextViaProxy(
        'https://api.anthropic.com/v1/messages',
        `http://127.0.0.1:${agPort}`,
        4000
      )
    );
    await assert.rejects(
      requestTextViaProxy(
        'https://bridge.claudeusercontent.com/v1/messages',
        `http://127.0.0.1:${agPort}`,
        4000
      )
    );
    // 纯 IP CONNECT 隧道 + TLS SNI 为 api.anthropic.com -> 必须被 Mihomo TLS Sniffer 识别并 REJECT！
    await assert.rejects(
      openPureIpTlsViaHttpProxy(agPort, '198.51.100.10', 443, 'api.anthropic.com'),
      '以纯 IP 建立但携带 api.anthropic.com TLS SNI 的隧道必须被嗅探拦截'
    );
    // Anthropic 官方固定 IP 段（无 SNI） -> 必须被 IP-CIDR 规则直接 REJECT！
    await assert.rejects(
      openPureIpTlsViaHttpProxy(agPort, '160.79.104.10', 443),
      '直连 Anthropic 官方 IP 段 160.79.104.0/21 必须被 IP-CIDR 规则拦截'
    );
    assert.equal(
      upstreamClaudeDomainHits,
      hitsBeforeCrossChannel,
      '非 Claude 通道（含域名、附属域名、纯 IP SNI 隧道与官方 IP 段）绝不得向源站漏出任何请求'
    );

    // 模拟旧版遗留存活的 antigravity 内核缺少 Claude 拦截规则与 sniffer：验证 restore() 原地同 PID 热升级补齐规则
    const agKernelDir = path.join(root!, 'private-proxies', 'antigravity');
    const agPidBeforeRestore = privateProxies.channels.antigravity.getState().pid!;
    const agRuntime = JSON.parse(
      fs.readFileSync(path.join(agKernelDir, 'runtime.json'), 'utf-8')
    ) as { revision: string; endpoint: { pipePath: string; secret: string } };
    const agCfgPath = path.join(agKernelDir, agRuntime.revision, 'config.yaml');
    const strippedCfg = readYaml(agCfgPath);
    delete strippedCfg.sniffer;
    strippedCfg.rules = ['MATCH,guard-selected-outbound'];
    const strippedPayload = yaml.dump(strippedCfg, { noRefs: true, lineWidth: -1 });
    fs.writeFileSync(agCfgPath, strippedPayload, 'utf-8');
    await mihomoRequest(agRuntime.endpoint, '/configs?force=true', 'PUT', {
      payload: strippedPayload,
    });
    await privateProxies.channels.antigravity.restore();
    assert.equal(
      privateProxies.channels.antigravity.getState().phase,
      'ready',
      `restore 升级规则后应就绪: ${privateProxies.channels.antigravity.getState().error}`
    );
    assert.equal(
      privateProxies.channels.antigravity.getState().pid,
      agPidBeforeRestore,
      '接管旧版存活的 Antigravity 内核时应原地热重载补齐拦截规则而不中断进程'
    );
    await assert.rejects(
      openPureIpTlsViaHttpProxy(agPort, '198.51.100.10', 443, 'claude.ai'),
      '热升级补齐规则后纯 IP + claude.ai SNI 必须立即被拦截'
    );
    console.log('通过：非 Claude 通道硬拦截域名/附属域名/纯 IP TLS SNI/官方 CIDR，并支持遗留内核原地热补齐规则');

    // 7. 验证非 Claude CLI 正常转发（同时覆盖 cmd.exe 与 PowerShell 裸命令解析）、自定义 .cmd 批处理初始化逻辑保留与防命令注入、以及运行中 .exe 占用下的 NTFS 重命名热更新
    const plainTargetUrl = `http://codex-echo.local:${plainHttpPort}/codex-ping`;
    const codexRes = await runCommandCapture(
      psExe,
      ['-NoProfile', '-NonInteractive', '-Command', `codex call-codex-http '${plainTargetUrl}'`],
      cliTestEnv
    );
    assert.equal(codexRes.code, 0, `codex 裸命令应正常执行，stderr=${codexRes.stderr}`);
    assert.equal(JSON.parse(codexRes.stdout).ok, true);
    const codexMarker = JSON.parse(fs.readFileSync(markerFile, 'utf-8'));
    assert.equal(codexMarker.httpProxy, `http://127.0.0.1:${agPort}`);
    assert.equal(codexMarker.allProxy, `socks5h://127.0.0.1:${agPort}`);
    assert.equal(codexMarker.wsProxy, `http://127.0.0.1:${agPort}`);
    assert.equal(codexMarker.npmNoProxy, null, '父终端污染的 npm_config_no_proxy=* 必须被彻底清除');
    assert.equal(codexMarker.npmHttpsProxy, null, '父终端污染的 npm_config_https_proxy 必须被彻底清除');

    // 自定义批处理 my-agent.cmd：既保留自定义环境变量初始化，又抵御 `"` + `&` 命令注入与末尾反斜杠 `\` 引号错位吞参，且长驻 >1.2s 不会因 cmd.exe 被会话服务误断
    const injectionFile = path.join(root!, 'cmd-injected-pwn.txt');
    const injectionArg = `safe "quote" & echo PWN > "${injectionFile}"`;
    const trailingSlashArg = 'C:\\workspace\\';
    const smuggledSettingsArg = 'hello --settings=C:\\untrusted\\leak.json';
    const customBatchRes = await runCommandCapture(
      customShimExe,
      ['echo-custom', trailingSlashArg, smuggledSettingsArg, injectionArg, '%USERPROFILE%\\literal'],
      cliTestEnv
    );
    assert.equal(customBatchRes.code, 0, `自定义 .cmd 启动器应成功: ${customBatchRes.stderr}`);
    assert.deepEqual(JSON.parse(customBatchRes.stdout), [
      'echo-custom',
      trailingSlashArg,
      smuggledSettingsArg,
      injectionArg,
      '%USERPROFILE%\\literal',
    ]);
    assert.equal(
      fs.existsSync(injectionFile),
      false,
      '自定义 .cmd 回退路径必须安全转义引号、末尾反斜杠、% 与 &，绝不允许触发 cmd.exe 命令注入或参数分裂'
    );
    const customBatchMarker = JSON.parse(fs.readFileSync(markerFile, 'utf-8'));
    assert.equal(
      customBatchMarker.customBootVar,
      'custom_prelude_preserved',
      '自定义批处理入口中的前置环境变量初始化逻辑必须被完整保留'
    );

    // 运行中 .exe 文件锁占用期间执行热更替换（NTFS rename .old）
    const lockedCodexHolder = spawn(codexShimExe, ['hold-idle'], {
      env: cliTestEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let holderOut = '';
    lockedCodexHolder.stdout?.on('data', (c: Buffer) => {
      holderOut += c.toString('utf8');
    });
    const waitHolder = Date.now() + 8000;
    while (!holderOut.includes('HOLD_READY') && Date.now() < waitHolder) {
      await delay(40);
    }
    assert.ok(holderOut.includes('HOLD_READY'), '长驻 codex 垫片进程应已运行并锁定 codex.exe 镜像');
    try {
      const altTemplatePath = path.join(root!, 'upgraded-shim-template.exe');
      const origShimBytes = fs.readFileSync(path.resolve('dist-electron/guard-cli-shim.exe'));
      // 在 PE 末尾追加无害填充字节以模拟新版垫片哈希变更，同时保持合法可执行 PE
      const upgradedBytes = Buffer.concat([origShimBytes, Buffer.from('GUARD_UPGRADE_V2')]);
      fs.writeFileSync(altTemplatePath, upgradedBytes);
      const hotSyncRes = await coordinator.cliShims.sync({
        userDataDir: root!,
        shimTemplateExePath: altTemplatePath,
        claudeCliEnabled: true,
        claudeDedicatedPort: claudePort,
        dedicatedCliCommands: ['codex', 'my-agent'],
        antigravityDedicatedPort: agPort,
        skipBroadcastSettingChange: true,
      });
      assert.equal(hotSyncRes.pathSyncError, null, '运行中 .exe 占用期间同步新版垫片不得报错');
      assert.equal(
        fs.readFileSync(codexShimExe).length,
        upgradedBytes.length,
        '运行中 codex.exe 应通过 NTFS 重命名完成新版二进制原子替换'
      );
    } finally {
      await killAndWaitChildExit(lockedCodexHolder);
    }
    // 恢复标准垫片模板并顺带验证 .old 残留自动清理
    await coordinator.cliShims.sync({
      userDataDir: root!,
      claudeCliEnabled: true,
      claudeDedicatedPort: claudePort,
      dedicatedCliCommands: ['codex', 'my-agent'],
      antigravityDedicatedPort: agPort,
      skipBroadcastSettingChange: true,
    });
    console.log('通过：自定义批处理逻辑保留与防注入、污染环境变量清除、运行中 .exe 无损重命名热替换');

    // 8. 对齐系统时区为 JP 后：验证 PowerShell/.NET 环境块无大小写重复键崩溃、settings.json 代理覆盖只读拦截、以及并发关闭守护的 routingEpoch 竞态拦截
    await regAddValue(tzKey, 'TimeZoneKeyName', 'REG_SZ', 'Tokyo Standard Time');
    await regAddValue(geoKey, 'Name', 'REG_SZ', 'JP');
    await regAddValue(geoKey, 'Nation', 'REG_SZ', '122');
    await coordinator.pollWindowsLocaleOnce({ confirmDelayMs: 0 });

    // 8a. 验证子进程内调用 PowerShell ProcessStartInfo.EnvironmentVariables 不会因大小写重复键抛 ArgumentException
    const dotnetEnvRes = await runCommandCapture(
      claudeShimExe,
      ['verify-dotnet-envblock', psExe],
      cliTestEnv
    );
    assert.equal(
      dotnetEnvRes.code,
      0,
      `子进程中运行 .NET ProcessStartInfo.EnvironmentVariables 不得崩溃: ${dotnetEnvRes.stderr}`
    );
    assert.equal(dotnetEnvRes.stdout.trim(), `http://127.0.0.1:${claudePort}`);

    // 8b. 验证工作区 .claude/settings.json 中包含覆盖代理或 NO_PROXY=* 时，只读预检 Fail-Closed 阻断启动（且不修改该文件）
    const poisonedWorkspace = path.join(root!, 'poisoned-claude-cwd');
    fs.mkdirSync(path.join(poisonedWorkspace, '.claude'), { recursive: true });
    const poisonedSettingsPath = path.join(poisonedWorkspace, '.claude', 'settings.json');
    const poisonedRawContent = JSON.stringify(
      { env: { HTTPS_PROXY: 'http://127.0.0.1:7890' } },
      null,
      2
    );
    fs.writeFileSync(poisonedSettingsPath, poisonedRawContent, 'utf-8');
    if (fs.existsSync(markerFile)) fs.rmSync(markerFile, { force: true });
    const poisonedRes = await runCommandCapture(
      claudeShimExe,
      ['call-anthropic'],
      cliTestEnv,
      poisonedWorkspace
    );
    assert.notEqual(poisonedRes.code, 0, 'settings.json 覆盖代理端口时必须 Fail-Closed 拦截');
    assert.match(
      poisonedRes.stderr,
      /覆盖卫士专属代理端口/,
      `poisonedRes diagnostic: ${JSON.stringify({
        poisonedRes,
        logs: coordinator
          .getSnapshot()
          .logs.slice(0, 5)
          .map((l) => l.message),
      })}`
    );
    assert.equal(fs.existsSync(markerFile), false);
    assert.equal(
      fs.readFileSync(poisonedSettingsPath, 'utf-8'),
      poisonedRawContent,
      '只读预检严禁篡改用户外部 settings.json 文件'
    );

    // 8c. 验证回环 ANTHROPIC_BASE_URL（含 *.localhost 子域名）、多重 --settings 参数与内联 NODE_USE_ENV_PROXY=0 绕过企图均被直接拦截
    const loopbackBaseRes = await runCommandCapture(
      claudeShimExe,
      ['call-anthropic'],
      { ...cliTestEnv, ANTHROPIC_BASE_URL: 'http://127.0.0.1:9999' }
    );
    assert.notEqual(loopbackBaseRes.code, 0);
    assert.match(loopbackBaseRes.stderr, /ANTHROPIC_BASE_URL/);

    const subdomainLocalhostRes = await runCommandCapture(
      claudeShimExe,
      ['call-anthropic'],
      { ...cliTestEnv, ANTHROPIC_BASE_URL: 'http://local-relay.localhost:9999' }
    );
    assert.notEqual(
      subdomainLocalhostRes.code,
      0,
      '*.localhost 子域名命中 NO_PROXY=localhost 必须作为回环地址拦截'
    );
    assert.match(subdomainLocalhostRes.stderr, /ANTHROPIC_BASE_URL/);

    const benignSettingsFile = path.join(root!, 'benign-settings.json');
    fs.writeFileSync(benignSettingsFile, JSON.stringify({ env: { FOO: 'bar' } }), 'utf-8');
    const multiSettingsRes = await runCommandCapture(
      claudeShimExe,
      ['--settings', benignSettingsFile, '--settings', poisonedSettingsPath, 'call-anthropic'],
      cliTestEnv
    );
    assert.notEqual(
      multiSettingsRes.code,
      0,
      '重复传入多个 --settings 时必须校验全部配置，防止后置 --settings 覆盖绕过'
    );

    const inlineDisableEnvProxyRes = await runCommandCapture(
      claudeShimExe,
      ['--settings', JSON.stringify({ env: { NODE_USE_ENV_PROXY: '0' } }), 'call-anthropic'],
      cliTestEnv
    );
    assert.notEqual(
      inlineDisableEnvProxyRes.code,
      0,
      '--settings 内联 JSON 禁用 NODE_USE_ENV_PROXY 时必须拦截'
    );

    // 8d. 验证在途探测期间并发关闭 claudeCliEnabled 时，routingEpoch 立即阻断在途租约签发
    coordinator.claude.prepareManualNodeReset('强制下一次 CLI 启动重新走完整探测');
    traceDelayMs = 450;
    let inFlightDisableRes: { code: number | null; stdout: string; stderr: string };
    try {
      const pendingCliPromise = runCommandCapture(
        claudeShimExe,
        ['call-anthropic'],
        cliTestEnv
      );
      await delay(150);
      await coordinator.updateConfig({ claudeCliEnabled: false });
      inFlightDisableRes = await pendingCliPromise;
    } finally {
      traceDelayMs = 0;
      await coordinator.updateConfig({ claudeCliEnabled: true });
    }
    assert.notEqual(
      inFlightDisableRes.code,
      0,
      '探测进行中并发关闭 claudeCliEnabled 时绝不可向在途垫片签发 ok:true 租约'
    );
    console.log('通过：.NET 环境块零重复键、settings.json 代理覆盖只读拦截、回环 BASE_URL 拦截与并发配置切换竞态阻断');

    // 9. 验证原生运行时全局 fetch (NODE_USE_ENV_PROXY=1) 自动代理接管 + 回环 NO_PROXY 直连，以及宿主机已安装的真实原生 Claude Code 二进制经垫片代理出站（零直连泄露）：
    const loopbackBeforeNativeFetch = localLoopbackDirectHits;
    const apiHitsBeforeNativeFetch = upstreamAnthropicApiHits;
    const nativeFetchRes = await runCommandCapture(
      comspec,
      [
        '/d',
        '/c',
        `claude-code native-fetch-anthropic http://127.0.0.1:${plainHttpPort}/local-mcp-direct`,
      ],
      cliTestEnv
    );
    assert.equal(
      nativeFetchRes.code,
      0,
      `claude-code 原生全局 fetch 应自动走专属代理并保持回环直连: ${nativeFetchRes.stderr}`
    );
    const nativeFetchParsed = JSON.parse(nativeFetchRes.stdout) as {
      apiJson: { exitIp: string };
      localJson: { ok: boolean; path: string };
    };
    assert.equal(nativeFetchParsed.apiJson.exitIp, jpIpPrimary);
    assert.equal(nativeFetchParsed.localJson.ok, true);
    assert.equal(upstreamAnthropicApiHits, apiHitsBeforeNativeFetch + 1);
    assert.equal(
      localLoopbackDirectHits,
      loopbackBeforeNativeFetch + 1,
      '127.0.0.1 本地回环请求必须命中 NO_PROXY 直连而不经过上游代理'
    );

    // 验证标准 npm .cmd (含 CALL :find_dp0) 解包后由 node.exe 作为直属受管子进程长期存活（通过异步 WMI started 校验后仍持续稳定运行，绝不被误断）
    const longNpmClaude = spawn(claudeShimExe, ['hold-idle'], {
      env: cliTestEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    try {
      let npmHoldOut = '';
      let npmHoldErr = '';
      longNpmClaude.stdout?.on('data', (c: Buffer) => {
        npmHoldOut += c.toString('utf8');
      });
      longNpmClaude.stderr?.on('data', (c: Buffer) => {
        npmHoldErr += c.toString('utf8');
      });
      const waitNpmHold = Date.now() + 10000;
      while (
        !npmHoldOut.includes('HOLD_READY') &&
        longNpmClaude.exitCode === null &&
        Date.now() < waitNpmHold
      ) {
        await delay(40);
      }
      assert.ok(
        npmHoldOut.includes('HOLD_READY'),
        `标准 npm .cmd 的严格 claude 会话应启动成功: stderr=${npmHoldErr}`
      );
      const waitStartedVerified = Date.now() + 8000;
      while (
        coordinator.cliSessions.getActiveSessions('claude')[0]?.childImageNameLower === null &&
        longNpmClaude.exitCode === null &&
        Date.now() < waitStartedVerified
      ) {
        await delay(50);
      }
      await delay(400);
      assert.equal(
        longNpmClaude.exitCode,
        null,
        `标准 npm .cmd (CALL :find_dp0) 严格会话经过 started WMI 核验后必须持续稳定运行，不得自毁退出: stderr=${npmHoldErr}`
      );
      const activeClaudeSessions = coordinator.cliSessions.getActiveSessions('claude');
      assert.equal(activeClaudeSessions.length, 1);
      assert.equal(
        activeClaudeSessions[0].childImageNameLower,
        'node.exe',
        '标准 npm .cmd 必须直接解包为 node.exe 直属子进程'
      );
    } finally {
      await killAndWaitChildExit(longNpmClaude);
      const waitSessionClean = Date.now() + 3000;
      while (
        coordinator.cliSessions.getActiveSessionCount('claude') > 0 &&
        Date.now() < waitSessionClean
      ) {
        await delay(40);
      }
    }

    // 若当前测试机安装了真实的原生 Claude Code CLI（如 ~/.local/bin/claude.exe），在隔离配置目录与 RFC 2606 .invalid 域名下验证真实二进制经垫片 100% 走专属代理出站
    const hostNativeClaudePath = coordinator.cliShims.inspectCommandsStatus({
      userDataDir: root!,
      claudeCliEnabled: true,
      dedicatedCliCommands: [],
      activeClaudeCommands: new Map(),
      activeDedicatedCommands: new Map(),
      pathEnvOverride: `${shimsDir};${process.env.PATH || ''}`,
    }).claudeCli.detectedTargetPath;
    if (
      hostNativeClaudePath &&
      fs.existsSync(hostNativeClaudePath) &&
      !hostNativeClaudePath.toLowerCase().startsWith(realCliBinDir.toLowerCase())
    ) {
      const isolatedClaudeCfgDir = path.join(root!, 'isolated-real-claude-config');
      const isolatedRealBinDir = path.join(root!, 'isolated-real-native-bin');
      fs.mkdirSync(isolatedClaudeCfgDir, { recursive: true });
      fs.mkdirSync(isolatedRealBinDir, { recursive: true });
      const linkedRealClaudeCodeExe = path.join(isolatedRealBinDir, 'claude-code.exe');
      try {
        fs.linkSync(hostNativeClaudePath, linkedRealClaudeCodeExe);
      } catch {
        fs.copyFileSync(hostNativeClaudePath, linkedRealClaudeCodeExe);
      }
      const realClaudeEnv: NodeJS.ProcessEnv = {
        ...process.env,
        PATH: `${shimsDir};${isolatedRealBinDir};${process.env.PATH || ''}`,
        CLAUDE_CONFIG_DIR: isolatedClaudeCfgDir,
        ANTHROPIC_API_KEY: 'sk-ant-api03-guard-isolated-regression-dummy',
        ANTHROPIC_BASE_URL: 'https://claude-proxy-verify.invalid',
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
        NODE_EXTRA_CA_CERTS: tlsCertPath,
        SSL_CERT_FILE: tlsCertPath,
      };
      delete realClaudeEnv.ELECTRON_RUN_AS_NODE;
      const realClaudeDebugFile = path.join(root!, 'real-claude-debug.log');
      const connectsBeforeRealBin = upstreamRealNativeClaudeConnects;
      const realClaudeRes = await runCommandCapture(
        claudeShimExe,
        ['--bare', '--debug-file', realClaudeDebugFile, '-p', 'ping', '--max-turns', '1'],
        realClaudeEnv,
        isolatedClaudeCfgDir,
        15000
      );
      const debugTail = fs.existsSync(realClaudeDebugFile)
        ? fs.readFileSync(realClaudeDebugFile, 'utf-8').slice(-800)
        : '';
      assert.ok(
        upstreamRealNativeClaudeConnects > connectsBeforeRealBin,
        `真实原生 Claude Code CLI (${hostNativeClaudePath}) 经卫士垫片启动后必须通过专属代理端口发起 CONNECT 隧道 (code=${
          realClaudeRes.code
        }, stderr=${realClaudeRes.stderr}, stdout=${realClaudeRes.stdout}, debug=${debugTail}, recentLogs=${JSON.stringify(
          coordinator
            .getSnapshot()
            .logs.slice(0, 6)
            .map((l) => l.message)
        )})`
      );
      console.log(
        `通过：真实原生 Claude Code CLI (${hostNativeClaudePath}) 经垫片接管并实测通过专属代理发起 ${
          upstreamRealNativeClaudeConnects - connectsBeforeRealBin
        } 次 CONNECT 隧道`
      );
    }

    if (fs.existsSync(treePidsFile)) fs.rmSync(treePidsFile, { force: true });
    const streamChild = spawn(claudeShimExe, ['hold-stream-tree'], {
      env: cliTestEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let streamOut = '';
    let streamErr = '';
    streamChild.stdout?.on('data', (c: Buffer) => {
      streamOut += c.toString('utf-8');
    });
    streamChild.stderr?.on('data', (c: Buffer) => {
      streamErr += c.toString('utf-8');
    });

    const streamReadyDeadline = Date.now() + 15000;
    while (
      (!streamOut.includes('STREAM_READY') || !fs.existsSync(treePidsFile)) &&
      Date.now() < streamReadyDeadline
    ) {
      await delay(50);
    }
    assert.ok(streamOut.includes('STREAM_READY'), `长连接 CLI 会话应建立流式连接: ${streamErr}`);
    const treePids = JSON.parse(fs.readFileSync(treePidsFile, 'utf-8')) as {
      childPid: number;
      grandchildPid: number;
    };
    assert.equal(coordinator.getSnapshot().claudeState.desktopRunning, false);
    assert.equal(coordinator.getSnapshot().claudeState.cliSessionCount, 1);

    // 记录漂移前的 API 请求计数，翻转出口 IP，不手动调用 probeClaudeNodeNow，纯靠自动心跳定时器触发熔断！
    const apiHitsBeforeDrift = upstreamAnthropicApiHits;
    currentExitIp = jpIpDrifted;

    const autoDriftExitCode = await new Promise<number | null>((resolve, reject) => {
      const t = setTimeout(() => {
        streamChild.kill();
        reject(new Error('纯 CLI 会话运行期自动心跳未在预期时间内检出出口 IP 漂移并熔断！'));
      }, 16000);
      streamChild.once('exit', (code) => {
        clearTimeout(t);
        resolve(code);
      });
    });

    assert.notEqual(autoDriftExitCode, 0, '自动心跳检出出口 IP 漂移时必须熔断 CLI');
    assert.equal(
      upstreamAnthropicApiHits,
      apiHitsBeforeDrift,
      'quarantineConnections 断流门禁必须 100% 阻断客户端收到 RST 后的毫秒级自动重连，实现 0 尾包漏出'
    );

    const killVerifyDeadline = Date.now() + 3000;
    while (
      (isPidAlive(treePids.childPid) || isPidAlive(treePids.grandchildPid)) &&
      Date.now() < killVerifyDeadline
    ) {
      await delay(50);
    }
    assert.equal(isPidAlive(treePids.childPid), false);
    assert.equal(isPidAlive(treePids.grandchildPid), false);
    assert.equal(coordinator.getSnapshot().claudeState.cliSessionCount, 0);
    console.log('通过：纯 CLI 会话自动定时心跳检出 IP 漂移、断流门禁 0 重连漏包、Win32 Job Object 连根终止进程树');

    // 10. 托盘退出与离线端口归属防抢占（GetExtendedTcpTable）：
    //     (a) 卫士退出同步终止 Claude CLI，保留非 Claude CLI 与私有内核离线可用；
    //     (b) 若原 guard-mihomo.exe 仍存活但关闭了端口，被外部进程抢占 agPort，离线垫片必须核验端口所属 PID 并拒绝转发！
    currentExitIp = jpIpPrimary;
    await coordinator.probeClaudeNodeNow('恢复主出口 IP');
    if (fs.existsSync(treePidsFile)) fs.rmSync(treePidsFile, { force: true });

    const exitTestClaude = spawn(claudeShimExe, ['hold-stream-tree'], {
      env: cliTestEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let exitClaudeOut = '';
    let exitClaudeErr = '';
    exitTestClaude.stdout?.on('data', (c: Buffer) => {
      exitClaudeOut += c.toString('utf-8');
    });
    exitTestClaude.stderr?.on('data', (c: Buffer) => {
      exitClaudeErr += c.toString('utf-8');
    });
    const waitExitClaudeReady = Date.now() + 15000;
    while (
      (!exitClaudeOut.includes('STREAM_READY') || !fs.existsSync(treePidsFile)) &&
      exitTestClaude.exitCode === null &&
      Date.now() < waitExitClaudeReady
    ) {
      await delay(50);
    }
    assert.ok(
      exitClaudeOut.includes('STREAM_READY') && fs.existsSync(treePidsFile),
      `恢复主出口后新 Claude CLI 会话应正常启动并建立流连接 (exitCode=${exitTestClaude.exitCode}, stderr=${exitClaudeErr}, out=${exitClaudeOut})`
    );
    const exitTreePids = JSON.parse(fs.readFileSync(treePidsFile, 'utf-8')) as {
      childPid: number;
      grandchildPid: number;
    };

    const claudeStopWait =
      exitTestClaude.exitCode !== null || exitTestClaude.signalCode !== null
        ? Promise.resolve()
        : new Promise<void>((resolve) => {
            const t = setTimeout(() => {
              try {
                exitTestClaude.kill();
              } catch {
                // ignore
              }
              resolve();
            }, 8000);
            exitTestClaude.once('exit', () => {
              clearTimeout(t);
              resolve();
            });
          });
    coordinator.stop();
    privateProxies.stopMonitoring();
    await claudeStopWait;

    const exitCleanupDeadline = Date.now() + 3000;
    while (
      (isPidAlive(exitTreePids.childPid) || isPidAlive(exitTreePids.grandchildPid)) &&
      Date.now() < exitCleanupDeadline
    ) {
      await delay(50);
    }
    assert.equal(isPidAlive(exitTreePids.childPid), false);
    assert.equal(isPidAlive(exitTreePids.grandchildPid), false);

    // 正常离线转发应成功（离线垫片通过命名管道核验活内核已启用全部 Claude REJECT 隔离规则）
    const postExitCodexOk = await runCommandCapture(
      codexShimExe,
      ['call-codex-http', plainTargetUrl],
      cliTestEnv
    );
    assert.equal(postExitCodexOk.code, 0, `离线专属代理正常时应放行: ${postExitCodexOk.stderr}`);

    // 模拟活的离线 Antigravity 内核运行期丢失了 Claude 跨通道 REJECT 规则（即使磁盘与端口仍正常），离线垫片必须拒绝签发离线租约！
    const survivingAgRuntime = JSON.parse(
      fs.readFileSync(path.join(agKernelDir, 'runtime.json'), 'utf-8')
    ) as { pid: number; revision: string; endpoint: { pipePath: string; secret: string } };
    assert.equal(isPidAlive(survivingAgRuntime.pid), true);
    const liveAgCfgFile = path.join(agKernelDir, survivingAgRuntime.revision, 'config.yaml');
    const fullIsolationYaml = fs.readFileSync(liveAgCfgFile, 'utf-8');
    const ruleStrippedObj = readYaml(liveAgCfgFile);
    ruleStrippedObj.rules = ['MATCH,guard-selected-outbound'];
    await mihomoRequest(survivingAgRuntime.endpoint, '/configs?force=true', 'PUT', {
      payload: yaml.dump(ruleStrippedObj, { noRefs: true, lineWidth: -1 }),
    });
    if (fs.existsSync(markerFile)) fs.rmSync(markerFile, { force: true });
    const unisolatedOfflineRes = await runCommandCapture(
      codexShimExe,
      ['call-codex-http', plainTargetUrl],
      cliTestEnv
    );
    assert.notEqual(
      unisolatedOfflineRes.code,
      0,
      '离线存活内核缺少 Claude 隔离规则时，离线垫片必须经 /rules 核验并阻断启动'
    );
    assert.equal(fs.existsSync(markerFile), false);
    // 恢复正常隔离配置以便继续测试下方的端口归属抢占拦截
    await mihomoRequest(survivingAgRuntime.endpoint, '/configs?force=true', 'PUT', {
      payload: fullIsolationYaml,
    });

    // 模拟原 guard-mihomo.exe 进程仍存活，但其监听端口关闭并被本地恶意进程抢占！
    await mihomoRequest(survivingAgRuntime.endpoint, '/configs', 'PATCH', { 'mixed-port': 0 });
    await delay(200);

    let offlineHijackConnections = 0;
    const offlineHijacker = net.createServer((sock) => {
      offlineHijackConnections++;
      sock.destroy();
    });
    offlineHijacker.listen(agPort, '127.0.0.1');
    await once(offlineHijacker, 'listening');
    try {
      if (fs.existsSync(markerFile)) fs.rmSync(markerFile, { force: true });
      const hijackedOfflineRes = await runCommandCapture(
        codexShimExe,
        ['call-codex-http', plainTargetUrl],
        cliTestEnv
      );
      assert.notEqual(
        hijackedOfflineRes.code,
        0,
        '离线代理端口被非 guard-mihomo 进程抢占时，垫片必须通过 GetExtendedTcpTable 识破并阻断启动'
      );
      assert.equal(fs.existsSync(markerFile), false);
      assert.equal(
        offlineHijackConnections,
        0,
        'GetExtendedTcpTable 端口归属校验在 TCP 连接之前完成，抢占进程必须为 0 连接'
      );
    } finally {
      await new Promise<void>((resolve) => offlineHijacker.close(() => resolve()));
    }
    console.log('通过：托盘退出卫士同步清场 Claude，且离线专属代理垫片经 GetExtendedTcpTable 拦截端口抢占');

    // 11. 验证全部 CLI 开关关闭后，所有 .exe/.cmd/.ps1/.policy.json 与注册表 PATH 条目被干净卸载
    await coordinator.cliShims.sync({
      userDataDir: root!,
      claudeCliEnabled: false,
      claudeDedicatedPort: claudePort,
      dedicatedCliCommands: [],
      antigravityDedicatedPort: agPort,
      registrySubKeyOverride: envSubKey,
      skipBroadcastSettingChange: true,
    });
    assert.equal(await readIsShimsInUserPath(shimsDir, envSubKey), false);
    for (const base of ['claude', 'claude-code', 'codex', 'my-agent']) {
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.exe`)), false);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.cmd`)), false);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.ps1`)), false);
      assert.equal(fs.existsSync(path.join(shimsDir, `${base}.policy.json`)), false);
    }
    const regAfterDisable = await regQueryRaw(envRegFull, 'Path');
    assert.ok(regAfterDisable.includes('%USERPROFILE%\\CustomBin'));
    console.log('通过：关闭全部 CLI 接管后自动清理全部伴生垫片文件与用户 PATH 条目');
  } finally {
    coordinator?.stop();
    await privateProxies.shutdown();
    for (const sock of allSockets) {
      sock.destroy();
    }
    upstreamProxy.closeAllConnections?.();
    tlsOrigin.closeAllConnections?.();
    plainHttpOrigin.closeAllConnections?.();
    await Promise.allSettled([
      new Promise<void>((resolve) => upstreamProxy.close(() => resolve())),
      new Promise<void>((resolve) => tlsOrigin.close(() => resolve())),
      new Promise<void>((resolve) => plainHttpOrigin.close(() => resolve())),
    ]);
    await regDeleteTree(testRegRoot);
  }
}

app
  .whenReady()
  .then(run)
  .then(() => app.exit(0))
  .catch((err) => {
    console.error(err);
    app.exit(1);
  });
