import { build } from 'esbuild';
import { generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import fs from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import electron from 'electron';
import { compileGuardCliShim } from './compile-cli-shim.mjs';

function generateSelfSignedTestCert(dnsNames, ipv4List) {
  const derLen = (n) => {
    if (n < 128) return Buffer.from([n]);
    const bytes = [];
    for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const tag = (t, buf) => Buffer.concat([Buffer.from([t]), derLen(buf.length), buf]);
  const seq = (...parts) => tag(0x30, Buffer.concat(parts));
  const oid = (s) => {
    const nums = s.split('.').map(Number), out = [nums[0] * 40 + nums[1]];
    for (let i = 2; i < nums.length; i++) {
      let v = nums[i];
      const st = [v & 0x7f];
      while ((v >>= 7) > 0) st.unshift((v & 0x7f) | 0x80);
      out.push(...st);
    }
    return tag(0x06, Buffer.from(out));
  };
  const asnInt = (val) => {
    let buf = typeof val === 'number' ? (() => { const b = []; let v = val; do { b.unshift(v & 0xff); v >>= 8; } while (v > 0); return Buffer.from(b); })() : val;
    if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
    return tag(0x02, buf);
  };
  const bitStr = (buf, unused = 0) => tag(0x03, Buffer.concat([Buffer.from([unused]), buf]));
  const octStr = (buf) => tag(0x04, buf);
  const utc = (d) => tag(0x17, Buffer.from(`${d.toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`, 'ascii'));

  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const alg = seq(oid('1.2.840.113549.1.1.11'), tag(0x05, Buffer.alloc(0)));
  const subject = seq(tag(0x31, seq(oid('2.5.4.3'), tag(0x0c, Buffer.from('ProxyRegionGuard Regression Test CA', 'utf8')))));
  const serial = randomBytes(8);
  serial[0] = (serial[0] & 0x7f) || 1;

  const san = [...dnsNames.map((h) => tag(0x82, Buffer.from(h, 'ascii'))), ...ipv4List.map((ip) => tag(0x87, Buffer.from(ip.split('.').map(Number))))];
  const exts = tag(0xa3, seq(
    seq(oid('2.5.29.19'), tag(0x01, Buffer.from([0xff])), octStr(seq(tag(0x01, Buffer.from([0xff]))))),
    seq(oid('2.5.29.15'), tag(0x01, Buffer.from([0xff])), octStr(bitStr(Buffer.from([0xa4]), 1))),
    seq(oid('2.5.29.37'), octStr(seq(oid('1.3.6.1.5.5.7.3.1')))),
    seq(oid('2.5.29.17'), octStr(seq(...san)))
  ));
  const tbs = seq(tag(0xa0, asnInt(2)), asnInt(serial), alg, subject, seq(utc(new Date(Date.now() - 300_000)), utc(new Date(Date.now() + 86_400_000))), subject, spki, exts);
  const certDer = seq(tbs, alg, bitStr(cryptoSign('sha256', tbs, privateKey)));
  return {
    certPem: `-----BEGIN CERTIFICATE-----\n${certDer.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

const FATAL_BANNER = `(() => { let fatal = false; const exitFail = () => { try { require('electron').app.exit(1); } catch { process.exit(1); } }; const fail = (type, tag, err) => { process.exitCode = 1; if (fatal) return; fatal = true; console.error(tag, err); if (process.listenerCount(type) > 1) { setTimeout(exitFail, 8000).unref(); return; } setImmediate(exitFail); }; process.on('uncaughtException', (err) => fail('uncaughtException', '[uncaughtException]', err)); process.on('unhandledRejection', (err) => fail('unhandledRejection', '[unhandledRejection]', err)); })();`;

const isCi = process.env.GUARD_CI === '1' || process.env.GITHUB_ACTIONS === 'true';
const rawTmpRoot = isCi && process.env.RUNNER_TEMP && fs.existsSync(process.env.RUNNER_TEMP) ? process.env.RUNNER_TEMP : tmpdir();
const baseTmpDir = fs.realpathSync.native(rawTmpRoot);
const directory = await mkdtemp(path.join(baseTmpDir, 'guard-regression-'));
try {
  compileGuardCliShim(path.resolve('dist-electron'));
  const singleMode = Boolean(process.argv[2]);
  const entries = singleMode
    ? [process.argv[2]]
    : ['tests/regression.ts', 'tests/proxyConsensus.ts', 'tests/cliProtectionIntegration.ts', 'tests/updaterIntegration.ts', 'tests/claudeVerificationRecovery.ts', 'tests/appIdentity.ts', 'tests/claudeDesktopEmbeddedCli.ts'];

  const updaterApp = path.join(directory, 'updater-app.cjs');
  const testTlsCertPath = path.join(directory, 'test-tls-ca.pem'), testTlsKeyPath = path.join(directory, 'test-tls-key.pem');
  const anyNeedsTls = entries.some((e) => ['proxyConsensus.ts', 'cliProtectionIntegration.ts'].includes(path.basename(e)));

  await Promise.all([
    build({ entryPoints: ['tests/updaterApp.ts'], outfile: updaterApp, bundle: true, platform: 'node', format: 'cjs', external: ['electron'] }),
    ...(anyNeedsTls ? [(async () => {
      const { certPem, keyPem } = generateSelfSignedTestCert(
        ['claude.ai', 'api.anthropic.com', 'bridge.claudeusercontent.com', 'claude-proxy-verify.invalid', 'ipv4.icanhazip.com', 'checkip.amazonaws.com', 'api.ipify.org', 'cp.cloudflare.com', 'ident.me', 'www.google.com', 'www.google.com.hk', 'notebooklm.google.com', 'notebook.google.com', 'www.youtube.com', 'ipwho.is', 'ipinfo.io', 'api.country.is', 'ipapi.co'],
        ['127.0.0.1']
      );
      await Promise.all([writeFile(testTlsCertPath, certPem, 'utf8'), writeFile(testTlsKeyPath, keyPem, 'utf8')]);
    })()] : []),
    ...entries.map((entry, idx) => build({
      entryPoints: [entry], outfile: path.join(directory, `test-${idx}.cjs`),
      bundle: true, platform: 'node', target: 'node20', format: 'cjs', external: ['electron', 'original-fs'],
      banner: { js: FATAL_BANNER },
    })),
  ]);

  const runEntry = (index, entry, streamOutput) => new Promise((resolve, reject) => {
    const startedAt = Date.now(), needsTls = ['proxyConsensus.ts', 'cliProtectionIntegration.ts'].includes(path.basename(entry));
    const env = {
      ...process.env, GUARD_TEST_NODE: process.execPath, GUARD_TEST_DATA: path.join(directory, `user-data-${index}`), GUARD_UPDATER_TEST_APP: updaterApp,
      ...(needsTls ? { NODE_EXTRA_CA_CERTS: testTlsCertPath, GUARD_TEST_TLS_CERT: testTlsCertPath, GUARD_TEST_TLS_KEY: testTlsKeyPath } : {}),
    };
    delete env.ELECTRON_RUN_AS_NODE;
    const child = spawn(electron, [path.join(directory, `test-${index}.cjs`)], { stdio: streamOutput ? 'inherit' : ['ignore', 'pipe', 'pipe'], env, windowsHide: true });
    const logs = [];
    if (!streamOutput) {
      child.stdout?.on('data', (c) => logs.push(c));
      child.stderr?.on('data', (c) => logs.push(c));
    }
    child.once('error', reject);
    child.once('exit', (code) => {
      if (!streamOutput) {
        const out = Buffer.concat(logs).toString('utf8').trim();
        console.log(`\n=== [${entry}] (${((Date.now() - startedAt) / 1000).toFixed(1)}s, exit=${code ?? 1}) ===\n${out}`);
      }
      resolve(code ?? 1);
    });
  });

  if (singleMode) {
    process.exitCode = await runEntry(0, entries[0], true);
  } else if (isCi) {
    let failedCode = 0;
    for (let idx = 0; idx < entries.length; idx++) {
      console.log(`\n=== [${entries[idx]}] ===`);
      const code = await runEntry(idx, entries[idx], true);
      if (code !== 0) { failedCode = code; break; }
    }
    process.exitCode = failedCode;
  } else {
    let nextIdx = 0, failedCode = 0;
    const worker = async () => {
      while (failedCode === 0 && nextIdx < entries.length) {
        const idx = nextIdx++;
        const code = await runEntry(idx, entries[idx], false);
        if (code !== 0 && failedCode === 0) failedCode = code;
      }
    };
    await Promise.all(Array.from({ length: Math.min(3, entries.length) }, () => worker()));
    process.exitCode = failedCode;
  }
} finally {
  if (path.dirname(path.resolve(directory)) !== path.resolve(baseTmpDir)) throw new Error('测试临时目录超出预期范围');
  await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
