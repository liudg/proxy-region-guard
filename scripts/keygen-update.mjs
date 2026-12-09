import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { rootDir } from './script-utils.mjs';

const keysDir = path.join(rootDir, '.keys');
const privateKeyPath = path.join(keysDir, 'update-signing-private.key');
const publicKeyPath = path.join(keysDir, 'update-signing-public.key');
const manifestTsPath = path.join(rootDir, 'src', 'shared', 'updateManifest.ts');

if (fs.existsSync(privateKeyPath) && !process.argv.includes('--force')) {
  console.error(`⚠️ 私钥文件已存在: ${privateKeyPath}\n如需重新生成并覆盖现有密钥对，请执行: npm run keygen -- --force`);
  process.exit(1);
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const privateDerB64 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const publicDerB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

const msg = Buffer.from('proxy-region-guard-keygen-selftest', 'utf-8');
const sig = crypto.sign(null, msg, privateKey);
if (!crypto.verify(null, msg, crypto.createPublicKey({ key: Buffer.from(publicDerB64, 'base64'), format: 'der', type: 'spki' }), sig)) {
  throw new Error('Ed25519 密钥对自检验签失败');
}

fs.mkdirSync(keysDir, { recursive: true });
fs.writeFileSync(privateKeyPath, `${privateDerB64}\n`, 'utf-8');
fs.writeFileSync(publicKeyPath, `${publicDerB64}\n`, 'utf-8');

if (fs.existsSync(manifestTsPath)) {
  const src = fs.readFileSync(manifestTsPath, 'utf-8');
  const pat = /(export const BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64 =\s*')[^']*(';)/;
  if (!pat.test(src)) throw new Error(`未在 ${manifestTsPath} 中找到 BUILTIN_UPDATE_PUBLIC_KEY_SPKI_B64 常量`);
  fs.writeFileSync(manifestTsPath, src.replace(pat, `$1${publicDerB64}$2`), 'utf-8');
}

console.log(`✅ Ed25519 更新签名密钥对已生成并完成自检！\n🔑 公钥: ${publicDerB64}\n🔒 私钥文件: ${privateKeyPath}`);
