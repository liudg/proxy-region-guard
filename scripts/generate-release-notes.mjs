import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { getArgValue, loadUpdateManifestModuleSync, rootDir } from './script-utils.mjs';

const { parseSemver, compareSemver } = loadUpdateManifestModuleSync();
const runGit = (args) => {
  try { return execFileSync('git', args, { cwd: rootDir, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); }
  catch { return ''; }
};

const currentTag = getArgValue('--tag') || runGit(['describe', '--tags', '--exact-match', 'HEAD']);
const outPath = getArgValue('--out') || path.join(rootDir, 'release', 'release-notes.md');
const rawTags = runGit(['-c', 'versionsort.suffix=-', 'tag', '--list', 'v*', '--merged', 'HEAD']) || runGit(['-c', 'versionsort.suffix=-', 'tag', '--list', 'v*']);
const sortedTags = rawTags.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && parseSemver(s)).sort((a, b) => compareSemver(b, a));

const prevTag = currentTag && parseSemver(currentTag)
  ? (sortedTags.find((t) => t !== currentTag && compareSemver(t, currentTag) < 0) || '')
  : (sortedTags[0] || '');

const rawCommits = prevTag
  ? runGit(['log', `${prevTag}..HEAD`, '--no-merges', '--pretty=format:%s (%h)'])
  : runGit(['log', '-n', '20', '--no-merges', '--pretty=format:%s (%h)']);

const feats = [], fixes = [], others = [];
for (const line of rawCommits.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^chore\(release\):/i.test(l))) {
  if (/^feat(\(.+?\))?[!:]\s*/i.test(line)) feats.push(line.replace(/^feat(\(.+?\))?[!:]\s*/i, ''));
  else if (/^fix(\(.+?\))?[!:]\s*/i.test(line)) fixes.push(line.replace(/^fix(\(.+?\))?[!:]\s*/i, ''));
  else others.push(line);
}

const sections = [
  feats.length ? '### ✨ 新增特性\n' + feats.map((s) => `- ${s}`).join('\n') : '',
  fixes.length ? '### 🐛 问题修复与优化\n' + fixes.map((s) => `- ${s}`).join('\n') : '',
  others.length ? '### 🔧 其他变更\n' + others.map((s) => `- ${s}`).join('\n') : '',
].filter(Boolean);
if (!sections.length) sections.push('- 常规稳定性维护与离线 GeoIP 数据库同步更新');

fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
fs.writeFileSync(path.resolve(outPath), sections.join('\n\n') + '\n', 'utf-8');
console.log(`📝 已生成版本更新说明 (基准: ${prevTag || '初始版本'}) -> ${outPath}`);
