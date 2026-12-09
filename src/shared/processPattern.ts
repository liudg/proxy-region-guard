export type PatternMode = 'wildcard' | 'regex';
export interface PatternInspection { valid: boolean; normalized: string; mode: PatternMode; regex?: RegExp; error?: string; }

const SLASH_REGEX_RE = /^\/(.+)\/([a-zA-Z]*)$/;
const EXPLICIT_REGEX_RE = /^\^|\$$|[|\\]|\[[^\]]+\]/;

export const CRITICAL_SYSTEM_PROCESSES = [
  'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe', 'svchost.exe',
  'winlogon.exe', 'explorer.exe', 'dwm.exe', 'conhost.exe', 'sihost.exe', 'taskhostw.exe',
  'spoolsv.exe', 'fontdrvhost.exe', 'tasklist.exe', 'taskkill.exe', 'reg.exe', 'tzutil.exe', 'powershell.exe', 'cmd.exe',
] as const;

export function inspectProcessPattern(input: string): PatternInspection {
  let normalized = input.trim().replace(/^["']+|["']+$/g, '').trim();
  if (!normalized) return { valid: false, normalized, mode: 'wildcard', error: '请输入进程名或匹配规则' };

  if (!SLASH_REGEX_RE.test(normalized) && (/^[a-zA-Z]:[\\/]/.test(normalized) || /^\\\\[^\\]/.test(normalized) || /^\.{1,2}[\\/]/.test(normalized) || (!normalized.startsWith('/') && normalized.includes('/')))) {
    const basename = normalized.split(/[\\/]+/).filter(Boolean).pop();
    if (basename) normalized = basename.trim();
  }

  let mode: PatternMode = 'wildcard';
  let compiled: RegExp;
  const slashMatch = normalized.match(SLASH_REGEX_RE);
  if (slashMatch) {
    mode = 'regex';
    const safeFlags = Array.from(new Set(((slashMatch[2] || '').replace(/[gy]/g, '') + 'i').split(''))).join('');
    try { compiled = new RegExp(slashMatch[1], safeFlags); }
    catch (err) { return { valid: false, normalized, mode: 'regex', error: `正则表达式语法错误: ${err instanceof Error ? err.message : String(err)}` }; }
  } else if (EXPLICIT_REGEX_RE.test(normalized)) {
    mode = 'regex';
    try { compiled = new RegExp(normalized, 'i'); }
    catch (err) { return { valid: false, normalized, mode: 'regex', error: `正则表达式语法错误: ${err instanceof Error ? err.message : String(err)}` }; }
  } else {
    if (!/[a-zA-Z0-9\u4e00-\u9fa5]/.test(normalized)) {
      return { valid: false, normalized, mode: 'wildcard', error: '规则缺少有效进程名字符或范围过大，请限定具体应用名称，如 claude*.exe' };
    }
    const escaped = normalized.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    const hasExt = /\.[a-z0-9]{1,8}$/i.test(normalized) || normalized.endsWith('*') || normalized.endsWith('?');
    try { compiled = new RegExp(hasExt ? `^(?:${escaped})$` : `^(?:${escaped})(?:\\.exe)?$`, 'i'); }
    catch (err) { return { valid: false, normalized, mode: 'wildcard', error: `规则解析失败: ${err instanceof Error ? err.message : String(err)}` }; }
  }

  const hitCritical = CRITICAL_SYSTEM_PROCESSES.find((proc) => compiled.test(proc));
  if (hitCritical) return { valid: false, normalized, mode, error: `规则匹配范围过大（会误伤系统关键进程 ${hitCritical}），请限定具体应用名称，如 claude*.exe` };
  return { valid: true, normalized, mode, regex: compiled };
}

export function compileValidPatterns(patterns: string[]): Array<{ raw: string; regex: RegExp }> {
  const out: Array<{ raw: string; regex: RegExp }> = [];
  for (const p of patterns) {
    const info = inspectProcessPattern(p);
    if (info.valid && info.regex) out.push({ raw: info.normalized, regex: info.regex });
  }
  return out;
}
