export const PRESET_DEDICATED_CLI_COMMANDS = ['codex', 'gemini', 'agy'] as const;

const FORBIDDEN_DEDICATED_CLI_COMMANDS = new Set<string>([
  'claude',
  'claude-desktop',
  'claude-code',
  'cmd',
  'powershell',
  'pwsh',
  'wt',
  'conhost',
  'explorer',
  'taskkill',
  'tasklist',
  'reg',
  'regedit',
  'sc',
  'schtasks',
  'net',
  'netsh',
  'where',
  'whoami',
  'fltmc',
  'tzutil',
  'wmic',
  'rundll32',
  'msiexec',
  'tar',
  'curl',
  'ssh',
  'scp',
  'git',
  'node',
  'npm',
  'npx',
  'pnpm',
  'pnpx',
  'yarn',
  'bun',
  'bunx',
  'deno',
  'python',
  'python3',
  'py',
  'pip',
  'pip3',
  'uv',
  'uvx',
  'cargo',
  'rustc',
  'go',
  'dotnet',
  'csc',
  'java',
  'javaw',
  'electron',
  'guard-mihomo',
  'verge-mihomo',
  'verge-mihomo-alpha',
  'mihomo',
  'clash',
  'clash-verge',
  'sing-box',
  'xray',
  'v2ray',
  'proxy-region-guard',
  '代理地区卫士',
  'antigravity',
]);

export function normalizeCliCommandName(raw: string): string {
  let trimmed = raw.trim().toLowerCase();
  for (const ext of ['.exe', '.cmd', '.bat', '.com', '.ps1']) {
    if (trimmed.endsWith(ext) && trimmed.length > ext.length) {
      trimmed = trimmed.slice(0, -ext.length);
      break;
    }
  }
  return trimmed;
}

export function validateDedicatedCliCommand(
  raw: string
): { ok: true; command: string } | { ok: false; error: string } {
  const normalized = normalizeCliCommandName(raw);
  if (!normalized) {
    return { ok: false, error: '请输入 CLI 命令名称（如 aider、opencode）' };
  }
  if (normalized.includes('\\') || normalized.includes('/') || normalized.includes(':')) {
    return { ok: false, error: '仅需填写命令名（无需包含路径），例如 codex' };
  }
  if (!/^[a-z0-9][a-z0-9._-]{0,47}$/.test(normalized)) {
    return { ok: false, error: '命令名仅允许包含字母、数字、点、下划线与连字符' };
  }
  if (
    normalized === 'claude' ||
    normalized === 'claude-desktop' ||
    normalized === 'claude-code' ||
    normalized.startsWith('claude-')
  ) {
    return {
      ok: false,
      error: 'Claude 相关命令必须受三重锁区保护，请在「Claude 守护」页面开启终端接管',
    };
  }
  if (FORBIDDEN_DEDICATED_CLI_COMMANDS.has(normalized)) {
    return {
      ok: false,
      error: `禁止接管系统或基础运行时命令 "${normalized}"，请仅添加 Agent CLI 命令`,
    };
  }
  return { ok: true, command: normalized };
}

export function sanitizeDedicatedCliCommandList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string') continue;
    const check = validateDedicatedCliCommand(entry);
    if (!check.ok) continue;
    if (!seen.has(check.command)) {
      seen.add(check.command);
      result.push(check.command);
    }
  }
  return result;
}
