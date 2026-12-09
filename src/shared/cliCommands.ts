export const CLAUDE_CLI_COMMANDS = ['claude', 'claude-code'] as const;
export const ANTIGRAVITY_CLI_COMMAND = 'agy' as const;

export function normalizeCliCommandName(raw: string): string {
  const t = raw.trim().toLowerCase();
  for (const ext of ['.exe', '.cmd', '.bat', '.com', '.ps1']) {
    if (t.endsWith(ext) && t.length > ext.length) return t.slice(0, -ext.length);
  }
  return t;
}
