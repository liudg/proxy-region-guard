import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { rootDir } from './script-utils.mjs';

const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;
delete env.VITE_DEV_SERVER_URL;

spawn(createRequire(import.meta.url)('electron'), ['.'], { cwd: rootDir, env, stdio: 'inherit', shell: false })
  .on('exit', (code) => process.exit(code ?? 0));
