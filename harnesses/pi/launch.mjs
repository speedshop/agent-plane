import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createInterface } from 'node:readline';

const modes = new Set(['tui', 'rpc']);
const blockedRpcCommands = new Set(['export_html', 'switch_session', 'new_session', 'fork', 'clone', 'set_model']);
const [mode = 'tui', ...extra] = process.argv.slice(2);
const notifyEditor = mode === 'tui' && extra.length === 1 && extra[0] === '--notify-editor';
if (!modes.has(mode) || (extra.length && !notifyEditor) ||
    (mode === 'tui' && (!process.stdin.isTTY || !process.stdout.isTTY))) {
  console.error('Usage: hosted Pi [tui|rpc]; tui requires a terminal');
  process.exit(2);
}

process.umask(0o077);
const runtime = mkdtempSync('/tmp/hosted-pi-');
const child = spawn('/usr/bin/flock', [
  '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.pi.lock',
  '/usr/local/bin/node', '--permission', '--allow-net',
  '--allow-fs-read=/app', '--allow-fs-read=/work', '--allow-fs-read=/data',
  '--allow-fs-read=/.agents/skills', '--allow-fs-read=/.git',
  '--allow-fs-read=/config/session.json', '--allow-fs-read=/config/session.token',
  '--allow-fs-read=/config/AGENTS.md', '--allow-fs-read=/config/skills',
  `--allow-fs-read=${runtime}`, `--allow-fs-write=${runtime}`, '--allow-fs-write=/data',
  '/app/run-pi.mjs', mode,
], {
  cwd: '/work',
  env: {
    HOME: runtime,
    TMPDIR: runtime,
    XDG_CACHE_HOME: runtime,
    XDG_CONFIG_HOME: runtime,
    PATH: '/nonexistent',
    TERM: 'xterm-256color',
    LANG: 'C.UTF-8',
    PI_CODING_AGENT_DIR: runtime,
    ...(notifyEditor ? { AP_NOTIFY_EDITOR: '1' } : {}),
    PI_OFFLINE: '1',
    PI_SKIP_VERSION_CHECK: '1',
    PI_TELEMETRY: '0',
    NODE_DISABLE_COMPILE_CACHE: '1',
  },
  stdio: mode === 'rpc' ? ['pipe', 'pipe', 'inherit'] : 'inherit',
});

const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
for (const signal of signals) process.on(signal, () => child.kill(signal));

let input;
if (mode === 'rpc') {
  const output = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const writeRpc = line => {
    if (!process.stdout.write(`${line}\n`)) output.pause();
  };
  output.on('line', writeRpc);
  process.stdout.on('drain', () => output.resume());
  input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  input.on('line', line => {
    let command;
    try {
      command = JSON.parse(line);
    } catch {
      command = undefined;
    }
    if (blockedRpcCommands.has(command?.type)) {
      writeRpc(JSON.stringify({
        type: 'response', id: command.id, command: command.type, success: false,
        error: 'Command disabled in hosted Pi',
      }));
      return;
    }
    if (!child.stdin.write(`${line}\n`)) input.pause();
  });
  input.on('close', () => child.stdin.end());
  child.stdin.on('drain', () => input.resume());
  child.stdin.on('error', error => {
    if (error.code !== 'EPIPE') console.error(`Hosted Pi RPC input: ${error.message}`);
    input.close();
  });
}

child.on('error', error => console.error(`Cannot start hosted Pi: ${error.message}`));
child.on('close', (code, signal) => {
  input?.close();
  process.stdin.pause();
  rmSync(runtime, { recursive: true, force: true });
  if (code === 75) console.error('Hosted Pi data directory already has an active writer');
  process.exitCode = code ?? (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
});
