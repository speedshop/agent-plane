import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

import { modelApi } from './model-profiles.mjs';

const modes = new Set(['tui', 'rpc']);
const blockedRpcCommands = new Set(['export_html', 'switch_session', 'new_session', 'fork', 'clone']);
const MODEL_ID_RE = /^[\x21-\x7e]{1,256}$/;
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
  '/usr/local/bin/node', '--permission', '--allow-net', '--allow-worker',
  '--allow-fs-read=/app', '--allow-fs-read=/work', '--allow-fs-read=/data',
  '--allow-fs-read=/.agents/skills', '--allow-fs-read=/.git',
  '--allow-fs-read=/config',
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
  const profiles = JSON.parse(readFileSync('/config/session.json', 'utf8')).model_profiles ?? {};
  const output = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const writeRpc = line => {
    if (!process.stdout.write(`${line}\n`)) output.pause();
  };
  let inFlight = false;
  let cancelling = false;
  let activeInvocationId = null;
  const pendingCommands = [];

  const sendToChild = rawLine => {
    if (!child.stdin.write(`${rawLine}\n`)) input?.pause();
  };

  const forwardCommand = command => {
    const copy = { ...command };
    delete copy.ap_invocation_id;
    if (copy.type === 'set_model') {
      const targetModel = typeof copy.modelId === 'string'
        ? copy.modelId
        : (typeof copy.model === 'string' ? copy.model : '');
      if (!MODEL_ID_RE.test(targetModel)) {
        writeRpc(JSON.stringify({
          type: 'response', id: copy.id, command: 'set_model', success: false,
          error: 'Invalid modelId for set_model',
        }));
        return;
      }
      const known = Object.hasOwn(profiles, targetModel);
      const api = modelApi(targetModel, profiles[targetModel]);
      if (!known) writeFileSync(`${runtime}/active-model`, targetModel, 'utf8');
      sendToChild(JSON.stringify({
        ...(copy.id !== undefined ? { id: copy.id } : {}),
        type: 'set_model',
        provider: `agent-plane-${api}`,
        modelId: known ? targetModel : `__dynamic_${api}__`,
      }));
      return;
    }
    sendToChild(JSON.stringify(copy));
  };

  const dropPendingPrompts = () => {
    for (let i = pendingCommands.length - 1; i >= 0; i -= 1) {
      if (pendingCommands[i]?.command?.type === 'prompt') {
        pendingCommands.splice(i, 1);
      }
    }
  };

  const flushPending = () => {
    while (!inFlight && pendingCommands.length > 0) {
      const next = pendingCommands.shift();
      if (next.command?.type === 'prompt') {
        inFlight = true;
        cancelling = false;
        activeInvocationId = typeof next.command.ap_invocation_id === 'string'
          ? next.command.ap_invocation_id
          : null;
        forwardCommand(next.command);
        break;
      }
      if (next.command) {
        forwardCommand(next.command);
      } else {
        sendToChild(next.raw);
      }
    }
  };

  output.on('line', line => {
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      ev = undefined;
    }
    if (cancelling) {
      if (ev?.type === 'agent_end') {
        inFlight = false;
        cancelling = false;
        activeInvocationId = null;
        flushPending();
      }
      return;
    }
    if (activeInvocationId && ev && typeof ev === 'object') {
      writeRpc(JSON.stringify({ ...ev, ap_invocation_id: activeInvocationId }));
    } else {
      writeRpc(line);
    }
    if (ev?.type === 'agent_end') {
      inFlight = false;
      activeInvocationId = null;
      flushPending();
    }
  });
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
    if (command?.type === 'ap_cancel' || command?.type === 'cancel' || command?.type === 'abort') {
      dropPendingPrompts();
      if (inFlight) {
        if (!cancelling) {
          cancelling = true;
          sendToChild(JSON.stringify({ type: 'abort' }));
        }
      }
      return;
    }
    if (command?.type === 'prompt') {
      dropPendingPrompts();
      if (inFlight) {
        pendingCommands.push({ command, raw: line });
        if (!cancelling) {
          cancelling = true;
          sendToChild(JSON.stringify({ type: 'abort' }));
        }
        return;
      }
      pendingCommands.push({ command, raw: line });
      flushPending();
      return;
    }
    if (inFlight || pendingCommands.length > 0) {
      pendingCommands.push({ command, raw: line });
      return;
    }
    if (command) {
      forwardCommand(command);
    } else {
      sendToChild(line);
    }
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
