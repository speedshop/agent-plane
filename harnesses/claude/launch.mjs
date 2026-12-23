import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import {
  LOOPBACK_URL_RE,
  isCancelCommand,
  loadRuntimeBrief,
  readSession,
  signalExitCode,
} from '../shared/launch.mjs';

export const ROOT = '/opt/agent-plane';
export const CLAUDE = `${ROOT}/vendor/claude`;
export const GUEST_BIN = process.env.AP_HARNESS_GUEST || '/boot-ap/ap-harness-guest';
export const WORK = `${ROOT}/work`;
export const DATA = '/data';
export const CONFIG = '/config';
export const LOCAL_API_PLACEHOLDER = 'local-bridge-placeholder';
export const MAX_SESSION_TOKEN_BYTES = 8192;
export const MCP_TOOL_TIMEOUT_MS = '600000';

const FIELDS = ['bash', 'read', 'write', 'edit'];
const SAFE_BUILTIN_TOOLS = ['TodoWrite'];
const ALLOWED_SESSION_KEYS = new Set([
  'session_id',
  'sandbox',
  'sandbox_mcp_url',
  'model_id',
  'model_url',
  'mcp_url',
  'mcp_servers',
  'project',
  'repository',
  'thinking_level',
]);
const TOKEN_RE = /^[a-zA-Z0-9_.~+/-]+=*$/;
const VALID_THINKING_LEVELS = new Set(['low', 'medium', 'high', 'max']);

function normalizeThinkingLevel(raw) {
  return typeof raw === 'string' && VALID_THINKING_LEVELS.has(raw) ? raw : null;
}

export function validateLoopbackUrl(raw, label) {
  if (typeof raw !== 'string' || !LOOPBACK_URL_RE.test(raw)) {
    throw new Error(`${label} must be a literal loopback HTTP base URL`);
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${label} must be a literal loopback HTTP base URL`);
  }
  const port = parsed.port === '' ? 80 : Number(parsed.port);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`${label} must be a literal loopback HTTP base URL`);
  }
  return { url: raw, port };
}

export function loadSession() {
  const raw = JSON.parse(readFileSync(`${CONFIG}/session.json`, 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('expected session_id, sandbox, model_id and model_url');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_SESSION_KEYS.has(key)) {
      throw new Error('expected session_id, sandbox, model_id and model_url');
    }
  }
  const session = readSession({ normalizeThinking: normalizeThinkingLevel });
  const { url: modelUrl, port: modelPort } = validateLoopbackUrl(session.modelUrl, 'model_url');
  let mcpUrl = null;
  let mcpPort = null;
  if (session.mcpUrl !== null) {
    const parsedMcp = validateLoopbackUrl(session.mcpUrl, 'mcp_url');
    mcpUrl = parsedMcp.url;
    mcpPort = parsedMcp.port;
  }
  if (raw.project !== undefined && raw.project !== null && (typeof raw.project !== 'string' || raw.project.length > 256)) {
    throw new Error('invalid project');
  }
  if (raw.repository !== undefined && raw.repository !== null && (typeof raw.repository !== 'string' || raw.repository.length > 256)) {
    throw new Error('invalid repository');
  }
  return {
    ...session,
    modelUrl,
    modelPort,
    mcpUrl,
    mcpPort,
  };
}

export function readSessionToken(tokenPath = `${CONFIG}/session.token`) {
  const fd = openSync(tokenPath, fsConstants.O_RDONLY);
  let raw;
  try {
    const buf = Buffer.alloc(MAX_SESSION_TOKEN_BYTES + 2);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    raw = buf.subarray(0, total);
  } finally {
    closeSync(fd);
  }
  if (raw.length > 0 && raw[raw.length - 1] === 0x0a) {
    raw = raw.subarray(0, raw.length - 1);
  }
  if (raw.length === 0 || raw.length > MAX_SESSION_TOKEN_BYTES) {
    throw new Error('invalid sandbox session token');
  }
  const text = raw.toString('latin1');
  if (!TOKEN_RE.test(text)) {
    throw new Error('invalid sandbox session token');
  }
  return text;
}

export function requireLoopback() {
  const names = Object.keys(networkInterfaces());
  if (names.length !== 1 || names[0] !== 'lo') {
    throw new Error('Claude requires a network namespace with only loopback');
  }
}

function ensurePrivateDirectory(parentDir, name, { create = false } = {}) {
  const fullPath = join(parentDir, name);
  if (create) {
    try {
      mkdirSync(fullPath, { mode: 0o700 });
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    }
  }
  let st;
  try {
    st = lstatSync(fullPath);
  } catch (err) {
    if (err?.code === 'ENOENT' && !create) return null;
    throw err;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`${name} must be a non-symlink directory`);
  }
  return fullPath;
}

function writeClaudeConfig(homeDir) {
  const config = {
    hasCompletedOnboarding: true,
    customApiKeyResponses: {
      approved: [LOCAL_API_PLACEHOLDER.slice(-20)],
      rejected: [],
    },
    theme: 'dark',
    projects: {
      [WORK]: { hasTrustDialogAccepted: true },
    },
  };
  const tempName = `.claude.json.${randomBytes(16).toString('hex')}`;
  const tempPath = join(homeDir, tempName);
  const targetPath = join(homeDir, '.claude.json');
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(tempPath, flags, 0o600);
  try {
    writeFileSync(fd, JSON.stringify(config), 'utf8');
    closeSync(fd);
    renameSync(tempPath, targetPath);
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
    }
    try {
      unlinkSync(tempPath);
    } catch {
    }
    throw err;
  }
}

export function prepareState(dataDir, sessionId) {
  const homeDir = ensurePrivateDirectory(dataDir, 'claude', { create: true });
  ensurePrivateDirectory(homeDir, 'tmp', { create: true });
  const projectsDir = ensurePrivateDirectory(homeDir, 'projects', { create: false });
  const projectSlug = WORK.replaceAll('/', '-');
  const projectDir = projectsDir
    ? ensurePrivateDirectory(projectsDir, projectSlug, { create: false })
    : null;
  writeClaudeConfig(homeDir);
  if (!projectDir) {
    return '--session-id';
  }
  const transcriptPath = join(projectDir, `${sessionId}.jsonl`);
  let st;
  try {
    st = lstatSync(transcriptPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return '--session-id';
    throw err;
  }
  if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1) {
    throw new Error('session transcript must be an unaliased regular file');
  }
  return '--resume';
}

export function buildClaudeEnv(home, tmp, modelUrl, { enableSkills = false } = {}) {
  const env = {
    ANTHROPIC_API_KEY: LOCAL_API_PLACEHOLDER,
    ANTHROPIC_BASE_URL: modelUrl,
    CLAUDE_CODE_DISABLE_BUNDLED_SKILLS: '1',
    CLAUDE_CODE_DISABLE_CLAUDE_MDS: '1',
    CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING: '1',
    CLAUDE_CODE_DISABLE_FILE_MENTIONS: '1',
    CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS: '1',
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
    CLAUDE_CODE_DISABLE_SHELL_HEAD_START: '1',
    CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT: MCP_TOOL_TIMEOUT_MS,
    CLAUDE_CODE_SKIP_PLUGIN_MCP_BUNDLES: '1',
    CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS: '1',
    CLAUDE_CODE_TMPDIR: String(tmp),
    CLAUDE_CONFIG_DIR: String(home),
    DISABLE_AUTOUPDATER: '1',
    DISABLE_ERROR_REPORTING: '1',
    DISABLE_TELEMETRY: '1',
    ENABLE_TOOL_SEARCH: 'false',
    HOME: String(home),
    LANG: 'C.UTF-8',
    MCP_TOOL_TIMEOUT: MCP_TOOL_TIMEOUT_MS,
    PATH: '/nonexistent',
    SHELL: '/nonexistent',
    TERM: 'xterm-256color',
    TMPDIR: String(tmp),
  };
  if (!enableSkills) {
    env.CLAUDE_CODE_DISABLE_ATTACHMENTS = '1';
  }
  return env;
}

function startBridge(sandboxMcpUrl = null) {
  if (!sandboxMcpUrl) {
    readSessionToken();
  }
  const path = `/${randomBytes(24).toString('base64url')}`;
  const args = ['sandbox-mcp', '--http', path, '--parent-pid', String(process.pid)];
  if (sandboxMcpUrl) {
    args.push('--mcp-url', sandboxMcpUrl);
  }
  const proc = spawn(
    GUEST_BIN,
    args,
    { stdio: ['ignore', 'pipe', 'ignore'] },
  );

  return new Promise((resolve, reject) => {
    let buf = '';
    let settled = false;

    const fail = () => {
      if (settled) return;
      settled = true;
      try {
        proc.kill('SIGKILL');
      } catch {
      }
      reject(new Error('sandbox-mcp bridge failed to report listen port'));
    };

    proc.on('error', fail);
    proc.on('exit', fail);
    proc.stdout.on('data', chunk => {
      if (settled) return;
      buf += chunk.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      const line = buf.slice(0, nl).trim();
      const port = Number(line);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        fail();
        return;
      }
      settled = true;
      proc.stdout.destroy();
      resolve({ port, url: `http://127.0.0.1:${port}${path}`, proc });
    });
  });
}

function buildSpawnCommand(claudeArgs, ports, { pdeathsig = false } = {}) {
  if (existsSync(GUEST_BIN)) {
    const confineArgs = [
      'confine-exec',
      ...(pdeathsig ? ['--parent-pid', String(process.pid)] : []),
      '--claude',
      CLAUDE,
      '--work',
      WORK,
      '--data',
      DATA,
      ...ports.flatMap(port => ['--allow-port', String(port)]),
      '--',
      CLAUDE,
      ...claudeArgs,
    ];
    return { command: GUEST_BIN, args: confineArgs };
  }
  return { command: CLAUDE, args: claudeArgs };
}

function runStreamJsonSupervisor(claudeArgs, env, ports, bridgeProc) {
  const { command, args } = buildSpawnCommand(claudeArgs, ports, { pdeathsig: true });
  const proc = spawn(command, args, {
    cwd: WORK,
    env,
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, () => {
      try {
        proc.kill(sig);
      } catch {
      }
    });
  }

  let inFlight = false;
  let cancelling = false;
  let activeInvocationId = null;
  let interruptSeq = 0;
  let awaitingControlId = null;
  let stdinEof = false;
  let controlTimer = null;
  const pending = [];

  const writeChild = objOrLine => {
    if (!proc.stdin || proc.stdin.destroyed || proc.stdin.writableEnded) return;
    const payload =
      typeof objOrLine === 'object' && objOrLine !== null
        ? `${JSON.stringify(objOrLine)}\n`
        : `${String(objOrLine).replace(/\r?\n$/, '')}\n`;
    try {
      proc.stdin.write(payload);
    } catch {
    }
  };

  const sendInterrupt = () => {
    interruptSeq += 1;
    writeChild({
      type: 'control_request',
      request_id: `ap-interrupt-${interruptSeq}`,
      request: { subtype: 'interrupt' },
    });
  };

  const dropPendingPrompts = () => {
    for (let i = pending.length - 1; i >= 0; i -= 1) {
      const item = pending[i];
      if (item && typeof item === 'object' && item.type === 'user') {
        pending.splice(i, 1);
      }
    }
  };

  const clearControlWait = expectedId => {
    if (expectedId !== undefined && awaitingControlId !== expectedId) return;
    awaitingControlId = null;
    if (controlTimer !== null) {
      clearTimeout(controlTimer);
      controlTimer = null;
    }
    flushPending();
  };

  const flushPending = () => {
    while (!inFlight && awaitingControlId === null && pending.length > 0) {
      const item = pending.shift();
      if (item && typeof item === 'object' && item.type === 'user') {
        inFlight = true;
        cancelling = false;
        activeInvocationId =
          typeof item.ap_invocation_id === 'string' && item.ap_invocation_id
            ? item.ap_invocation_id
            : null;
        const forwarded = { ...item };
        delete forwarded.ap_invocation_id;
        writeChild(forwarded);
        return;
      }
      if (
        item &&
        typeof item === 'object' &&
        item.type === 'control_request' &&
        item.request &&
        typeof item.request === 'object' &&
        item.request.subtype === 'set_model'
      ) {
        const reqId = item.request_id || 'ap-set-model';
        awaitingControlId = reqId;
        writeChild(item);
        controlTimer = setTimeout(() => clearControlWait(reqId), 15_000);
        controlTimer.unref();
        return;
      }
      writeChild(item);
    }
    if (!inFlight && awaitingControlId === null && pending.length === 0 && stdinEof) {
      if (proc.stdin && !proc.stdin.destroyed && !proc.stdin.writableEnded) {
        try {
          proc.stdin.end();
        } catch {
        }
      }
    }
  };

  const stdoutRl = createInterface({ input: proc.stdout, crlfDelay: Infinity });
  stdoutRl.on('line', raw => {
    const text = raw.trim();
    if (!text) return;
    let ev = null;
    try {
      ev = JSON.parse(text);
    } catch {
      ev = null;
    }

    if (cancelling) {
      if (ev && typeof ev === 'object' && ev.type === 'result') {
        inFlight = false;
        cancelling = false;
        activeInvocationId = null;
        flushPending();
      }
      return;
    }

    let outLine;
    if (activeInvocationId && ev && typeof ev === 'object') {
      ev.ap_invocation_id = activeInvocationId;
      outLine = `${JSON.stringify(ev)}\n`;
    } else {
      outLine = `${text}\n`;
    }

    if (ev && typeof ev === 'object' && ev.type === 'control_response') {
      const resp = ev.response && typeof ev.response === 'object' ? ev.response : {};
      const respId = resp.request_id ?? ev.request_id ?? null;
      if (resp.subtype === 'error') {
        process.stderr.write(`claude launcher: control_response error: ${resp.error}\n`);
      }
      if (awaitingControlId !== null && (respId === null || respId === awaitingControlId)) {
        clearControlWait(awaitingControlId);
      }
    }

    if (ev && typeof ev === 'object' && ev.type === 'result') {
      inFlight = false;
      activeInvocationId = null;
      flushPending();
    }

    try {
      process.stdout.write(outLine);
    } catch {
    }
  });

  const stdinRl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  stdinRl.on('line', rawLine => {
    const trimmed = rawLine.trim();
    if (!trimmed) return;
    let cmd = null;
    try {
      cmd = JSON.parse(trimmed);
    } catch {
      cmd = null;
    }

    if (isCancelCommand(cmd)) {
      dropPendingPrompts();
      if (inFlight && !cancelling) {
        cancelling = true;
        sendInterrupt();
      }
      return;
    }

    if (cmd && typeof cmd === 'object' && cmd.type === 'user') {
      dropPendingPrompts();
      pending.push(cmd);
      if (inFlight) {
        if (!cancelling) {
          cancelling = true;
          sendInterrupt();
        }
      } else {
        flushPending();
      }
      return;
    }

    if (inFlight || awaitingControlId !== null || pending.length > 0) {
      pending.push(cmd && typeof cmd === 'object' ? cmd : trimmed);
    } else if (
      cmd &&
      typeof cmd === 'object' &&
      cmd.type === 'control_request' &&
      cmd.request &&
      typeof cmd.request === 'object' &&
      cmd.request.subtype === 'set_model'
    ) {
      pending.push(cmd);
      flushPending();
    } else {
      writeChild(cmd && typeof cmd === 'object' ? cmd : trimmed);
    }
  });

  stdinRl.on('close', () => {
    stdinEof = true;
    flushPending();
  });

  proc.on('close', (code, signal) => {
    if (controlTimer !== null) clearTimeout(controlTimer);
    if (bridgeProc) {
      try {
        bridgeProc.kill('SIGKILL');
      } catch {
      }
    }
    process.exit(code ?? signalExitCode(signal));
  });
}

function acquireDataLockOrReexec() {
  if (process.env.AP_CLAUDE_LOCKED === '1') {
    return false;
  }
  const flock = spawn(
    '/usr/bin/flock',
    [
      '--exclusive',
      '--nonblock',
      '--conflict-exit-code',
      '75',
      '--no-fork',
      DATA,
      process.execPath,
      ...process.argv.slice(1),
    ],
    {
      env: { ...process.env, AP_CLAUDE_LOCKED: '1' },
      stdio: 'inherit',
    },
  );
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, () => {
      try {
        flock.kill(sig);
      } catch {
      }
    });
  }
  flock.on('error', err => {
    process.stderr.write(`claude launcher: ${err.message}\n`);
    process.exit(1);
  });
  flock.on('close', (code, signal) => {
    if (code === 75) {
      process.stderr.write('claude launcher: another Claude process is writing to /data\n');
      process.exit(1);
    }
    process.exit(code ?? signalExitCode(signal));
  });
  return true;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 1 || (args[0] !== 'tui' && args[0] !== 'stream-json')) {
    throw new Error('usage: launcher [tui|stream-json]; stream-json reads a plain prompt from stdin');
  }
  const mode = args[0];
  if (typeof process.geteuid === 'function' && process.geteuid() === 0) {
    throw new Error('Claude must run as an unprivileged user');
  }
  requireLoopback();
  process.umask(0o077);

  const session = loadSession();
  if (acquireDataLockOrReexec()) {
    return;
  }

  const identity = prepareState(DATA, session.sessionId);
  const home = join(DATA, 'claude');
  const tmp = join(home, 'tmp');
  const mcp = { mcpServers: {} };
  const ports = [session.modelPort];
  const allowedTools = [...SAFE_BUILTIN_TOOLS];
  let bridgeProc = null;

  if (session.sandbox) {
    const bridge = await startBridge(session.sandboxMcpUrl);
    bridgeProc = bridge.proc;
    ports.push(bridge.port);
    mcp.mcpServers.sandbox = { type: 'http', url: bridge.url };
    for (const field of FIELDS) {
      allowedTools.push(`mcp__sandbox__${field}`);
    }
    if (session.sandboxMcpUrl) {
      allowedTools.push('mcp__sandbox__read_tool_output');
    }
  }

  if (session.mcpUrl !== null) {
    ports.push(session.mcpPort);
    if (session.mcpServers.length > 0) {
      const base = session.mcpUrl.replace(/\/+$/, '');
      for (const name of session.mcpServers) {
        mcp.mcpServers[name] = { type: 'http', url: `${base}/${name}` };
        allowedTools.push(`mcp__${name}__*`);
      }
    } else {
      mcp.mcpServers['agent-plane'] = { type: 'http', url: session.mcpUrl };
      allowedTools.push('mcp__agent-plane__*');
    }
  }

  const promptParts = [
    loadRuntimeBrief({ sandbox: session.sandbox, harness: 'claude', configDir: CONFIG }),
  ];

  if (session.project || session.repository) {
    const ctxLines = ['<workspace_context>'];
    if (session.project) ctxLines.push(`Project: ${session.project}`);
    if (session.repository) ctxLines.push(`Repository: ${session.repository}`);
    ctxLines.push('</workspace_context>');
    promptParts.push(ctxLines.join('\n'));
  }

  const agentsMdPath = join(CONFIG, 'AGENTS.md');
  if (existsSync(agentsMdPath)) {
    const agentsText = readFileSync(agentsMdPath, 'utf8').trim();
    if (agentsText) promptParts.push(agentsText);
  }

  const skillsDir = join(CONFIG, 'skills');
  const skillEntries = existsSync(skillsDir) ? readdirSync(skillsDir).sort() : [];
  const hasTemplateSkills = skillEntries.length > 0;
  const builtinTools = [...SAFE_BUILTIN_TOOLS];
  const pluginDir = join(home, 'template-skills-plugin');
  if (lstatSync(pluginDir, { throwIfNoEntry: false })?.isDirectory()) {
    chmodSync(pluginDir, 0o700);
    for (const sub of readdirSync(pluginDir, { recursive: true, withFileTypes: true })) {
      if (sub.isDirectory()) chmodSync(join(sub.parentPath, sub.name), 0o700);
    }
  }
  rmSync(pluginDir, { recursive: true, force: true });
  if (hasTemplateSkills) {
    builtinTools.push('Skill');
    allowedTools.push('Skill');
    const pluginMetaDir = join(pluginDir, '.claude-plugin');
    const targetSkills = join(pluginDir, 'skills');
    mkdirSync(pluginMetaDir, { recursive: true, mode: 0o700 });
    mkdirSync(targetSkills, { recursive: true, mode: 0o700 });
    writeFileSync(join(pluginMetaDir, 'plugin.json'), '{"name":"ap"}\n', { mode: 0o600 });
    for (const entry of skillEntries) {
      cpSync(join(skillsDir, entry), join(targetSkills, entry), { recursive: true });
    }
  }

  const prompt = promptParts.join('\n\n');
  const claudeArgs = [
    '--restricted',
    '--tools',
    builtinTools.join(','),
    '--strict-mcp-config',
    '--mcp-config',
    JSON.stringify(mcp),
    '--setting-sources',
    '',
  ];
  if (hasTemplateSkills) {
    claudeArgs.push('--plugin-dir', pluginDir);
  } else {
    claudeArgs.push('--disable-slash-commands');
  }
  claudeArgs.push(
    '--permission-mode',
    'dontAsk',
    '--model',
    session.modelId,
    '--append-system-prompt',
    prompt,
  );
  if (session.thinkingLevel) {
    claudeArgs.push('--effort', session.thinkingLevel);
  }
  claudeArgs.push(identity, session.sessionId);
  if (allowedTools.length > 0) {
    claudeArgs.push('--allowedTools', allowedTools.join(','));
  }
  if (mode === 'stream-json') {
    claudeArgs.push(
      '--print',
      '--verbose',
      '--include-partial-messages',
      '--input-format',
      'stream-json',
      '--output-format',
      'stream-json',
    );
  }

  const env = buildClaudeEnv(home, tmp, session.modelUrl, { enableSkills: hasTemplateSkills });
  if (mode === 'stream-json') {
    runStreamJsonSupervisor(claudeArgs, env, ports, bridgeProc);
    return;
  }

  const { command, args: spawnArgs } = buildSpawnCommand(claudeArgs, ports, { pdeathsig: true });
  const child = spawn(command, spawnArgs, {
    cwd: WORK,
    env,
    stdio: 'inherit',
  });
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, () => {
      try {
        child.kill(sig);
      } catch {
      }
    });
  }
  child.on('close', (code, signal) => {
    if (bridgeProc) {
      try {
        bridgeProc.kill('SIGKILL');
      } catch {
      }
    }
    process.exit(code ?? signalExitCode(signal));
  });
}

const isEntrypoint =
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main().catch(err => {
    process.stderr.write(`claude launcher: ${err?.message || err}\n`);
    process.exit(1);
  });
}
