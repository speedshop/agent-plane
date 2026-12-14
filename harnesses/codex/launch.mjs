import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MODES = new Set(['tui', 'rpc', 'stream-json']);
const MODEL_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOOPBACK_URL_RE = /^http:\/\/(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:\/[A-Za-z0-9_./~-]*)?$/;
const LOCAL_API_PLACEHOLDER = 'local-bridge-placeholder';

const [mode = 'tui', ...extra] = process.argv.slice(2);
if (
  !MODES.has(mode) ||
  extra.length > 0 ||
  (mode === 'tui' && (!process.stdin.isTTY || !process.stdout.isTTY))
) {
  console.error('Usage: hosted Codex [tui|rpc|stream-json]; tui requires a terminal');
  process.exit(2);
}

function readSession() {
  const raw = JSON.parse(readFileSync('/config/session.json', 'utf8'));
  if (!raw || typeof raw !== 'object') {
    throw new Error('invalid session.json');
  }
  const { session_id: sessionId, sandbox, model_id: modelId, model_url: modelUrl } = raw;
  if (typeof sessionId !== 'string' || !UUID_RE.test(sessionId)) {
    throw new Error('session_id must be a canonical UUID');
  }
  if (typeof sandbox !== 'boolean') {
    throw new Error('sandbox must be boolean');
  }
  if (typeof modelId !== 'string' || !MODEL_ID_RE.test(modelId)) {
    throw new Error('invalid model_id');
  }
  if (typeof modelUrl !== 'string' || !LOOPBACK_URL_RE.test(modelUrl)) {
    throw new Error('model_url must be a literal loopback HTTP base URL');
  }
  return { sessionId, sandbox, modelId, modelUrl };
}

function buildConfigToml(modelUrl, enableSandboxMcp) {
  const lines = [
    'approval_policy = "never"',
    'sandbox_mode = "read-only"',
    'model_provider = "agent_plane"',
    '',
    '[features]',
    'shell_tool = false',
    'unified_exec = false',
    'daemon_auto_start = false',
    '',
    '[model_providers.agent_plane]',
    'name = "Agent Plane Model Gateway"',
    `base_url = ${JSON.stringify(modelUrl)}`,
    'env_key = "OPENAI_API_KEY"',
    'wire_api = "chat"',
  ];
  if (enableSandboxMcp) {
    lines.push(
      '',
      '[mcp_servers.sandbox]',
      'command = "/usr/local/bin/node"',
      'args = ["/app/sandbox-mcp.mjs"]',
    );
  }
  return `${lines.join('\n')}\n`;
}

process.umask(0o077);
const session = readSession();
const hasSandboxToken = session.sandbox && existsSync('/config/session.token');

const codexStateDir = '/data/codex';
mkdirSync(codexStateDir, { recursive: true, mode: 0o700 });
const runtime = mkdtempSync('/tmp/hosted-codex-');
writeFileSync(join(runtime, 'config.toml'), buildConfigToml(session.modelUrl, hasSandboxToken), {
  mode: 0o600,
});

const codexFlags = [
  '--dangerously-bypass-approvals-and-sandbox',
  '-c', 'features.shell_tool=false',
  '-c', 'features.unified_exec=false',
  '-c', 'features.daemon_auto_start=false',
  '-m', session.modelId,
];

const codexArgs =
  mode === 'tui'
    ? ['--no-daemon', ...codexFlags]
    : ['--no-daemon', 'exec', '--skip-git-repo-check', '--json', ...codexFlags, '-'];

const child = spawn(
  '/usr/bin/flock',
  [
    '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.codex.lock',
    '/usr/local/bin/codex',
    ...codexArgs,
  ],
  {
    cwd: '/work',
    env: {
      HOME: codexStateDir,
      CODEX_HOME: runtime,
      TMPDIR: runtime,
      XDG_CACHE_HOME: runtime,
      XDG_CONFIG_HOME: runtime,
      OPENAI_BASE_URL: session.modelUrl,
      OPENAI_API_KEY: LOCAL_API_PLACEHOLDER,
      PATH: '/usr/local/bin:/usr/bin:/bin',
      TERM: 'xterm-256color',
      LANG: 'C.UTF-8',
      NODE_DISABLE_COMPILE_CACHE: '1',
    },
    stdio: 'inherit',
  },
);

for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => child.kill(signal));
}

child.on('error', error => console.error(`Cannot start hosted Codex: ${error.message}`));
child.on('close', (code, signal) => {
  rmSync(runtime, { recursive: true, force: true });
  if (code === 75) console.error('Hosted Codex data directory already has an active writer');
  process.exitCode = code ?? (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
});
