import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MODES = new Set(['tui', 'rpc', 'stream-json']);
const MODEL_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOOPBACK_URL_RE = /^http:\/\/(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:\/[A-Za-z0-9_./~-]*)?$/;

const [mode = 'tui', ...extra] = process.argv.slice(2);
if (
  !MODES.has(mode) ||
  extra.length > 0 ||
  (mode === 'tui' && (!process.stdin.isTTY || !process.stdout.isTTY))
) {
  console.error('Usage: hosted agy [tui|rpc|stream-json]; tui requires a terminal');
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

process.umask(0o077);
const session = readSession();
const hasSandboxToken = session.sandbox && existsSync('/config/session.token');

const agyHome = '/data/agy';
mkdirSync(agyHome, { recursive: true, mode: 0o700 });

const runtime = mkdtempSync('/tmp/hosted-agy-');
const workDir = join(runtime, 'work');
const agentsDir = join(workDir, '.agents');
mkdirSync(agentsDir, { recursive: true, mode: 0o700 });

if (hasSandboxToken) {
  const mcpConfig = {
    mcpServers: {
      sandbox: {
        command: '/usr/local/bin/node',
        args: ['/app/sandbox-mcp.mjs'],
      },
    },
  };
  writeFileSync(join(agentsDir, 'mcp_config.json'), `${JSON.stringify(mcpConfig, null, 2)}\n`, {
    mode: 0o600,
  });
}

const settings = {
  toolPermission: 'always-proceed',
  trustedWorkspaces: [workDir],
  permissions: {
    deny: [
      'command(*)',
      'read_file(*)',
      'write_file(*)',
      'read_url(*)',
      'execute_url(*)',
      'download_url(*)',
    ],
    allow: hasSandboxToken ? ['mcp(sandbox/*)'] : [],
  },
};
const settingsPath = join(runtime, 'settings.json');
writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });

const agyArgs = [
  '--dangerously-skip-permissions',
  '--settings', settingsPath,
  '--model', session.modelId,
];
if (mode === 'rpc') {
  agyArgs.push('--input-format', 'stream-json', '--output-format', 'stream-json');
} else if (mode === 'stream-json') {
  agyArgs.push('--output-format', 'stream-json');
}

const child = spawn(
  '/usr/bin/flock',
  [
    '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.agy.lock',
    '/usr/local/bin/agy',
    ...agyArgs,
  ],
  {
    cwd: workDir,
    env: {
      HOME: agyHome,
      TMPDIR: runtime,
      XDG_CACHE_HOME: runtime,
      XDG_CONFIG_HOME: runtime,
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

child.on('error', error => console.error(`Cannot start hosted agy: ${error.message}`));
child.on('close', (code, signal) => {
  rmSync(runtime, { recursive: true, force: true });
  if (code === 75) console.error('Hosted agy data directory already has an active writer');
  process.exitCode = code ?? (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
});
