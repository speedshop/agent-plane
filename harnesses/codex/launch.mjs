import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const MODES = new Set(['tui', 'rpc', 'stream-json']);
const MODEL_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOOPBACK_URL_RE = /^http:\/\/(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:\/[A-Za-z0-9_./~-]*)?$/;
const MCP_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const TOML_BARE_KEY_RE = /^[A-Za-z0-9_-]+$/;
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
  const {
    session_id: sessionId,
    sandbox,
    model_id: modelId,
    model_url: modelUrl,
    mcp_url: mcpUrl,
    mcp_servers: mcpServers,
    project,
    repository,
    thinking_level: thinkingLevel,
  } = raw;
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
  if (mcpUrl !== undefined && mcpUrl !== null && (typeof mcpUrl !== 'string' || !LOOPBACK_URL_RE.test(mcpUrl))) {
    throw new Error('mcp_url must be a literal loopback HTTP base URL');
  }
  let normalizedServers = [];
  if (mcpServers !== undefined && mcpServers !== null) {
    if (!Array.isArray(mcpServers) || !mcpServers.every(s => typeof s === 'string' && MCP_SLUG_RE.test(s))) {
      throw new Error('mcp_servers must be an array of safe MCP server names');
    }
    if (mcpServers.length > 0 && !mcpUrl) {
      throw new Error('mcp_servers requires mcp_url');
    }
    normalizedServers = mcpServers;
  }
  return {
    sessionId,
    sandbox,
    modelId,
    modelUrl,
    mcpUrl: mcpUrl ?? null,
    mcpServers: normalizedServers,
    project: typeof project === 'string' ? project : null,
    repository: typeof repository === 'string' ? repository : null,
    thinkingLevel: typeof thinkingLevel === 'string' ? thinkingLevel : null,
  };
}

function buildConfigToml(modelUrl, enableSandboxMcp, mcpUrl, mcpServers, hasSkills) {
  const lines = [
    'approval_policy = "never"',
    'sandbox_mode = "read-only"',
    'model_provider = "agent_plane"',
    'web_search = "disabled"',
  ];
  if (hasSkills) {
    lines.push('skills_dir = "/config/skills"');
  }
  lines.push(
    '',
    '[features]',
    'shell_tool = false',
    'unified_exec = false',
    'daemon_auto_start = false',
    'multi_agent = false',
    'goals = false',
    'skip_host_skill_discovery = true',
    '',
    '[model_providers.agent_plane]',
    'name = "Agent Plane Model Gateway"',
    `base_url = ${JSON.stringify(modelUrl)}`,
    'env_key = "OPENAI_API_KEY"',
    'wire_api = "responses"',
  );
  if (enableSandboxMcp) {
    lines.push(
      '',
      '[mcp_servers.sandbox]',
      'command = "/boot-ap/ap-harness-guest"',
      'args = ["sandbox-mcp"]',
    );
  }
  if (mcpUrl) {
    if (mcpServers && mcpServers.length > 0) {
      const base = mcpUrl.replace(/\/+$/, '');
      for (const name of mcpServers) {
        const key = TOML_BARE_KEY_RE.test(name) ? name : JSON.stringify(name);
        lines.push(
          '',
          `[mcp_servers.${key}]`,
          `url = ${JSON.stringify(`${base}/${name}`)}`,
        );
      }
    } else {
      lines.push(
        '',
        '[mcp_servers.agent_plane]',
        `url = ${JSON.stringify(mcpUrl)}`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

process.umask(0o077);
const session = readSession();
const hasSandboxToken = session.sandbox && existsSync('/config/session.token');

const codexStateDir = '/data/codex';
mkdirSync(codexStateDir, { recursive: true, mode: 0o700 });
const runtime = mkdtempSync('/tmp/hosted-codex-');
const hasSkills = existsSync('/config/skills') && readdirSync('/config/skills').length > 0;
writeFileSync(
  join(codexStateDir, 'config.toml'),
  buildConfigToml(session.modelUrl, hasSandboxToken, session.mcpUrl, session.mcpServers, hasSkills),
  { mode: 0o600 },
);

const agentsParts = [];
if (session.sandbox) {
  agentsParts.push(
    'You are running a hosted Agent Plane session. Use the sandbox MCP tools (mcp__sandbox) for shell and filesystem operations. Repository files live under /workspace/repo in the remote sandbox, not in /work.',
  );
}
if (session.project || session.repository) {
  const ctx = ['<workspace_context>'];
  if (session.project) ctx.push(`Project: ${session.project}`);
  if (session.repository) ctx.push(`Repository: ${session.repository}`);
  ctx.push('</workspace_context>');
  agentsParts.push(ctx.join('\n'));
}
if (existsSync('/config/AGENTS.md')) {
  const agentsMd = readFileSync('/config/AGENTS.md', 'utf8').trim();
  if (agentsMd) agentsParts.push(agentsMd);
}
if (agentsParts.length > 0) {
  writeFileSync(join(codexStateDir, 'AGENTS.md'), `${agentsParts.join('\n\n')}\n`, { mode: 0o600 });
}

const codexFlags = [
  '-c', 'sandbox_mode="read-only"',
  '-c', 'approval_policy="never"',
  '-c', 'features.shell_tool=false',
  '-c', 'features.unified_exec=false',
  '-c', 'features.daemon_auto_start=false',
  '-c', 'features.multi_agent=false',
  '-c', 'features.goals=false',
  '-c', 'features.skip_host_skill_discovery=true',
  '-m', session.modelId,
];
if (session.thinkingLevel && ['low', 'medium', 'high', 'xhigh'].includes(session.thinkingLevel)) {
  codexFlags.push('-c', `model_reasoning_effort=${JSON.stringify(session.thinkingLevel)}`);
}

const codexEnv = {
  HOME: codexStateDir,
  CODEX_HOME: codexStateDir,
  TMPDIR: runtime,
  XDG_CACHE_HOME: runtime,
  XDG_CONFIG_HOME: runtime,
  OPENAI_BASE_URL: session.modelUrl,
  OPENAI_API_KEY: LOCAL_API_PLACEHOLDER,
  PATH: '/usr/local/bin:/usr/bin:/bin',
  TERM: 'xterm-256color',
  LANG: 'C.UTF-8',
  NODE_DISABLE_COMPILE_CACHE: '1',
};

if (mode === 'tui') {
  const child = spawn(
    '/usr/bin/flock',
    [
      '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.codex.lock',
      '/usr/local/bin/codex',
      '--no-daemon',
      ...codexFlags,
    ],
    {
      cwd: '/work',
      env: codexEnv,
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
} else {
  let activeChild = null;
  let threadId = null;
  let turnIndex = 0;
  let terminating = false;

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      terminating = true;
      if (activeChild) activeChild.kill(signal);
      rmSync(runtime, { recursive: true, force: true });
      process.exit(signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
    });
  }

  const CODEX_REASONING_EFFORTS = new Set(['minimal', 'low', 'medium', 'high', 'xhigh']);

  function normalizeReasoningEffort(raw) {
    if (typeof raw !== 'string') return null;
    const level = raw.trim().toLowerCase();
    if (level === 'max') return 'xhigh';
    return CODEX_REASONING_EFFORTS.has(level) ? level : null;
  }

  function extractPrompt(rawLine) {
    const trimmed = rawLine.trim();
    if (!trimmed) return null;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        const thinkingLevel = normalizeReasoningEffort(parsed.thinking_level ?? parsed.thinkingLevel);
        if (typeof parsed.message === 'string') return { prompt: parsed.message, thinkingLevel };
        if (parsed.message && typeof parsed.message.content === 'string') {
          return { prompt: parsed.message.content, thinkingLevel };
        }
        if (typeof parsed.prompt === 'string') return { prompt: parsed.prompt, thinkingLevel };
      }
    } catch {
      // Plain text fallback.
    }
    return { prompt: rawLine, thinkingLevel: null };
  }

  function runTurn(promptText, thinkingLevel = null) {
    return new Promise(resolve => {
      const turnFlags = thinkingLevel
        ? [...codexFlags, '-c', `model_reasoning_effort=${thinkingLevel}`]
        : codexFlags;
      const isFirstTurn = turnIndex === 0;
      const execArgs =
        isFirstTurn
          ? ['--no-daemon', 'exec', '--skip-git-repo-check', '--json', ...turnFlags, '-']
          : [
              '--no-daemon',
              'exec',
              'resume',
              threadId || '--last',
              '--skip-git-repo-check',
              '--json',
              ...turnFlags,
              '-',
            ];

      const child = spawn(
        '/usr/bin/flock',
        [
          '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.codex.lock',
          '/usr/local/bin/codex',
          ...execArgs,
        ],
        {
          cwd: '/work',
          env: codexEnv,
          stdio: ['pipe', 'pipe', 'pipe'],
        },
      );
      activeChild = child;
      turnIndex += 1;

      let lineBuf = '';
      let stderrTail = '';
      let sawTerminalEvent = false;

      const emitFailure = message => {
        if (sawTerminalEvent) return;
        sawTerminalEvent = true;
        process.stdout.write(`${JSON.stringify({ type: 'turn.failed', error: { message } })}\n`);
      };

      child.stdout.on('data', chunk => {
        process.stdout.write(chunk);
        lineBuf += chunk.toString('utf8');
        let nl;
        while ((nl = lineBuf.indexOf('\n')) !== -1) {
          const line = lineBuf.slice(0, nl).trim();
          lineBuf = lineBuf.slice(nl + 1);
          if (!line) continue;
          try {
            const event = JSON.parse(line);
            if (event && event.type === 'thread.started' && typeof event.thread_id === 'string') {
              threadId = event.thread_id;
            }
            if (event && (event.type === 'turn.completed' || event.type === 'turn.failed' || event.type === 'error')) {
              sawTerminalEvent = true;
            }
          } catch {
            // Ignore non-JSON lines while sniffing thread_id.
          }
        }
      });

      child.stderr.on('data', chunk => {
        process.stderr.write(chunk);
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4096);
      });

      child.on('error', error => {
        console.error(`Cannot start hosted Codex: ${error.message}`);
        if (isFirstTurn && !threadId) turnIndex = 0;
        emitFailure(`Cannot start hosted Codex: ${error.message}`);
      });

      child.on('close', (code, signal) => {
        activeChild = null;
        if (code === 75) {
          console.error('Hosted Codex data directory already has an active writer');
        }
        if (isFirstTurn && !threadId && (code !== 0 || signal)) {
          turnIndex = 0;
        }
        if (!terminating && !sawTerminalEvent && (code !== 0 || signal)) {
          const reason =
            code === 75
              ? 'Hosted Codex data directory already has an active writer'
              : `Hosted Codex exited with ${signal ? `signal ${signal}` : `code ${code}`}`;
          const detail = stderrTail.trim();
          emitFailure(detail ? `${reason}: ${detail}` : reason);
        }
        resolve(code ?? 0);
      });

      child.stdin.on('error', () => {});
      child.stdin.end(`${promptText}\n`);
    });
  }

  (async () => {
    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of rl) {
      if (terminating) break;
      const turn = extractPrompt(line);
      if (turn === null) continue;
      await runTurn(turn.prompt, turn.thinkingLevel);
    }
    rmSync(runtime, { recursive: true, force: true });
  })().catch(error => {
    console.error(`Hosted Codex loop error: ${error.message}`);
    rmSync(runtime, { recursive: true, force: true });
    process.exit(1);
  });
}
