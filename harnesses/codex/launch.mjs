import { spawn } from 'node:child_process';
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { MODEL_ID_RE, isCancelCommand, loadRuntimeBrief, parseLaunchMode, readSession, signalExitCode } from '../shared/launch.mjs';

const TOML_BARE_KEY_RE = /^[A-Za-z0-9_-]+$/;
const REASONING_EFFORT_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const LOCAL_API_PLACEHOLDER = 'local-bridge-placeholder';

function normalizeReasoningEffort(raw) {
  if (typeof raw !== 'string') return null;
  const level = raw.trim().toLowerCase();
  return REASONING_EFFORT_RE.test(level) ? level : null;
}

const mode = parseLaunchMode('Codex');

function buildConfigToml(modelUrl, enableSandboxMcp, mcpUrl, mcpServers, skillsDir) {
  const lines = [
    'approval_policy = "never"',
    'sandbox_mode = "danger-full-access"',
    'model_provider = "agent_plane"',
    'web_search = "disabled"',
  ];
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
    const sandboxArgs = skillsDir
      ? ['sandbox-mcp', '--skills-dir', skillsDir]
      : ['sandbox-mcp'];
    lines.push(
      '',
      '[mcp_servers.sandbox]',
      'command = "/boot-ap/ap-harness-guest"',
      `args = ${JSON.stringify(sandboxArgs)}`,
      'tool_timeout_sec = 600',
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
          'tool_timeout_sec = 120',
        );
      }
    } else {
      lines.push(
        '',
        '[mcp_servers.agent_plane]',
        `url = ${JSON.stringify(mcpUrl)}`,
        'tool_timeout_sec = 120',
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

process.umask(0o077);
const session = readSession({ normalizeThinking: normalizeReasoningEffort });
const hasSandboxToken = session.sandbox && (Boolean(session.sandboxMcpUrl) || existsSync('/config/session.token'));

const codexStateDir = '/data/codex';
mkdirSync(codexStateDir, { recursive: true, mode: 0o700 });
const runtime = mkdtempSync('/tmp/hosted-codex-');
const codexSkillsDir = join(codexStateDir, 'skills');
mkdirSync(codexSkillsDir, { recursive: true, mode: 0o700 });
for (const entry of readdirSync(codexSkillsDir)) {
  if (entry === '.system') continue;
  const entryPath = join(codexSkillsDir, entry);
  if (lstatSync(entryPath, { throwIfNoEntry: false })?.isDirectory()) {
    chmodSync(entryPath, 0o700);
    for (const sub of readdirSync(entryPath, { recursive: true, withFileTypes: true })) {
      if (sub.isDirectory()) chmodSync(join(sub.parentPath, sub.name), 0o700);
    }
  }
  rmSync(entryPath, { recursive: true, force: true });
}
const hasTemplateSkills = existsSync('/config/skills') && readdirSync('/config/skills').length > 0;
if (hasTemplateSkills) {
  for (const entry of readdirSync('/config/skills').sort()) {
    cpSync(join('/config/skills', entry), join(codexSkillsDir, entry), { recursive: true });
  }
}
writeFileSync(
  join(codexStateDir, 'config.toml'),
  buildConfigToml(
    session.modelUrl,
    hasSandboxToken,
    session.mcpUrl,
    session.mcpServers,
    hasTemplateSkills ? codexSkillsDir : null,
  ),
  { mode: 0o600 },
);

const agentsParts = [
  loadRuntimeBrief({ sandbox: session.sandbox, harness: 'codex' }),
];
if (hasTemplateSkills) {
  agentsParts.push(
    'Template skills are mounted on the harness host rather than inside the sandbox workspace. Use `sandbox/read_skill` (or `sandbox/read` with the skill path) to read any skill `SKILL.md` or `references/*.md` file.',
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
  '-c', 'sandbox_mode="danger-full-access"',
  '-c', 'approval_policy="never"',
  '-c', 'features.shell_tool=false',
  '-c', 'features.unified_exec=false',
  '-c', 'features.daemon_auto_start=false',
  '-c', 'features.multi_agent=false',
  '-c', 'features.goals=false',
  '-c', 'features.skip_host_skill_discovery=true',
  '-m', session.modelId,
];
if (session.thinkingLevel) {
  codexFlags.push(
    '-c', `model_reasoning_effort=${JSON.stringify(session.thinkingLevel)}`,
    '-c', `model_reasoning_summary=${session.thinkingLevel === 'none' || session.thinkingLevel === 'off' ? '"auto"' : '"detailed"'}`,
  );
} else {
  codexFlags.push('-c', 'model_reasoning_summary="auto"');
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
      'resume', '--last', '--include-non-interactive',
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
    process.exitCode = code ?? signalExitCode(signal);
  });
} else {
  let activeChild = null;
  let activeCancelled = false;
  let threadId = null;
  let activeModel = session.modelId;
  let imageSeq = 0;
  let terminating = false;

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      terminating = true;
      if (activeChild) activeChild.kill(signal);
      rmSync(runtime, { recursive: true, force: true });
      process.exit(signalExitCode(signal));
    });
  }

  function writeImagesToRuntime(images) {
    if (!Array.isArray(images) || images.length === 0) return [];
    const paths = [];
    for (const img of images) {
      if (!img || typeof img !== 'object') continue;
      const data = typeof img.data === 'string'
        ? img.data
        : (typeof img.source?.data === 'string' ? img.source.data : null);
      if (!data) continue;
      const mime = String(img.mimeType || img.media_type || img.mime_type || img.source?.media_type || 'image/png').toLowerCase();
      const ext = mime.includes('jpeg') || mime.includes('jpg')
        ? 'jpg'
        : mime.includes('webp')
          ? 'webp'
          : mime.includes('gif')
            ? 'gif'
            : 'png';
      imageSeq += 1;
      const imgPath = join(runtime, `attachment-${imageSeq}.${ext}`);
      writeFileSync(imgPath, Buffer.from(data, 'base64'), { mode: 0o600 });
      paths.push(imgPath);
    }
    return paths;
  }

  function extractPrompt(rawLine) {
    const trimmed = rawLine.trim();
    if (!trimmed) return null;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        const thinkingLevel = normalizeReasoningEffort(parsed.thinking_level ?? parsed.thinkingLevel);
        const model = typeof parsed.model === 'string' && MODEL_ID_RE.test(parsed.model) ? parsed.model : null;
        const invocationId = typeof parsed.ap_invocation_id === 'string'
          ? parsed.ap_invocation_id
          : (typeof parsed.invocation_id === 'string' ? parsed.invocation_id : null);
        const images = Array.isArray(parsed.images)
          ? parsed.images
          : (Array.isArray(parsed.attachments) ? parsed.attachments : []);
        if (typeof parsed.message === 'string') {
          return { prompt: parsed.message, thinkingLevel, model, invocationId, images };
        }
        if (parsed.message && typeof parsed.message.content === 'string') {
          return { prompt: parsed.message.content, thinkingLevel, model, invocationId, images };
        }
        if (typeof parsed.prompt === 'string') {
          return { prompt: parsed.prompt, thinkingLevel, model, invocationId, images };
        }
      }
    } catch {
    }
    return { prompt: rawLine, thinkingLevel: null, model: null, invocationId: null, images: [] };
  }

  function runTurn({ prompt: promptText, thinkingLevel = null, model = null, invocationId = null, images = [] }) {
    return new Promise(resolve => {
      if (model) activeModel = model;
      const baseFlags = [
        '-c', 'sandbox_mode="danger-full-access"',
        '-c', 'approval_policy="never"',
        '-c', 'features.shell_tool=false',
        '-c', 'features.unified_exec=false',
        '-c', 'features.daemon_auto_start=false',
        '-c', 'features.multi_agent=false',
        '-c', 'features.goals=false',
        '-c', 'features.skip_host_skill_discovery=true',
        '-m', activeModel,
      ];
      const effectiveThinkingLevel = thinkingLevel || session.thinkingLevel;
      if (effectiveThinkingLevel) {
        baseFlags.push(
          '-c', `model_reasoning_effort=${JSON.stringify(effectiveThinkingLevel)}`,
          '-c', `model_reasoning_summary=${effectiveThinkingLevel === 'none' || effectiveThinkingLevel === 'off' ? '"auto"' : '"detailed"'}`,
        );
      } else {
        baseFlags.push('-c', 'model_reasoning_summary="auto"');
      }
      const turnFlags = baseFlags;
      const imagePaths = writeImagesToRuntime(images);
      const imageFlags = imagePaths.flatMap(p => ['--image', p]);
      const execArgs = [
        '--no-daemon',
        'exec',
        'resume',
        threadId || '--last',
        '--skip-git-repo-check',
        '--json',
        ...imageFlags,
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
      activeCancelled = false;

      let lineBuf = '';
      let stderrTail = '';
      let sawTerminalEvent = false;

      const writeEvent = obj => {
        if (activeCancelled) return;
        const out = invocationId && obj && typeof obj === 'object'
          ? { ...obj, ap_invocation_id: invocationId }
          : obj;
        process.stdout.write(`${JSON.stringify(out)}\n`);
      };

      const emitFailure = message => {
        if (activeCancelled || sawTerminalEvent) return;
        sawTerminalEvent = true;
        writeEvent({ type: 'turn.failed', error: { message } });
      };

      child.stdout.on('data', chunk => {
        if (activeCancelled) return;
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
            if (event && event.type === 'error') {
              const errMsg = String(event.message ?? event.error?.message ?? event.error ?? '');
              if (/^Reconnecting\.\.\.\s*\d+\/\d+/i.test(errMsg.trim())) {
                process.stderr.write(`[codex] transient reconnect: ${errMsg}\n`);
                continue;
              }
            }
            if (event && (event.type === 'turn.completed' || event.type === 'turn.failed' || event.type === 'error')) {
              sawTerminalEvent = true;
            }
            writeEvent(event);
          } catch {
            if (!activeCancelled) process.stdout.write(`${line}\n`);
          }
        }
      });

      child.stderr.on('data', chunk => {
        process.stderr.write(chunk);
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4096);
      });

      child.on('error', error => {
        console.error(`Cannot start hosted Codex: ${error.message}`);
        emitFailure(`Cannot start hosted Codex: ${error.message}`);
      });

      child.on('close', (code, signal) => {
        activeChild = null;
        for (const p of imagePaths) {
          try { rmSync(p, { force: true }); } catch {}
        }
        if (code === 75) {
          console.error('Hosted Codex data directory already has an active writer');
        }
        if (!terminating && !activeCancelled && !sawTerminalEvent && (code !== 0 || signal)) {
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

  let queue = Promise.resolve();
  let turnGeneration = 0;
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', line => {
    if (terminating) return;
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed = null;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parsed = null;
    }
    if (isCancelCommand(parsed)) {
      turnGeneration += 1;
      activeCancelled = true;
      if (activeChild) activeChild.kill('SIGTERM');
      return;
    }
    if (parsed && parsed.type === 'set_model' && typeof parsed.model === 'string' && MODEL_ID_RE.test(parsed.model)) {
      activeModel = parsed.model;
      process.stdout.write(`${JSON.stringify({ type: 'response', id: parsed.id, command: 'set_model', success: true })}\n`);
      return;
    }
    const turn = extractPrompt(trimmed);
    if (turn === null) return;
    turnGeneration += 1;
    const myGen = turnGeneration;
    if (activeChild) {
      activeCancelled = true;
      activeChild.kill('SIGTERM');
    }
    queue = queue.then(() => (myGen === turnGeneration ? runTurn(turn) : 0));
  });
  rl.on('close', () => {
    queue.finally(() => {
      rmSync(runtime, { recursive: true, force: true });
    });
  });
}
