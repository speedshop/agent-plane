import { spawn } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const MODES = new Set(['tui', 'rpc', 'stream-json']);
const MODEL_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOOPBACK_URL_RE = /^http:\/\/(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:\/[A-Za-z0-9_./~-]*)?$/;
const MCP_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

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

process.umask(0o077);
const session = readSession();
const hasSandboxToken = session.sandbox && existsSync('/config/session.token');

const agyHome = '/data/agy';
mkdirSync(agyHome, { recursive: true, mode: 0o700 });

const runtime = mkdtempSync('/tmp/hosted-agy-');
const workDir = join(runtime, 'work');
const agentsDir = join(workDir, '.agents');
mkdirSync(agentsDir, { recursive: true, mode: 0o700 });

// Stage host-authenticated agy OAuth credentials from read-only /agy-auth mount
// into session-private /data/agy and XDG_CONFIG_HOME without writing back to /agy-auth.
const agyAuthRoot = '/agy-auth';
const agyCliDir = join(agyHome, '.gemini', 'antigravity-cli');
const agyConfigDir = join(runtime, 'antigravity');
const authTokenSrc = join(agyAuthRoot, '.gemini', 'antigravity-cli', 'antigravity-oauth-token');
const authTokenDst = join(agyCliDir, 'antigravity-oauth-token');
if (existsSync(agyAuthRoot)) {
  if (!existsSync(authTokenSrc)) {
    console.error('agy host_auth mount /agy-auth is missing .gemini/antigravity-cli/antigravity-oauth-token');
    rmSync(runtime, { recursive: true, force: true });
    process.exit(1);
  }
  mkdirSync(agyCliDir, { recursive: true, mode: 0o700 });
  copyFileSync(authTokenSrc, authTokenDst);
  const installIdSrc = join(agyAuthRoot, '.gemini', 'antigravity-cli', 'installation_id');
  if (existsSync(installIdSrc)) {
    copyFileSync(installIdSrc, join(agyCliDir, 'installation_id'));
  }
  const credScopeSrc = join(agyAuthRoot, '.config', 'antigravity', 'credential-user-scope');
  if (existsSync(credScopeSrc)) {
    mkdirSync(agyConfigDir, { recursive: true, mode: 0o700 });
    copyFileSync(credScopeSrc, join(agyConfigDir, 'credential-user-scope'));
  }
}

const agyAgentsParts = [];
if (session.project || session.repository) {
  const ctx = ['<workspace_context>'];
  if (session.project) ctx.push(`Project: ${session.project}`);
  if (session.repository) ctx.push(`Repository: ${session.repository}`);
  ctx.push('Repository files live under /workspace/repo in the remote sandbox.');
  ctx.push('</workspace_context>');
  agyAgentsParts.push(ctx.join('\n'));
}
if (existsSync('/config/AGENTS.md')) {
  const agentsMd = readFileSync('/config/AGENTS.md', 'utf8').trim();
  if (agentsMd) agyAgentsParts.push(agentsMd);
}
if (agyAgentsParts.length > 0) {
  writeFileSync(join(workDir, 'AGENTS.md'), `${agyAgentsParts.join('\n\n')}\n`, { mode: 0o600 });
}
if (existsSync('/config/skills') && readdirSync('/config/skills').length > 0) {
  cpSync('/config/skills', join(agentsDir, 'skills'), { recursive: true });
}

const mcpServers = {};
const allowedMcp = [];
if (hasSandboxToken) {
  mcpServers.sandbox = {
    command: '/boot-ap/ap-harness-guest',
    args: ['sandbox-mcp'],
  };
  allowedMcp.push('mcp(sandbox/*)');
}
if (session.mcpUrl) {
  if (session.mcpServers.length > 0) {
    const base = session.mcpUrl.replace(/\/+$/, '');
    for (const name of session.mcpServers) {
      mcpServers[name] = { serverUrl: `${base}/${name}` };
      allowedMcp.push(`mcp(${name}/*)`);
    }
  } else {
    mcpServers['agent-plane'] = { serverUrl: session.mcpUrl };
    allowedMcp.push('mcp(agent-plane/*)');
  }
}
if (Object.keys(mcpServers).length > 0) {
  const mcpConfig = { mcpServers };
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
    allow: allowedMcp,
  },
};
const settingsPath = join(runtime, 'settings.json');
writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });

const agyBaseEnv = {
  HOME: agyHome,
  TMPDIR: runtime,
  XDG_CACHE_HOME: runtime,
  XDG_CONFIG_HOME: runtime,
  AGY_MODEL_URL: session.modelUrl,
  OPENAI_BASE_URL: session.modelUrl,
  PATH: '/usr/local/bin:/usr/bin:/bin',
  TERM: 'xterm-256color',
  LANG: 'C.UTF-8',
  NODE_DISABLE_COMPILE_CACHE: '1',
};

if (mode === 'tui') {
  const agyArgs = [
    '--dangerously-skip-permissions',
    '--settings', settingsPath,
    '--model', session.modelId,
  ];
  if (session.thinkingLevel && ['none', 'low', 'medium', 'high', 'xhigh', 'max'].includes(session.thinkingLevel)) {
    agyArgs.push('--effort', session.thinkingLevel);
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
      env: agyBaseEnv,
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
} else {
  const VALID_EFFORTS = new Set(['none', 'low', 'medium', 'high', 'xhigh', 'max']);
  let activeChild = null;
  let activeCancelled = false;
  let conversationId = null;
  let activeModel = session.modelId;
  let activeThinking = session.thinkingLevel;
  let terminating = false;

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      terminating = true;
      if (activeChild) activeChild.kill(signal);
      rmSync(runtime, { recursive: true, force: true });
      process.exit(signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
    });
  }

  function isCancelCommand(parsed) {
    if (!parsed || typeof parsed !== 'object') return false;
    return (
      parsed.type === 'abort' ||
      parsed.type === 'cancel' ||
      parsed.type === 'ap_cancel' ||
      (parsed.type === 'control_request' && parsed.request?.subtype === 'interrupt')
    );
  }

  function runTurn(rawLine, parsed) {
    return new Promise(resolve => {
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.model === 'string' && MODEL_ID_RE.test(parsed.model)) {
          activeModel = parsed.model;
        }
        const effort = parsed.thinking_level ?? parsed.thinkingLevel;
        if (typeof effort === 'string' && VALID_EFFORTS.has(effort.trim().toLowerCase())) {
          activeThinking = effort.trim().toLowerCase();
        }
      }
      const invocationId = parsed && typeof parsed === 'object' ? (parsed.ap_invocation_id ?? parsed.invocation_id ?? null) : null;
      const agyArgs = [
        '--dangerously-skip-permissions',
        '--settings', settingsPath,
        '--model', activeModel,
      ];
      if (activeThinking && VALID_EFFORTS.has(activeThinking)) {
        agyArgs.push('--effort', activeThinking);
      }
      if (conversationId) {
        agyArgs.push('--conversation', conversationId);
      }
      if (mode === 'rpc') {
        agyArgs.push('--input-format', 'stream-json', '--output-format', 'stream-json');
      } else {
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
          env: agyBaseEnv,
          stdio: ['pipe', 'pipe', 'pipe'],
        },
      );
      activeChild = child;
      activeCancelled = false;

      let lineBuf = '';
      let stderrTail = '';
      let sawTerminalEvent = false;
      let sawErrorEvent = false;

      const writeEvent = obj => {
        if (activeCancelled) return;
        const out = invocationId && typeof obj === 'object' && obj !== null
          ? { ...obj, ap_invocation_id: invocationId }
          : obj;
        process.stdout.write(`${JSON.stringify(out)}\n`);
      };

      const emitFailure = message => {
        if (activeCancelled) return;
        if (!sawErrorEvent) {
          sawErrorEvent = true;
          writeEvent({ type: 'error', message });
        }
        if (!sawTerminalEvent) {
          sawTerminalEvent = true;
          writeEvent({ type: 'invocation_complete', status: 'failed' });
        }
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
            const convId = event?.result?.conversation_id ?? event?.conversation_id;
            if (typeof convId === 'string' && convId.length > 0) {
              conversationId = convId;
            }
            if (event?.event === 'result' && event.result && typeof event.result === 'object') {
              const res = event.result;
              if (res.status === 'ERROR' || res.error) {
                emitFailure(String(res.error || 'agy turn failed'));
              } else {
                if (typeof res.response === 'string' && res.response.length > 0) {
                  writeEvent({ type: 'text_delta', text: res.response });
                }
                if (!sawTerminalEvent) {
                  sawTerminalEvent = true;
                  writeEvent({
                    type: 'invocation_complete',
                    ...(res.usage ? { usage: res.usage } : {}),
                  });
                }
              }
              continue;
            }
            if (event?.type === 'invocation_complete' || event?.type === 'turn_complete' || event?.type === 'done') {
              sawTerminalEvent = true;
            }
            if (event?.type === 'error') {
              sawErrorEvent = true;
            }
            writeEvent(event);
          } catch {
            if (!activeCancelled) {
              process.stdout.write(`${line}\n`);
            }
          }
        }
      });

      child.stderr.on('data', chunk => {
        process.stderr.write(chunk);
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4096);
      });

      child.on('error', error => {
        console.error(`Cannot start hosted agy: ${error.message}`);
        emitFailure(`Cannot start hosted agy: ${error.message}`);
      });

      child.on('close', (code, signal) => {
        activeChild = null;
        if (code === 75) {
          console.error('Hosted agy data directory already has an active writer');
        }
        if (!terminating && !activeCancelled && !sawTerminalEvent) {
          const reason =
            code === 75
              ? 'Hosted agy data directory already has an active writer'
              : `Hosted agy exited with ${signal ? `signal ${signal}` : `code ${code}`}`;
          const detail = stderrTail.trim();
          emitFailure(detail ? `${reason}: ${detail}` : reason);
        }
        resolve(code ?? 0);
      });

      child.stdin.on('error', () => {});
      let wireLine = rawLine;
      if (parsed && typeof parsed === 'object' && !parsed.event && parsed.type === 'user' && parsed.message) {
        wireLine = JSON.stringify({ event: 'user', message: parsed.message });
      }
      child.stdin.end(`${wireLine}\n`);
    });
  }

  let queue = Promise.resolve();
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
      activeCancelled = true;
      if (activeChild) {
        activeChild.kill('SIGTERM');
      }
      return;
    }
    if (parsed && parsed.type === 'set_model' && typeof parsed.model === 'string' && MODEL_ID_RE.test(parsed.model)) {
      activeModel = parsed.model;
      process.stdout.write(`${JSON.stringify({ type: 'response', id: parsed.id, command: 'set_model', success: true })}\n`);
      return;
    }
    if (activeChild) {
      activeCancelled = true;
      activeChild.kill('SIGTERM');
    }
    queue = queue.then(() => runTurn(trimmed, parsed));
  });
  rl.on('close', () => {
    queue.finally(() => {
      rmSync(runtime, { recursive: true, force: true });
    });
  });
}
