import { spawn } from 'node:child_process';
import { chmodSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { MCP_SLUG_RE, MODEL_ID_RE, extractTranscriptThinking, isCancelCommand, loadRuntimeBrief, parseLaunchMode, readSession, signalExitCode } from '../shared/launch.mjs';

const CONVERSATION_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const DOLLAR_SKILL_RE = /(?:^|[\s(])\$([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?=$|[\s),.:;!?])/g;
const LEADING_SLASH_SKILL_RE = /^\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?=$|\s)/;
const DENIED_HOST_READ_DIRS = [
  '/app',
  '/agy-auth',
  '/bin',
  '/boot',
  '/boot-ap',
  '/config',
  '/dev',
  '/etc',
  '/home',
  '/lib',
  '/lib64',
  '/media',
  '/mnt',
  '/opt',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/shared',
  '/srv',
  '/sys',
  '/tmp',
  '/usr',
  '/var',
  '/work',
  '/workspace',
];

const mode = parseLaunchMode('agy');

process.umask(0o077);
const session = readSession();
const hasSandboxToken = session.sandbox && (Boolean(session.sandboxMcpUrl) || existsSync('/config/session.token'));

const agyHome = '/data/agy';
mkdirSync(agyHome, { recursive: true, mode: 0o700 });

const runtime = mkdtempSync('/tmp/hosted-agy-');
const workDir = join(agyHome, 'work');
const agentsDir = join(workDir, '.agents');
const skillsDir = join(agentsDir, 'skills');
mkdirSync(agentsDir, { recursive: true, mode: 0o700 });

const conversationIdPath = join(agyHome, 'conversation-id');
let persistedConversationId = loadPersistedConversationId();

function loadPersistedConversationId() {
  if (!existsSync(conversationIdPath)) return null;
  try {
    const value = readFileSync(conversationIdPath, 'utf8').trim();
    return CONVERSATION_ID_RE.test(value) ? value : null;
  } catch {
    return null;
  }
}

function persistConversationId(id) {
  if (typeof id !== 'string' || !CONVERSATION_ID_RE.test(id)) return;
  if (id === persistedConversationId) return;
  const tmpPath = `${conversationIdPath}.tmp.${process.pid}`;
  writeFileSync(tmpPath, `${id}\n`, { mode: 0o600 });
  renameSync(tmpPath, conversationIdPath);
  persistedConversationId = id;
}

function expandExplicitSkillInvocations(text, installedSkillsDir) {
  if (typeof text !== 'string' || text.length === 0 || !existsSync(installedSkillsDir)) {
    return text;
  }
  const names = [];
  const seen = new Set();
  const slashMatch = LEADING_SLASH_SKILL_RE.exec(text.trimStart());
  if (slashMatch?.[1] && MCP_SLUG_RE.test(slashMatch[1])) {
    seen.add(slashMatch[1]);
    names.push(slashMatch[1]);
  }
  DOLLAR_SKILL_RE.lastIndex = 0;
  let match;
  while ((match = DOLLAR_SKILL_RE.exec(text)) !== null) {
    const name = match[1];
    if (MCP_SLUG_RE.test(name) && !seen.has(name)) {
      seen.add(name);
      names.push(name);
    }
  }
  if (names.length === 0) return text;

  const blocks = [];
  for (const name of names) {
    const skillPath = join(installedSkillsDir, name, 'SKILL.md');
    if (!existsSync(skillPath)) continue;
    try {
      const content = readFileSync(skillPath, 'utf8').trim();
      if (content.length > 0) {
        blocks.push(`<invoked_skill name="${name}" path="${skillPath}">\n${content}\n</invoked_skill>`);
      }
    } catch {}
  }
  if (blocks.length === 0) return text;
  return `${blocks.join('\n\n')}\n\n${text}`;
}

function expandTurnSkills(rawLine, parsed, installedSkillsDir) {
  if (parsed && typeof parsed === 'object') {
    const message = parsed.message;
    if (message && typeof message === 'object') {
      if (typeof message.content === 'string') {
        const expanded = expandExplicitSkillInvocations(message.content, installedSkillsDir);
        const eventObj = parsed.event
          ? { ...parsed, message: { ...message, content: expanded } }
          : { event: 'user', message: { ...message, content: expanded } };
        return JSON.stringify(eventObj);
      }
      if (Array.isArray(message.content)) {
        const nextContent = message.content.map(block => {
          if (block && block.type === 'text' && typeof block.text === 'string') {
            return { ...block, text: expandExplicitSkillInvocations(block.text, installedSkillsDir) };
          }
          return block;
        });
        const eventObj = parsed.event
          ? { ...parsed, message: { ...message, content: nextContent } }
          : { event: 'user', message: { ...message, content: nextContent } };
        return JSON.stringify(eventObj);
      }
    }
    if (!parsed.event && parsed.type === 'user' && parsed.message) {
      return JSON.stringify({ event: 'user', message: parsed.message });
    }
    return rawLine;
  }
  return expandExplicitSkillInvocations(rawLine, installedSkillsDir);
}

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

const agyAgentsParts = [
  loadRuntimeBrief({ sandbox: session.sandbox, harness: 'agy' }),
];
if (session.sandbox) {
  agyAgentsParts.push(
    'Local shell and file tools (run_command, read_file, write_file) are disabled on this harness host. Always use the sandbox MCP server tools (sandbox/*) to run commands and inspect or edit files in /workspace/repo. Pre-configured git and gh CLI are available via sandbox/bash for repository and GitHub queries (prefer sandbox/bash over search_web for repository issues, PRs, milestones, and code).',
  );
}
if (session.project || session.repository) {
  const ctx = ['<workspace_context>'];
  if (session.project) ctx.push(`Project: ${session.project}`);
  if (session.repository) ctx.push(`Repository: ${session.repository}`);
  ctx.push('</workspace_context>');
  agyAgentsParts.push(ctx.join('\n'));
}
if (existsSync('/config/AGENTS.md')) {
  const agentsMd = readFileSync('/config/AGENTS.md', 'utf8').trim();
  if (agentsMd) agyAgentsParts.push(agentsMd);
}
const agentsMdPath = join(workDir, 'AGENTS.md');
if (agyAgentsParts.length > 0) {
  writeFileSync(agentsMdPath, `${agyAgentsParts.join('\n\n')}\n`, { mode: 0o600 });
} else {
  rmSync(agentsMdPath, { force: true });
}
if (lstatSync(skillsDir, { throwIfNoEntry: false })?.isDirectory()) {
  chmodSync(skillsDir, 0o700);
  for (const entry of readdirSync(skillsDir, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) chmodSync(join(entry.parentPath, entry.name), 0o700);
  }
}
rmSync(skillsDir, { recursive: true, force: true });
mkdirSync(skillsDir, { recursive: true, mode: 0o700 });
if (existsSync('/config/skills') && readdirSync('/config/skills').length > 0) {
  cpSync('/config/skills', skillsDir, { recursive: true });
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
const mcpConfigPath = join(agentsDir, 'mcp_config.json');
if (Object.keys(mcpServers).length > 0) {
  const mcpConfig = { mcpServers };
  writeFileSync(mcpConfigPath, `${JSON.stringify(mcpConfig, null, 2)}\n`, {
    mode: 0o600,
  });
} else {
  rmSync(mcpConfigPath, { force: true });
}

const mcpSchemasDir = join(agyCliDir, 'mcp');
const settings = {
  toolPermission: 'always-proceed',
  trustedWorkspaces: [workDir],
  permissions: {
    deny: [
      'command(*)',
      'write_file(*)',
      'read_url(*)',
      'execute_url(*)',
      'download_url(*)',
      ...DENIED_HOST_READ_DIRS.map(dir => `read_file(${dir})`),
      'read_file(/data/.agy.lock)',
      `read_file(${conversationIdPath})`,
      `read_file(${join(agyCliDir, 'antigravity-oauth-token')})`,
      `read_file(${join(agyCliDir, 'installation_id')})`,
      `read_file(${join(agyCliDir, 'settings.json')})`,
      `read_file(${join(agyCliDir, 'mcp_oauth_tokens.json')})`,
      `read_file(${join(agyCliDir, 'brain')})`,
      `read_file(${join(agyCliDir, 'conversations')})`,
      `read_file(${join(agyCliDir, 'daemon')})`,
      `read_file(${join(agyCliDir, 'log')})`,
      `read_file(${join(agyCliDir, 'history.jsonl')})`,
      `read_file(${mcpConfigPath})`,
    ],
    allow: [
      ...allowedMcp,
      `read_file(${mcpSchemasDir})`,
      `read_file(${skillsDir})`,
    ],
  },
};
const settingsPath = join(runtime, 'settings.json');
writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });
// VENDOR: Mirror settings into ~/.gemini/antigravity-cli/settings.json so `agy acp` (used for
// multimodal image turns) enforces the exact same deny/allow policy as `--settings`.
mkdirSync(agyCliDir, { recursive: true, mode: 0o700 });
writeFileSync(join(agyCliDir, 'settings.json'), `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });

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
  if (persistedConversationId) {
    agyArgs.push('--conversation', persistedConversationId);
  } else {
    const conversations = join(agyCliDir, 'conversations');
    if (existsSync(conversations) && readdirSync(conversations).some(name => name.endsWith('.db'))) {
      agyArgs.push('--continue');
    }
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
    process.exitCode = code ?? signalExitCode(signal);
  });
} else {
  const VALID_EFFORTS = new Set(['none', 'low', 'medium', 'high', 'xhigh', 'max']);
  const UNSUPPORTED_EFFORT_RE = /--effort\s+is\s+not\s+supported\s+for\s+model|invalid\s+model\s+selection\b[^\n]*--effort/i;
  const modelsWithoutEffort = new Set();
  let activeChild = null;
  let activeCancelled = false;
  let conversationId = persistedConversationId;
  const emittedThinkingKeys = new Set();
  let activeModel = session.modelId;
  let activeThinking = session.thinkingLevel;
  let terminating = false;

  function seedEmittedThinkingKeys(convId) {
    if (!convId) return;
    const transcriptPath = join(agyCliDir, 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
    if (!existsSync(transcriptPath)) return;
    try {
      const raw = readFileSync(transcriptPath, 'utf8');
      extractTranscriptThinking(raw, convId, emittedThinkingKeys);
    } catch {}
  }

  seedEmittedThinkingKeys(conversationId);

  function flushTranscriptThinking(writeEvent) {
    if (!conversationId) return;
    const transcriptPath = join(agyCliDir, 'brain', conversationId, '.system_generated', 'logs', 'transcript.jsonl');
    if (!existsSync(transcriptPath)) return;
    try {
      const raw = readFileSync(transcriptPath, 'utf8');
      for (const text of extractTranscriptThinking(raw, conversationId, emittedThinkingKeys)) {
        writeEvent({ type: 'thinking_delta', text });
      }
    } catch {}
  }

  function isUnsupportedEffortError(text) {
    return typeof text === 'string' && UNSUPPORTED_EFFORT_RE.test(text);
  }

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      terminating = true;
      if (activeChild) activeChild.kill(signal);
      rmSync(runtime, { recursive: true, force: true });
      process.exit(signalExitCode(signal));
    });
  }

  function extractImages(parsed) {
    if (!parsed || typeof parsed !== 'object') return [];
    const out = [];
    if (Array.isArray(parsed.images)) {
      for (const img of parsed.images) {
        if (img && typeof img.data === 'string' && img.data.length > 0) {
          out.push({
            data: img.data,
            mimeType: typeof img.mimeType === 'string' && img.mimeType ? img.mimeType : (img.media_type || 'image/png'),
          });
        }
      }
    }
    const content = parsed.message?.content;
    if (Array.isArray(content)) {
      for (const block of content) {
        if (block?.type === 'image') {
          const data = block.data ?? block.source?.data;
          const mimeType = block.mimeType ?? block.source?.media_type ?? 'image/png';
          if (typeof data === 'string' && data.length > 0) {
            out.push({ data, mimeType });
          }
        }
      }
    }
    return out;
  }

  function extractPromptText(parsed, rawLine) {
    const content = parsed?.message?.content;
    if (typeof content === 'string') return content;
    if (Array.isArray(content)) {
      return content
        .filter(b => b && b.type === 'text' && typeof b.text === 'string')
        .map(b => b.text)
        .join('\n');
    }
    if (typeof parsed?.prompt === 'string') return parsed.prompt;
    if (typeof parsed?.message === 'string') return parsed.message;
    return rawLine;
  }

  function runAcpTurn(promptText, images, invocationId) {
    return new Promise(resolve => {
      const child = spawn(
        '/usr/bin/flock',
        [
          '--exclusive', '--nonblock', '--conflict-exit-code', '75', '--no-fork', '/data/.agy.lock',
          '/usr/local/bin/agy',
          'acp', '--stdio', '--dangerously-skip-permissions',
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
      let rpcId = 0;
      const pending = new Map();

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

      const sendRpc = (method, params) => new Promise((res, rej) => {
        rpcId += 1;
        const id = rpcId;
        pending.set(id, { res, rej });
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      });

      const handleUpdate = update => {
        if (!update || typeof update !== 'object') return;
        const kind = update.sessionUpdate;
        if (kind === 'agent_message_chunk' && typeof update.content?.text === 'string' && update.content.text.length > 0) {
          writeEvent({ type: 'text_delta', text: update.content.text });
        } else if (kind === 'agent_thought_chunk' && typeof update.content?.text === 'string' && update.content.text.length > 0) {
          writeEvent({ type: 'thinking_delta', text: update.content.text });
        } else if (kind === 'agent_thought' && Array.isArray(update.content)) {
          for (const block of update.content) {
            if (typeof block?.text === 'string' && block.text.length > 0) {
              writeEvent({ type: 'thinking_delta', text: block.text });
            }
          }
        } else if (kind === 'tool_call') {
          writeEvent({
            type: 'tool_call',
            call_id: update.toolCallId,
            tool: update.title || update.name || 'tool',
            args: update.rawInput ?? {},
          });
        } else if (kind === 'tool_call_update' && (update.status === 'completed' || update.status === 'failed')) {
          const textParts = Array.isArray(update.content)
            ? update.content.map(c => c?.content?.text ?? c?.text ?? '').filter(Boolean).join('\n')
            : '';
          writeEvent({
            type: 'tool_result',
            call_id: update.toolCallId,
            tool: update.title || 'tool_result',
            output: textParts || (update.rawOutput !== undefined ? JSON.stringify(update.rawOutput) : ''),
            is_error: update.status === 'failed',
          });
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
          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            continue;
          }
          if (msg.id !== undefined && pending.has(msg.id)) {
            const { res, rej } = pending.get(msg.id);
            pending.delete(msg.id);
            if (msg.error) {
              rej(new Error(msg.error.message || JSON.stringify(msg.error)));
            } else {
              res(msg.result);
            }
          } else if (msg.method === 'session/update') {
            handleUpdate(msg.params?.update);
          }
        }
      });

      child.stderr.on('data', chunk => {
        process.stderr.write(chunk);
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4096);
      });

      child.on('error', error => {
        for (const { rej } of pending.values()) rej(error);
        pending.clear();
        emitFailure(`Cannot start hosted agy acp: ${error.message}`);
      });

      child.on('close', (code, signal) => {
        activeChild = null;
        for (const { rej } of pending.values()) rej(new Error(`agy acp exited (${code ?? signal})`));
        pending.clear();
        if (!terminating && !activeCancelled && !sawTerminalEvent) {
          const reason = code === 75
            ? 'Hosted agy data directory already has an active writer'
            : `Hosted agy acp exited with ${signal ? `signal ${signal}` : `code ${code}`}`;
          const detail = stderrTail.trim();
          emitFailure(detail ? `${reason}: ${detail}` : reason);
        }
        resolve(code ?? 0);
      });

      child.stdin.on('error', () => {});

      (async () => {
        try {
          await sendRpc('initialize', {
            protocolVersion: 1,
            clientCapabilities: {},
            clientInfo: { name: 'agent-plane-agy', version: '0.1.0' },
          });

          const acpMcpServers = [];
          for (const [name, cfg] of Object.entries(mcpServers)) {
            if (cfg.command) {
              acpMcpServers.push({ name, command: cfg.command, args: cfg.args || [], env: [] });
            } else if (cfg.serverUrl) {
              acpMcpServers.push({ name, type: 'http', url: cfg.serverUrl, headers: [] });
            }
          }

          const sessionParams = { cwd: workDir, mcpServers: acpMcpServers };
          const sessionResult = conversationId
            ? await sendRpc('session/resume', { ...sessionParams, sessionId: conversationId })
            : await sendRpc('session/new', sessionParams);
          const acpSessionId = conversationId || sessionResult?.sessionId;
          if (acpSessionId) {
            conversationId = acpSessionId;
            persistConversationId(conversationId);
          }

          if (acpSessionId && activeModel) {
            try {
              await sendRpc('session/set_config_option', {
                sessionId: acpSessionId,
                configId: 'model',
                value: activeModel,
              });
            } catch {}
          }
          if (acpSessionId && activeThinking && VALID_EFFORTS.has(activeThinking)) {
            const advertisedOptions = Array.isArray(sessionResult?.configOptions) ? sessionResult.configOptions : [];
            const thinkingOpt = advertisedOptions.find(opt =>
              typeof opt?.id === 'string' && ['thought_level', 'thinking_level', 'reasoning_effort', 'effort'].includes(opt.id),
            );
            const thinkingConfigId = thinkingOpt?.id || 'thought_level';
            try {
              await sendRpc('session/set_config_option', {
                sessionId: acpSessionId,
                configId: thinkingConfigId,
                value: activeThinking,
              });
            } catch {}
          }

          const promptBlocks = [];
          if (promptText) {
            promptBlocks.push({ type: 'text', text: promptText });
          }
          for (const img of images) {
            promptBlocks.push({ type: 'image', data: img.data, mimeType: img.mimeType });
          }

          const promptRes = await sendRpc('session/prompt', {
            sessionId: acpSessionId,
            prompt: promptBlocks,
          });
          if (!sawTerminalEvent) {
            sawTerminalEvent = true;
            const usage = promptRes?.usage ?? promptRes?._meta?.antigravity?.turnUsage;
            writeEvent({
              type: 'invocation_complete',
              ...(usage ? { usage } : {}),
            });
          }
          child.stdin.end();
        } catch (err) {
          emitFailure(err.message || 'agy acp turn failed');
          try {
            child.kill('SIGTERM');
          } catch {}
        }
      })();
    });
  }

  function runTurn(rawLine, parsed) {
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
    const images = extractImages(parsed);
    if (images.length > 0) {
      const expandedPrompt = expandExplicitSkillInvocations(extractPromptText(parsed, rawLine), skillsDir);
      return runAcpTurn(expandedPrompt, images, invocationId);
    }

    function runSubprocess(retriedWithoutEffort) {
      return new Promise(resolve => {
        const passEffort = Boolean(
          !retriedWithoutEffort &&
          activeThinking &&
          VALID_EFFORTS.has(activeThinking) &&
          !modelsWithoutEffort.has(activeModel),
        );
        const agyArgs = [
          '--dangerously-skip-permissions',
          '--settings', settingsPath,
          '--model', activeModel,
        ];
        if (passEffort) {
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
        let sawTextDelta = false;
        let lastEventWasText = false;
        let sawNativeThinkingDelta = false;
        let unsupportedEffortDetected = false;

        const writeEvent = obj => {
          if (activeCancelled) return;
          const out = invocationId && typeof obj === 'object' && obj !== null
            ? { ...obj, ap_invocation_id: invocationId }
            : obj;
          process.stdout.write(`${JSON.stringify(out)}\n`);
        };

        const thinkingPollTimer = setInterval(() => {
          if (activeCancelled || sawNativeThinkingDelta || lastEventWasText) return;
          flushTranscriptThinking(writeEvent);
        }, 400);
        thinkingPollTimer.unref?.();
        const stopThinkingPoll = () => clearInterval(thinkingPollTimer);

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
                persistConversationId(conversationId);
              }
              if (event?.event === 'step_update') {
                const su = event?.step_update;
                if (su?.tool_name || su?.tool_info) {
                  lastEventWasText = false;
                }
                if (
                  (typeof su?.thinking_delta === 'string' && su.thinking_delta.length > 0) ||
                  (typeof su?.thought_delta === 'string' && su.thought_delta.length > 0)
                ) {
                  sawNativeThinkingDelta = true;
                } else if (!sawNativeThinkingDelta && !lastEventWasText) {
                  flushTranscriptThinking(writeEvent);
                }
                if (typeof su?.text_delta === 'string' && su.text_delta.length > 0) {
                  sawTextDelta = true;
                  lastEventWasText = true;
                }
              }
              if (event?.event === 'error') {
                const errMsg = String(event.message ?? event.error?.message ?? event.error ?? '');
                if (passEffort && isUnsupportedEffortError(errMsg)) {
                  unsupportedEffortDetected = true;
                  continue;
                }
                sawErrorEvent = true;
                writeEvent(event);
                continue;
              }
              if (event?.event === 'result' && event.result && typeof event.result === 'object') {
                const res = event.result;
                if (unsupportedEffortDetected) {
                  continue;
                }
                if (res.status === 'ERROR' || res.error) {
                  const errMsg = String(res.error || 'agy turn failed');
                  if (passEffort && isUnsupportedEffortError(errMsg)) {
                    unsupportedEffortDetected = true;
                  } else {
                    emitFailure(errMsg);
                  }
                } else {
                  if (!sawNativeThinkingDelta && !sawTextDelta) {
                    flushTranscriptThinking(writeEvent);
                  }
                  if (!sawTextDelta && typeof res.response === 'string' && res.response.length > 0) {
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
                if (unsupportedEffortDetected) {
                  continue;
                }
                sawTerminalEvent = true;
              }
              if (event?.type === 'error') {
                const errMsg = String(event.message ?? event.error?.message ?? event.error ?? '');
                if (passEffort && isUnsupportedEffortError(errMsg)) {
                  unsupportedEffortDetected = true;
                  continue;
                }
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
          stopThinkingPoll();
          console.error(`Cannot start hosted agy: ${error.message}`);
          emitFailure(`Cannot start hosted agy: ${error.message}`);
        });

        child.on('close', (code, signal) => {
          stopThinkingPoll();
          activeChild = null;
          if (code === 75) {
            console.error('Hosted agy data directory already has an active writer');
          }
          if (!terminating && !activeCancelled && !sawTerminalEvent) {
            if (passEffort && (unsupportedEffortDetected || isUnsupportedEffortError(stderrTail))) {
              modelsWithoutEffort.add(activeModel);
              runSubprocess(true).then(resolve);
              return;
            }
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
        const wireLine = expandTurnSkills(rawLine, parsed, skillsDir);
        child.stdin.end(`${wireLine}\n`);
      });
    }

    return runSubprocess(false);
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
    turnGeneration += 1;
    const myGen = turnGeneration;
    if (activeChild) {
      activeCancelled = true;
      activeChild.kill('SIGTERM');
    }
    queue = queue.then(() => (myGen === turnGeneration ? runTurn(trimmed, parsed) : 0));
  });
  rl.on('close', () => {
    queue.finally(() => {
      rmSync(runtime, { recursive: true, force: true });
    });
  });
}
