import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { hostedExtension } from './hosted-extension.mjs';
import { createMcpClient } from './mcp.mjs';

const configPath = '/config/session.json';
const tokenPath = '/config/session.token';
const mcpSlugRe = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

function validateLoopbackUrl(raw, label) {
  const parsed = URL.parse(raw);
  if (!parsed || parsed.protocol !== 'http:' ||
      !['127.0.0.1', '[::1]'].includes(parsed.hostname) ||
      parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${label} must be a loopback HTTP base URL without credentials, query, or fragment`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

function loadSession() {
  let session;
  try {
    session = JSON.parse(readFileSync(configPath, 'utf8'));
  } catch {
    throw new Error('Cannot read /config/session.json as JSON');
  }
  if (!session || typeof session.session_id !== 'string' ||
      !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(session.session_id) ||
      typeof session.sandbox !== 'boolean' || typeof session.model_id !== 'string' ||
      !/^[\x21-\x7e]{1,256}$/.test(session.model_id) || typeof session.model_url !== 'string') {
    throw new Error('Invalid hosted Pi session configuration');
  }
  const modelUrl = validateLoopbackUrl(session.model_url, 'model_url');
  let sandboxMcpUrl = null;
  if (session.sandbox_mcp_url !== undefined && session.sandbox_mcp_url !== null) {
    if (typeof session.sandbox_mcp_url !== 'string') {
      throw new Error('Invalid sandbox_mcp_url in hosted Pi session configuration');
    }
    sandboxMcpUrl = validateLoopbackUrl(session.sandbox_mcp_url, 'sandbox_mcp_url');
  }
  let mcpUrl = null;
  if (session.mcp_url !== undefined && session.mcp_url !== null) {
    if (typeof session.mcp_url !== 'string') {
      throw new Error('Invalid mcp_url in hosted Pi session configuration');
    }
    mcpUrl = validateLoopbackUrl(session.mcp_url, 'mcp_url');
  }
  let mcpServers = [];
  if (session.mcp_servers !== undefined && session.mcp_servers !== null) {
    if (!Array.isArray(session.mcp_servers) ||
        !session.mcp_servers.every(s => typeof s === 'string' && mcpSlugRe.test(s))) {
      throw new Error('Invalid mcp_servers in hosted Pi session configuration');
    }
    if (session.mcp_servers.length > 0 && !mcpUrl) {
      throw new Error('mcp_servers requires mcp_url');
    }
    mcpServers = session.mcp_servers;
  }
  const validThinking = new Set(['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);
  const thinkingLevel = typeof session.thinking_level === 'string' && validThinking.has(session.thinking_level)
    ? session.thinking_level
    : 'medium';
  return {
    sessionId: session.session_id.toLowerCase(),
    sandbox: session.sandbox,
    sandboxMcpUrl,
    modelId: session.model_id,
    modelProfiles: session.model_profiles ?? {},
    modelUrl,
    mcpUrl,
    mcpServers,
    project: typeof session.project === 'string' ? session.project : null,
    repository: typeof session.repository === 'string' ? session.repository : null,
    thinkingLevel,
  };
}

function loadToken() {
  let token;
  try {
    token = readFileSync(tokenPath, 'utf8').replace(/\r?\n$/, '');
  } catch {
    throw new Error('Cannot read /config/session.token');
  }
  if (!/^[A-Za-z0-9._~+/-]{1,4096}=*$/.test(token) || token.length > 4096) {
    throw new Error('Invalid sandbox session token');
  }
  return token;
}

const [mode] = process.argv.slice(2);
try {
  const config = loadSession();
  const token = config.sandbox && !config.sandboxMcpUrl ? loadToken() : undefined;
  process.permission.drop('fs.read', configPath);
  process.permission.drop('fs.read', tokenPath);

  writeFileSync(`${process.env.PI_CODING_AGENT_DIR}/keybindings.json`, JSON.stringify({
    'app.editor.external': [],
    'app.clipboard.pasteImage': [],
  }));
  writeFileSync(`${process.env.PI_CODING_AGENT_DIR}/settings.json`, JSON.stringify({
    retry: { enabled: false },
  }));
  const promptPath = `${process.env.PI_CODING_AGENT_DIR}/hosted-prompt`;
  const runtimeBriefPath = '/config/runtime-env.md';
  const runtimeBrief = existsSync(runtimeBriefPath)
    ? readFileSync(runtimeBriefPath, 'utf8').trim()
    : '';
  const promptParts = [
    runtimeBrief || (config.sandbox
      ? 'You are a hosted Agent Plane assistant. Use the provided tools for work in the remote sandbox. File paths are relative to the repository root (/workspace/repo), not the local harness working directory.'
      : 'You are a hosted Agent Plane assistant. This session has no shell or workspace tools.'),
  ];
  if (config.project || config.repository) {
    const ctx = ['<workspace_context>'];
    if (config.project) ctx.push(`Project: ${config.project}`);
    if (config.repository) ctx.push(`Repository: ${config.repository}`);
    ctx.push('</workspace_context>');
    promptParts.push(ctx.join('\n'));
  }
  if (existsSync('/config/AGENTS.md')) {
    const agentsMd = readFileSync('/config/AGENTS.md', 'utf8').trim();
    if (agentsMd) promptParts.push(agentsMd);
  }
  const skillArgs = [];
  let hasSkills = false;
  if (existsSync('/config/skills')) {
    try {
      const skillEntries = readdirSync('/config/skills').sort();
      if (skillEntries.length > 0) {
        hasSkills = true;
        skillArgs.push('--skill', '/config/skills');
      }
    } catch {
    }
  }
  const { CustomEditor, VERSION, formatSkillsForPrompt, loadSkillsFromDir, main } = await import('@earendil-works/pi-coding-agent');
  const manifest = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  if (VERSION !== manifest.dependencies['@earendil-works/pi-coding-agent']) throw new Error('Unexpected Pi version');
  if (hasSkills && !config.sandbox) {
    const loaded = loadSkillsFromDir({ dir: '/config/skills', source: 'user' });
    const skillsPrompt = formatSkillsForPrompt(loaded.skills, 'read_skill').trim();
    if (skillsPrompt) promptParts.push(skillsPrompt);
  }
  writeFileSync(promptPath, promptParts.join('\n\n'));
  const mcpClient = config.mcpUrl
    ? createMcpClient(config.mcpUrl, config.mcpServers, { fetchImpl: globalThis.fetch, timeoutMs: 30_000 })
    : undefined;
  const mcpTools = mcpClient
    ? await mcpClient.discoverTools(AbortSignal.timeout(15_000))
    : [];
  const extensionArgs = [];
  if (existsSync('/config/extensions')) {
    try {
      const extEntries = readdirSync('/config/extensions')
        .filter(name => /\.(?:js|mjs|ts)$/i.test(name))
        .sort();
      for (const name of extEntries) {
        extensionArgs.push('--extension', `/config/extensions/${name}`);
      }
    } catch {
    }
  }
  await main([
    '--offline', '--no-approve', '--no-builtin-tools', '--no-extensions',
    '--extension', 'builtin:codemode', ...extensionArgs, '--tools', '+codemode', '--no-mcp',
    ...(skillArgs.length > 0 ? skillArgs : ['--no-skills']),
    '--no-prompt-templates', '--no-context-files', '--no-themes',
    '--append-system-prompt', promptPath,
    '--session-dir', `/data/${config.sessionId}`, '--session-id', config.sessionId,
    '--provider', 'agent-plane', '--model', config.modelId, '--thinking', config.thinkingLevel,
    ...(mode === 'rpc' ? ['--mode', 'rpc'] : []),
  ], { extensionFactories: [hostedExtension(config, token, CustomEditor, { mcpClient, mcpTools, hasSkills })] });
} catch (error) {
  console.error(`Hosted Pi: ${error.message}`);
  process.exitCode = 1;
}
