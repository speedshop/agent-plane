import { readFileSync, writeFileSync } from 'node:fs';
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
  return {
    sessionId: session.session_id.toLowerCase(),
    sandbox: session.sandbox,
    modelId: session.model_id,
    modelUrl,
    mcpUrl,
    mcpServers,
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
  const token = config.sandbox ? loadToken() : undefined;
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
  writeFileSync(promptPath, config.sandbox
    ? 'You are a hosted assistant. Use the provided tools for work in the remote sandbox. File paths are relative to the repository root, not the local working directory.'
    : 'You are a hosted assistant. This session has no shell or workspace tools.');
  const mcpClient = config.mcpUrl
    ? createMcpClient(config.mcpUrl, config.mcpServers, { fetchImpl: globalThis.fetch, timeoutMs: 30_000 })
    : undefined;
  const mcpTools = mcpClient
    ? await mcpClient.discoverTools(AbortSignal.timeout(5_000))
    : [];
  const { CustomEditor, VERSION, main } = await import('@earendil-works/pi-coding-agent');
  if (VERSION !== '1.10.0') throw new Error('Unexpected Pi version');
  await main([
    '--offline', '--no-approve', '--no-builtin-tools', '--no-extensions', '--no-mcp',
    '--no-skills', '--no-prompt-templates', '--no-context-files', '--no-themes',
    '--system-prompt', promptPath,
    '--session-dir', `/data/${config.sessionId}`, '--session-id', config.sessionId,
    '--provider', 'agent-plane', '--model', config.modelId, '--thinking', 'medium',
    ...(mode === 'rpc' ? ['--mode', 'rpc'] : []),
  ], { extensionFactories: [hostedExtension(config, token, CustomEditor, { mcpClient, mcpTools })] });
} catch (error) {
  console.error(`Hosted Pi: ${error.message}`);
  process.exitCode = 1;
}
