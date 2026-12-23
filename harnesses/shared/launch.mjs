import { existsSync, readFileSync } from 'node:fs';

export const MODES = new Set(['tui', 'rpc', 'stream-json']);
export const MODEL_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$/;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const LOOPBACK_URL_RE = /^http:\/\/(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:\/[A-Za-z0-9_./~-]*)?$/;
export const MCP_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

export function parseLaunchMode(harnessLabel) {
  const [mode = 'tui', ...extra] = process.argv.slice(2);
  if (
    !MODES.has(mode) ||
    extra.length > 0 ||
    (mode === 'tui' && (!process.stdin.isTTY || !process.stdout.isTTY))
  ) {
    console.error(`Usage: hosted ${harnessLabel} [tui|rpc|stream-json]; tui requires a terminal`);
    process.exit(2);
  }
  return mode;
}

export function readSession({ normalizeThinking } = {}) {
  const raw = JSON.parse(readFileSync('/config/session.json', 'utf8'));
  if (!raw || typeof raw !== 'object') {
    throw new Error('invalid session.json');
  }
  const {
    session_id: sessionId,
    sandbox,
    sandbox_mcp_url: sandboxMcpUrl,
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
  if (sandboxMcpUrl !== undefined && sandboxMcpUrl !== null && (typeof sandboxMcpUrl !== 'string' || !LOOPBACK_URL_RE.test(sandboxMcpUrl))) {
    throw new Error('sandbox_mcp_url must be a literal loopback HTTP URL');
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
  const normalizedThinking = normalizeThinking
    ? normalizeThinking(thinkingLevel)
    : (typeof thinkingLevel === 'string' ? thinkingLevel : null);
  return {
    sessionId,
    sandbox,
    sandboxMcpUrl: sandboxMcpUrl ?? null,
    modelId,
    modelUrl,
    mcpUrl: mcpUrl ?? null,
    mcpServers: normalizedServers,
    project: typeof project === 'string' ? project : null,
    repository: typeof repository === 'string' ? repository : null,
    thinkingLevel: normalizedThinking,
  };
}

export function isCancelCommand(parsed) {
  if (!parsed || typeof parsed !== 'object') return false;
  return (
    parsed.type === 'abort' ||
    parsed.type === 'cancel' ||
    parsed.type === 'ap_cancel' ||
    (parsed.type === 'control_request' && parsed.request?.subtype === 'interrupt')
  );
}

export function signalExitCode(signal) {
  return signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1;
}

export function loadRuntimeBrief({ sandbox, harness = null, configDir = '/config' } = {}) {
  const briefPath = `${configDir}/runtime-env.md`;
  if (existsSync(briefPath)) {
    const text = readFileSync(briefPath, 'utf8').trim();
    if (text) return text;
  }
  if (!sandbox) {
    return 'You are running a hosted Agent Plane session. This session has no shell or filesystem tools.';
  }
  if (harness === 'agy') {
    return 'You are running a hosted Agent Plane session. Local shell and file tools (run_command, read_file, write_file) are disabled on this harness host. Always use the sandbox MCP server tools (sandbox/*) to run commands and inspect or edit files in /workspace/repo.';
  }
  return 'You are running a hosted Agent Plane session. Use only the sandbox MCP tools for shell and filesystem operations. Repository files live under /workspace/repo in the remote sandbox, not in the harness working directory.';
}

export function extractTranscriptThinking(rawJsonl, conversationId, emittedKeys) {
  if (typeof rawJsonl !== 'string' || !rawJsonl) return [];
  const results = [];
  const lines = rawJsonl.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    let entry;
    try {
      entry = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const thinking = entry?.thinking;
    if (typeof thinking !== 'string' || thinking.trim().length === 0) continue;
    const stepKey = `${conversationId || 'default'}:${entry.step_index ?? i}`;
    if (emittedKeys.has(stepKey)) continue;
    emittedKeys.add(stepKey);
    results.push(thinking);
  }
  return results;
}
