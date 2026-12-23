const PROTOCOL_VERSION = '2025-03-26';
const SANDBOX_TOOL_NAMES = new Set(['read', 'write', 'edit', 'bash']);

function parseSseJson(text) {
  let lastPayload = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.startsWith('data:')) continue;
    const payload = rawLine.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    try {
      lastPayload = JSON.parse(payload);
    } catch {
    }
  }
  return lastPayload;
}

function formatContent(result) {
  if (!result || typeof result !== 'object') {
    return typeof result === 'string' ? result : JSON.stringify(result ?? '');
  }
  if (Array.isArray(result.content)) {
    const parts = result.content.map(item => {
      if (item && typeof item === 'object' && item.type === 'text' && typeof item.text === 'string') {
        return item.text;
      }
      return JSON.stringify(item);
    });
    return parts.join('\n');
  }
  return JSON.stringify(result);
}

export function createMcpClient(baseUrl, servers = [], {
  fetchImpl = globalThis.fetch,
  timeoutMs = 30_000,
} = {}) {
  const normalizedBase = baseUrl.replace(/\/+$/, '');
  const endpoints = servers.length > 0
    ? servers.map(name => ({ name, url: `${normalizedBase}/${name}`, sessionId: null, initialized: false }))
    : [{ name: 'agent-plane', url: normalizedBase, sessionId: null, initialized: false }];
  const byName = new Map(endpoints.map(ep => [ep.name, ep]));
  let nextId = 1;

  async function rpc(endpoint, method, params, { notification = false, signal } = {}) {
    signal?.throwIfAborted();
    const deadline = AbortSignal.timeout(timeoutMs);
    const requestSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
    const body = notification
      ? { jsonrpc: '2.0', method, ...(params !== undefined ? { params } : {}) }
      : { jsonrpc: '2.0', id: nextId++, method, ...(params !== undefined ? { params } : {}) };
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    if (endpoint.sessionId) {
      headers['mcp-session-id'] = endpoint.sessionId;
    }
    const response = await fetchImpl(endpoint.url, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      redirect: 'error',
      signal: requestSignal,
    });
    const sessionHeader = response.headers.get('mcp-session-id');
    if (sessionHeader) {
      endpoint.sessionId = sessionHeader;
    }
    if (notification && (response.status === 202 || response.status === 204)) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`MCP server ${endpoint.name} returned HTTP ${response.status}`);
    }
    const text = await response.text();
    if (!text.trim()) {
      return null;
    }
    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    const message = contentType.includes('text/event-stream')
      ? parseSseJson(text)
      : JSON.parse(text);
    if (!message || typeof message !== 'object') {
      throw new Error(`Invalid JSON-RPC response from MCP server ${endpoint.name}`);
    }
    if (message.error) {
      throw new Error(message.error.message || `MCP error from ${endpoint.name}`);
    }
    return message.result;
  }

  async function ensureInitialized(endpoint, signal) {
    if (endpoint.initialized) return;
    await rpc(endpoint, 'initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'agent-plane-pi', version: '1.0.0' },
    }, { signal });
    try {
      await rpc(endpoint, 'notifications/initialized', {}, { notification: true, signal });
    } catch {
    }
    endpoint.initialized = true;
  }

  async function discoverTools(signal) {
    const perEndpoint = await Promise.all(endpoints.map(async (endpoint) => {
      const endpointTools = [];
      try {
        await ensureInitialized(endpoint, signal);
        const result = await rpc(endpoint, 'tools/list', {}, { signal });
        const tools = Array.isArray(result?.tools) ? result.tools : [];
        for (const tool of tools) {
          if (!tool || typeof tool.name !== 'string' || !tool.name) continue;
          const prefix = endpoints.length > 1 || SANDBOX_TOOL_NAMES.has(tool.name);
          const registeredName = prefix ? `${endpoint.name}__${tool.name}` : tool.name;
          endpointTools.push({
            server: endpoint.name,
            toolName: tool.name,
            registeredName,
            description: typeof tool.description === 'string' && tool.description
              ? tool.description
              : `Call MCP tool ${tool.name} on ${endpoint.name}.`,
            inputSchema: tool.inputSchema && typeof tool.inputSchema === 'object'
              ? tool.inputSchema
              : { type: 'object', properties: {} },
          });
        }
      } catch (error) {
        console.error(`Hosted Pi MCP discovery (${endpoint.name}): ${error.message}`);
      }
      return endpointTools;
    }));
    return perEndpoint.flat();
  }

  async function callTool(serverName, toolName, args, signal) {
    const endpoint = serverName ? byName.get(serverName) : endpoints[0];
    if (!endpoint) {
      throw new Error(`Unknown MCP server: ${serverName}`);
    }
    await ensureInitialized(endpoint, signal);
    const result = await rpc(endpoint, 'tools/call', {
      name: toolName,
      arguments: args && typeof args === 'object' ? args : {},
    }, { signal });
    const text = formatContent(result);
    if (result?.isError) {
      throw new Error(text || `MCP tool ${toolName} failed`);
    }
    return {
      content: [{ type: 'text', text }],
      details: {},
    };
  }

  return {
    endpoints: endpoints.map(ep => ep.name),
    discoverTools,
    callTool,
  };
}
