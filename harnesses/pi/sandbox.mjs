import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';

export const sandboxToolFields = {
  read: ['path'],
  write: ['path', 'content'],
  edit: ['path', 'oldText', 'newText'],
  bash: ['command'],
};

const maxRequestBytes = 1024 * 1024;
const maxResponseBytes = 128 * 1024;

function isValidOutput(result) {
  return Boolean(
    result &&
    typeof result === 'object' &&
    typeof result.stdout === 'string' &&
    typeof result.stderr === 'string' &&
    Number.isSafeInteger(result.exit_code),
  );
}

function translateToMcpToolCall(tool, args, defaultSandboxId) {
  const sandboxTarget = defaultSandboxId ? { sandbox_id: defaultSandboxId } : {};
  switch (tool) {
    case 'bash':
      return { name: 'exec', arguments: { ...sandboxTarget, command: args.command } };
    case 'read':
      return { name: 'read_file', arguments: { ...sandboxTarget, path: args.path } };
    case 'write':
      return { name: 'write_file', arguments: { ...sandboxTarget, path: args.path, content: args.content } };
    case 'edit':
      return {
        name: 'write_file',
        arguments: { ...sandboxTarget, path: args.path, old_text: args.oldText, new_text: args.newText },
      };
    default:
      throw new Error('Invalid sandbox tool arguments');
  }
}

function parseSseJson(text) {
  let lastPayload = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.startsWith('data:')) continue;
    const payload = rawLine.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    try {
      lastPayload = JSON.parse(payload);
    } catch {
      // Ignore non-JSON SSE lines.
    }
  }
  return lastPayload;
}

function extractMcpToolOutput(rpc) {
  if (!rpc || typeof rpc !== 'object') {
    throw new Error('Invalid sandbox response');
  }
  if (rpc.error) {
    throw new Error(rpc.error.message || 'Sandbox MCP error');
  }
  const result = rpc.result;
  if (isValidOutput(result)) {
    return result;
  }
  if (isValidOutput(result?.structuredContent)) {
    return result.structuredContent;
  }
  if (result && typeof result === 'object' && Array.isArray(result.content)) {
    const text = result.content
      .map(item => (item && typeof item === 'object' && item.type === 'text' && typeof item.text === 'string'
        ? item.text
        : JSON.stringify(item)))
      .join('\n');
    try {
      const parsedText = JSON.parse(text);
      if (isValidOutput(parsedText)) {
        return parsedText;
      }
    } catch {
      // Plain text content from MCP tool.
    }
    const isError = Boolean(result.isError);
    return {
      stdout: isError ? '' : text,
      stderr: isError ? text : '',
      exit_code: isError ? 1 : 0,
    };
  }
  throw new Error('Invalid sandbox response');
}

export function createSandboxClient(token, options = {}) {
  const {
    socketPath,
    timeoutMs = 60_000,
    mcpUrl,
    mcpToken,
    defaultSandboxId,
  } = options;
  const resolvedMcpUrl = mcpUrl ?? (socketPath ? undefined : process.env.AP_SANDBOX_MCP_URL);
  const resolvedMcpToken = mcpToken ?? process.env.AP_SANDBOX_MCP_TOKEN ?? token;
  const resolvedDefaultSandboxId = defaultSandboxId ?? process.env.AP_DEFAULT_SANDBOX_ID;
  const resolvedSocketPath = socketPath ?? '/run/agent-plane/sandbox.sock';
  let nextRpcId = 1;

  return async function callSandbox(tool, args, signal) {
    const fields = Object.hasOwn(sandboxToolFields, tool) && sandboxToolFields[tool];
    if (!fields || !args || Object.keys(args).length !== fields.length ||
        !fields.every(field => Object.hasOwn(args, field) && typeof args[field] === 'string')) {
      throw new Error('Invalid sandbox tool arguments');
    }
    const sanitizedArgs = Object.fromEntries(fields.map(field => [field, args[field]]));
    const useMcp = typeof resolvedMcpUrl === 'string' && resolvedMcpUrl.trim().length > 0;
    const body = useMcp
      ? JSON.stringify({
          jsonrpc: '2.0',
          id: nextRpcId++,
          method: 'tools/call',
          params: translateToMcpToolCall(tool, sanitizedArgs, resolvedDefaultSandboxId),
        })
      : JSON.stringify({ tool, arguments: sanitizedArgs });
    const size = Buffer.byteLength(body);
    if (size > maxRequestBytes) throw new Error('Sandbox request exceeds byte limit');
    signal?.throwIfAborted();
    const deadline = AbortSignal.timeout(timeoutMs);
    const requestSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;

    return new Promise((resolve, reject) => {
      const transportError = () => reject(new Error(deadline.aborted ? 'Sandbox request timed out' :
        signal?.aborted ? 'Sandbox request cancelled' : 'Sandbox connection failed'));

      let req;
      if (useMcp) {
        let parsedUrl;
        try {
          parsedUrl = new URL(resolvedMcpUrl);
        } catch {
          reject(new Error('Invalid sandbox MCP URL'));
          return;
        }
        if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
          reject(new Error('Invalid sandbox MCP URL'));
          return;
        }
        const requestFn = parsedUrl.protocol === 'https:' ? httpsRequest : httpRequest;
        const headers = {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'Content-Length': size,
        };
        if (resolvedMcpToken) {
          headers.Authorization = `Bearer ${resolvedMcpToken}`;
        }
        req = requestFn(parsedUrl, {
          method: 'POST',
          agent: false,
          maxHeaderSize: 8192,
          headers,
          signal: requestSignal,
        }, handleResponse);
      } else {
        req = httpRequest({
          socketPath: resolvedSocketPath,
          path: '/v1/tools',
          method: 'POST',
          agent: false,
          maxHeaderSize: 8192,
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
            'Content-Length': size,
          },
          signal: requestSignal,
        }, handleResponse);
      }

      function handleResponse(res) {
        res.on('error', transportError);
        if (res.statusCode !== 200) {
          reject(new Error(`Sandbox returned HTTP ${res.statusCode}`));
          res.destroy();
          return;
        }
        const chunks = [];
        let bytes = 0;
        res.on('data', chunk => {
          bytes += chunk.length;
          if (bytes > maxResponseBytes) {
            reject(new Error('Sandbox response exceeds byte limit'));
            res.destroy();
          } else {
            chunks.push(chunk);
          }
        });
        res.on('end', () => {
          let text;
          try {
            text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
          } catch {
            reject(new Error('Invalid sandbox response'));
            return;
          }
          if (useMcp) {
            let rpc;
            try {
              const contentType = String(res.headers['content-type'] || '').toLowerCase();
              rpc = contentType.includes('text/event-stream') ? parseSseJson(text) : JSON.parse(text);
            } catch {
              reject(new Error('Invalid sandbox response'));
              return;
            }
            try {
              resolve(extractMcpToolOutput(rpc));
            } catch (err) {
              reject(err);
            }
            return;
          }
          let result;
          try {
            result = JSON.parse(text);
          } catch {
            reject(new Error('Invalid sandbox response'));
            return;
          }
          if (!isValidOutput(result)) {
            reject(new Error('Invalid sandbox response'));
            return;
          }
          resolve(result);
        });
      }

      req.on('error', transportError);
      req.end(body);
    });
  };
}

export function shellOutput({ stdout, stderr }) {
  return [stdout, stderr].filter(Boolean).join(stdout.endsWith('\n') ? '' : '\n');
}
