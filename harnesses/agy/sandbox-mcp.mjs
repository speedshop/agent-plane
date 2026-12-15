import { readFileSync } from 'node:fs';
import { request } from 'node:http';
import { createInterface } from 'node:readline';

const SANDBOX_SOCKET = '/run/agent-plane/sandbox.sock';
const TOKEN_PATH = '/config/session.token';
const MAX_TOKEN_BYTES = 8192;
const MAX_MESSAGE_BYTES = 128 * 1024;
const MAX_OUTPUT_BYTES = 16 * 1024;
const PROTOCOL_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25']);

const FIELDS = {
  bash: ['command'],
  read: ['path'],
  write: ['path', 'content'],
  edit: ['path', 'oldText', 'newText'],
};

const TOOLS = Object.entries(FIELDS).map(([name, keys]) => ({
  name,
  description: `${name[0].toUpperCase()}${name.slice(1)} in the remote sandbox, never on the harness host.`,
  inputSchema: {
    type: 'object',
    properties: Object.fromEntries(keys.map(key => [key, { type: 'string' }])),
    required: keys,
    additionalProperties: false,
  },
}));

function readSessionToken() {
  const raw = readFileSync(TOKEN_PATH, 'utf8').replace(/\n$/, '');
  if (!raw || Buffer.byteLength(raw) > MAX_TOKEN_BYTES || !/^[a-zA-Z0-9_.~+/-]+=*$/.test(raw)) {
    throw new Error('Invalid sandbox session token');
  }
  return raw;
}

const sessionToken = readSessionToken();

function toolResult(text, isError = false) {
  return { content: [{ type: 'text', text }], isError };
}

function capOutput(text) {
  const redacted = text.split(sessionToken).join('[redacted]');
  const buf = Buffer.from(redacted, 'utf8');
  if (buf.length > MAX_OUTPUT_BYTES) {
    return `${buf.subarray(0, MAX_OUTPUT_BYTES).toString('utf8')}\n[output truncated]`;
  }
  return redacted;
}

function postSandboxTool(name, args) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ tool: name, arguments: args });
    const size = Buffer.byteLength(body);
    if (size > MAX_MESSAGE_BYTES) {
      reject(new Error('Sandbox tool arguments exceed the size limit'));
      return;
    }
    const req = request(
      {
        socketPath: SANDBOX_SOCKET,
        path: '/v1/tools',
        method: 'POST',
        agent: false,
        maxHeaderSize: 8192,
        headers: {
          Authorization: `Bearer ${sessionToken}`,
          'Content-Type': 'application/json',
          'Content-Length': size,
        },
        signal: AbortSignal.timeout(60_000),
      },
      res => {
        res.on('error', () => reject(new Error('Sandbox connection failed')));
        if (res.statusCode !== 200) {
          const errChunks = [];
          let errBytes = 0;
          const maxErrBytes = 4096;
          res.on('data', chunk => {
            if (errBytes < maxErrBytes) {
              const keep = chunk.subarray(0, maxErrBytes - errBytes);
              errChunks.push(keep);
              errBytes += keep.length;
            }
          });
          res.on('end', () => {
            let detail = '';
            if (errChunks.length > 0) {
              try {
                const raw = Buffer.concat(errChunks).toString('utf8').trim();
                if (raw) {
                  try {
                    const parsed = JSON.parse(raw);
                    if (parsed && typeof parsed === 'object') {
                      const parts = [parsed.error, parsed.detail].filter(
                        v => typeof v === 'string' && v.trim(),
                      );
                      detail = parts.join(': ');
                    }
                  } catch {
                    detail = raw;
                  }
                }
              } catch {
                // Ignore unreadable error body.
              }
            }
            const safeDetail = detail ? redact(detail) : '';
            const message = safeDetail
              ? `Sandbox endpoint rejected the request (HTTP ${res.statusCode}): ${safeDetail}`
              : `Sandbox endpoint rejected the request (HTTP ${res.statusCode})`;
            reject(new Error(message));
          });
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', chunk => {
          total += chunk.length;
          if (total > MAX_MESSAGE_BYTES) {
            res.destroy();
            reject(new Error('Sandbox response exceeds the size limit'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            if (
              !parsed ||
              typeof parsed !== 'object' ||
              typeof parsed.stdout !== 'string' ||
              typeof parsed.stderr !== 'string' ||
              !Number.isSafeInteger(parsed.exit_code)
            ) {
              reject(new Error('Invalid sandbox response'));
              return;
            }
            resolve(parsed);
          } catch {
            reject(new Error('Invalid sandbox response'));
          }
        });
      },
    );
    req.on('error', () => reject(new Error('Sandbox endpoint failed')));
    req.end(body);
  });
}

async function callTool(params) {
  if (!params || typeof params !== 'object') {
    return toolResult('Invalid sandbox tool call', true);
  }
  const { name, arguments: args } = params;
  const fields = typeof name === 'string' && Object.hasOwn(FIELDS, name) ? FIELDS[name] : null;
  if (
    !fields ||
    !args ||
    typeof args !== 'object' ||
    Object.keys(args).length !== fields.length ||
    !fields.every(key => Object.hasOwn(args, key) && typeof args[key] === 'string')
  ) {
    return toolResult('Invalid sandbox tool or arguments', true);
  }
  if (fields.some(key => args[key].includes(sessionToken))) {
    return toolResult('Sandbox tool arguments contain session authentication', true);
  }
  try {
    const result = await postSandboxTool(
      name,
      Object.fromEntries(fields.map(key => [key, args[key]])),
    );
    return toolResult(
      JSON.stringify({
        stdout: capOutput(result.stdout),
        stderr: capOutput(result.stderr),
        exit_code: result.exit_code,
      }),
      result.exit_code !== 0,
    );
  } catch (error) {
    return toolResult(error instanceof Error ? error.message : String(error), true);
  }
}

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

async function handleMessage(message) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') return;
  const { id, method, params } = message;
  const isNotification = id === undefined || id === null;

  if (method === 'initialize') {
    const requested = typeof params?.protocolVersion === 'string' ? params.protocolVersion : '';
    const protocolVersion = PROTOCOL_VERSIONS.has(requested) ? requested : '2025-11-25';
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: 'sandbox', version: '1' },
      },
    });
    return;
  }

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return;
  }

  if (method === 'ping') {
    if (!isNotification) send({ jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (method === 'tools/call') {
    const result = await callTool(params);
    send({ jsonrpc: '2.0', id, result });
    return;
  }

  if (!isNotification) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: 'Method not found' },
    });
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', line => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return;
  }
  void handleMessage(parsed);
});
