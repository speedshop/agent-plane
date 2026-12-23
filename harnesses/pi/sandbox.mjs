import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';

export const sandboxToolFields = {
  read: ['path'],
  write: ['path', 'content'],
  edit: ['path', 'oldText', 'newText'],
  bash: ['command'],
};

export const sandboxToolOptionalIntFields = {
  read: ['offset', 'limit'],
};

const maxRequestBytes = 1024 * 1024;
const maxResponseBytes = 128 * 1024;
const defaultRetryWindowMs = 30_000;
const retryBaseDelayMs = 250;
const retryMaxDelayMs = 2_000;
const retryableHttpStatuses = new Set([502, 503, 504]);
const retryableErrorCodes = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'ECONNABORTED',
]);
const retryableErrorPatterns = [
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'socket hang up',
  'Sandbox connection failed',
];

function resolveRetryWindowMs(optionValue) {
  if (typeof optionValue === 'number' && Number.isFinite(optionValue) && optionValue >= 0) {
    return optionValue;
  }
  const envRaw = process.env.AP_SANDBOX_RETRY_WINDOW_MS;
  if (envRaw !== undefined && envRaw.trim() !== '') {
    const parsed = Number(envRaw);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  return defaultRetryWindowMs;
}

function isRetryableSandboxError(error) {
  if (!error) return false;
  if (typeof error.statusCode === 'number') {
    return retryableHttpStatuses.has(error.statusCode);
  }
  if (error.retryable === true) {
    return true;
  }
  const code = error.code || error.cause?.code;
  if (typeof code === 'string' && retryableErrorCodes.has(code)) {
    return true;
  }
  const message = typeof error.message === 'string' ? error.message : '';
  return retryableErrorPatterns.some(pattern => message.includes(pattern));
}

function sleepWithSignal(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('aborted'));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('aborted'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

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
      return {
        name: 'read_file',
        arguments: {
          ...sandboxTarget,
          path: args.path,
          ...(args.offset !== undefined ? { offset: args.offset } : {}),
          ...(args.limit !== undefined ? { limit: args.limit } : {}),
        },
      };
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
      if (parsedText && typeof parsedText === 'object') {
        if (typeof parsedText.content === 'string') {
          return { stdout: parsedText.content, stderr: '', exit_code: 0 };
        }
        if (parsedText.status === 'written' || typeof parsedText.bytes_written === 'number') {
          const path = typeof parsedText.path === 'string' ? parsedText.path : '';
          const msg = path ? `Wrote ${path}` : 'ok';
          return { stdout: msg, stderr: '', exit_code: 0 };
        }
      }
    } catch {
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
    timeoutMs = 600_000,
    retryWindowMs,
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
    const optionalInts = Object.hasOwn(sandboxToolOptionalIntFields, tool) ? sandboxToolOptionalIntFields[tool] : [];
    if (!fields || !args || typeof args !== 'object' || Array.isArray(args)) {
      throw new Error('Invalid sandbox tool arguments');
    }
    const allowedKeys = new Set([...fields, ...optionalInts]);
    for (const key of Object.keys(args)) {
      if (!allowedKeys.has(key)) {
        throw new Error('Invalid sandbox tool arguments');
      }
    }
    const sanitizedArgs = {};
    for (const field of fields) {
      if (!Object.hasOwn(args, field) || typeof args[field] !== 'string') {
        throw new Error('Invalid sandbox tool arguments');
      }
      sanitizedArgs[field] = args[field];
    }
    for (const field of optionalInts) {
      const value = args[field];
      if (value === undefined || value === null) continue;
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
        throw new Error('Invalid sandbox tool arguments');
      }
      sanitizedArgs[field] = value;
    }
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

    let parsedMcpUrl = null;
    if (useMcp) {
      try {
        parsedMcpUrl = new URL(resolvedMcpUrl);
      } catch {
        throw new Error('Invalid sandbox MCP URL');
      }
      if (parsedMcpUrl.protocol !== 'http:' && parsedMcpUrl.protocol !== 'https:') {
        throw new Error('Invalid sandbox MCP URL');
      }
    }

    function sendOnce() {
      return new Promise((resolve, reject) => {
        let settled = false;
        const finishResolve = value => {
          if (settled) return;
          settled = true;
          resolve(value);
        };
        const finishReject = err => {
          if (settled) return;
          settled = true;
          reject(err);
        };
        const transportError = err => {
          if (deadline.aborted) {
            finishReject(new Error('Sandbox request timed out'));
          } else if (signal?.aborted) {
            finishReject(new Error('Sandbox request cancelled'));
          } else {
            const wrapped = new Error('Sandbox connection failed', { cause: err });
            wrapped.retryable = true;
            if (err?.code) wrapped.code = err.code;
            finishReject(wrapped);
          }
        };

        let req;
        if (useMcp) {
          const requestFn = parsedMcpUrl.protocol === 'https:' ? httpsRequest : httpRequest;
          const headers = {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            'Content-Length': size,
          };
          if (resolvedMcpToken) {
            headers.Authorization = `Bearer ${resolvedMcpToken}`;
          }
          req = requestFn(parsedMcpUrl, {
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
            const rejectStatus = () => {
              let detail = '';
              if (errChunks.length > 0) {
                try {
                  const raw = Buffer.concat(errChunks).toString('utf8').trim();
                  if (raw) {
                    try {
                      const parsed = JSON.parse(raw);
                      if (parsed && typeof parsed === 'object') {
                        const parts = [parsed.error, parsed.detail].filter(v => typeof v === 'string' && v.trim());
                        detail = parts.join(': ');
                      }
                    } catch {
                      detail = raw;
                    }
                  }
                } catch {
                }
              }
              const message = detail
                ? `Sandbox returned HTTP ${res.statusCode}: ${detail}`
                : `Sandbox returned HTTP ${res.statusCode}`;
              const err = new Error(message);
              err.statusCode = res.statusCode;
              finishReject(err);
            };
            res.on('end', rejectStatus);
            res.on('close', rejectStatus);
            return;
          }
          const chunks = [];
          let bytes = 0;
          res.on('data', chunk => {
            bytes += chunk.length;
            if (bytes > maxResponseBytes) {
              finishReject(new Error('Sandbox response exceeds byte limit'));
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
              finishReject(new Error('Invalid sandbox response'));
              return;
            }
            if (useMcp) {
              let rpc;
              try {
                const contentType = String(res.headers['content-type'] || '').toLowerCase();
                rpc = contentType.includes('text/event-stream') ? parseSseJson(text) : JSON.parse(text);
              } catch {
                finishReject(new Error('Invalid sandbox response'));
                return;
              }
              try {
                finishResolve(extractMcpToolOutput(rpc));
              } catch (err) {
                finishReject(err);
              }
              return;
            }
            let result;
            try {
              result = JSON.parse(text);
            } catch {
              finishReject(new Error('Invalid sandbox response'));
              return;
            }
            if (!isValidOutput(result)) {
              finishReject(new Error('Invalid sandbox response'));
              return;
            }
            finishResolve(result);
          });
          res.on('close', () => {
            if (!res.complete) {
              transportError(new Error('socket hang up'));
            }
          });
        }

        req.on('error', transportError);
        req.end(body);
      });
    }

    const effectiveRetryWindowMs = Math.min(resolveRetryWindowMs(retryWindowMs), timeoutMs);
    let retryDeadline = null;
    let delayMs = retryBaseDelayMs;

    while (true) {
      try {
        return await sendOnce();
      } catch (err) {
        if (deadline.aborted || signal?.aborted || !isRetryableSandboxError(err)) {
          throw err;
        }
        if (retryDeadline === null) {
          retryDeadline = Date.now() + effectiveRetryWindowMs;
        }
        const remainingMs = retryDeadline - Date.now();
        if (remainingMs <= 0) {
          throw err;
        }
        const waitMs = Math.min(delayMs, remainingMs);
        try {
          await sleepWithSignal(waitMs, requestSignal);
        } catch {
          throw new Error(deadline.aborted ? 'Sandbox request timed out' : 'Sandbox request cancelled');
        }
        delayMs = Math.min(Math.round(delayMs * 2), retryMaxDelayMs);
      }
    }
  };
}

export function shellOutput({ stdout, stderr }) {
  return [stdout, stderr].filter(Boolean).join(stdout.endsWith('\n') ? '' : '\n');
}
