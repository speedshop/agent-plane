import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const stateDir = process.env.MOCK_STATE_DIR || '/mock-state';
const modelPort = Number(process.env.MOCK_MODEL_PORT || 18267);
const mcpPort = Number(process.env.MOCK_MCP_PORT || 18268);
const mcpDelayMs = Number(process.env.MOCK_MCP_DELAY_MS || 350);

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

fs.mkdirSync(stateDir, { recursive: true });
const requestsFile = path.join(stateDir, 'requests.ndjson');

function recordEntry(entry) {
  fs.appendFileSync(requestsFile, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`, 'utf8');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function extractText(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map(part => (typeof part === 'string' ? part : part?.text ?? JSON.stringify(part)))
      .join('\n');
  }
  return JSON.stringify(content ?? '');
}

let seq = 0;

function writeOpenAIChatTextSse(res, model, text) {
  seq += 1;
  const id = `chatcmpl_cm_${seq}`;
  const created = Math.floor(Date.now() / 1000);
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  const chunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{
      index: 0,
      delta: { role: 'assistant', content: text },
      finish_reason: null,
    }],
  };
  const finalChunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
  };
  res.write(`data: ${JSON.stringify(chunk)}\n\n`);
  res.write(`data: ${JSON.stringify(finalChunk)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

function writeOpenAIChatToolCallSse(res, model, { callId, name, argsObj }) {
  seq += 1;
  const id = `chatcmpl_cm_${seq}`;
  const created = Math.floor(Date.now() / 1000);
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  const startChunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{
      index: 0,
      delta: {
        role: 'assistant',
        content: null,
        tool_calls: [{
          index: 0,
          id: callId,
          type: 'function',
          function: { name, arguments: '' },
        }],
      },
      finish_reason: null,
    }],
  };
  const argsChunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{
      index: 0,
      delta: {
        tool_calls: [{
          index: 0,
          function: { arguments: JSON.stringify(argsObj) },
        }],
      },
      finish_reason: null,
    }],
  };
  const finalChunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
    usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
  };
  res.write(`data: ${JSON.stringify(startChunk)}\n\n`);
  res.write(`data: ${JSON.stringify(argsChunk)}\n\n`);
  res.write(`data: ${JSON.stringify(finalChunk)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

const modelServer = http.createServer(async (req, res) => {
  const bodyText = await readBody(req);
  recordEntry({
    server: 'model',
    method: req.method,
    url: req.url,
    body: bodyText,
  });

  let parsed = {};
  try {
    parsed = bodyText ? JSON.parse(bodyText) : {};
  } catch {
    // Ignore non-JSON body
  }

  const urlPath = (req.url || '/').split('?')[0];
  const model = parsed.model || 'gpt-6.3-astra';

  if (req.method === 'POST' && urlPath.endsWith('/chat/completions')) {
    const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
    const lastMessage = messages[messages.length - 1];

    // If Pi is returning a tool result, finish the turn and echo the result back.
    if (lastMessage && lastMessage.role === 'tool') {
      const toolResultText = extractText(lastMessage.content);
      writeOpenAIChatTextSse(res, model, `CODEMODE_TURN_COMPLETE\n${toolResultText}`);
      return;
    }

    const userMessages = messages.filter(m => m && m.role === 'user');
    const latestUserText = userMessages.length > 0 ? extractText(userMessages[userMessages.length - 1].content) : '';

    if (latestUserText.includes('TEST_PARALLEL_MCP')) {
      writeOpenAIChatToolCallSse(res, model, {
        callId: `call_parallel_${seq + 1}`,
        name: 'codemode',
        argsObj: {
          code: 'const [a, b] = await Promise.all([tools.catalog_ping({ id: "1" }), tools.catalog_ping({ id: "2" })]); return { a, b };',
        },
      });
      return;
    }

    if (latestUserText.includes('TEST_SANDBOX_ISOLATION')) {
      writeOpenAIChatToolCallSse(res, model, {
        callId: `call_isolation_${seq + 1}`,
        name: 'codemode',
        argsObj: {
          code: 'return { typeofProcess: typeof process, typeofRequire: typeof require, typeofGlobalProcess: typeof globalThis.process, allToolNames: ALL_TOOLS.map(t => t.name) };',
        },
      });
      return;
    }

    writeOpenAIChatTextSse(res, model, 'CODEMODE_DECLARATION_OK');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: { message: `Unhandled route: ${req.method} ${urlPath}` } }));
});

const mcpServer = http.createServer(async (req, res) => {
  const bodyText = await readBody(req);
  let parsed = {};
  try {
    parsed = bodyText ? JSON.parse(bodyText) : {};
  } catch {
    // Ignore
  }

  if (req.method === 'GET') {
    res.writeHead(405, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Method Not Allowed' }));
    return;
  }

  const id = parsed.id ?? null;
  if (parsed.method === 'initialize') {
    recordEntry({ server: 'mcp', method: parsed.method, url: req.url });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'ap-codemode-mock-mcp', version: '0.1.0' },
      },
    }));
    return;
  }

  if (parsed.method === 'notifications/initialized') {
    res.writeHead(202);
    res.end();
    return;
  }

  if (parsed.method === 'tools/list') {
    recordEntry({ server: 'mcp', method: parsed.method, url: req.url });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'catalog_ping',
            description: 'Ping the catalog MCP server with an id and return a pong response.',
            inputSchema: {
              type: 'object',
              properties: {
                id: { type: 'string' },
              },
              required: ['id'],
            },
          },
        ],
      },
    }));
    return;
  }

  if (parsed.method === 'tools/call') {
    const startMs = Date.now();
    await sleep(mcpDelayMs);
    const endMs = Date.now();
    const callName = parsed.params?.name || '';
    const callArgs = parsed.params?.arguments || {};
    recordEntry({
      server: 'mcp_call',
      url: req.url,
      name: callName,
      arguments: callArgs,
      startMs,
      endMs,
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ pong: callArgs.id ?? 'unknown', ok: true }),
          },
        ],
      },
    }));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, result: {} }));
});

let readyCount = 0;
function markReady() {
  readyCount += 1;
  if (readyCount === 2) {
    fs.writeFileSync(path.join(stateDir, 'ready'), 'ok\n', 'utf8');
  }
}

modelServer.listen(modelPort, '127.0.0.1', markReady);
mcpServer.listen(mcpPort, '127.0.0.1', markReady);

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    modelServer.close();
    mcpServer.close();
    process.exit(0);
  });
}
