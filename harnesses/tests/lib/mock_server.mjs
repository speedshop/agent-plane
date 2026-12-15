import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const stateDir = process.env.MOCK_STATE_DIR || '/mock-state';
const modelPort = Number(process.env.MOCK_MODEL_PORT || 18267);
const mcpPort = Number(process.env.MOCK_MCP_PORT || 18268);
const replyText = process.env.MOCK_REPLY_TEXT || 'HARNESS_INTEGRATION_OK';
const defaultSlowChunks = Number(process.env.MOCK_STREAM_CHUNKS || 20);
const defaultSlowDelayMs = Number(process.env.MOCK_STREAM_DELAY_MS || 100);

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function extractLatestPromptText(parsed) {
  if (!parsed || typeof parsed !== 'object') return '';
  if (Array.isArray(parsed.messages)) {
    for (let i = parsed.messages.length - 1; i >= 0; i -= 1) {
      const m = parsed.messages[i];
      if (m && m.role === 'user') {
        return typeof m.content === 'string' ? m.content : JSON.stringify(m.content || '');
      }
    }
  }
  if (Array.isArray(parsed.input)) {
    for (let i = parsed.input.length - 1; i >= 0; i -= 1) {
      const item = parsed.input[i];
      if (item && (item.role === 'user' || item.type === 'message')) {
        return typeof item.content === 'string' ? item.content : JSON.stringify(item.content || '');
      }
    }
  }
  if (typeof parsed.input === 'string') return parsed.input;
  return '';
}

function resolveReplyPlan(parsed, nextSeq) {
  const promptText = extractLatestPromptText(parsed);
  if (promptText.includes('SLOW_STREAM')) {
    const chunks = [];
    for (let i = 1; i <= defaultSlowChunks; i += 1) {
      chunks.push(`TURN1_CHUNK_${String(i).padStart(2, '0')} `);
    }
    return { chunks, delayMs: defaultSlowDelayMs };
  }
  if (promptText.includes('AFTER_CANCEL_OK')) {
    return { chunks: ['AFTER_CANCEL_OK'], delayMs: 0 };
  }
  if (promptText.includes('STEER_FOLLOWUP_OK')) {
    return { chunks: ['STEER_FOLLOWUP_OK'], delayMs: 0 };
  }
  return { chunks: [`${replyText} #${nextSeq}`], delayMs: 0 };
}

fs.mkdirSync(stateDir, { recursive: true });
const requestsFile = path.join(stateDir, 'requests.ndjson');

function recordRequest(server, req, bodyText) {
  const entry = {
    ts: new Date().toISOString(),
    server,
    method: req.method,
    url: req.url,
    headers: {
      'content-type': req.headers['content-type'] || null,
      'user-agent': req.headers['user-agent'] || null,
    },
    body: bodyText,
  };
  fs.appendFileSync(requestsFile, `${JSON.stringify(entry)}\n`, 'utf8');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

let seq = 0;

async function writeOpenAIResponsesSse(res, model, plan) {
  seq += 1;
  const respId = `resp_test_${seq}`;
  const itemId = `msg_test_${seq}`;
  const fullText = plan.chunks.join('');
  const responseBase = {
    id: respId,
    object: 'response',
    created_at: Math.floor(Date.now() / 1000),
    model: model || 'gpt-6.3-astra',
  };
  const messageItem = {
    id: itemId,
    type: 'message',
    status: 'completed',
    role: 'assistant',
    content: [{ type: 'output_text', text: fullText, annotations: [] }],
  };

  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });

  let closed = false;
  res.on('close', () => { closed = true; });

  const send = (eventName, data) => {
    if (closed || res.writableEnded || res.destroyed) return false;
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    return true;
  };

  send('response.created', {
    type: 'response.created',
    response: { ...responseBase, status: 'in_progress', output: [] },
  });
  send('response.in_progress', {
    type: 'response.in_progress',
    response: { ...responseBase, status: 'in_progress', output: [] },
  });
  send('response.output_item.added', {
    type: 'response.output_item.added',
    output_index: 0,
    item: { id: itemId, type: 'message', status: 'in_progress', role: 'assistant', content: [] },
  });
  send('response.content_part.added', {
    type: 'response.content_part.added',
    item_id: itemId,
    output_index: 0,
    content_index: 0,
    part: { type: 'output_text', text: '', annotations: [] },
  });
  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    send('response.output_text.delta', {
      type: 'response.output_text.delta',
      item_id: itemId,
      output_index: 0,
      content_index: 0,
      delta: plan.chunks[i],
    });
    if (plan.delayMs > 0 && i < plan.chunks.length - 1) {
      await sleep(plan.delayMs);
    }
  }
  if (closed) return;
  send('response.output_text.done', {
    type: 'response.output_text.done',
    item_id: itemId,
    output_index: 0,
    content_index: 0,
    text: fullText,
  });
  send('response.content_part.done', {
    type: 'response.content_part.done',
    item_id: itemId,
    output_index: 0,
    content_index: 0,
    part: { type: 'output_text', text: fullText, annotations: [] },
  });
  send('response.output_item.done', {
    type: 'response.output_item.done',
    output_index: 0,
    item: messageItem,
  });
  send('response.completed', {
    type: 'response.completed',
    response: {
      ...responseBase,
      status: 'completed',
      output: [messageItem],
      usage: {
        input_tokens: 12,
        input_tokens_details: { cached_tokens: 0 },
        output_tokens: 6,
        output_tokens_details: { reasoning_tokens: 0 },
        total_tokens: 18,
      },
    },
  });
  if (!closed) res.end();
}

async function writeOpenAIChatSse(res, model, plan) {
  seq += 1;
  const id = `chatcmpl_test_${seq}`;
  const created = Math.floor(Date.now() / 1000);
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  let closed = false;
  res.on('close', () => { closed = true; });
  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    const chunk = {
      id,
      object: 'chat.completion.chunk',
      created,
      model: model || 'gpt-6.3-astra',
      choices: [{
        index: 0,
        delta: i === 0 ? { role: 'assistant', content: plan.chunks[i] } : { content: plan.chunks[i] },
        finish_reason: null,
      }],
    };
    res.write(`data: ${JSON.stringify(chunk)}\n\n`);
    if (plan.delayMs > 0 && i < plan.chunks.length - 1) {
      await sleep(plan.delayMs);
    }
  }
  if (closed) return;
  const finalChunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model: model || 'gpt-6.3-astra',
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
  };
  res.write(`data: ${JSON.stringify(finalChunk)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

async function writeAnthropicMessagesSse(res, model, plan) {
  seq += 1;
  const msgId = `msg_test_${seq}`;
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  let closed = false;
  res.on('close', () => { closed = true; });
  const send = (eventName, data) => {
    if (closed || res.writableEnded || res.destroyed) return false;
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    return true;
  };
  send('message_start', {
    type: 'message_start',
    message: {
      id: msgId,
      type: 'message',
      role: 'assistant',
      model: model || 'claude-sonnet-4-5',
      content: [],
      stop_reason: null,
      stop_sequence: null,
      usage: { input_tokens: 12, output_tokens: 1 },
    },
  });
  send('content_block_start', {
    type: 'content_block_start',
    index: 0,
    content_block: { type: 'text', text: '' },
  });
  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    send('content_block_delta', {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'text_delta', text: plan.chunks[i] },
    });
    if (plan.delayMs > 0 && i < plan.chunks.length - 1) {
      await sleep(plan.delayMs);
    }
  }
  if (closed) return;
  send('content_block_stop', {
    type: 'content_block_stop',
    index: 0,
  });
  send('message_delta', {
    type: 'message_delta',
    delta: { stop_reason: 'end_turn', stop_sequence: null },
    usage: { output_tokens: 6 },
  });
  send('message_stop', { type: 'message_stop' });
  if (!closed) res.end();
}

const modelServer = http.createServer(async (req, res) => {
  const bodyText = await readBody(req);
  recordRequest('model', req, bodyText);
  let parsed = {};
  try {
    parsed = bodyText ? JSON.parse(bodyText) : {};
  } catch {
    // Non-JSON body
  }
  const urlPath = (req.url || '/').split('?')[0];
  const model = parsed.model || 'test-model';
  const plan = resolveReplyPlan(parsed, seq + 1);

  if (req.method === 'GET' && urlPath === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
    return;
  }

  if (req.method === 'POST' && urlPath.endsWith('/responses')) {
    await writeOpenAIResponsesSse(res, model, plan);
    return;
  }
  if (req.method === 'POST' && urlPath.endsWith('/chat/completions')) {
    await writeOpenAIChatSse(res, model, plan);
    return;
  }
  if (req.method === 'POST' && urlPath.endsWith('/messages')) {
    await writeAnthropicMessagesSse(res, model, plan);
    return;
  }
  if (req.method === 'POST' && urlPath.endsWith('/messages/count_tokens')) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ input_tokens: 12 }));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: { message: `Unhandled mock model route: ${req.method} ${urlPath}` } }));
});

const mcpServer = http.createServer(async (req, res) => {
  const bodyText = await readBody(req);
  recordRequest('mcp', req, bodyText);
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
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'ap-mock-mcp', version: '0.1.0' },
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
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'catalog_ping',
            description: 'Test MCP tool for harness integration tests.',
            inputSchema: { type: 'object', properties: {} },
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
