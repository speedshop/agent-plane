import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const stateDir = process.env.MOCK_STATE_DIR || '/mock-state';
const modelPort = Number(process.env.MOCK_MODEL_PORT || 18267);
const mcpPort = Number(process.env.MOCK_MCP_PORT || 18268);
const replyText = process.env.MOCK_REPLY_TEXT || 'HARNESS_INTEGRATION_OK';
const defaultSlowChunks = Number(process.env.MOCK_STREAM_CHUNKS || 20);
const defaultSlowDelayMs = Number(process.env.MOCK_STREAM_DELAY_MS || 100);
const mcpDelayMs = Number(process.env.MOCK_MCP_DELAY_MS || 0);

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function extractLatestPromptText(parsed) {
  if (!parsed || typeof parsed !== 'object') return '';
  if (Array.isArray(parsed.messages)) {
    for (let i = parsed.messages.length - 1; i >= 0; i -= 1) {
      const m = parsed.messages[i];
      if (m && m.role === 'user') {
        if (Array.isArray(m.content) && m.content.every(b => b && b.type === 'tool_result')) {
          continue;
        }
        return typeof m.content === 'string' ? m.content : JSON.stringify(m.content || '');
      }
    }
  }
  if (Array.isArray(parsed.input)) {
    for (let i = parsed.input.length - 1; i >= 0; i -= 1) {
      const item = parsed.input[i];
      if (item && item.role === 'user') {
        return typeof item.content === 'string' ? item.content : JSON.stringify(item.content || '');
      }
    }
    for (let i = parsed.input.length - 1; i >= 0; i -= 1) {
      const item = parsed.input[i];
      if (item && item.type === 'message') {
        return typeof item.content === 'string' ? item.content : JSON.stringify(item.content || '');
      }
    }
  }
  if (typeof parsed.input === 'string') return parsed.input;
  return '';
}

function hasToolResults(parsed) {
  if (!parsed || typeof parsed !== 'object') return false;
  if (Array.isArray(parsed.input)) {
    if (parsed.input.some(item => item && item.type === 'function_call_output')) {
      return true;
    }
  }
  if (Array.isArray(parsed.messages)) {
    for (const m of parsed.messages) {
      if (!m) continue;
      if (m.role === 'tool') return true;
      if (
        m.role === 'user' &&
        Array.isArray(m.content) &&
        m.content.some(b => b && b.type === 'tool_result')
      ) {
        return true;
      }
    }
  }
  return false;
}

function resolveCatalogPingTool(parsed, fallbackName) {
  const tools = Array.isArray(parsed?.tools) ? parsed.tools : [];
  for (const t of tools) {
    if (t?.type === 'namespace' && Array.isArray(t.tools)) {
      for (const nested of t.tools) {
        const nestedName = nested?.name || '';
        if (nestedName === 'catalog_ping' || nestedName.endsWith('__catalog_ping')) {
          return { name: nestedName, namespace: t.name };
        }
      }
    }
    const name = t?.name || t?.function?.name || '';
    if (name === 'catalog_ping' || name.endsWith('__catalog_ping') || name.endsWith('catalog_ping')) {
      return { name, namespace: null };
    }
  }
  return { name: fallbackName, namespace: null };
}

function resolveReplyPlan(parsed, nextSeq, apiKind) {
  const promptText = extractLatestPromptText(parsed);
  if (promptText.includes('PARALLEL_TOOL_TEST')) {
    if (hasToolResults(parsed)) {
      return { kind: 'text', chunks: ['PARALLEL_TOOLS_OK'], delayMs: 0 };
    }
    const fallbackName = apiKind === 'chat' ? 'catalog_ping' : 'mcp__catalog__catalog_ping';
    const tool = resolveCatalogPingTool(parsed, fallbackName);
    const idPrefix = apiKind === 'anthropic' ? 'toolu_parallel' : 'call_parallel';
    return {
      kind: 'tool_calls',
      calls: [
        { id: `${idPrefix}_1`, name: tool.name, namespace: tool.namespace, arguments: { id: '1' } },
        { id: `${idPrefix}_2`, name: tool.name, namespace: tool.namespace, arguments: { id: '2' } },
      ],
    };
  }
  if (promptText.includes('CONFORMANCE_TOOL_ERROR_TEST')) {
    if (hasToolResults(parsed)) {
      return { kind: 'text', chunks: ['CONFORMANCE_TOOL_ERROR_HANDLED'], delayMs: 0 };
    }
    const fallbackName = apiKind === 'chat' ? 'catalog_ping' : 'mcp__catalog__catalog_ping';
    const tool = resolveCatalogPingTool(parsed, fallbackName);
    const idPrefix = apiKind === 'anthropic' ? 'toolu_err' : 'call_err';
    return {
      kind: 'tool_calls',
      calls: [
        { id: `${idPrefix}_1`, name: tool.name, namespace: tool.namespace, arguments: { id: 'fail_502' } },
      ],
    };
  }
  if (promptText.includes('CONFORMANCE_THINKING_TEST')) {
    return {
      kind: 'text',
      thinking: 'CONFORMANCE_REASONING_BLOCK',
      chunks: ['CONFORMANCE_THINKING_OK'],
      delayMs: 0,
    };
  }
  if (promptText.includes('SLOW_STREAM')) {
    const chunks = [];
    for (let i = 1; i <= defaultSlowChunks; i += 1) {
      chunks.push(`TURN1_CHUNK_${String(i).padStart(2, '0')} `);
    }
    return { kind: 'text', chunks, delayMs: defaultSlowDelayMs };
  }
  if (promptText.includes('AFTER_CANCEL_OK')) {
    return { kind: 'text', chunks: ['AFTER_CANCEL_OK'], delayMs: 0 };
  }
  if (promptText.includes('STEER_FOLLOWUP_OK')) {
    return { kind: 'text', chunks: ['STEER_FOLLOWUP_OK'], delayMs: 0 };
  }
  return { kind: 'text', chunks: [`${replyText} #${nextSeq}`], delayMs: 0 };
}

fs.mkdirSync(stateDir, { recursive: true });
const requestsFile = path.join(stateDir, 'requests.ndjson');

function recordRequest(server, req, bodyText, extra = null) {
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
    ...(extra || {}),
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
  const responseBase = {
    id: respId,
    object: 'response',
    created_at: Math.floor(Date.now() / 1000),
    model: model || 'gpt-6.3-astra',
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

  if (plan.kind === 'tool_calls') {
    const completedItems = [];
    for (let idx = 0; idx < plan.calls.length; idx += 1) {
      if (closed) return;
      const call = plan.calls[idx];
      const itemId = `fc_test_${seq}_${idx}`;
      const argsStr = JSON.stringify(call.arguments);
      const nsField = call.namespace ? { namespace: call.namespace } : {};
      const completedItem = {
        id: itemId,
        type: 'function_call',
        status: 'completed',
        call_id: call.id,
        name: call.name,
        ...nsField,
        arguments: argsStr,
      };
      send('response.output_item.added', {
        type: 'response.output_item.added',
        output_index: idx,
        item: {
          id: itemId,
          type: 'function_call',
          status: 'in_progress',
          call_id: call.id,
          name: call.name,
          ...nsField,
          arguments: '',
        },
      });
      send('response.function_call_arguments.delta', {
        type: 'response.function_call_arguments.delta',
        item_id: itemId,
        output_index: idx,
        delta: argsStr,
      });
      send('response.function_call_arguments.done', {
        type: 'response.function_call_arguments.done',
        item_id: itemId,
        output_index: idx,
        arguments: argsStr,
      });
      send('response.output_item.done', {
        type: 'response.output_item.done',
        output_index: idx,
        item: completedItem,
      });
      completedItems.push(completedItem);
    }
    if (closed) return;
    send('response.completed', {
      type: 'response.completed',
      response: {
        ...responseBase,
        status: 'completed',
        output: completedItems,
        usage: {
          input_tokens: 12,
          input_tokens_details: { cached_tokens: 0 },
          output_tokens: 20,
          output_tokens_details: { reasoning_tokens: 0 },
          total_tokens: 32,
        },
      },
    });
    if (!closed) res.end();
    return;
  }

  const itemId = `msg_test_${seq}`;
  const fullText = plan.chunks.join('');
  const messageItem = {
    id: itemId,
    type: 'message',
    status: 'completed',
    role: 'assistant',
    content: [{ type: 'output_text', text: fullText, annotations: [] }],
  };
  const completedOutput = [];
  let msgOutputIndex = 0;

  if (plan.thinking) {
    const reasoningId = `rs_test_${seq}`;
    const reasoningItem = {
      id: reasoningId,
      type: 'reasoning',
      status: 'completed',
      summary: [{ type: 'summary_text', text: plan.thinking }],
    };
    send('response.output_item.added', {
      type: 'response.output_item.added',
      output_index: 0,
      item: { id: reasoningId, type: 'reasoning', status: 'in_progress', summary: [] },
    });
    send('response.reasoning_summary_part.added', {
      type: 'response.reasoning_summary_part.added',
      item_id: reasoningId,
      output_index: 0,
      summary_index: 0,
      part: { type: 'summary_text', text: '' },
    });
    send('response.reasoning_summary_text.delta', {
      type: 'response.reasoning_summary_text.delta',
      item_id: reasoningId,
      output_index: 0,
      summary_index: 0,
      delta: plan.thinking,
    });
    send('response.reasoning_summary_text.done', {
      type: 'response.reasoning_summary_text.done',
      item_id: reasoningId,
      output_index: 0,
      summary_index: 0,
      text: plan.thinking,
    });
    send('response.reasoning_summary_part.done', {
      type: 'response.reasoning_summary_part.done',
      item_id: reasoningId,
      output_index: 0,
      summary_index: 0,
      part: { type: 'summary_text', text: plan.thinking },
    });
    send('response.output_item.done', {
      type: 'response.output_item.done',
      output_index: 0,
      item: reasoningItem,
    });
    completedOutput.push(reasoningItem);
    msgOutputIndex = 1;
  }

  send('response.output_item.added', {
    type: 'response.output_item.added',
    output_index: msgOutputIndex,
    item: { id: itemId, type: 'message', status: 'in_progress', role: 'assistant', content: [] },
  });
  send('response.content_part.added', {
    type: 'response.content_part.added',
    item_id: itemId,
    output_index: msgOutputIndex,
    content_index: 0,
    part: { type: 'output_text', text: '', annotations: [] },
  });
  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    send('response.output_text.delta', {
      type: 'response.output_text.delta',
      item_id: itemId,
      output_index: msgOutputIndex,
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
    output_index: msgOutputIndex,
    content_index: 0,
    text: fullText,
  });
  send('response.content_part.done', {
    type: 'response.content_part.done',
    item_id: itemId,
    output_index: msgOutputIndex,
    content_index: 0,
    part: { type: 'output_text', text: fullText, annotations: [] },
  });
  send('response.output_item.done', {
    type: 'response.output_item.done',
    output_index: msgOutputIndex,
    item: messageItem,
  });
  completedOutput.push(messageItem);
  send('response.completed', {
    type: 'response.completed',
    response: {
      ...responseBase,
      status: 'completed',
      output: completedOutput,
      usage: {
        input_tokens: 12,
        input_tokens_details: { cached_tokens: 0 },
        output_tokens: 6,
        output_tokens_details: { reasoning_tokens: plan.thinking ? 4 : 0 },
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

  if (plan.kind === 'tool_calls') {
    for (let idx = 0; idx < plan.calls.length; idx += 1) {
      if (closed) return;
      const call = plan.calls[idx];
      const delta = {
        ...(idx === 0 ? { role: 'assistant', content: null } : {}),
        tool_calls: [{
          index: idx,
          id: call.id,
          type: 'function',
          function: {
            name: call.name,
            arguments: JSON.stringify(call.arguments),
          },
        }],
      };
      const chunk = {
        id,
        object: 'chat.completion.chunk',
        created,
        model: model || 'gpt-6.3-astra',
        choices: [{ index: 0, delta, finish_reason: null }],
      };
      res.write(`data: ${JSON.stringify(chunk)}\n\n`);
    }
    if (closed) return;
    const finalChunk = {
      id,
      object: 'chat.completion.chunk',
      created,
      model: model || 'gpt-6.3-astra',
      choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
      usage: { prompt_tokens: 10, completion_tokens: 15, total_tokens: 25 },
    };
    res.write(`data: ${JSON.stringify(finalChunk)}\n\n`);
    res.write('data: [DONE]\n\n');
    res.end();
    return;
  }

  if (plan.thinking) {
    const thinkingChunk = {
      id,
      object: 'chat.completion.chunk',
      created,
      model: model || 'gpt-6.3-astra',
      choices: [{
        index: 0,
        delta: { role: 'assistant', reasoning_content: plan.thinking },
        finish_reason: null,
      }],
    };
    res.write(`data: ${JSON.stringify(thinkingChunk)}\n\n`);
  }

  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    const chunk = {
      id,
      object: 'chat.completion.chunk',
      created,
      model: model || 'gpt-6.3-astra',
      choices: [{
        index: 0,
        delta: i === 0 && !plan.thinking ? { role: 'assistant', content: plan.chunks[i] } : { content: plan.chunks[i] },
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

  if (plan.kind === 'tool_calls') {
    for (let idx = 0; idx < plan.calls.length; idx += 1) {
      if (closed) return;
      const call = plan.calls[idx];
      send('content_block_start', {
        type: 'content_block_start',
        index: idx,
        content_block: { type: 'tool_use', id: call.id, name: call.name, input: {} },
      });
      send('content_block_delta', {
        type: 'content_block_delta',
        index: idx,
        delta: { type: 'input_json_delta', partial_json: JSON.stringify(call.arguments) },
      });
      send('content_block_stop', {
        type: 'content_block_stop',
        index: idx,
      });
    }
    if (closed) return;
    send('message_delta', {
      type: 'message_delta',
      delta: { stop_reason: 'tool_use', stop_sequence: null },
      usage: { output_tokens: 20 },
    });
    send('message_stop', { type: 'message_stop' });
    if (!closed) res.end();
    return;
  }

  let textBlockIndex = 0;
  if (plan.thinking) {
    send('content_block_start', {
      type: 'content_block_start',
      index: 0,
      content_block: { type: 'thinking', thinking: '' },
    });
    send('content_block_delta', {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'thinking_delta', thinking: plan.thinking },
    });
    send('content_block_delta', {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'signature_delta', signature: 'sig_conformance_test' },
    });
    send('content_block_stop', {
      type: 'content_block_stop',
      index: 0,
    });
    textBlockIndex = 1;
  }

  send('content_block_start', {
    type: 'content_block_start',
    index: textBlockIndex,
    content_block: { type: 'text', text: '' },
  });
  for (let i = 0; i < plan.chunks.length; i += 1) {
    if (closed) return;
    send('content_block_delta', {
      type: 'content_block_delta',
      index: textBlockIndex,
      delta: { type: 'text_delta', text: plan.chunks[i] },
    });
    if (plan.delayMs > 0 && i < plan.chunks.length - 1) {
      await sleep(plan.delayMs);
    }
  }
  if (closed) return;
  send('content_block_stop', {
    type: 'content_block_stop',
    index: textBlockIndex,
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
  }
  const urlPath = (req.url || '/').split('?')[0];
  const model = parsed.model || 'test-model';

  if (req.method === 'GET' && urlPath === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
    return;
  }

  if (req.method === 'POST' && urlPath.endsWith('/responses')) {
    const plan = resolveReplyPlan(parsed, seq + 1, 'responses');
    await writeOpenAIResponsesSse(res, model, plan);
    return;
  }
  if (req.method === 'POST' && urlPath.endsWith('/chat/completions')) {
    const plan = resolveReplyPlan(parsed, seq + 1, 'chat');
    await writeOpenAIChatSse(res, model, plan);
    return;
  }
  if (req.method === 'POST' && urlPath.endsWith('/messages')) {
    const plan = resolveReplyPlan(parsed, seq + 1, 'anthropic');
    if (parsed.stream !== true) {
      seq += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        id: `msg_test_${seq}`,
        type: 'message',
        role: 'assistant',
        model: model || 'claude-sonnet-4-5',
        content: [{ type: 'text', text: plan.chunks ? plan.chunks.join('') : replyText }],
        stop_reason: 'end_turn',
        stop_sequence: null,
        usage: { input_tokens: 12, output_tokens: 6 },
      }));
      return;
    }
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
  let parsed = {};
  try {
    parsed = bodyText ? JSON.parse(bodyText) : {};
  } catch {
  }

  if (req.method === 'GET') {
    recordRequest('mcp', req, bodyText);
    res.writeHead(405, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Method Not Allowed' }));
    return;
  }

  const id = parsed.id ?? null;
  if (parsed.method === 'initialize') {
    recordRequest('mcp', req, bodyText);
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
    recordRequest('mcp', req, bodyText);
    res.writeHead(202);
    res.end();
    return;
  }
  if (parsed.method === 'tools/list') {
    recordRequest('mcp', req, bodyText);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'catalog_ping',
            description: 'Test MCP tool for harness integration tests.',
            annotations: {
              readOnlyHint: true,
            },
            inputSchema: {
              type: 'object',
              properties: {
                id: { type: 'string' },
              },
            },
          },
        ],
      },
    }));
    return;
  }
  if (parsed.method === 'tools/call') {
    const startedAtMs = Date.now();
    if (mcpDelayMs > 0) {
      await sleep(mcpDelayMs);
    }
    const finishedAtMs = Date.now();
    recordRequest('mcp', req, bodyText, {
      started_at_ms: startedAtMs,
      finished_at_ms: finishedAtMs,
    });
    if (parsed.params?.arguments?.id === 'fail_502') {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        error: 'MCP_NON_200_DETAIL_502: upstream gateway bad gateway',
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              ok: true,
              tool: parsed.params?.name || 'unknown',
              arguments: parsed.params?.arguments || {},
              started_at_ms: startedAtMs,
              finished_at_ms: finishedAtMs,
            }),
          },
        ],
        isError: false,
      },
    }));
    return;
  }
  recordRequest('mcp', req, bodyText);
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
