import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { join } from 'node:path';
import { test } from 'node:test';
import { createSandboxClient } from './sandbox.mjs';

async function fixture(t, handler, timeoutMs, extraOptions = {}) {
  const directory = await mkdtemp('/tmp/pi-sandbox-test-');
  const socketPath = join(directory, 'sandbox.sock');
  const calls = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
    handler(res, calls.length);
  });
  server.listen(socketPath);
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await rm(directory, { recursive: true, force: true });
  });
  return { call: createSandboxClient('synthetic-test-token', { socketPath, timeoutMs, ...extraOptions }), calls };
}

const result = { stdout: 'remote-stdout', stderr: 'remote-stderr', exit_code: 7 };

test('sandbox sends only the specified arguments to the authenticated Unix HTTP endpoint', async t => {
  const { call, calls } = await fixture(t, res => res.end(JSON.stringify(result)));
  const operations = [
    ['bash', { command: 'not-executed-locally' }],
    ['read', { path: '../../remote-only' }],
    ['write', { path: 'remote.txt', content: 'original' }],
    ['edit', { path: 'remote.txt', oldText: 'original', newText: 'edited' }],
  ];
  for (const [tool, args] of operations) assert.deepEqual(await call(tool, args), result);
  for (const [index, [tool, args]] of operations.entries()) {
    const req = calls[index];
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/v1/tools');
    assert.equal(req.headers.authorization, 'Bearer synthetic-test-token');
    assert.equal(req.headers['content-type'], 'application/json');
    assert.equal(req.body, JSON.stringify({ tool, arguments: args }));
  }
});

test('sandbox rejects unknown tools, extra parameters, wrong types and oversized requests without connecting', async t => {
  const { call, calls } = await fixture(t, res => res.end());
  await assert.rejects(call('grep', { path: 'remote' }), /Invalid sandbox tool arguments/);
  await assert.rejects(call('bash', { command: 'echo', cwd: '/' }), /Invalid sandbox tool arguments/);
  await assert.rejects(call('read', { path: 12 }), /Invalid sandbox tool arguments/);
  await assert.rejects(call('write', { path: '.', content: '\u00e9'.repeat(600_000) }), /request exceeds byte limit/);
  assert.equal(calls.length, 0);
});

test('sandbox rejects redirects, non-retryable status failures and malformed result bodies without retrying', async t => {
  const { call, calls } = await fixture(t, (res, index) => {
    if (index === 1) res.writeHead(307, { Location: '/redirect-target' }).end();
    else if (index === 2) res.writeHead(500).end();
    else if (index === 3) res.writeHead(403).end();
    else if (index === 4) res.end('{');
    else res.end(JSON.stringify({ ...result, exit_code: '7' }));
  });
  const args = { path: 'remote' };
  await assert.rejects(call('read', args), /HTTP 307/);
  await assert.rejects(call('read', args), /HTTP 500/);
  await assert.rejects(call('read', args), /HTTP 403/);
  await assert.rejects(call('read', args), /Invalid sandbox response/);
  await assert.rejects(call('read', args), /Invalid sandbox response/);
  assert.deepEqual(calls.map(r => r.url), Array(5).fill('/v1/tools'));
});

test('sandbox retries transient 503 responses and succeeds transparently', async t => {
  const { call, calls } = await fixture(t, (res, index) => {
    if (index <= 2) {
      res.writeHead(503).end('restarting');
    } else {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
    }
  }, 5_000, { retryWindowMs: 5_000 });
  assert.deepEqual(await call('read', { path: 'remote' }), result);
  assert.equal(calls.length, 3);
});

test('sandbox stops retrying when retryWindowMs is exhausted', async t => {
  const { call, calls } = await fixture(t, res => {
    res.writeHead(503).end('unavailable');
  }, 5_000, { retryWindowMs: 300 });
  await assert.rejects(call('read', { path: 'remote' }), /HTTP 503/);
  assert.ok(calls.length >= 2, `expected at least 2 attempts, got ${calls.length}`);
});

test('sandbox does not retry 422 workspace startup failure and surfaces detail', async t => {
  const { call, calls } = await fixture(t, res => {
    res.writeHead(422, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: 'workspace_startup_failed',
      detail: '.agents/setup failed (exit 127): /bin/sh: bundle: not found',
    }));
  }, 5_000, { retryWindowMs: 5_000 });
  await assert.rejects(
    call('read', { path: 'remote' }),
    /HTTP 422: workspace_startup_failed: \.agents\/setup failed \(exit 127\): \/bin\/sh: bundle: not found/,
  );
  assert.equal(calls.length, 1);
});

test('sandbox caps streamed response bytes', async t => {
  const { call } = await fixture(t, res => {
    res.write(Buffer.alloc(100 * 1024, 'x'));
    res.end(Buffer.alloc(30 * 1024, 'x'));
  });
  await assert.rejects(call('read', { path: 'remote' }), /response exceeds byte limit/);
});

test('sandbox enforces a wall-clock timeout even while receiving data', async t => {
  const { call, calls } = await fixture(t, res => {
    res.write('{');
    const interval = setInterval(() => res.write(' '), 5);
    res.on('close', () => clearInterval(interval));
  }, 250);
  await assert.rejects(call('bash', { command: 'remote' }), /timed out/);
  assert.equal(calls.length, 1);
});

test('sandbox aborts an in-flight request without retrying', async t => {
  const controller = new AbortController();
  const { call, calls } = await fixture(t, res => {
    res.write('{');
    controller.abort();
  });
  await assert.rejects(call('bash', { command: 'remote' }, controller.signal), /cancelled/);
  assert.equal(calls.length, 1);
});

async function mcpFixture(t, handler, clientOptions = {}) {
  const calls = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString();
    calls.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: JSON.parse(bodyText),
    });
    handler(res, calls.at(-1), calls.length);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  const mcpUrl = `http://127.0.0.1:${port}/mcp/sandbox`;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  });
  return {
    mcpUrl,
    calls,
    call: createSandboxClient('ap_mcp_sandbox_token_123', {
      mcpUrl,
      defaultSandboxId: 'sbx-default-42',
      ...clientOptions,
    }),
  };
}

test('sandbox unified MCP mode routes bash/read/write/edit to /mcp/sandbox JSON-RPC 2.0 targeting defaultSandboxId', async t => {
  const { call, calls } = await mcpFixture(t, (res, req) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: req.body.id,
      result: {
        content: [{
          type: 'text',
          text: JSON.stringify({ stdout: `ok:${req.body.params.name}`, stderr: '', exit_code: 0 }),
        }],
      },
    }));
  });

  const bashRes = await call('bash', { command: 'uname -a' });
  const readRes = await call('read', { path: 'src/app.rb' });
  const writeRes = await call('write', { path: 'src/new.rb', content: 'puts 1\n' });
  const editRes = await call('edit', { path: 'src/app.rb', oldText: 'v1', newText: 'v2' });

  assert.deepEqual(bashRes, { stdout: 'ok:exec', stderr: '', exit_code: 0 });
  assert.deepEqual(readRes, { stdout: 'ok:read_file', stderr: '', exit_code: 0 });
  assert.deepEqual(writeRes, { stdout: 'ok:write_file', stderr: '', exit_code: 0 });
  assert.deepEqual(editRes, { stdout: 'ok:write_file', stderr: '', exit_code: 0 });

  assert.equal(calls.length, 4);
  for (const req of calls) {
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/mcp/sandbox');
    assert.equal(req.headers.authorization, 'Bearer ap_mcp_sandbox_token_123');
    assert.equal(req.body.jsonrpc, '2.0');
    assert.equal(req.body.method, 'tools/call');
  }

  assert.deepEqual(calls[0].body.params, {
    name: 'exec',
    arguments: { sandbox_id: 'sbx-default-42', command: 'uname -a' },
  });
  assert.deepEqual(calls[1].body.params, {
    name: 'read_file',
    arguments: { sandbox_id: 'sbx-default-42', path: 'src/app.rb' },
  });
  assert.deepEqual(calls[2].body.params, {
    name: 'write_file',
    arguments: { sandbox_id: 'sbx-default-42', path: 'src/new.rb', content: 'puts 1\n' },
  });
  assert.deepEqual(calls[3].body.params, {
    name: 'write_file',
    arguments: { sandbox_id: 'sbx-default-42', path: 'src/app.rb', old_text: 'v1', new_text: 'v2' },
  });
});

test('sandbox unified MCP mode supports env configuration and plain MCP text/error responses', async t => {
  const { mcpUrl, calls } = await mcpFixture(t, (res, req, idx) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (idx === 1) {
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: req.body.id,
        result: { content: [{ type: 'text', text: 'hello world\n' }] },
      }));
    } else {
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: req.body.id,
        result: { content: [{ type: 'text', text: 'permission denied' }], isError: true },
      }));
    }
  });

  const prevUrl = process.env.AP_SANDBOX_MCP_URL;
  const prevTok = process.env.AP_SANDBOX_MCP_TOKEN;
  const prevId = process.env.AP_DEFAULT_SANDBOX_ID;
  process.env.AP_SANDBOX_MCP_URL = mcpUrl;
  process.env.AP_SANDBOX_MCP_TOKEN = 'ap_mcp_env_token_999';
  process.env.AP_DEFAULT_SANDBOX_ID = 'sbx-env-7';
  t.after(() => {
    if (prevUrl === undefined) delete process.env.AP_SANDBOX_MCP_URL; else process.env.AP_SANDBOX_MCP_URL = prevUrl;
    if (prevTok === undefined) delete process.env.AP_SANDBOX_MCP_TOKEN; else process.env.AP_SANDBOX_MCP_TOKEN = prevTok;
    if (prevId === undefined) delete process.env.AP_DEFAULT_SANDBOX_ID; else process.env.AP_DEFAULT_SANDBOX_ID = prevId;
  });

  const envCall = createSandboxClient('ignored-fallback-token');
  assert.deepEqual(await envCall('read', { path: 'README.md' }), {
    stdout: 'hello world\n',
    stderr: '',
    exit_code: 0,
  });
  assert.deepEqual(await envCall('bash', { command: 'false' }), {
    stdout: '',
    stderr: 'permission denied',
    exit_code: 1,
  });
  assert.equal(calls[0].headers.authorization, 'Bearer ap_mcp_env_token_999');
  assert.equal(calls[0].body.params.arguments.sandbox_id, 'sbx-env-7');
});

test('sandbox unified MCP mode retries transient 502, 503, and dropped connections before succeeding', async t => {
  const { call, calls } = await mcpFixture(t, (res, req, idx) => {
    if (idx === 1) {
      res.writeHead(503).end('service unavailable');
      return;
    }
    if (idx === 2) {
      res.writeHead(502).end('bad gateway');
      return;
    }
    if (idx === 3) {
      res.socket.destroy();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: req.body.id,
      result: {
        content: [{
          type: 'text',
          text: JSON.stringify({ stdout: 'recovered', stderr: '', exit_code: 0 }),
        }],
      },
    }));
  }, { timeoutMs: 10_000, retryWindowMs: 5_000 });

  assert.deepEqual(await call('bash', { command: 'echo ok' }), {
    stdout: 'recovered',
    stderr: '',
    exit_code: 0,
  });
  assert.equal(calls.length, 4);
});

test('P3-BUG-013: slow initial cold-start 503 exceeding retryWindowMs still retries and succeeds', async t => {
  const { call, calls } = await mcpFixture(t, (res, req, idx) => {
    if (idx === 1) {
      setTimeout(() => res.writeHead(503).end('warming up'), 180);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: req.body.id,
      result: {
        content: [{
          type: 'text',
          text: JSON.stringify({ stdout: 'cold-start-ok', stderr: '', exit_code: 0 }),
        }],
      },
    }));
  }, { timeoutMs: 5_000, retryWindowMs: 100, retryBaseDelayMs: 20 });

  assert.deepEqual(await call('bash', { command: 'git status' }), {
    stdout: 'cold-start-ok',
    stderr: '',
    exit_code: 0,
  });
  assert.equal(calls.length, 2);
});

test('sandbox forwards optional read offset and limit in Unix socket and unified MCP modes', async t => {
  const { call, calls } = await fixture(t, res => res.end(JSON.stringify(result)));
  assert.deepEqual(await call('read', { path: 'big.txt', offset: 10, limit: 50 }), result);
  assert.equal(calls[0].body, JSON.stringify({ tool: 'read', arguments: { path: 'big.txt', offset: 10, limit: 50 } }));
  await assert.rejects(call('read', { path: 'big.txt', offset: 0 }), /Invalid sandbox tool arguments/);
  await assert.rejects(call('read', { path: 'big.txt', limit: '50' }), /Invalid sandbox tool arguments/);

  const mcp = await mcpFixture(t, (res, req) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: req.body.id,
      result: { content: [{ type: 'text', text: JSON.stringify(result) }] },
    }));
  });
  assert.deepEqual(await mcp.call('read', { path: 'big.txt', offset: 10, limit: 50 }), result);
  assert.deepEqual(mcp.calls[0].body.params, {
    name: 'read_file',
    arguments: { sandbox_id: 'sbx-default-42', path: 'big.txt', offset: 10, limit: 50 },
  });
});

test('sandbox unified MCP mode unwraps SandboxMcpService read_file and write_file JSON payloads', async t => {
  const { call } = await mcpFixture(t, (res, req) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    const tool = req.body.params.name;
    let payload;
    if (tool === 'read_file') {
      payload = { sandbox_id: 'sbx-1', path: 'app.rb', content: 'puts 42\n', size_bytes: 8 };
    } else if (tool === 'write_file') {
      payload = { sandbox_id: 'sbx-1', path: 'app.rb', status: 'written' };
    }
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: req.body.id,
      result: { content: [{ type: 'text', text: JSON.stringify(payload) }] },
    }));
  });

  assert.deepEqual(await call('read', { path: 'app.rb' }), {
    stdout: 'puts 42\n',
    stderr: '',
    exit_code: 0,
  });
  assert.deepEqual(await call('write', { path: 'app.rb', content: 'puts 42\n' }), {
    stdout: 'Wrote app.rb',
    stderr: '',
    exit_code: 0,
  });
});
