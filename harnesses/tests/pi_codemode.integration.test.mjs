import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
} from './lib/container_harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mockServerScript = path.join(__dirname, 'lib', 'pi_codemode_mock.mjs');
const MOCK_BASE_IMAGE = process.env.AP_HARNESS_MOCK_IMAGE || 'node:24-bookworm-slim';

const image = ensureHarnessImage('pi');

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function withCodemodeMockNetwork(fn, { mcpDelayMs = 350 } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-pi-codemode-mock-'));
  const stateDir = path.join(tmpDir, 'state');
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o777 });
  fs.chmodSync(stateDir, 0o777);

  const containerName = `ap-pi-codemode-mock-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const dockerArgs = [
    'run',
    '-d',
    '--rm',
    '--name',
    containerName,
    '--network=none',
    '-e',
    `MOCK_MCP_DELAY_MS=${mcpDelayMs}`,
    '-v',
    `${mockServerScript}:/mock_server.mjs:ro`,
    '-v',
    `${stateDir}:/mock-state:rw`,
    MOCK_BASE_IMAGE,
    'node',
    '/mock_server.mjs',
  ];

  execFileSync('docker', dockerArgs, { stdio: ['ignore', 'pipe', 'inherit'] });

  try {
    const readyPath = path.join(stateDir, 'ready');
    const deadline = Date.now() + 15_000;
    while (!fs.existsSync(readyPath)) {
      if (Date.now() > deadline) {
        let logs = '';
        try {
          logs = execFileSync('docker', ['logs', containerName], { encoding: 'utf8' });
        } catch {
          // Ignore
        }
        throw new Error(`Codemode mock server container did not become ready in time.\n${logs}`);
      }
      await sleep(100);
    }

    const readRequests = () => {
      const reqPath = path.join(stateDir, 'requests.ndjson');
      if (!fs.existsSync(reqPath)) return [];
      return fs
        .readFileSync(reqPath, 'utf8')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => JSON.parse(line));
    };

    return await fn({
      networkContainer: containerName,
      modelUrl: 'http://127.0.0.1:18267/v1',
      mcpUrl: 'http://127.0.0.1:18268/mcp',
      readRequests,
    });
  } finally {
    try {
      execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore' });
    } catch {
      // Container may already be gone.
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test('pi codemode declares codemode and MCP tools without leaking local host built-ins', async () => {
  await withCodemodeMockNetwork(async ({ networkContainer, modelUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        mcp_url: mcpUrl,
        mcp_servers: ['catalog'],
        project: 'agent-plane',
        thinking_level: 'low',
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
    });

    try {
      proc.sendLine({ id: 'decl-1', type: 'prompt', message: 'TEST_DECLARATION' });
      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 45_000, label: 'pi codemode declaration agent_end' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model');
      assert.ok(modelReqs.length >= 1, 'expected at least 1 model request');
      const body = JSON.parse(modelReqs[0].body);
      const toolNames = (body.tools || []).map(t => t.function?.name || t.name);

      assert.ok(
        toolNames.includes('codemode'),
        `expected codemode tool in model request, got: ${JSON.stringify(toolNames)}`,
      );
      assert.ok(
        toolNames.includes('catalog_ping'),
        `expected catalog_ping MCP tool in model request, got: ${JSON.stringify(toolNames)}`,
      );
      for (const forbidden of ['grep', 'find', 'ls', 'powershell', 'read', 'write', 'edit', 'bash']) {
        assert.ok(
          !toolNames.includes(forbidden),
          `local host built-in tool "${forbidden}" leaked into model request: ${JSON.stringify(toolNames)}`,
        );
      }
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi codemode executes QuickJS script under Node --permission --allow-worker with true parallel MCP calls', async () => {
  await withCodemodeMockNetwork(async ({ networkContainer, modelUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        mcp_url: mcpUrl,
        mcp_servers: ['catalog'],
        project: 'agent-plane',
        thinking_level: 'low',
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
    });

    try {
      proc.sendLine({ id: 'par-1', type: 'prompt', message: 'TEST_PARALLEL_MCP' });
      const turn = await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 60_000, label: 'pi codemode parallel execution agent_end' },
      );

      assert.ok(
        turn.events.some(e => e.type === 'response' && e.id === 'par-1' && e.success === true),
        `expected successful prompt response, got: ${JSON.stringify(turn.events)}`,
      );

      const reqs = readRequests();
      const modelReqs = reqs.filter(r => r.server === 'model');
      assert.ok(
        modelReqs.length >= 2,
        `expected at least 2 model requests (tool call + tool result), got ${modelReqs.length}.\nSTDERR:\n${proc.stderr}`,
      );

      const secondBody = JSON.parse(modelReqs[1].body);
      const toolMsgs = (secondBody.messages || []).filter(m => m.role === 'tool');
      assert.ok(toolMsgs.length >= 1, `expected tool result message in 2nd model request: ${JSON.stringify(secondBody.messages)}`);
      const toolOutput = typeof toolMsgs[0].content === 'string'
        ? toolMsgs[0].content
        : JSON.stringify(toolMsgs[0].content);

      assert.match(
        toolOutput,
        /Script completed/,
        `expected QuickJS codemode script to complete cleanly, got:\n${toolOutput}\nSTDERR:\n${proc.stderr}`,
      );
      assert.ok(
        toolOutput.includes('"pong":"1"') || toolOutput.includes('\\"pong\\":\\"1\\"'),
        `expected first MCP pong in tool result, got:\n${toolOutput}`,
      );
      assert.ok(
        toolOutput.includes('"pong":"2"') || toolOutput.includes('\\"pong\\":\\"2\\"'),
        `expected second MCP pong in tool result, got:\n${toolOutput}`,
      );

      const mcpCalls = reqs.filter(r => r.server === 'mcp_call' && r.name === 'catalog_ping');
      assert.equal(
        mcpCalls.length,
        2,
        `expected exactly 2 catalog_ping MCP calls, got ${mcpCalls.length}: ${JSON.stringify(mcpCalls)}`,
      );

      const [c1, c2] = mcpCalls;
      const overlap = Math.max(c1.startMs, c2.startMs) < Math.min(c1.endMs, c2.endMs);
      assert.ok(
        overlap,
        `expected parallel MCP calls to overlap in flight, got call1=[${c1.startMs}, ${c1.endMs}] call2=[${c2.startMs}, ${c2.endMs}]`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  }, { mcpDelayMs: 350 });
});

test('pi codemode QuickJS sandbox isolates scripts from Node process and require', async () => {
  await withCodemodeMockNetwork(async ({ networkContainer, modelUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        mcp_url: mcpUrl,
        mcp_servers: ['catalog'],
        project: 'agent-plane',
        thinking_level: 'low',
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
    });

    try {
      proc.sendLine({ id: 'iso-1', type: 'prompt', message: 'TEST_SANDBOX_ISOLATION' });
      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 60_000, label: 'pi codemode isolation agent_end' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model');
      assert.ok(modelReqs.length >= 2, `expected at least 2 model requests, got ${modelReqs.length}`);

      const secondBody = JSON.parse(modelReqs[1].body);
      const toolMsgs = (secondBody.messages || []).filter(m => m.role === 'tool');
      assert.ok(toolMsgs.length >= 1, 'expected tool result message in 2nd model request');
      const toolOutput = typeof toolMsgs[0].content === 'string'
        ? toolMsgs[0].content
        : JSON.stringify(toolMsgs[0].content);

      assert.match(toolOutput, /Script completed/, `expected Script completed, got:\n${toolOutput}`);
      assert.match(toolOutput, /"typeofProcess":\s*"undefined"/, `expected typeof process === 'undefined', got:\n${toolOutput}`);
      assert.match(toolOutput, /"typeofRequire":\s*"undefined"/, `expected typeof require === 'undefined', got:\n${toolOutput}`);
      assert.match(toolOutput, /"typeofGlobalProcess":\s*"undefined"/, `expected typeof globalThis.process === 'undefined', got:\n${toolOutput}`);
      assert.match(toolOutput, /"allToolNames":\s*\[\s*"catalog_ping"\s*\]/, `expected ALL_TOOLS to contain only catalog_ping (no local host tools), got:\n${toolOutput}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
