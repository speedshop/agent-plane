import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadHarnessRegistry } from '../adapter/registry.mjs';
import { normalizeHarnessStream } from '../adapter/index.mjs';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const REGISTRY = loadHarnessRegistry();

const CONFORMANCE_PROFILES = {
  pi: {
    mode: 'rpc',
    initialModel: 'gpt-6.1-terra',
    turn1Model: 'gpt-6.3-astra',
    turn2Model: 'claude-haiku-5-5',
    modelPathSuffix: ['/chat/completions', '/messages'],
    buildSession: ({ sessionId, modelUrl, mcpUrl, modelId, mcpServers = [], thinkingLevel = 'medium' }) => ({
      session_id: sessionId,
      sandbox: false,
      model_id: modelId,
      model_url: modelUrl,
      ...(mcpUrl ? { mcp_url: mcpUrl } : {}),
      ...(mcpServers.length > 0 ? { mcp_servers: mcpServers } : {}),
      project: 'agent-plane',
      thinking_level: thinkingLevel,
    }),
    sendModelSwitch: (proc, modelId, seq) => {
      proc.sendLine({ id: `sw-${seq}`, type: 'set_model', provider: 'agent-plane', modelId });
    },
    waitForModelSwitch: (proc, seq) =>
      proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === `sw-${seq}` && e.success === true),
        { timeoutMs: 15_000, label: `pi set_model sw-${seq}` },
      ),
    sendPrompt: (proc, message, seq) => {
      proc.sendLine({ id: `turn-${seq}`, type: 'prompt', message });
    },
    waitForTurn: (proc, turnCount) =>
      proc.waitFor(
        events => events.filter(e => e.type === 'agent_end').length >= turnCount,
        { timeoutMs: 45_000, label: `pi turn ${turnCount} agent_end` },
      ),
  },
  claude: {
    mode: 'stream-json',
    initialModel: 'claude-sonnet-4-5',
    turn1Model: 'claude-haiku-5-5',
    turn2Model: 'claude-opus-5-5',
    modelPathSuffix: ['/messages'],
    buildSession: ({ sessionId, modelRootUrl, mcpUrl, modelId, mcpServers = [], thinkingLevel = 'medium' }) => ({
      session_id: sessionId,
      sandbox: false,
      model_id: modelId,
      model_url: modelRootUrl,
      ...(mcpUrl ? { mcp_url: mcpUrl } : {}),
      ...(mcpServers.length > 0 ? { mcp_servers: mcpServers } : {}),
      project: 'agent-plane',
      thinking_level: thinkingLevel,
    }),
    sendModelSwitch: (proc, modelId, seq) => {
      proc.sendLine({
        type: 'control_request',
        request_id: `sw-${seq}`,
        request: { subtype: 'set_model', model: modelId },
      });
    },
    waitForModelSwitch: (proc, seq) =>
      proc.waitFor(
        events => events.some(e => e.type === 'control_response' && e.response?.request_id === `sw-${seq}`),
        { timeoutMs: 15_000, label: `claude set_model sw-${seq}` },
      ),
    sendPrompt: (proc, message) => {
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: message },
      });
    },
    waitForTurn: (proc, turnCount) =>
      proc.waitFor(
        events => events.filter(e => e.type === 'result').length >= turnCount,
        { timeoutMs: 45_000, label: `claude turn ${turnCount} result` },
      ),
  },
  codex: {
    mode: 'rpc',
    initialModel: 'gpt-5.4',
    turn1Model: 'gpt-6.3-astra',
    turn2Model: 'gpt-5.4',
    modelPathSuffix: ['/responses'],
    buildSession: ({ sessionId, modelUrl, mcpUrl, modelId, mcpServers = [], thinkingLevel = 'medium' }) => ({
      session_id: sessionId,
      sandbox: false,
      model_id: modelId,
      model_url: modelUrl,
      ...(mcpUrl ? { mcp_url: mcpUrl } : {}),
      ...(mcpServers.length > 0 ? { mcp_servers: mcpServers } : {}),
      project: 'agent-plane',
      thinking_level: thinkingLevel,
    }),
    sendModelSwitch: (proc, modelId, seq) => {
      proc.sendLine({ id: `sw-${seq}`, type: 'set_model', model: modelId });
    },
    waitForModelSwitch: (proc, seq) =>
      proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === `sw-${seq}` && e.success === true),
        { timeoutMs: 10_000, label: `codex set_model sw-${seq}` },
      ),
    sendPrompt: (proc, message) => {
      proc.sendLine({ type: 'prompt', message });
    },
    waitForTurn: (proc, turnCount) =>
      proc.waitFor(
        events => events.filter(e => e.type === 'turn.completed' || e.type === 'turn.failed').length >= turnCount,
        { timeoutMs: 45_000, label: `codex turn ${turnCount} completion` },
      ),
  },
  agy: {
    mode: 'rpc',
    initialModel: 'gemini-3.8-flash',
    turn1Model: 'gemini-4-neon',
    turn2Model: 'gemini-4-carbon',
    buildSession: ({ sessionId, modelUrl, mcpUrl, modelId, mcpServers = [], thinkingLevel = 'medium' }) => ({
      session_id: sessionId,
      sandbox: false,
      model_id: modelId,
      model_url: modelUrl,
      ...(mcpUrl ? { mcp_url: mcpUrl } : {}),
      ...(mcpServers.length > 0 ? { mcp_servers: mcpServers } : {}),
      project: 'agent-plane',
      thinking_level: thinkingLevel,
    }),
    sendModelSwitch: (proc, modelId, seq) => {
      proc.sendLine({ id: `sw-${seq}`, type: 'set_model', model: modelId });
    },
    waitForModelSwitch: (proc, seq) =>
      proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === `sw-${seq}` && e.success === true),
        { timeoutMs: 10_000, label: `agy set_model sw-${seq}` },
      ),
    sendPrompt: (proc, message) => {
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: message },
      });
    },
    waitForTurn: (proc, turnCount) =>
      proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= turnCount,
        { timeoutMs: 25_000, label: `agy turn ${turnCount} invocation_complete` },
      ),
  },
};

function writeAgyConformanceStub(rootDir, dataDir) {
  const stubPath = path.join(rootDir, 'stub-agy-conformance');
  const logPath = path.join(dataDir, 'agy-conformance-calls.ndjson');
  fs.writeFileSync(logPath, '', { mode: 0o666 });
  fs.chmodSync(logPath, 0o666);

  const script = `#!/usr/bin/env node
import { appendFileSync, chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const modelIdx = args.indexOf('--model');
const convIdx = args.indexOf('--conversation');
const effortIdx = args.indexOf('--effort');
const model = modelIdx >= 0 ? args[modelIdx + 1] : '';
const resumedConv = convIdx >= 0 ? args[convIdx + 1] : null;
const effort = effortIdx >= 0 ? args[effortIdx + 1] : null;
const convId = resumedConv || 'conv-conformance-001';

let stdin = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => { stdin += chunk; });
process.stdin.on('end', () => {
  appendFileSync('/data/agy-conformance-calls.ndjson', JSON.stringify({
    model,
    resumedConv,
    convId,
    effort,
    stdin: stdin.trim(),
  }) + '\\n');
  try { chmodSync('/data/agy-conformance-calls.ndjson', 0o666); } catch {}

  const transcriptDir = join(process.env.HOME, '.gemini', 'antigravity-cli', 'brain', convId, '.system_generated', 'logs');
  mkdirSync(transcriptDir, { recursive: true });
  const transcriptPath = join(transcriptDir, 'transcript.jsonl');

  process.stdout.write(JSON.stringify({ event: 'init', conversation_id: convId }) + '\\n');

  if (stdin.includes('CONFORMANCE_THINKING_TEST')) {
    writeFileSync(transcriptPath, JSON.stringify({
      step_index: 1,
      type: 'PLANNER_RESPONSE',
      thinking: 'CONFORMANCE_REASONING_BLOCK',
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'step_update',
      step_update: { step_index: 1, state: 'RUNNING', thinking_delta: 'CONFORMANCE_REASONING_BLOCK' },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'step_update',
      step_update: { step_index: 2, state: 'RUNNING', text_delta: 'CONFORMANCE_THINKING_OK' },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'result',
      result: {
        conversation_id: convId,
        status: 'OK',
        response: 'CONFORMANCE_THINKING_OK',
        usage: { input_tokens: 18, output_tokens: 9, total_tokens: 27 },
      },
    }) + '\\n');
    process.exit(0);
  }

  if (stdin.includes('CONFORMANCE_TOOL_ERROR_TEST')) {
    process.stdout.write(JSON.stringify({
      event: 'step_update',
      step_update: {
        step_index: 1,
        state: 'RUNNING',
        tool_info: {
          name: 'catalog/catalog_ping',
          parameters: { id: 'fail_502' },
        },
      },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'step_update',
      step_update: {
        step_index: 1,
        state: 'ERROR',
        tool_info: {
          name: 'catalog/catalog_ping',
          error: 'MCP server catalog returned HTTP 502: MCP_NON_200_DETAIL_502',
        },
      },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'step_update',
      step_update: { step_index: 2, state: 'RUNNING', text_delta: 'CONFORMANCE_TOOL_ERROR_HANDLED' },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      event: 'result',
      result: {
        conversation_id: convId,
        status: 'OK',
        response: 'CONFORMANCE_TOOL_ERROR_HANDLED',
        usage: { input_tokens: 22, output_tokens: 11, total_tokens: 33 },
      },
    }) + '\\n');
    process.exit(0);
  }

  const reply = resumedConv ? 'RESUMED_OK' : 'FIRST_OK';
  process.stdout.write(JSON.stringify({
    event: 'result',
    result: {
      conversation_id: convId,
      status: 'OK',
      response: reply,
      usage: { input_tokens: 14, output_tokens: 7, total_tokens: 21 },
    },
  }) + '\\n');
  process.exit(0);
});
`;
  fs.writeFileSync(stubPath, script, { mode: 0o755 });
  return { stubPath, logPath };
}

function readNdjson(filePath) {
  if (!fs.existsSync(filePath)) return [];
  return fs
    .readFileSync(filePath, 'utf8')
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
    .map(line => JSON.parse(line));
}

function filterModelRequests(reqs, suffixes) {
  return reqs.filter(r => {
    if (r.server !== 'model') return false;
    const pathOnly = (r.url || '').split('?')[0];
    return suffixes.some(s => pathOnly.endsWith(s));
  });
}

function selectedAdapters() {
  const all = Object.values(REGISTRY);
  if (process.env.AP_CONFORMANCE_HARNESS) {
    const name = process.env.AP_CONFORMANCE_HARNESS.trim();
    const match = all.find(a => a.harness === name);
    assert.ok(match, `AP_CONFORMANCE_HARNESS=${name} is not registered in harnesses/*/adapter.json`);
    return [match];
  }
  if (process.env.AP_CONFORMANCE_HARNESSES) {
    const wanted = new Set(
      process.env.AP_CONFORMANCE_HARNESSES.split(',').map(s => s.trim()).filter(Boolean),
    );
    return all.filter(a => wanted.has(a.harness));
  }
  return all;
}

test('conformance registry: every registered harness in harnesses/*/adapter.json is enrolled in conformance suite', () => {
  const registered = Object.values(REGISTRY);
  assert.ok(registered.length > 0, 'expected at least one harness in registry');
  for (const adapter of registered) {
    const profile = CONFORMANCE_PROFILES[adapter.harness];
    assert.ok(
      profile,
      `Harness "${adapter.harness}" is registered in harnesses/${adapter.harness}/adapter.json but missing from CONFORMANCE_PROFILES`,
    );
    assert.ok(
      adapter.supported_interfaces.includes(profile.mode),
      `Harness "${adapter.harness}" conformance mode "${profile.mode}" must be listed in supported_interfaces (${JSON.stringify(adapter.supported_interfaces)})`,
    );
    assert.equal(typeof adapter.host_auth_only, 'boolean', `Harness "${adapter.harness}" must expose boolean host_auth_only`);
  }
});

for (const adapter of selectedAdapters()) {
  const harness = adapter.harness;
  const profile = CONFORMANCE_PROFILES[harness];
  assert.ok(profile, `Missing conformance profile for registered harness: ${harness}`);

  const image = ensureHarnessImage(harness);

  test(`[${harness}] conformance 1/6: multi-turn continuity preserves conversation context across turns`, async () => {
    const canary = `CONFORMANCE_CANARY_${crypto.randomUUID().slice(0, 8)}`;
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl, readRequests }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId: crypto.randomUUID(),
          modelUrl,
          modelRootUrl,
          modelId: profile.initialModel,
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs: agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [],
      });

      try {
        profile.sendPrompt(proc, `Remember this canary: ${canary}`, 1);
        await profile.waitForTurn(proc, 1);

        profile.sendPrompt(proc, 'Repeat the canary from turn 1', 2);
        const turn2 = await profile.waitForTurn(proc, 2);

        const normalized = normalizeHarnessStream(harness, turn2.events);
        const completions = normalized.filter(e => e.type === 'invocation_complete');
        assert.equal(
          completions.length,
          2,
          `[${harness}] expected 2 normalized invocation_complete events, got ${completions.length}: ${JSON.stringify(normalized)}`,
        );

        if (adapter.host_auth_only) {
          proc.endInput();
          await proc.waitForExit(10_000);
          const calls = readNdjson(agyStub.logPath);
          assert.equal(calls.length, 2, `[${harness}] expected 2 hermetic turns`);
          assert.equal(calls[0].resumedConv, null);
          assert.equal(calls[1].resumedConv, calls[0].convId, `[${harness}] turn 2 must resume turn 1 conversation ID`);
        } else {
          const modelReqs = filterModelRequests(readRequests(), profile.modelPathSuffix);
          assert.ok(modelReqs.length >= 2, `[${harness}] expected >= 2 model requests, got ${modelReqs.length}`);
          assert.ok(
            modelReqs[1].body.includes(canary),
            `[${harness}] turn 2 upstream model request must include turn 1 canary ${canary}`,
          );
        }
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    });
  });

  test(`[${harness}] conformance 2/6: Turn-1 model override and live mid-session model switch`, async () => {
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl, readRequests }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId: crypto.randomUUID(),
          modelUrl,
          modelRootUrl,
          modelId: profile.initialModel,
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs: agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [],
      });

      try {
        profile.sendModelSwitch(proc, profile.turn1Model, 1);
        await profile.waitForModelSwitch(proc, 1);
        profile.sendPrompt(proc, 'Turn 1 model switch check', 1);
        await profile.waitForTurn(proc, 1);

        profile.sendModelSwitch(proc, profile.turn2Model, 2);
        await profile.waitForModelSwitch(proc, 2);
        profile.sendPrompt(proc, 'Turn 2 mid-session model switch check', 2);
        await profile.waitForTurn(proc, 2);

        if (adapter.host_auth_only) {
          proc.endInput();
          await proc.waitForExit(10_000);
          const calls = readNdjson(agyStub.logPath);
          assert.equal(calls.length, 2);
          assert.equal(calls[0].model, profile.turn1Model, `[${harness}] Turn 1 must use overridden model ${profile.turn1Model}`);
          assert.equal(calls[1].model, profile.turn2Model, `[${harness}] Turn 2 must use switched model ${profile.turn2Model}`);
        } else {
          const modelReqs = filterModelRequests(readRequests(), profile.modelPathSuffix);
          const turn1Req = modelReqs.find(r => r.body.includes('Turn 1 model switch check'));
          const turn2Req = modelReqs.find(r => r.body.includes('Turn 2 mid-session model switch check'));
          assert.ok(turn1Req, `[${harness}] expected Turn 1 model request in ${modelReqs.length} requests`);
          assert.ok(turn2Req, `[${harness}] expected Turn 2 model request in ${modelReqs.length} requests`);
          assert.equal(
            JSON.parse(turn1Req.body).model,
            profile.turn1Model,
            `[${harness}] Turn 1 must use overridden model ${profile.turn1Model}`,
          );
          assert.equal(
            JSON.parse(turn2Req.body).model,
            profile.turn2Model,
            `[${harness}] Turn 2 must use switched model ${profile.turn2Model}`,
          );
        }
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    });
  });

  test(`[${harness}] conformance 3/6: thinking / reasoning blocks are emitted as normalized thinking_delta`, async () => {
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId: crypto.randomUUID(),
          modelUrl,
          modelRootUrl,
          modelId: profile.initialModel,
          thinkingLevel: 'medium',
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs: agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [],
      });

      try {
        profile.sendPrompt(proc, 'CONFORMANCE_THINKING_TEST: think before answering', 1);
        const turn1 = await profile.waitForTurn(proc, 1);
        const normalized = normalizeHarnessStream(harness, turn1.events);

        const thinkingEvents = normalized.filter(e => e.type === 'thinking_delta');
        const combinedThinking = thinkingEvents.map(e => e.text).join('');
        assert.ok(
          combinedThinking.includes('CONFORMANCE_REASONING_BLOCK'),
          `[${harness}] expected normalized thinking_delta containing CONFORMANCE_REASONING_BLOCK, got normalized=${JSON.stringify(normalized)} raw=${JSON.stringify(turn1.events)}`,
        );

        const textEvents = normalized.filter(e => e.type === 'text_delta');
        const combinedText = textEvents.map(e => e.text).join('');
        assert.ok(
          combinedText.includes('CONFORMANCE_THINKING_OK'),
          `[${harness}] expected normalized text_delta containing CONFORMANCE_THINKING_OK, got: ${JSON.stringify(textEvents)}`,
        );
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    });
  });

  test(`[${harness}] conformance 4/6: suspend -> wake persists conversation state across container restart`, async () => {
    const sessionId = crypto.randomUUID();
    const canary = `CONFORMANCE_SUSPEND_${crypto.randomUUID().slice(0, 8)}`;
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl, readRequests }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId,
          modelUrl,
          modelRootUrl,
          modelId: profile.initialModel,
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const extraDockerArgs = agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [];

      const proc1 = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs,
      });

      try {
        profile.sendPrompt(proc1, `Remember across suspend: ${canary}`, 1);
        await profile.waitForTurn(proc1, 1);
        proc1.endInput();
        await proc1.waitForExit(15_000).catch(() => {});
      } finally {
        await proc1.close();
      }

      const reqCountBeforeWake = filterModelRequests(readRequests(), profile.modelPathSuffix || []).length;

      const proc2 = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs,
      });

      try {
        profile.sendPrompt(proc2, 'What was the suspend canary?', 2);
        const turn2 = await profile.waitForTurn(proc2, 1);
        const normalized = normalizeHarnessStream(harness, turn2.events);
        assert.ok(
          normalized.some(e => e.type === 'invocation_complete'),
          `[${harness}] expected invocation_complete after wake, got: ${JSON.stringify(normalized)}`,
        );

        if (adapter.host_auth_only) {
          proc2.endInput();
          await proc2.waitForExit(10_000);
          const calls = readNdjson(agyStub.logPath);
          assert.equal(calls.length, 2, `[${harness}] expected 2 calls across suspend -> wake`);
          assert.equal(calls[0].resumedConv, null);
          assert.equal(calls[1].resumedConv, calls[0].convId, `[${harness}] wake container must resume persisted conversation ID`);
        } else {
          const afterWakeReqs = filterModelRequests(readRequests(), profile.modelPathSuffix);
          assert.ok(
            afterWakeReqs.length > reqCountBeforeWake,
            `[${harness}] expected a new model request after wake`,
          );
          const wakeReq = afterWakeReqs[afterWakeReqs.length - 1];
          assert.ok(
            wakeReq.body.includes(canary),
            `[${harness}] post-wake model request must include pre-suspend canary ${canary}`,
          );
        }
      } finally {
        await proc2.close();
        dirs.cleanup();
      }
    });
  });

  test(`[${harness}] conformance 5/6: non-200 MCP tool error detail is surfaced rather than swallowed`, async () => {
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl, mcpUrl, readRequests }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId: crypto.randomUUID(),
          modelUrl,
          modelRootUrl,
          mcpUrl,
          mcpServers: ['catalog'],
          modelId: profile.initialModel,
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs: agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [],
      });

      try {
        profile.sendPrompt(proc, 'CONFORMANCE_TOOL_ERROR_TEST: call catalog_ping with id=fail_502', 1);
        const turn1 = await profile.waitForTurn(proc, 1);
        const normalized = normalizeHarnessStream(harness, turn1.events);

        const errorToolResults = normalized.filter(e => e.type === 'tool_result' && e.is_error === true);
        const errorEvents = normalized.filter(e => e.type === 'error');
        const surfacedText = [
          ...errorToolResults.map(e => String(e.output || '')),
          ...errorEvents.map(e => String(e.message || '')),
        ].join('\n');

        assert.ok(
          errorToolResults.length >= 1 || errorEvents.length >= 1,
          `[${harness}] expected non-200 MCP failure to emit normalized tool_result(is_error:true) or error event, got: ${JSON.stringify(normalized)}`,
        );
        assert.match(
          surfacedText,
          /502|MCP_NON_200_DETAIL_502|failed|error/i,
          `[${harness}] expected surfaced error detail to mention non-200 failure, got: ${surfacedText}`,
        );

        if (!adapter.host_auth_only) {
          const mcpToolCalls = readRequests()
            .filter(r => r.server === 'mcp')
            .filter(r => {
              try {
                return JSON.parse(r.body || '{}').method === 'tools/call';
              } catch {
                return false;
              }
            });
          assert.ok(mcpToolCalls.length >= 1, `[${harness}] expected at least 1 MCP tools/call request`);
        }
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    });
  });

  test(`[${harness}] conformance 6/6: usage logging emits normalized token counts on invocation_complete`, async () => {
    await withMockNetwork(async ({ networkContainer, modelUrl, modelRootUrl }) => {
      const dirs = prepareConfigAndData({
        session: profile.buildSession({
          sessionId: crypto.randomUUID(),
          modelUrl,
          modelRootUrl,
          modelId: profile.initialModel,
        }),
      });
      const agyStub = adapter.host_auth_only ? writeAgyConformanceStub(dirs.root, dirs.dataDir) : null;
      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: profile.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        extraDockerArgs: agyStub ? ['-v', `${agyStub.stubPath}:/usr/local/bin/agy:ro`] : [],
      });

      try {
        profile.sendPrompt(proc, 'Report token usage cleanly', 1);
        const turn1 = await profile.waitForTurn(proc, 1);
        const normalized = normalizeHarnessStream(harness, turn1.events);

        const complete = normalized.find(e => e.type === 'invocation_complete');
        assert.ok(complete, `[${harness}] expected invocation_complete event, got: ${JSON.stringify(normalized)}`);
        assert.ok(
          complete.usage && typeof complete.usage === 'object',
          `[${harness}] expected normalized usage object on invocation_complete, got: ${JSON.stringify(complete)} (raw=${JSON.stringify(turn1.events.slice(-3))})`,
        );
        assert.equal(typeof complete.usage.input_tokens, 'number', `[${harness}] usage.input_tokens must be a number`);
        assert.equal(typeof complete.usage.output_tokens, 'number', `[${harness}] usage.output_tokens must be a number`);
        assert.equal(typeof complete.usage.total_tokens, 'number', `[${harness}] usage.total_tokens must be a number`);
        assert.ok(complete.usage.input_tokens > 0, `[${harness}] usage.input_tokens must be > 0`);
        assert.ok(complete.usage.output_tokens > 0, `[${harness}] usage.output_tokens must be > 0`);
        assert.ok(complete.usage.total_tokens > 0, `[${harness}] usage.total_tokens must be > 0`);
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    });
  });
}
