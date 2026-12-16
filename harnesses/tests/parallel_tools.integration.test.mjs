import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const DEFAULT_MCP_DELAY_MS = 400;

export const HARNESS_CONFIGS = {
  claude: {
    mode: 'stream-json',
    buildSession: ({ modelRootUrl, mcpUrl }) => ({
      session_id: crypto.randomUUID(),
      sandbox: false,
      model_id: 'claude-sonnet-4-5',
      model_url: modelRootUrl,
      mcp_url: mcpUrl,
      mcp_servers: ['catalog'],
      project: 'agent-plane',
    }),
    dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    sendPrompt: proc => {
      proc.sendLine({
        type: 'user',
        message: {
          role: 'user',
          content: 'PARALLEL_TOOL_TEST: call catalog_ping twice in parallel',
        },
      });
    },
    waitForDone: proc =>
      proc.waitFor(events => events.some(e => e.type === 'result'), {
        timeoutMs: 45_000,
        label: 'claude parallel tools result',
      }),
    assertFinalReply: (events, stderr) => {
      const result = events.find(e => e.type === 'result');
      assert.ok(result, `expected result event, got: ${JSON.stringify(events)}\nSTDERR:\n${stderr}`);
      assert.equal(
        result.is_error,
        false,
        `expected non-error result, got: ${JSON.stringify(result)}\nSTDERR:\n${stderr}`,
      );
      assert.match(
        String(result.result || ''),
        /PARALLEL_TOOLS_OK/,
        `expected PARALLEL_TOOLS_OK in final reply, got: ${JSON.stringify(result)}`,
      );
    },
  },
  codex: {
    mode: 'rpc',
    buildSession: ({ modelUrl, mcpUrl }) => ({
      session_id: crypto.randomUUID(),
      sandbox: false,
      model_id: 'gpt-5.4',
      model_url: modelUrl,
      mcp_url: mcpUrl,
      mcp_servers: ['catalog'],
      project: 'agent-plane',
      thinking_level: 'low',
    }),
    dataTmpfs: null,
    sendPrompt: proc => {
      proc.sendLine({
        type: 'prompt',
        message: 'PARALLEL_TOOL_TEST: call catalog_ping twice in parallel',
      });
    },
    waitForDone: proc =>
      proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' || e.type === 'turn.failed'),
        {
          timeoutMs: 45_000,
          label: 'codex parallel tools turn completion',
        },
      ),
    assertFinalReply: (events, stderr) => {
      assert.ok(
        events.some(e => e.type === 'turn.completed'),
        `expected turn.completed, got: ${JSON.stringify(events)}\nSTDERR:\n${stderr}`,
      );
      assert.ok(
        events.some(
          e =>
            e.type === 'item.completed' &&
            e.item?.type === 'agent_message' &&
            String(e.item?.text || '').includes('PARALLEL_TOOLS_OK'),
        ),
        `expected agent_message containing PARALLEL_TOOLS_OK, got: ${JSON.stringify(events)}`,
      );
    },
  },
  pi: {
    mode: 'rpc',
    buildSession: ({ modelUrl, mcpUrl }) => ({
      session_id: crypto.randomUUID(),
      sandbox: false,
      model_id: 'gpt-6.3-astra',
      model_url: modelUrl,
      mcp_url: mcpUrl,
      mcp_servers: ['catalog'],
      project: 'agent-plane',
      thinking_level: 'low',
    }),
    dataTmpfs: null,
    sendPrompt: proc => {
      proc.sendLine({
        id: 'par-1',
        type: 'prompt',
        message: 'PARALLEL_TOOL_TEST: call catalog_ping twice in parallel',
      });
    },
    waitForDone: proc =>
      proc.waitFor(events => events.some(e => e.type === 'agent_end'), {
        timeoutMs: 45_000,
        label: 'pi parallel tools agent_end',
      }),
    assertFinalReply: (events, stderr) => {
      assert.ok(
        events.some(e => e.type === 'response' && e.id === 'par-1' && e.success === true),
        `expected successful prompt response, got: ${JSON.stringify(events)}\nSTDERR:\n${stderr}`,
      );
      assert.match(
        JSON.stringify(events),
        /PARALLEL_TOOLS_OK/,
        `expected PARALLEL_TOOLS_OK in pi events, got: ${JSON.stringify(events)}`,
      );
    },
  },
};

export async function assertParallelToolCalling({
  harness,
  image = ensureHarnessImage(harness),
  mode,
  mcpDelayMs = DEFAULT_MCP_DELAY_MS,
}) {
  const cfg = HARNESS_CONFIGS[harness];
  assert.ok(cfg, `Unsupported harness for parallel tool-calling conformance: ${harness}`);

  await withMockNetwork(
    async ({ networkContainer, modelUrl, modelRootUrl, mcpUrl, readRequests }) => {
      const dirs = prepareConfigAndData({
        session: cfg.buildSession({ modelUrl, modelRootUrl, mcpUrl }),
      });

      const proc = startHarnessSession({
        image,
        networkContainer,
        mode: mode || cfg.mode,
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
        dataTmpfs: cfg.dataTmpfs,
      });

      try {
        cfg.sendPrompt(proc);
        const done = await cfg.waitForDone(proc);
        cfg.assertFinalReply(done.events, done.stderr);

        const reqs = readRequests();
        const toolCalls = reqs
          .filter(r => r.server === 'mcp')
          .map(r => {
            let parsed = {};
            try {
              parsed = r.body ? JSON.parse(r.body) : {};
            } catch {
              // Ignore non-JSON bodies
            }
            return { req: r, parsed };
          })
          .filter(({ parsed }) => parsed.method === 'tools/call');

        assert.equal(
          toolCalls.length,
          2,
          `[${harness}] expected exactly 2 MCP tools/call requests, got ${toolCalls.length}: ${JSON.stringify(toolCalls)}`,
        );

        const ids = toolCalls.map(({ parsed }) => String(parsed.params?.arguments?.id ?? '')).sort();
        assert.deepEqual(
          ids,
          ['1', '2'],
          `[${harness}] expected tool call arguments id="1" and id="2", got ${JSON.stringify(ids)}`,
        );

        const [c1, c2] = toolCalls.map(({ req }) => ({
          start: req.started_at_ms,
          end: req.finished_at_ms,
        }));
        assert.equal(typeof c1.start, 'number', `[${harness}] missing started_at_ms on call 1`);
        assert.equal(typeof c1.end, 'number', `[${harness}] missing finished_at_ms on call 1`);
        assert.equal(typeof c2.start, 'number', `[${harness}] missing started_at_ms on call 2`);
        assert.equal(typeof c2.end, 'number', `[${harness}] missing finished_at_ms on call 2`);

        const overlapMs = Math.min(c1.end, c2.end) - Math.max(c1.start, c2.start);
        assert.ok(
          Math.max(c1.start, c2.start) < Math.min(c1.end, c2.end),
          `[${harness}] expected concurrent MCP tool calls to overlap (delay=${mcpDelayMs}ms), ` +
            `but got call1=[${c1.start}..${c1.end}], call2=[${c2.start}..${c2.end}] (overlap=${overlapMs}ms)`,
        );
      } finally {
        await proc.close();
        dirs.cleanup();
      }
    },
    { mcpDelayMs },
  );
}

function selectedHarnesses() {
  if (process.env.AP_PARALLEL_HARNESS) {
    return [process.env.AP_PARALLEL_HARNESS.trim()].filter(Boolean);
  }
  if (process.env.AP_PARALLEL_HARNESSES) {
    return process.env.AP_PARALLEL_HARNESSES.split(',')
      .map(s => s.trim())
      .filter(Boolean);
  }
  return ['claude', 'codex', 'pi'];
}

for (const harness of selectedHarnesses()) {
  if (!HARNESS_CONFIGS[harness]) {
    test(`${harness} harness parallel tool-calling conformance (not applicable)`, { skip: true }, () => {});
    continue;
  }
  const image = ensureHarnessImage(harness);
  test(`${harness} harness executes concurrent MCP tool calls in parallel`, async () => {
    await assertParallelToolCalling({ harness, image });
  });
}
