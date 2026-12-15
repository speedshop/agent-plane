import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const image = ensureHarnessImage('pi');

test('pi harness executes multi-turn rpc and enforces blocked RPC commands against loopback model & MCP gateways', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        mcp_url: mcpUrl,
        mcp_servers: ['catalog'],
        project: 'agent-plane',
        repository: 'speedshop/agent-plane',
        thinking_level: 'medium',
      },
      agentsMd: 'Always reply concisely.',
      skills: {
        demo: '---\nname: demo\ndescription: Demo skill\n---\n# Demo\n',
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
      // Blocked RPC command must be rejected by launch.mjs without crashing Pi
      proc.sendLine({ id: 'blk-1', type: 'switch_session' });
      const blk = await proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === 'blk-1'),
        { timeoutMs: 20_000, label: 'blocked RPC command response' },
      );
      const blkResp = blk.events.find(e => e.type === 'response' && e.id === 'blk-1');
      assert.equal(blkResp.success, false);
      assert.match(String(blkResp.error || ''), /disabled/i);

      // Turn 1
      proc.sendLine({ id: 'req-1', type: 'prompt', message: 'Say hello' });
      const turn1 = await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 45_000, label: 'pi turn 1 agent_end' },
      );
      assert.ok(
        turn1.events.some(e => e.type === 'response' && e.id === 'req-1' && e.success === true),
        `expected successful prompt response, got: ${JSON.stringify(turn1.events)}`,
      );
      const turn1Text = JSON.stringify(turn1.events);
      assert.match(turn1Text, /HARNESS_INTEGRATION_OK/);

      // Turn 2
      proc.sendLine({ id: 'req-2', type: 'prompt', message: 'Follow up turn' });
      const turn2 = await proc.waitFor(
        events => events.filter(e => e.type === 'agent_end').length >= 2,
        { timeoutMs: 45_000, label: 'pi turn 2 agent_end' },
      );
      assert.equal(turn2.events.filter(e => e.type === 'agent_end').length, 2);

      const reqs = readRequests();
      const modelRequests = reqs.filter(r => r.server === 'model' && r.url.endsWith('/chat/completions'));
      assert.ok(
        modelRequests.length >= 2,
        `expected at least 2 POST /v1/chat/completions calls, got ${modelRequests.length}`,
      );
      const mcpRequests = reqs.filter(r => r.server === 'mcp');
      assert.ok(mcpRequests.length >= 1, 'expected Pi to discover tools from mock MCP server');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
