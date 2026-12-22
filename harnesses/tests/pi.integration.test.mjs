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
      proc.sendLine({ id: 'blk-1', type: 'switch_session' });
      const blk = await proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === 'blk-1'),
        { timeoutMs: 20_000, label: 'blocked RPC command response' },
      );
      const blkResp = blk.events.find(e => e.type === 'response' && e.id === 'blk-1');
      assert.equal(blkResp.success, false);
      assert.match(String(blkResp.error || ''), /disabled/i);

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

test('pi harness routes Anthropic claude-sonnet-5-5 through clean /v1/messages without query params (BUG-006)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-5-5',
        model_url: modelUrl,
        project: 'scratch',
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
      proc.sendLine({ id: 'claude-1', type: 'prompt', message: 'Reply with OK' });
      const turn = await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 45_000, label: 'pi claude-sonnet-5-5 agent_end' },
      );
      assert.ok(
        turn.events.some(e => e.type === 'response' && e.id === 'claude-1' && e.success === true),
        `expected successful prompt response, got: ${JSON.stringify(turn.events)}`,
      );
      assert.match(JSON.stringify(turn.events), /HARNESS_INTEGRATION_OK/);

      const modelRequests = readRequests().filter(r => r.server === 'model');
      assert.ok(modelRequests.length >= 1, 'expected at least 1 model request');
      assert.equal(
        modelRequests[0].url,
        '/v1/messages',
        `expected exact /v1/messages without query string, got ${modelRequests[0].url}`,
      );
      const parsedBody = JSON.parse(modelRequests[0].body);
      assert.equal(parsedBody.model, 'claude-sonnet-5-5');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi harness fences cancelled and mid-turn steered output with invocation IDs + idle barrier (BUG-014, BUG-020)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        project: 'scratch',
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
      proc.sendLine({ id: 'slow-1', type: 'prompt', ap_invocation_id: 'inv-1', message: 'SLOW_STREAM: steam locomotives' });
      await proc.waitFor(
        events => events.some(e => JSON.stringify(e).includes('TURN1_CHUNK_01')),
        { timeoutMs: 25_000, label: 'pi turn 1 first slow chunk' },
      );

      proc.sendLine({ type: 'ap_cancel', ap_invocation_id: 'inv-1' });
      proc.sendLine({ id: 'after-2', type: 'prompt', ap_invocation_id: 'inv-2', message: 'Reply with AFTER_CANCEL_OK' });

      const turn2 = await proc.waitFor(
        events => events.some(e => e.type === 'agent_end' && e.ap_invocation_id === 'inv-2'),
        { timeoutMs: 30_000, label: 'pi turn 2 fenced agent_end after cancel' },
      );

      const inv2Events = turn2.events.filter(e => e.ap_invocation_id === 'inv-2');
      const inv2Text = JSON.stringify(inv2Events);
      assert.match(inv2Text, /AFTER_CANCEL_OK/, `expected AFTER_CANCEL_OK in inv-2, got: ${inv2Text}`);
      assert.doesNotMatch(inv2Text, /TURN1_CHUNK_/, `Turn 1 output bled into inv-2: ${inv2Text}`);

      proc.sendLine({ id: 'slow-3', type: 'prompt', ap_invocation_id: 'inv-3', message: 'SLOW_STREAM: ocean currents' });
      await proc.waitFor(
        events => events.some(e => e.ap_invocation_id === 'inv-3' && JSON.stringify(e).includes('TURN1_CHUNK_01')),
        { timeoutMs: 25_000, label: 'pi turn 3 first slow chunk' },
      );

      proc.sendLine({ id: 'steer-4', type: 'prompt', ap_invocation_id: 'inv-4', message: 'Reply with STEER_FOLLOWUP_OK' });
      const turn4 = await proc.waitFor(
        events => events.some(e => e.type === 'agent_end' && e.ap_invocation_id === 'inv-4'),
        { timeoutMs: 30_000, label: 'pi turn 4 fenced agent_end after steer' },
      );

      const inv4Events = turn4.events.filter(e => e.ap_invocation_id === 'inv-4');
      const inv4Text = JSON.stringify(inv4Events);
      assert.match(inv4Text, /STEER_FOLLOWUP_OK/, `expected STEER_FOLLOWUP_OK in inv-4, got: ${inv4Text}`);
      assert.doesNotMatch(inv4Text, /TURN1_CHUNK_/, `Turn 3 output bled into inv-4: ${inv4Text}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi harness delivers inline 1x1 PNG vision image attachments as multimodal image content blocks (BUG-008)', async () => {
  const png1x1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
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
      proc.sendLine({
        id: 'vision-1',
        type: 'prompt',
        message: 'What color is the attached image?',
        images: [{ type: 'image', data: png1x1, mimeType: 'image/png' }],
      });

      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 30_000, label: 'pi vision turn agent_end' },
      );

      const modelRequests = readRequests().filter(r => r.server === 'model');
      assert.ok(modelRequests.length >= 1, 'expected at least 1 model request');
      const body = JSON.parse(modelRequests[0].body);
      const userMessages = (body.messages || []).filter(m => m.role === 'user');
      const serialized = JSON.stringify(userMessages);
      assert.ok(
        serialized.includes('image_url') && serialized.includes(png1x1),
        `expected inline image_url with base64 PNG in upstream OpenAI request, got: ${serialized}`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi harness injects AGENTS.md, template skills, and registers declared MCP tools (BUG-018, BUG-019)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        mcp_url: mcpUrl,
        mcp_servers: ['catalog'],
        project: 'gtd',
      },
      agentsMd: 'GTD_AGENTS_CANARY_ALPHA',
      files: {
        'runtime-env.md': '<runtime_environment>\nRUNTIME_BRIEF_CANARY_421\n</runtime_environment>\n',
      },
      skills: {
        'gtd-review': '---\nname: gtd-review\ndescription: GTD_SKILL_CANARY_BETA\n---\n# GTD Review\n\nGTD_SKILL_BODY_CANARY_GAMMA\n',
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
      proc.sendLine({ id: 'ctx-1', type: 'prompt', message: 'List your instructions and tools' });
      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 30_000, label: 'pi template context turn agent_end' },
      );

      const reqs = readRequests();
      const mcpReqs = reqs.filter(r => r.server === 'mcp' && r.url === '/mcp/catalog');
      assert.ok(mcpReqs.length >= 1, `expected MCP discovery calls to /mcp/catalog, got ${mcpReqs.length}`);

      const modelReqs = reqs.filter(r => r.server === 'model');
      assert.ok(modelReqs.length >= 1, 'expected at least 1 model call');
      const body = JSON.parse(modelReqs[0].body);
      const serialized = JSON.stringify(body);
      assert.ok(serialized.includes('GTD_AGENTS_CANARY_ALPHA'), 'expected AGENTS.md in upstream request');
      assert.ok(serialized.includes('RUNTIME_BRIEF_CANARY_421'), 'expected runtime-env.md in upstream request');
      assert.equal(
        serialized.includes('<template_skills>'),
        false,
        'initial request must not dump redundant <template_skills> block',
      );
      assert.equal(
        serialized.includes('GTD_SKILL_BODY_CANARY_GAMMA'),
        false,
        'initial request must not inject full SKILL.md body before invocation',
      );
      assert.ok(
        serialized.includes('GTD_SKILL_CANARY_BETA'),
        'expected native skill name/description discovery in initial upstream model request',
      );
      const toolNames = (body.tools || []).map(t => t.function?.name || t.name);
      assert.ok(
        toolNames.includes('catalog_ping'),
        `expected catalog_ping in tools, got: ${JSON.stringify(toolNames)}`,
      );

      proc.sendLine({ id: 'ctx-2', type: 'prompt', message: '/skill:gtd-review' });
      await proc.waitFor(
        events => events.filter(e => e.type === 'agent_end').length >= 2,
        { timeoutMs: 30_000, label: 'pi skill invocation turn agent_end' },
      );

      const afterSkillReqs = readRequests().filter(r => r.server === 'model');
      assert.ok(afterSkillReqs.length >= 2, `expected at least 2 model calls, got ${afterSkillReqs.length}`);
      assert.ok(
        afterSkillReqs[afterSkillReqs.length - 1].body.includes('GTD_SKILL_BODY_CANARY_GAMMA'),
        'expected /skill:gtd-review invocation to load full SKILL.md body on demand',
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi harness supports mid-session model switching across OpenAI and Anthropic models (BUG-022)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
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
      proc.sendLine({ id: 'm1', type: 'prompt', message: 'Turn 1 on gpt' });
      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 30_000, label: 'pi turn 1 before model switch' },
      );

      proc.sendLine({ id: 'sw-1', type: 'set_model', provider: 'agent-plane', modelId: 'claude-haiku-5-5' });
      const sw = await proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === 'sw-1'),
        { timeoutMs: 15_000, label: 'pi set_model response' },
      );
      const swResp = sw.events.find(e => e.type === 'response' && e.id === 'sw-1');
      assert.equal(swResp.success, true, `expected set_model to succeed, got: ${JSON.stringify(swResp)}`);

      proc.sendLine({ id: 'm2', type: 'prompt', message: 'Turn 2 on claude' });
      await proc.waitFor(
        events => events.filter(e => e.type === 'agent_end').length >= 2,
        { timeoutMs: 30_000, label: 'pi turn 2 after model switch' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model');
      assert.ok(modelReqs.length >= 2, `expected at least 2 model requests, got ${modelReqs.length}`);
      assert.equal(modelReqs[0].url, '/v1/chat/completions');
      assert.equal(JSON.parse(modelReqs[0].body).model, 'gpt-6.3-astra');
      assert.equal(modelReqs[1].url, '/v1/messages');
      assert.equal(JSON.parse(modelReqs[1].body).model, 'claude-haiku-5-5');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('pi harness auto-loads read-only extensions from /config/extensions', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
      },
      files: {
        'extensions/01-canary.mjs': `
export default function canaryExtension(pi) {
  pi.on('before_agent_start', async (event) => ({
    systemPrompt: event.systemPrompt + '\\nPI_CONFIG_EXTENSION_CANARY_LOADED',
  }));
}
`,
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
      proc.sendLine({ id: 'ext-1', type: 'prompt', message: 'Check loaded extensions' });
      await proc.waitFor(
        events => events.some(e => e.type === 'agent_end'),
        { timeoutMs: 30_000, label: 'pi extension turn agent_end' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model');
      assert.ok(modelReqs.length >= 1, 'expected at least 1 model request');
      assert.ok(
        modelReqs[0].body.includes('PI_CONFIG_EXTENSION_CANARY_LOADED'),
        `expected /config/extensions/01-canary.mjs to run and inject canary into system prompt, got: ${modelReqs[0].body}`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
