import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const image = ensureHarnessImage('claude');

test('claude harness executes multi-turn stream-json against loopback model gateway', async () => {
  await withMockNetwork(async ({ networkContainer, modelRootUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: modelRootUrl,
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
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'Say hello' },
      });

      const turn1 = await proc.waitFor(
        events => events.some(e => e.type === 'result'),
        { timeoutMs: 45_000, label: 'claude turn 1 result' },
      );

      const result1 = turn1.events.find(e => e.type === 'result');
      assert.equal(
        result1.is_error,
        false,
        `expected non-error result on turn 1, got: ${JSON.stringify(result1)}\nSTDERR:\n${turn1.stderr}`,
      );
      assert.match(
        String(result1.result || ''),
        /HARNESS_INTEGRATION_OK/,
        `expected mock reply in turn 1 result, got: ${JSON.stringify(result1)}`,
      );

      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'Follow up turn' },
      });

      const turn2 = await proc.waitFor(
        events => events.filter(e => e.type === 'result').length >= 2,
        { timeoutMs: 45_000, label: 'claude turn 2 result' },
      );

      const results = turn2.events.filter(e => e.type === 'result');
      assert.equal(results.length, 2);
      assert.equal(results[1].is_error, false);

      const modelRequests = readRequests().filter(
        r => r.server === 'model' && r.url.split('?')[0].endsWith('/messages'),
      );
      assert.ok(
        modelRequests.length >= 2,
        `expected at least 2 POST /v1/messages calls, got ${modelRequests.length}`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('claude harness rejects non-loopback model_url and exits non-zero immediately', async () => {
  await withMockNetwork(async ({ networkContainer }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: 'https://api.anthropic.com',
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      const exitInfo = await proc.waitForExit(15_000);
      assert.notEqual(exitInfo.code, 0, 'expected non-zero exit for non-loopback model_url');
      assert.match(proc.stderr, /loopback/i);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('claude harness fences cancelled and mid-turn steered output using invocation IDs + idle barrier (BUG-014, BUG-020)', async () => {
  await withMockNetwork(async ({ networkContainer, modelRootUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: modelRootUrl,
        project: 'scratch',
        thinking_level: 'low',
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      proc.sendLine({
        type: 'user',
        ap_invocation_id: 'inv-1',
        message: { role: 'user', content: 'SLOW_STREAM: essay about steam locomotives' },
      });

      await proc.waitFor(
        events => events.some(e => JSON.stringify(e).includes('TURN1_CHUNK_01')),
        { timeoutMs: 25_000, label: 'claude turn 1 first slow chunk' },
      );

      proc.sendLine({ type: 'ap_cancel', ap_invocation_id: 'inv-1' });
      proc.sendLine({
        type: 'user',
        ap_invocation_id: 'inv-2',
        message: { role: 'user', content: 'Reply with AFTER_CANCEL_OK' },
      });

      const turn2 = await proc.waitFor(
        events => events.some(e => e.type === 'result' && e.ap_invocation_id === 'inv-2'),
        { timeoutMs: 30_000, label: 'claude turn 2 fenced result after cancel' },
      );

      const inv2Events = turn2.events.filter(e => e.ap_invocation_id === 'inv-2');
      const inv2Text = JSON.stringify(inv2Events);
      assert.match(inv2Text, /AFTER_CANCEL_OK/, `expected AFTER_CANCEL_OK in inv-2, got: ${inv2Text}`);
      assert.doesNotMatch(inv2Text, /TURN1_CHUNK_/, `Turn 1 output bled into inv-2: ${inv2Text}`);

      proc.sendLine({
        type: 'user',
        ap_invocation_id: 'inv-3',
        message: { role: 'user', content: 'SLOW_STREAM: ocean currents' },
      });
      await proc.waitFor(
        events => events.some(e => e.ap_invocation_id === 'inv-3' && JSON.stringify(e).includes('TURN1_CHUNK_01')),
        { timeoutMs: 25_000, label: 'claude turn 3 first slow chunk' },
      );

      proc.sendLine({
        type: 'user',
        ap_invocation_id: 'inv-4',
        message: { role: 'user', content: 'Reply with STEER_FOLLOWUP_OK' },
      });

      const turn4 = await proc.waitFor(
        events => events.some(e => e.type === 'result' && e.ap_invocation_id === 'inv-4'),
        { timeoutMs: 30_000, label: 'claude turn 4 fenced result after mid-turn steer' },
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

test('claude harness delivers inline 1x1 PNG vision image attachments as multimodal image content blocks (BUG-008)', async () => {
  const png1x1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
  await withMockNetwork(async ({ networkContainer, modelRootUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: modelRootUrl,
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      proc.sendLine({
        type: 'user',
        message: {
          role: 'user',
          content: [
            { type: 'text', text: 'What color is the attached image?' },
            { type: 'image', source: { type: 'base64', media_type: 'image/png', data: png1x1 } },
          ],
        },
      });

      const turn = await proc.waitFor(
        events => events.some(e => e.type === 'result'),
        { timeoutMs: 30_000, label: 'claude vision turn result' },
      );
      const res = turn.events.find(e => e.type === 'result');
      assert.equal(res.is_error, false);

      const modelRequests = readRequests().filter(
        r => r.server === 'model' && r.url.split('?')[0].endsWith('/messages'),
      );
      assert.ok(modelRequests.length >= 1, 'expected at least 1 /v1/messages request');
      const body = JSON.parse(modelRequests[0].body);
      const userMessages = (body.messages || []).filter(m => m.role === 'user');
      const allBlocks = userMessages.flatMap(m => (Array.isArray(m.content) ? m.content : []));
      const imageBlock = allBlocks.find(b => b?.type === 'image');
      assert.ok(imageBlock, `expected image content block in upstream Anthropic request, got: ${JSON.stringify(userMessages)}`);
      assert.equal(imageBlock.source?.type, 'base64');
      assert.equal(imageBlock.source?.media_type, 'image/png');
      assert.equal(imageBlock.source?.data, png1x1);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('claude harness injects AGENTS.md, template skills, and registers declared MCP tools (BUG-018, BUG-019)', async () => {
  await withMockNetwork(async ({ networkContainer, modelRootUrl, mcpUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: modelRootUrl,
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
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'List your instructions and tools' },
      });
      await proc.waitFor(
        events => events.some(e => e.type === 'result'),
        { timeoutMs: 30_000, label: 'claude template context turn result' },
      );

      const reqs = readRequests();
      const mcpReqs = reqs.filter(r => r.server === 'mcp' && r.url === '/mcp/catalog');
      assert.ok(mcpReqs.length >= 1, `expected MCP discovery calls to /mcp/catalog, got ${mcpReqs.length}`);

      const modelReqs = reqs.filter(r => r.server === 'model' && r.url.split('?')[0].endsWith('/messages'));
      assert.ok(modelReqs.length >= 1, 'expected at least 1 /v1/messages call');
      const body = JSON.parse(modelReqs[0].body);
      const systemText = JSON.stringify(body.system || '');
      const fullTurn1 = JSON.stringify(body);
      assert.ok(systemText.includes('GTD_AGENTS_CANARY_ALPHA'), `expected AGENTS.md in system prompt, got: ${systemText.slice(0, 500)}`);
      assert.ok(systemText.includes('RUNTIME_BRIEF_CANARY_421'), `expected runtime-env.md in system prompt, got: ${systemText.slice(0, 500)}`);
      assert.equal(
        fullTurn1.includes('<template_skills>'),
        false,
        'initial request must not dump redundant <template_skills> block',
      );
      assert.equal(
        fullTurn1.includes('GTD_SKILL_BODY_CANARY_GAMMA'),
        false,
        'initial request must not inject full SKILL.md body before invocation',
      );
      assert.ok(
        fullTurn1.includes('GTD_SKILL_CANARY_BETA'),
        'expected native skill name/description discovery in initial upstream model request',
      );
      const toolNames = (body.tools || []).map(t => t.name);
      assert.ok(
        toolNames.includes('mcp__catalog__catalog_ping'),
        `expected mcp__catalog__catalog_ping in tools, got: ${JSON.stringify(toolNames)}`,
      );

      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: '/ap:gtd-review' },
      });
      await proc.waitFor(
        events => events.filter(e => e.type === 'result').length >= 2,
        { timeoutMs: 30_000, label: 'claude skill invocation turn result' },
      );

      const afterSkillReqs = readRequests().filter(
        r => r.server === 'model' && r.url.split('?')[0].endsWith('/messages'),
      );
      assert.ok(afterSkillReqs.length >= 2, `expected at least 2 /v1/messages calls, got ${afterSkillReqs.length}`);
      assert.ok(
        afterSkillReqs[afterSkillReqs.length - 1].body.includes('GTD_SKILL_BODY_CANARY_GAMMA'),
        'expected /ap:gtd-review invocation to load full SKILL.md body on demand',
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('claude harness supports mid-session model switching via set_model control_request (BUG-022)', async () => {
  await withMockNetwork(async ({ networkContainer, modelRootUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-haiku-5-5',
        model_url: modelRootUrl,
      },
    });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataTmpfs: '/data:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700',
    });

    try {
      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Turn 1 on haiku' } });
      await proc.waitFor(
        events => events.some(e => e.type === 'result'),
        { timeoutMs: 30_000, label: 'claude turn 1 before model switch' },
      );

      proc.sendLine({
        type: 'control_request',
        request_id: 'sw-claude-1',
        request: { subtype: 'set_model', model: 'claude-opus-5-5' },
      });
      await proc.waitFor(
        events => events.some(e => e.type === 'control_response' && e.response?.request_id === 'sw-claude-1'),
        { timeoutMs: 15_000, label: 'claude set_model control_response' },
      );

      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Turn 2 on opus' } });
      await proc.waitFor(
        events => events.filter(e => e.type === 'result').length >= 2,
        { timeoutMs: 30_000, label: 'claude turn 2 after model switch' },
      );

      const modelReqs = readRequests().filter(
        r => r.server === 'model' && r.url.split('?')[0].endsWith('/messages'),
      );
      assert.ok(modelReqs.length >= 2, `expected at least 2 /v1/messages calls, got ${modelReqs.length}`);
      assert.equal(JSON.parse(modelReqs[0].body).model, 'claude-haiku-5-5');
      assert.equal(JSON.parse(modelReqs[1].body).model, 'claude-opus-5-5');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('claude harness rejects concurrent second writer on /data via exclusive flock', async () => {
  await withMockNetwork(async ({ networkContainer, modelRootUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'claude-sonnet-4-5',
        model_url: modelRootUrl,
      },
    });

    const first = startHarnessSession({
      image,
      networkContainer,
      mode: 'stream-json',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
    });

    try {
      first.sendLine({ type: 'user', message: { role: 'user', content: 'Hold lock' } });
      await first.waitFor(
        events => events.some(e => e.type === 'result'),
        { timeoutMs: 30_000, label: 'first claude turn holding /data lock' },
      );

      const second = startHarnessSession({
        image,
        networkContainer,
        mode: 'stream-json',
        configDir: dirs.configDir,
        dataDir: dirs.dataDir,
      });
      try {
        const exitInfo = await second.waitForExit(15_000);
        assert.notEqual(exitInfo.code, 0, 'expected second writer on /data to exit non-zero');
        assert.match(second.stderr, /another Claude process is writing to \/data/);
      } finally {
        await second.close();
      }
    } finally {
      await first.close();
      dirs.cleanup();
    }
  });
});
