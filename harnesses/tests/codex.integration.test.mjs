import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const image = ensureHarnessImage('codex');

test('codex harness executes multi-turn rpc (exec + exec resume) against loopback model & MCP gateways', async () => {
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
      proc.sendLine({ message: 'Say hello', thinking_level: 'low' });
      const turn1 = await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' || e.type === 'turn.failed'),
        { timeoutMs: 45_000, label: 'codex turn 1 completion' },
      );

      assert.ok(
        turn1.events.some(e => e.type === 'thread.started' && typeof e.thread_id === 'string'),
        `expected thread.started event, got: ${JSON.stringify(turn1.events)}`,
      );
      assert.ok(
        turn1.events.some(e => e.type === 'turn.completed'),
        `expected turn.completed on turn 1, got: ${JSON.stringify(turn1.events)}\nSTDERR:\n${turn1.stderr}`,
      );
      assert.ok(
        turn1.events.some(
          e =>
            e.type === 'item.completed' &&
            e.item?.type === 'agent_message' &&
            String(e.item?.text || '').includes('HARNESS_INTEGRATION_OK'),
        ),
        `expected assistant message containing mock reply, got: ${JSON.stringify(turn1.events)}`,
      );

      const completedBeforeTurn2 = proc.events.filter(e => e.type === 'turn.completed').length;
      proc.sendLine({ message: 'Follow up turn', thinking_level: 'medium' });
      const turn2 = await proc.waitFor(
        events =>
          events.filter(e => e.type === 'turn.completed').length > completedBeforeTurn2 ||
          events.some(e => e.type === 'turn.failed'),
        { timeoutMs: 45_000, label: 'codex turn 2 (resume) completion' },
      );

      assert.equal(
        turn2.events.filter(e => e.type === 'turn.completed').length,
        2,
        `expected 2 turn.completed events across exec + resume, got: ${JSON.stringify(turn2.events)}\nSTDERR:\n${turn2.stderr}`,
      );

      const modelRequests = readRequests().filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(
        modelRequests.length >= 2,
        `expected at least 2 POST /v1/responses calls, got ${modelRequests.length}`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('codex harness emits turn.failed instead of hanging when codex exits non-zero', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
      },
    });

    const lockHolderName = `ap-codex-lock-${process.pid}-${Date.now()}`;
    const lockHolder = spawn(
      'docker',
      [
        'run',
        '--rm',
        '--name',
        lockHolderName,
        '--network=none',
        '--entrypoint',
        '/usr/bin/flock',
        '-v',
        `${dirs.dataDir}:/data:rw`,
        image,
        '--exclusive',
        '/data/.codex.lock',
        'sleep',
        '30',
      ],
      { stdio: 'ignore' },
    );

    await new Promise(resolve => setTimeout(resolve, 1000));

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
    });

    try {
      proc.sendLine({ message: 'Should fail cleanly' });
      const res = await proc.waitFor(
        events => events.some(e => e.type === 'turn.failed'),
        { timeoutMs: 15_000, label: 'synthesized turn.failed on non-zero exit' },
      );

      const failure = res.events.find(e => e.type === 'turn.failed');
      assert.ok(failure, 'expected turn.failed event');
      assert.match(
        String(failure.error?.message || ''),
        /active writer|exited with code 75/i,
        `expected descriptive failure message, got: ${JSON.stringify(failure)}`,
      );
    } finally {
      await proc.close();
      try {
        execFileSync('docker', ['rm', '-f', lockHolderName], { stdio: 'ignore' });
      } catch {
      }
      lockHolder.kill('SIGTERM');
      dirs.cleanup();
    }
  });
});

test('codex harness fences cancelled and mid-turn steered output with invocation IDs + idle barrier (BUG-014, BUG-020)', async () => {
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
      proc.sendLine({ type: 'prompt', ap_invocation_id: 'inv-1', message: 'SLOW_STREAM: steam locomotives' });
      await proc.waitFor(
        events => events.some(e => e.ap_invocation_id === 'inv-1' && e.type === 'turn.started'),
        { timeoutMs: 25_000, label: 'codex turn 1 started' },
      );

      proc.sendLine({ type: 'ap_cancel', ap_invocation_id: 'inv-1' });
      proc.sendLine({ type: 'prompt', ap_invocation_id: 'inv-2', message: 'Reply with AFTER_CANCEL_OK' });

      const turn2 = await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' && e.ap_invocation_id === 'inv-2'),
        { timeoutMs: 30_000, label: 'codex turn 2 fenced completion after cancel' },
      );

      const inv2Events = turn2.events.filter(e => e.ap_invocation_id === 'inv-2');
      const inv2Text = JSON.stringify(inv2Events);
      assert.match(inv2Text, /AFTER_CANCEL_OK/, `expected AFTER_CANCEL_OK in inv-2, got: ${inv2Text}`);
      assert.doesNotMatch(inv2Text, /TURN1_CHUNK_/, `Turn 1 output bled into inv-2: ${inv2Text}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('codex harness delivers inline 1x1 PNG vision image attachments via --image (BUG-008)', async () => {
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
        type: 'prompt',
        message: 'What color is the attached image?',
        images: [{ type: 'image', data: png1x1, mimeType: 'image/png' }],
      });

      await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' || e.type === 'turn.failed'),
        { timeoutMs: 30_000, label: 'codex vision turn completion' },
      );

      const modelRequests = readRequests().filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(modelRequests.length >= 1, 'expected at least 1 /v1/responses request');
      const serialized = modelRequests[0].body;
      assert.ok(
        serialized.includes('input_image') && serialized.includes('data:image/png;base64,'),
        `expected input_image block in upstream Codex Responses request, got: ${serialized.slice(0, 800)}`,
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('codex harness injects AGENTS.md, template skills, and discovers declared MCP server (BUG-018, BUG-019)', async () => {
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
      proc.sendLine({ type: 'prompt', message: 'List your instructions and tools' });
      await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' || e.type === 'turn.failed'),
        { timeoutMs: 30_000, label: 'codex template context turn completion' },
      );

      const reqs = readRequests();
      const mcpReqs = reqs.filter(r => r.server === 'mcp' && r.url === '/mcp/catalog');
      assert.ok(mcpReqs.length >= 1, `expected MCP discovery calls to /mcp/catalog, got ${mcpReqs.length}`);

      const modelReqs = reqs.filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(modelReqs.length >= 1, 'expected at least 1 /v1/responses call');
      const serialized = modelReqs[0].body;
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
        serialized.includes('<skills_instructions>') && serialized.includes('gtd-review'),
        'expected native skill discovery (<skills_instructions> with gtd-review) in initial upstream model request',
      );

      proc.sendLine({ type: 'prompt', message: 'Please run $gtd-review' });
      await proc.waitFor(
        events => events.filter(e => e.type === 'turn.completed' || e.type === 'turn.failed').length >= 2,
        { timeoutMs: 30_000, label: 'codex skill invocation turn completion' },
      );

      const afterSkillReqs = readRequests().filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(afterSkillReqs.length >= 2, `expected at least 2 /v1/responses calls, got ${afterSkillReqs.length}`);
      assert.ok(
        afterSkillReqs[afterSkillReqs.length - 1].body.includes('GTD_SKILL_BODY_CANARY_GAMMA'),
        'expected $gtd-review invocation to load full SKILL.md body on demand',
      );
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('codex harness supports mid-session model switching via set_model (BUG-022)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.1-terra',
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
      proc.sendLine({ type: 'prompt', message: 'Turn 1 on terra' });
      await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed'),
        { timeoutMs: 30_000, label: 'codex turn 1 before model switch' },
      );

      proc.sendLine({ id: 'sw-codex-1', type: 'set_model', model: 'gpt-6.3-astra' });
      await proc.waitFor(
        events => events.some(e => e.type === 'response' && e.id === 'sw-codex-1' && e.success === true),
        { timeoutMs: 10_000, label: 'codex set_model response' },
      );

      proc.sendLine({ type: 'prompt', message: 'Turn 2 on astra' });
      await proc.waitFor(
        events => events.filter(e => e.type === 'turn.completed').length >= 2,
        { timeoutMs: 30_000, label: 'codex turn 2 after model switch' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(modelReqs.length >= 2, `expected at least 2 /v1/responses calls, got ${modelReqs.length}`);
      assert.equal(JSON.parse(modelReqs[0].body).model, 'gpt-6.1-terra');
      assert.equal(JSON.parse(modelReqs[1].body).model, 'gpt-6.3-astra');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('codex harness passes non-standard thinking_level values (persistent, max) through to /v1/responses', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, readRequests }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gpt-6.3-astra',
        model_url: modelUrl,
        thinking_level: 'persistent',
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
      proc.sendLine({ type: 'prompt', message: 'Run with persistent mode' });
      await proc.waitFor(
        events => events.some(e => e.type === 'turn.completed' || e.type === 'turn.failed'),
        { timeoutMs: 30_000, label: 'codex persistent turn completion' },
      );

      proc.sendLine({ type: 'prompt', message: 'Run with max mode', thinking_level: 'max' });
      await proc.waitFor(
        events => events.filter(e => e.type === 'turn.completed').length >= 2 || events.some(e => e.type === 'turn.failed'),
        { timeoutMs: 30_000, label: 'codex max turn completion' },
      );

      const modelReqs = readRequests().filter(r => r.server === 'model' && r.url.endsWith('/responses'));
      assert.ok(modelReqs.length >= 2, `expected at least 2 /v1/responses calls, got ${modelReqs.length}`);
      const body1 = JSON.parse(modelReqs[0].body);
      const body2 = JSON.parse(modelReqs[1].body);
      assert.equal(body1.reasoning?.effort, 'disabled', `expected persistent mode reasoning.effort=disabled, got: ${JSON.stringify(body1.reasoning)}`);
      assert.ok(
        JSON.stringify(body1.input || []).includes('<persistent_mode>'),
        `expected <persistent_mode> instructions in persistent turn request`,
      );
      assert.equal(body2.reasoning?.effort, 'max', `expected reasoning.effort=max, got: ${JSON.stringify(body2.reasoning)}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
