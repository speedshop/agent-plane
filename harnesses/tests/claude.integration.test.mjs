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

      // Turn 2 on same stream-json process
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
