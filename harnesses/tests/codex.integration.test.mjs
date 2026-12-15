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
      // Turn 1: codex exec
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

      // Turn 2: codex exec resume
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

    // Hold /data/.codex.lock in a sidecar container so flock exits 75 immediately.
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

    // Wait briefly for lock file to appear.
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
        // Ignore
      }
      lockHolder.kill('SIGTERM');
      dirs.cleanup();
    }
  });
});
