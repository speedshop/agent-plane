import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  ensureHarnessImage,
  prepareConfigAndData,
  startHarnessSession,
  withMockNetwork,
} from './lib/container_harness.mjs';

const image = ensureHarnessImage('agy');

test('agy harness image installs executable agy binary and validates session config', async () => {
  const res = spawnSync(
    'docker',
    ['run', '--rm', '--network=none', '--entrypoint', '/usr/local/bin/agy', image, '--help'],
    { encoding: 'utf8' },
  );
  assert.equal(res.status, 0, `agy --help exited with ${res.status}: ${res.stderr}`);
  const helpOut = `${res.stdout || ''}\n${res.stderr || ''}`;
  assert.match(helpOut, /--dangerously-skip-permissions/);
  assert.match(helpOut, /--input-format/);
  assert.match(helpOut, /--output-format/);
  assert.match(helpOut, /--settings/);
  assert.match(helpOut, /--effort/);
});

test('agy harness rejects non-loopback model_url and exits non-zero immediately', async () => {
  await withMockNetwork(async ({ networkContainer }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
        model_url: 'https://example.com/v1',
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
      const exitInfo = await proc.waitForExit(15_000);
      assert.notEqual(exitInfo.code, 0, 'expected non-zero exit for non-loopback model_url');
      assert.match(proc.stderr, /loopback/i);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness launches cleanly in rpc mode with AGENTS.md, skills, thinking_level, and MCP config', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl, mcpUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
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
      // Close stdin cleanly so agy parses all flags/settings/MCP config and exits without hanging.
      // Any unknown flag or broken settings.json/mcp_config.json causes an immediate flag/config error.
      proc.endInput();
      const exitInfo = await proc.waitForExit(20_000);
      assert.doesNotMatch(
        proc.stderr,
        /flag provided but not defined|unknown flag|unexpected argument|invalid settings|Cannot start hosted agy/i,
        `agy rejected launcher flags or config:\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`,
      );
      assert.notEqual(exitInfo.code, 2, `agy exited with usage error (2):\n${proc.stderr}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness in rpc mode catches child failures, emits structured error + invocation_complete, and stays alive without 410 crash (BUG-007)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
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
      // Turn 1: agy has no Google OAuth credentials in the isolated container and will exit non-zero.
      // The launcher must catch this, emit structured error + invocation_complete, and stay alive.
      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Say hello' } });
      const turn1 = await proc.waitFor(
        events => events.some(e => e.type === 'invocation_complete' || e.type === 'turn.failed'),
        { timeoutMs: 20_000, label: 'agy structured error + completion on child failure' },
      );

      assert.ok(
        turn1.events.some(e => e.type === 'error' && /auth|exited/i.test(String(e.message || ''))),
        `expected descriptive error event, got: ${JSON.stringify(turn1.events)}`,
      );
      assert.ok(
        turn1.events.some(e => e.type === 'invocation_complete'),
        `expected invocation_complete event, got: ${JSON.stringify(turn1.events)}`,
      );

      // Process must still be alive (not crashed with HTTP 410) until stdin closes cleanly.
      proc.endInput();
      const exitInfo = await proc.waitForExit(10_000);
      assert.equal(exitInfo.code, 0, `expected clean exit 0 after stdin EOF, got ${JSON.stringify(exitInfo)}`);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness forwards per-turn thinking_level, retries once without --effort when model rejects it, and remembers modelsWithoutEffort (BUG-001)', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-3.8-flash',
        model_url: modelUrl,
        thinking_level: 'medium',
      },
    });

    const stubAgyPath = path.join(dirs.root, 'stub-agy');
    const invocationsPath = path.join(dirs.dataDir, 'agy-invocations.ndjson');
    fs.writeFileSync(invocationsPath, '', { mode: 0o666 });
    fs.chmodSync(invocationsPath, 0o666);
    const stubAgyScript = `#!/usr/bin/env node
import { appendFileSync, chmodSync } from 'node:fs';

const args = process.argv.slice(2);
appendFileSync('/data/agy-invocations.ndjson', JSON.stringify(args) + '\\n');
try { chmodSync('/data/agy-invocations.ndjson', 0o666); } catch {}

const modelIdx = args.indexOf('--model');
const effortIdx = args.indexOf('--effort');
const model = modelIdx >= 0 ? args[modelIdx + 1] : '';
const effort = effortIdx >= 0 ? args[effortIdx + 1] : null;

if (model === 'gemini-3.8-flash' && effort !== null) {
  process.stdout.write(JSON.stringify({
    event: 'error',
    message: \`invalid model selection (--model "\${model}" --effort "\${effort}"): --effort is not supported for model "\${model}"\`,
  }) + '\\n');
  process.stdout.write(JSON.stringify({ event: 'result', result: {} }) + '\\n');
  process.exit(0);
}

process.stdin.resume();
process.stdin.on('end', () => {
  process.stdout.write(JSON.stringify({
    event: 'result',
    result: {
      conversation_id: 'conv-effort-test',
      response: \`OK:\${model}:\${effort ?? 'no-effort'}\`,
    },
  }) + '\\n');
  process.exit(0);
});
`;
    fs.writeFileSync(stubAgyPath, stubAgyScript, { mode: 0o755 });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      // Turn 1: thinking_level "low" overrides session "medium"; gemini-3.8-flash rejects --effort,
      // so launcher must retry once without --effort and succeed without emitting an error event.
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'Turn 1' },
        thinking_level: 'low',
      });
      const turn1 = await proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= 1,
        { timeoutMs: 20_000, label: 'agy turn 1 completion after retry without --effort' },
      );

      assert.equal(
        turn1.events.some(e => e.type === 'error'),
        false,
        `expected no error event when retry without --effort succeeds, got: ${JSON.stringify(turn1.events)}`,
      );
      assert.ok(
        turn1.events.some(e => e.type === 'text_delta' && e.text === 'OK:gemini-3.8-flash:no-effort'),
        `expected successful text_delta after retry, got: ${JSON.stringify(turn1.events)}`,
      );
      const turn1Complete = turn1.events.find(e => e.type === 'invocation_complete');
      assert.notEqual(turn1Complete?.status, 'failed');

      // Turn 2: same model with thinking_level "high" must skip --effort immediately (cached in modelsWithoutEffort).
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'Turn 2' },
        thinking_level: 'high',
      });
      const turn2 = await proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= 2,
        { timeoutMs: 20_000, label: 'agy turn 2 completion using cached modelsWithoutEffort' },
      );
      assert.equal(
        turn2.events.some(e => e.type === 'error'),
        false,
        `expected no error event on turn 2, got: ${JSON.stringify(turn2.events)}`,
      );

      // Turn 3: switching to a model that supports --effort must pass --effort high.
      proc.sendLine({ type: 'set_model', id: 'm1', model: 'gemini-4-neon' });
      proc.sendLine({
        type: 'user',
        message: { role: 'user', content: 'Turn 3' },
        thinking_level: 'high',
      });
      const turn3 = await proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= 3,
        { timeoutMs: 20_000, label: 'agy turn 3 completion with model supporting --effort' },
      );
      assert.ok(
        turn3.events.some(e => e.type === 'text_delta' && e.text === 'OK:gemini-4-neon:high'),
        `expected gemini-4-neon turn to run with --effort high, got: ${JSON.stringify(turn3.events)}`,
      );

      proc.endInput();
      const exitInfo = await proc.waitForExit(10_000);
      assert.equal(exitInfo.code, 0, `expected clean exit 0, got ${JSON.stringify(exitInfo)}`);

      const invocations = fs
        .readFileSync(path.join(dirs.dataDir, 'agy-invocations.ndjson'), 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line));

      assert.equal(invocations.length, 4, `expected 4 agy spawns (1 failed + 1 retry + 1 cached + 1 new model), got ${JSON.stringify(invocations)}`);
      // Invocation 1: Turn 1 initial attempt with overridden thinking_level "low"
      assert.equal(invocations[0][invocations[0].indexOf('--effort') + 1], 'low');
      // Invocation 2: Turn 1 retry without --effort
      assert.equal(invocations[1].includes('--effort'), false);
      // Invocation 3: Turn 2 skips --effort on first try
      assert.equal(invocations[2].includes('--effort'), false);
      // Invocation 4: Turn 3 with gemini-4-neon passes --effort high
      assert.equal(invocations[3][invocations[3].indexOf('--model') + 1], 'gemini-4-neon');
      assert.equal(invocations[3][invocations[3].indexOf('--effort') + 1], 'high');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
