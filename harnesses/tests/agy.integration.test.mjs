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
      assert.equal(invocations[0][invocations[0].indexOf('--effort') + 1], 'low');
      assert.equal(invocations[1].includes('--effort'), false);
      assert.equal(invocations[2].includes('--effort'), false);
      assert.equal(invocations[3][invocations[3].indexOf('--model') + 1], 'gemini-4-neon');
      assert.equal(invocations[3][invocations[3].indexOf('--effort') + 1], 'high');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness persists conversation ID and workDir across suspend -> wake without re-emitting prior thinking', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
        model_url: modelUrl,
      },
      files: {
        'runtime-env.md': '<runtime_environment>\nRUNTIME_BRIEF_CANARY_421\n</runtime_environment>\n',
      },
      skills: { demo: '# Demo\n' },
    });
    const skillDir = path.join(dirs.configDir, 'skills', 'demo');
    fs.chmodSync(skillDir, 0o555);

    const stubAgyPath = path.join(dirs.root, 'stub-agy-persist');
    const invocationsPath = path.join(dirs.dataDir, 'agy-persist-invocations.ndjson');
    fs.writeFileSync(invocationsPath, '', { mode: 0o666 });
    fs.chmodSync(invocationsPath, 0o666);

    const stubScript = `#!/usr/bin/env node
import { appendFileSync, chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const convIdx = args.indexOf('--conversation');
const resumedConv = convIdx >= 0 ? args[convIdx + 1] : null;
const convId = resumedConv || 'conv-persist-123';

appendFileSync('/data/agy-persist-invocations.ndjson', JSON.stringify({ cwd: process.cwd(), args, resumedConv }) + '\\n');
try { chmodSync('/data/agy-persist-invocations.ndjson', 0o666); } catch {}

const transcriptDir = join(process.env.HOME, '.gemini', 'antigravity-cli', 'brain', convId, '.system_generated', 'logs');
mkdirSync(transcriptDir, { recursive: true });
const transcriptPath = join(transcriptDir, 'transcript.jsonl');

process.stdin.resume();
let body = '';
process.stdin.on('data', c => { body += c.toString('utf8'); });
process.stdin.on('end', () => {
  if (!resumedConv) {
    writeFileSync(transcriptPath, JSON.stringify({ step_index: 1, type: 'PLANNER_RESPONSE', thinking: 'Turn 1 thought.' }) + '\\n');
  } else {
    appendFileSync(transcriptPath, JSON.stringify({ step_index: 2, type: 'PLANNER_RESPONSE', thinking: 'Turn 2 thought.' }) + '\\n');
  }
  process.stdout.write(JSON.stringify({
    event: 'result',
    result: { conversation_id: convId, response: resumedConv ? 'RESUMED_OK' : 'FIRST_OK' },
  }) + '\\n');
  process.exit(0);
});
`;
    fs.writeFileSync(stubAgyPath, stubScript, { mode: 0o755 });

    const proc1 = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      proc1.sendLine({ type: 'user', message: { role: 'user', content: 'Remember secret 42' } });
      await proc1.waitFor(
        events => events.some(e => e.type === 'invocation_complete'),
        { timeoutMs: 20_000, label: 'agy turn 1 before suspend' },
      );
      proc1.endInput();
      await proc1.waitForExit(10_000);
    } finally {
      await proc1.close();
    }

    const proc2 = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      proc2.sendLine({ type: 'user', message: { role: 'user', content: 'What was the secret?' } });
      const turn2 = await proc2.waitFor(
        events => events.some(e => e.type === 'invocation_complete'),
        { timeoutMs: 20_000, label: 'agy turn 2 after wake' },
      );

      assert.ok(
        turn2.events.some(e => e.type === 'text_delta' && e.text === 'RESUMED_OK'),
        `expected resumed response, got: ${JSON.stringify(turn2.events)}`,
      );
      const thoughts = turn2.events.filter(e => e.type === 'thinking_delta').map(e => e.text);
      assert.deepEqual(thoughts, ['Turn 2 thought.'], 'must not re-emit Turn 1 historical thinking on wake');

      proc2.endInput();
      await proc2.waitForExit(10_000);

      const invocations = fs
        .readFileSync(invocationsPath, 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line));

      assert.equal(invocations.length, 2);
      assert.equal(invocations[0].resumedConv, null);
      assert.equal(invocations[1].resumedConv, 'conv-persist-123');
      assert.equal(invocations[0].cwd, '/data/agy/work');
      assert.equal(invocations[1].cwd, invocations[0].cwd);
    } finally {
      await proc2.close();
      fs.chmodSync(skillDir, 0o755);
      dirs.cleanup();
    }
  });
});

test('agy harness allows read-only read_file for MCP schemas and installed skills while denying host and secret paths', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
        model_url: modelUrl,
      },
      files: {
        'runtime-env.md': '<runtime_environment>\nRUNTIME_BRIEF_CANARY_421\n</runtime_environment>\n',
      },
      skills: {
        demo: '---\nname: demo\ndescription: Demo skill\n---\n# Demo\n',
      },
    });

    const stubAgyPath = path.join(dirs.root, 'stub-agy-perms');
    const capturedPath = path.join(dirs.dataDir, 'captured-settings.json');
    fs.writeFileSync(capturedPath, '', { mode: 0o666 });
    fs.chmodSync(capturedPath, 0o666);

    const stubScript = `#!/usr/bin/env node
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';

const args = process.argv.slice(2);
const settingsIdx = args.indexOf('--settings');
const settingsPath = settingsIdx >= 0 ? args[settingsIdx + 1] : null;
const settings = settingsPath ? JSON.parse(readFileSync(settingsPath, 'utf8')) : null;
writeFileSync('/data/captured-settings.json', JSON.stringify(settings, null, 2));
try { chmodSync('/data/captured-settings.json', 0o666); } catch {}
process.stdin.resume();
process.stdin.on('end', () => {
  process.stdout.write(JSON.stringify({ event: 'result', result: { conversation_id: 'conv-perms', response: 'OK' } }) + '\\n');
  process.exit(0);
});
`;
    fs.writeFileSync(stubAgyPath, stubScript, { mode: 0o755 });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Check settings' } });
      await proc.waitFor(
        events => events.some(e => e.type === 'invocation_complete'),
        { timeoutMs: 20_000, label: 'agy settings capture' },
      );
      proc.endInput();
      await proc.waitForExit(10_000);

      const settings = JSON.parse(fs.readFileSync(capturedPath, 'utf8'));
      const deny = settings.permissions.deny;
      const allow = settings.permissions.allow;

      assert.equal(deny.includes('read_file(*)'), false, 'read_file(*) in deny would override allow rules');
      assert.ok(deny.includes('command(*)'));
      assert.ok(deny.includes('write_file(*)'));
      assert.ok(deny.includes('read_url(*)'));
      assert.ok(deny.includes('execute_url(*)'));
      assert.ok(deny.includes('download_url(*)'));

      const allowedMcpSchemas = '/data/agy/.gemini/antigravity-cli/mcp';
      const allowedSkills = '/data/agy/work/.agents/skills';
      assert.ok(allow.includes(`read_file(${allowedMcpSchemas})`), `expected allow rule for ${allowedMcpSchemas}, got: ${JSON.stringify(allow)}`);
      assert.ok(allow.includes(`read_file(${allowedSkills})`), `expected allow rule for ${allowedSkills}, got: ${JSON.stringify(allow)}`);

      for (const deniedPath of ['/config', '/agy-auth', '/workspace', '/work', '/etc', '/tmp', '/data/agy/.gemini/antigravity-cli/antigravity-oauth-token', '/data/agy/work/.agents/mcp_config.json']) {
        assert.ok(deny.includes(`read_file(${deniedPath})`), `expected deny rule for ${deniedPath}`);
      }

      const deniedReadPrefixes = deny
        .map(rule => /^read_file\((.+)\)$/.exec(rule)?.[1])
        .filter(Boolean);
      for (const allowedPath of [allowedMcpSchemas, allowedSkills]) {
        const shadowed = deniedReadPrefixes.some(prefix => allowedPath === prefix || allowedPath.startsWith(`${prefix}/`));
        assert.equal(shadowed, false, `${allowedPath} must not be shadowed by any read_file deny prefix`);
      }
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness expands explicit $skill invocations for disable-model-invocation skills without leaking them into uninvoked turns', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
        model_url: modelUrl,
      },
      files: {
        'runtime-env.md': '<runtime_environment>\nRUNTIME_BRIEF_CANARY_421\n</runtime_environment>\n',
      },
      skills: {
        retro: [
          '---',
          'name: retro',
          'description: "Conduct a retrospective on a coding session."',
          'disable-model-invocation: true',
          '---',
          '',
          'RETRO_UNIQUE_INSTRUCTION_MARKER: Analyze the session and suggest environment improvements.',
        ].join('\n'),
      },
    });

    const stubAgyPath = path.join(dirs.root, 'stub-agy-skills');
    const promptsPath = path.join(dirs.dataDir, 'agy-skill-prompts.ndjson');
    fs.writeFileSync(promptsPath, '', { mode: 0o666 });
    fs.chmodSync(promptsPath, 0o666);

    const stubScript = `#!/usr/bin/env node
import { appendFileSync, chmodSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

let body = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', c => { body += c; });
process.stdin.on('end', () => {
  const agentsMd = existsSync(join(process.cwd(), 'AGENTS.md')) ? readFileSync(join(process.cwd(), 'AGENTS.md'), 'utf8') : '';
  appendFileSync('/data/agy-skill-prompts.ndjson', JSON.stringify({ stdin: body.trim(), agentsMd }) + '\\n');
  try { chmodSync('/data/agy-skill-prompts.ndjson', 0o666); } catch {}
  process.stdout.write(JSON.stringify({ event: 'result', result: { conversation_id: 'conv-skill', response: 'OK' } }) + '\\n');
  process.exit(0);
});
`;
    fs.writeFileSync(stubAgyPath, stubScript, { mode: 0o755 });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Hello there' } });
      await proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= 1,
        { timeoutMs: 20_000, label: 'agy turn 1 without $retro' },
      );

      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Please run $retro on this session' } });
      await proc.waitFor(
        events => events.filter(e => e.type === 'invocation_complete').length >= 2,
        { timeoutMs: 20_000, label: 'agy turn 2 with $retro' },
      );

      proc.endInput();
      await proc.waitForExit(10_000);

      const turns = fs
        .readFileSync(promptsPath, 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line));

      assert.equal(turns.length, 2);
      assert.ok(turns[0].agentsMd.includes('RUNTIME_BRIEF_CANARY_421'), `expected runtime-env.md in agy AGENTS.md, got: ${turns[0].agentsMd}`);
      assert.equal(turns[0].agentsMd.includes('RETRO_UNIQUE_INSTRUCTION_MARKER'), false, 'disable-model-invocation skill must not be injected into AGENTS.md');
      assert.equal(turns[0].stdin.includes('RETRO_UNIQUE_INSTRUCTION_MARKER'), false, 'uninvoked turn must not include retro skill');
      assert.ok(turns[1].stdin.includes('RETRO_UNIQUE_INSTRUCTION_MARKER'), `expected $retro skill body in turn 2 prompt, got: ${turns[1].stdin}`);
      assert.ok(turns[1].stdin.includes('Please run $retro on this session'), 'original user prompt must be preserved');
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});

test('agy harness does not emit trailing thinking_delta after streamed final text_delta on result', async () => {
  await withMockNetwork(async ({ networkContainer, modelUrl }) => {
    const dirs = prepareConfigAndData({
      session: {
        session_id: crypto.randomUUID(),
        sandbox: false,
        model_id: 'gemini-4-neon',
        model_url: modelUrl,
      },
    });

    const stubAgyPath = path.join(dirs.root, 'stub-agy-trailing');
    const stubScript = `#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const convId = 'conv-trailing-1';
const transcriptDir = join(process.env.HOME, '.gemini', 'antigravity-cli', 'brain', convId, '.system_generated', 'logs');
mkdirSync(transcriptDir, { recursive: true });
const transcriptPath = join(transcriptDir, 'transcript.jsonl');

process.stdin.resume();
process.stdin.on('end', () => {
  process.stdout.write(JSON.stringify({ event: 'init', conversation_id: convId }) + '\\n');
  process.stdout.write(JSON.stringify({ event: 'step_update', step_update: { step_index: 1, state: 'RUNNING', text_delta: 'Final answer.' } }) + '\\n');
  setTimeout(() => {
    writeFileSync(transcriptPath, JSON.stringify({ step_index: 1, type: 'PLANNER_RESPONSE', thinking: 'Late flushed thought.' }) + '\\n');
    process.stdout.write(JSON.stringify({ event: 'result', result: { conversation_id: convId, status: 'OK', response: 'Final answer.' } }) + '\\n');
    process.exit(0);
  }, 50);
});
`;
    fs.writeFileSync(stubAgyPath, stubScript, { mode: 0o755 });

    const proc = startHarnessSession({
      image,
      networkContainer,
      mode: 'rpc',
      configDir: dirs.configDir,
      dataDir: dirs.dataDir,
      extraDockerArgs: ['-v', `${stubAgyPath}:/usr/local/bin/agy:ro`],
    });

    try {
      proc.sendLine({ type: 'user', message: { role: 'user', content: 'Say hi' } });
      const turn = await proc.waitFor(
        events => events.some(e => e.type === 'invocation_complete'),
        { timeoutMs: 20_000, label: 'agy turn completion' },
      );

      const lastTextIdx = turn.events.findLastIndex(e => e.event === 'step_update' && e.step_update?.text_delta);
      const trailingThoughts = turn.events.slice(lastTextIdx + 1).filter(e => e.type === 'thinking_delta');
      assert.deepEqual(trailingThoughts, [], `must not emit trailing thinking_delta after final text_delta, got: ${JSON.stringify(turn.events)}`);

      proc.endInput();
      await proc.waitForExit(10_000);
    } finally {
      await proc.close();
      dirs.cleanup();
    }
  });
});
