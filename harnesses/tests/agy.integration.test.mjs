import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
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
