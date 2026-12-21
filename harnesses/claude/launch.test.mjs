import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  WORK,
  buildClaudeEnv,
  prepareState,
  readSessionToken,
  validateLoopbackUrl,
} from './launch.mjs';

const SESSION = '26cc0000-1000-4000-8000-000000000002';

test('buildClaudeEnv sets 600s MCP tool timeouts and strips PATH/SHELL', () => {
  const env = buildClaudeEnv('/data/claude', '/data/claude/tmp', 'http://127.0.0.1:9999');
  assert.equal(env.MCP_TOOL_TIMEOUT, '600000');
  assert.equal(env.CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT, '600000');
  assert.equal(env.ANTHROPIC_BASE_URL, 'http://127.0.0.1:9999');
  assert.equal(env.PATH, '/nonexistent');
  assert.equal(env.SHELL, '/nonexistent');
  assert.equal(env.CLAUDE_CODE_DISABLE_CLAUDE_MDS, '1');
});

test('validateLoopbackUrl accepts loopback URLs and rejects remote hosts or port 0', () => {
  assert.deepEqual(validateLoopbackUrl('http://127.0.0.1:18267', 'model_url'), {
    url: 'http://127.0.0.1:18267',
    port: 18267,
  });
  assert.deepEqual(validateLoopbackUrl('http://127.0.0.1/mcp', 'mcp_url'), {
    url: 'http://127.0.0.1/mcp',
    port: 80,
  });
  for (const bad of [
    'https://api.anthropic.com',
    'http://127.0.0.1:0',
    'http://localhost:8080',
    'http://10.0.0.1:8080',
  ]) {
    assert.throws(() => validateLoopbackUrl(bad, 'model_url'), /loopback/);
  }
});

test('readSessionToken enforces character set and 8192-byte limit', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-claude-token-'));
  const tokenFile = path.join(dir, 'session.token');
  try {
    const maximum = 'a'.repeat(8192);
    for (const [raw, expected] of [
      [Buffer.from('abc+/='), 'abc+/='],
      [Buffer.from(maximum), maximum],
      [Buffer.from(`${maximum}\n`), maximum],
    ]) {
      fs.writeFileSync(tokenFile, raw);
      assert.equal(readSessionToken(tokenFile), expected);
    }
    for (const bad of [
      Buffer.from(''),
      Buffer.from(' token'),
      Buffer.from('token '),
      Buffer.from('token\r\n'),
      Buffer.from('token\n\n'),
      Buffer.from([0x74, 0x6f, 0x6b, 0xff]),
      Buffer.from(`${maximum}a`),
      Buffer.from(`${maximum}\nignored trailing content`),
    ]) {
      fs.writeFileSync(tokenFile, bad);
      assert.throws(() => readSessionToken(tokenFile), /^Error: invalid sandbox session token$/);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('prepareState rejects symlinked state dirs and aliased transcripts, and replaces aliased .claude.json safely', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-claude-state-'));
  const dataDir = path.join(root, 'data');
  const outside = path.join(root, 'outside');
  fs.mkdirSync(dataDir, { mode: 0o700 });
  fs.mkdirSync(outside, { mode: 0o700 });

  const home = path.join(dataDir, 'claude');
  const projectSlug = WORK.replaceAll('/', '-');
  const projectDir = path.join(home, 'projects', projectSlug);
  const transcript = path.join(projectDir, `${SESSION}.jsonl`);
  const saved = Buffer.from('{"type":"user","content":"TUI_TURN"}\n');

  try {
    assert.equal(prepareState(dataDir, SESSION), '--session-id');
    fs.rmSync(home, { recursive: true, force: true });

    for (const dirPath of [home, path.join(home, 'tmp'), path.join(home, 'projects'), projectDir]) {
      fs.mkdirSync(path.dirname(dirPath), { recursive: true });
      fs.symlinkSync(outside, dirPath);
      assert.throws(() => prepareState(dataDir, SESSION), /non-symlink directory/);
      assert.deepEqual(fs.readdirSync(outside), []);
      fs.unlinkSync(dirPath);
    }

    fs.mkdirSync(projectDir, { recursive: true });
    const outsideTarget = path.join(outside, `${SESSION}.jsonl`);
    fs.writeFileSync(outsideTarget, saved);
    fs.symlinkSync(outsideTarget, transcript);
    assert.throws(() => prepareState(dataDir, SESSION), /session transcript must be an unaliased regular file/);
    assert.deepEqual(fs.readFileSync(outsideTarget), saved);
    fs.unlinkSync(transcript);

    fs.writeFileSync(transcript, saved);
    const hardlinkAlias = path.join(dataDir, 'transcript-alias.jsonl');
    fs.linkSync(transcript, hardlinkAlias);
    assert.throws(() => prepareState(dataDir, SESSION), /session transcript must be an unaliased regular file/);
    assert.deepEqual(fs.readFileSync(hardlinkAlias), saved);
    fs.unlinkSync(hardlinkAlias);

    const configPath = path.join(home, '.claude.json');
    for (const aliasFn of [fs.symlinkSync, fs.linkSync]) {
      if (fs.existsSync(configPath)) fs.unlinkSync(configPath);
      aliasFn(transcript, configPath);
      assert.equal(prepareState(dataDir, SESSION), '--resume');
      assert.equal(fs.lstatSync(configPath).isSymbolicLink(), false);
      assert.notEqual(fs.statSync(configPath).ino, fs.statSync(transcript).ino);
      assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).hasCompletedOnboarding, true);
      assert.deepEqual(fs.readFileSync(transcript), saved);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
