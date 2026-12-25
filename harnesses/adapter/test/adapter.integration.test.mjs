import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { materializeHarnessConfig, SUPPORTED_HARNESSES } from '../config_layout.mjs';
import { getHarnessAdapter, isSupportedHarness, loadHarnessRegistry } from '../registry.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN_PATH = resolve(__dirname, '../bin/ap-adapter.mjs');

function runAdapterCli(harness, lines) {
  const input = `${lines.map(item => (typeof item === 'string' ? item : JSON.stringify(item))).join('\n')}\n`;
  const result = spawnSync(process.execPath, [BIN_PATH, '--harness', harness], {
    input,
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, `ap-adapter (${harness}) exited with ${result.status}: ${result.stderr}`);
  const parsed = result.stdout
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(line => JSON.parse(line));
  return parsed;
}

function makeWritableRecursive(dir) {
  chmodSync(dir, 0o755);
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      makeWritableRecursive(full);
    } else {
      chmodSync(full, 0o644);
    }
  }
}

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'ap-adapter-test-'));
  try {
    return fn(dir);
  } finally {
    makeWritableRecursive(dir);
    rmSync(dir, { recursive: true, force: true });
  }
}

test('CLI: Pi RPC stream normalizes events, unwraps meta-tools, preserves tool identity and emits diffs', () => {
  const events = runAdapterCli('pi', [
    { type: 'agent_start' },
    { type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'Hello from Pi' } },
    {
      type: 'tool_execution_start',
      toolCallId: 'pi-1',
      toolName: 'call_mcp_tool',
      args: { ServerName: 'sandbox', ToolName: 'edit', Arguments: { path: 'src/app.js', oldText: 'v1', newText: 'v2' } },
    },
    {
      type: 'tool_execution_end',
      toolCallId: 'pi-1',
      toolName: 'call_mcp_tool',
      result: { content: [{ type: 'text', text: 'edited src/app.js' }] },
      isError: false,
    },
    {
      type: 'tool_execution_start',
      toolCallId: 'pi-2',
      toolName: 'call_mcp_tool',
      args: { ServerName: 'sentry', ToolName: 'list_issues', Arguments: { project: 'web' } },
    },
    {
      type: 'tool_execution_end',
      toolCallId: 'pi-2',
      toolName: 'tool_result',
      result: { content: [{ type: 'text', text: '[]' }] },
      isError: false,
    },
    {
      type: 'tool_execution_start',
      toolCallId: 'pi-3',
      toolName: 'call_mcp_tool',
      args: { ServerName: 'client', ToolName: 'render_card', Arguments: { html: '<h1>Report</h1>' } },
    },
    {
      type: 'tool_execution_end',
      toolCallId: 'pi-3',
      toolName: 'tool_result',
      result: { content: [{ type: 'text', text: 'rendered' }] },
      isError: false,
    },
    { type: 'extension_ui_request', method: 'confirm', message: 'Approve deploy?' },
    { type: 'agent_end', usage: { inputTokens: 120, outputTokens: 45 } },
  ]);

  assert.deepEqual(events[0], { type: 'state_change', state: 'running' });
  assert.deepEqual(events[1], { type: 'text_delta', text: 'Hello from Pi' });

  assert.deepEqual(events[2], {
    type: 'tool_call',
    call_id: 'pi-1',
    tool: 'edit',
    args: { path: 'src/app.js', oldText: 'v1', newText: 'v2' },
  });
  assert.equal('toolkit' in events[2], false);

  assert.equal(events[3].type, 'tool_result');
  assert.equal(events[3].call_id, 'pi-1');
  assert.equal(events[3].tool, 'edit');
  assert.equal(events[3].output, 'edited src/app.js');
  assert.equal(events[3].is_error, false);
  assert.equal(events[3].diff.path, 'src/app.js');
  assert.equal(events[3].diff.before, 'v1');
  assert.equal(events[3].diff.after, 'v2');
  assert.match(events[3].diff.unified, /-v1\n\+v2/);

  assert.deepEqual(events[4], {
    type: 'tool_call',
    call_id: 'pi-2',
    tool: 'list_issues',
    toolkit: 'sentry',
    args: { project: 'web' },
  });
  assert.deepEqual(events[5], {
    type: 'tool_result',
    call_id: 'pi-2',
    tool: 'list_issues',
    toolkit: 'sentry',
    output: '[]',
    is_error: false,
  });

  assert.deepEqual(events[6], {
    type: 'tool_call',
    call_id: 'pi-3',
    tool: 'render_card',
    args: { html: '<h1>Report</h1>' },
  });
  assert.deepEqual(events[7], {
    type: 'tool_result',
    call_id: 'pi-3',
    tool: 'render_card',
    output: 'rendered',
    is_error: false,
  });

  assert.deepEqual(events[8], { type: 'state_change', state: 'needs_approval' });
  assert.deepEqual(events[9], {
    type: 'invocation_complete',
    usage: { input_tokens: 120, output_tokens: 45, total_tokens: 165 },
  });
  assert.deepEqual(events[10], { type: 'state_change', state: 'finished' });
});

test('CLI: Pi RPC surfaces upstream errorMessage from message_end and agent_end without duplicating', () => {
  const fromBoth = runAdapterCli('pi', [
    { type: 'agent_start' },
    {
      type: 'message_end',
      message: { role: 'assistant', content: [], stopReason: 'error', errorMessage: '502 Bad Gateway' },
    },
    {
      type: 'agent_end',
      messages: [
        { role: 'user', content: [{ type: 'text', text: 'hello' }] },
        { role: 'assistant', content: [], stopReason: 'error', errorMessage: '502 Bad Gateway' },
      ],
    },
  ]);

  assert.deepEqual(fromBoth, [
    { type: 'state_change', state: 'running' },
    { type: 'error', message: '502 Bad Gateway' },
    { type: 'invocation_complete' },
    { type: 'state_change', state: 'finished' },
  ]);

  const fromAgentEndOnly = runAdapterCli('pi', [
    { type: 'agent_start' },
    {
      type: 'message_end',
      message: { role: 'assistant', content: [{ type: 'text', text: 'ok' }], stopReason: 'stop' },
    },
    {
      type: 'agent_end',
      messages: [
        { role: 'assistant', content: [], stopReason: 'error', errorMessage: '401 Unauthorized' },
      ],
    },
  ]);

  assert.deepEqual(fromAgentEndOnly, [
    { type: 'state_change', state: 'running' },
    { type: 'error', message: '401 Unauthorized' },
    { type: 'invocation_complete' },
    { type: 'state_change', state: 'finished' },
  ]);
});

test('CLI: Claude Code stream-json normalizes MCP-prefixed tools, deduplicates deltas, retains identity, emits diffs', () => {
  const events = runAdapterCli('claude', [
    { type: 'system', subtype: 'init', session_id: 'sess-1' },
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'Checking files...' } } },
    {
      type: 'assistant',
      message: {
        content: [
          { type: 'text', text: 'Checking files...' },
          { type: 'tool_use', id: 'tu-1', name: 'mcp__agent_plane__write', input: { path: 'notes.txt', content: 'hello\nworld\n' } },
          { type: 'tool_use', id: 'tu-2', name: 'mcp__client__preview_panel', input: { url: 'http://127.0.0.1:3000' } },
          { type: 'tool_use', id: 'tu-3', name: 'mcp__sentry__list_issues', input: { status: 'unresolved' } },
        ],
      },
    },
    {
      type: 'user',
      message: {
        content: [
          { type: 'tool_result', tool_use_id: 'tu-1', content: 'wrote notes.txt', is_error: false },
          { type: 'tool_result', tool_use_id: 'tu-2', content: 'preview ready', is_error: false },
          { type: 'tool_result', tool_use_id: 'tu-3', content: '[{"id":"1"}]', is_error: false },
        ],
      },
    },
    { type: 'result', subtype: 'success', is_error: false, usage: { input_tokens: 200, output_tokens: 80 } },
  ]);

  assert.deepEqual(events[0], { type: 'state_change', state: 'running' });
  assert.deepEqual(events[1], { type: 'text_delta', text: 'Checking files...' });

  assert.deepEqual(events[2], {
    type: 'tool_call',
    call_id: 'tu-1',
    tool: 'write',
    args: { path: 'notes.txt', content: 'hello\nworld\n' },
  });
  assert.deepEqual(events[3], {
    type: 'tool_call',
    call_id: 'tu-2',
    tool: 'preview_panel',
    args: { url: 'http://127.0.0.1:3000' },
  });
  assert.deepEqual(events[4], {
    type: 'tool_call',
    call_id: 'tu-3',
    tool: 'list_issues',
    toolkit: 'sentry',
    args: { status: 'unresolved' },
  });

  assert.equal(events[5].type, 'tool_result');
  assert.equal(events[5].call_id, 'tu-1');
  assert.equal(events[5].tool, 'write');
  assert.equal(events[5].diff.path, 'notes.txt');
  assert.equal(events[5].diff.after, 'hello\nworld\n');
  assert.match(events[5].diff.unified, /\+hello\n\+world/);

  assert.deepEqual(events[6], {
    type: 'tool_result',
    call_id: 'tu-2',
    tool: 'preview_panel',
    output: 'preview ready',
    is_error: false,
  });
  assert.deepEqual(events[7], {
    type: 'tool_result',
    call_id: 'tu-3',
    tool: 'list_issues',
    toolkit: 'sentry',
    output: '[{"id":"1"}]',
    is_error: false,
  });
  assert.deepEqual(events[8], {
    type: 'invocation_complete',
    usage: { input_tokens: 200, output_tokens: 80, total_tokens: 280 },
  });
  assert.deepEqual(events[9], { type: 'state_change', state: 'finished' });
});

test('CLI: Codex JSONL stream normalizes commands, MCP calls, function_call_output fallback, and file_change diffs', () => {
  const events = runAdapterCli('codex', [
    { type: 'thread.started', thread_id: 't1' },
    { type: 'item.delta', item_id: 'msg-1', delta: 'Running tests...' },
    { type: 'item.completed', item: { id: 'msg-1', type: 'agent_message', text: 'Running tests...' } },
    { type: 'item.started', item: { id: 'cmd-1', type: 'command_execution', command: 'npm test' } },
    { type: 'item.completed', item: { id: 'cmd-1', type: 'command_execution', aggregated_output: 'ok', exit_code: 0 } },
    {
      type: 'item.started',
      item: { id: 'fc-1', type: 'function_call', name: 'mcp__agent_plane__edit', arguments: JSON.stringify({ path: 'a.txt', oldText: 'old', newText: 'new' }) },
    },
    {
      type: 'item.completed',
      item: { id: 'fc-1', call_id: 'fc-1', type: 'function_call_output', output: 'updated a.txt' },
    },
    {
      type: 'item.started',
      item: { id: 'mcp-1', type: 'mcp_tool_call', server: 'github', tool: 'create_issue', arguments: { title: 'Bug' } },
    },
    {
      type: 'item.completed',
      item: { id: 'mcp-1', type: 'mcp_tool_call', server: 'github', tool: 'mcp_tool_call', result: '{"number":42}' },
    },
    { type: 'turn.completed', usage: { input_tokens: 50, output_tokens: 20 } },
  ]);

  assert.deepEqual(events[0], { type: 'state_change', state: 'running' });
  assert.deepEqual(events[1], { type: 'text_delta', text: 'Running tests...' });
  assert.deepEqual(events[2], { type: 'tool_call', call_id: 'cmd-1', tool: 'bash', args: { command: 'npm test' } });
  assert.deepEqual(events[3], { type: 'tool_result', call_id: 'cmd-1', tool: 'bash', output: 'ok', is_error: false });

  assert.deepEqual(events[4], {
    type: 'tool_call',
    call_id: 'fc-1',
    tool: 'edit',
    args: { path: 'a.txt', oldText: 'old', newText: 'new' },
  });
  assert.equal(events[5].type, 'tool_result');
  assert.equal(events[5].call_id, 'fc-1');
  assert.equal(events[5].tool, 'edit');
  assert.equal(events[5].diff.path, 'a.txt');
  assert.equal(events[5].diff.before, 'old');
  assert.equal(events[5].diff.after, 'new');

  assert.deepEqual(events[6], {
    type: 'tool_call',
    call_id: 'mcp-1',
    tool: 'create_issue',
    toolkit: 'github',
    args: { title: 'Bug' },
  });
  assert.deepEqual(events[7], {
    type: 'tool_result',
    call_id: 'mcp-1',
    tool: 'create_issue',
    toolkit: 'github',
    output: '{"number":42}',
    is_error: false,
  });
  assert.deepEqual(events[8], {
    type: 'invocation_complete',
    usage: { input_tokens: 50, output_tokens: 20, total_tokens: 70 },
  });
  assert.deepEqual(events[9], { type: 'state_change', state: 'finished' });
});

test('CLI: agy JSONL stream unwraps call_mcp_tool, handles malformed JSON lines, and retains tool identity', () => {
  const events = runAdapterCli('agy', [
    { type: 'session_start' },
    { type: 'text_delta', text: 'Analyzing...' },
    {
      type: 'tool_call',
      call_id: 'agy-1',
      tool: 'call_mcp_tool',
      args: { ServerName: 'sandbox', ToolName: 'bash', Arguments: { command: 'pwd' } },
    },
    {
      type: 'tool_result',
      call_id: 'agy-1',
      tool: 'call_mcp_tool',
      output: '/work',
      is_error: false,
    },
    {
      type: 'tool_call',
      call_id: 'agy-2',
      tool: 'call_mcp_tool',
      args: { ServerName: 'ap_client', ToolName: 'notify_user', Arguments: { message: 'Done!' } },
    },
    {
      type: 'tool_result',
      call_id: 'agy-2',
      tool: 'tool_result',
      output: 'sent',
      is_error: false,
    },
    'not-valid-json',
    { type: 'needs_input' },
    { type: 'invocation_complete', usage: { input_tokens: 10, output_tokens: 5 } },
  ]);

  assert.deepEqual(events[0], { type: 'state_change', state: 'running' });
  assert.deepEqual(events[1], { type: 'text_delta', text: 'Analyzing...' });
  assert.deepEqual(events[2], { type: 'tool_call', call_id: 'agy-1', tool: 'bash', args: { command: 'pwd' } });
  assert.deepEqual(events[3], { type: 'tool_result', call_id: 'agy-1', tool: 'bash', output: '/work', is_error: false });
  assert.deepEqual(events[4], { type: 'tool_call', call_id: 'agy-2', tool: 'notify_user', args: { message: 'Done!' } });
  assert.deepEqual(events[5], { type: 'tool_result', call_id: 'agy-2', tool: 'notify_user', output: 'sent', is_error: false });
  assert.equal(events[6].type, 'error');
  assert.match(events[6].message, /Invalid JSON line/);
  assert.deepEqual(events[7], { type: 'state_change', state: 'needs_input' });
  assert.deepEqual(events[8], {
    type: 'invocation_complete',
    usage: { input_tokens: 10, output_tokens: 5, total_tokens: 15 },
  });
  assert.deepEqual(events[9], { type: 'state_change', state: 'finished' });
});

test('CLI: uniform diff schema is identical across pi, claude, codex, and agy for edit tool_result', () => {
  const streams = {
    pi: [
      { type: 'tool_execution_start', toolCallId: 'e1', toolName: 'edit', args: { path: 'README.txt', oldText: 'alpha', newText: 'beta' } },
      { type: 'tool_execution_end', toolCallId: 'e1', toolName: 'tool_result', result: 'ok', isError: false },
    ],
    claude: [
      { type: 'assistant', message: { content: [{ type: 'tool_use', id: 'e1', name: 'mcp__sandbox__edit', input: { path: 'README.txt', oldText: 'alpha', newText: 'beta' } }] } },
      { type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: 'e1', content: 'ok', is_error: false }] } },
    ],
    codex: [
      { type: 'item.started', item: { id: 'e1', type: 'function_call', name: 'mcp__sandbox__edit', arguments: JSON.stringify({ path: 'README.txt', oldText: 'alpha', newText: 'beta' }) } },
      { type: 'item.completed', item: { id: 'e1', call_id: 'e1', type: 'function_call_output', output: 'ok' } },
    ],
    agy: [
      { type: 'tool_call', call_id: 'e1', tool: 'call_mcp_tool', args: { ServerName: 'sandbox', ToolName: 'edit', Arguments: { path: 'README.txt', oldText: 'alpha', newText: 'beta' } } },
      { type: 'tool_result', call_id: 'e1', tool: 'call_mcp_tool', output: 'ok', is_error: false },
    ],
  };

  const results = Object.entries(streams).map(([harness, lines]) => {
    const events = runAdapterCli(harness, lines);
    return events.find(ev => ev.type === 'tool_result');
  });

  for (const res of results) {
    assert.deepEqual(res, results[0]);
  }
  assert.deepEqual(results[0].diff, {
    path: 'README.txt',
    before: 'alpha',
    after: 'beta',
    unified: '--- a/README.txt\n+++ b/README.txt\n@@ -1,1 +1,1 @@\n-alpha\n+beta',
  });
});

test('CLI: rejects missing or unsupported --harness with exit code 2', () => {
  const res = spawnSync(process.execPath, [BIN_PATH, '--harness', 'unknown-harness'], {
    input: '',
    encoding: 'utf8',
  });
  assert.equal(res.status, 2);
  assert.match(res.stderr, /Missing or unsupported --harness/);
});

test('materializeHarnessConfig: sets 0444 files / 0555 skill dirs and configures endpoints for all 4 harnesses', () => {
  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        template: {
          instructions: '# Agent Instructions\nFollow sandbox rules.\n',
          skills: [
            {
              name: 'deploy-check',
              content: '# Deploy Check Skill\n',
              files: { 'notes/checklist.txt': 'step 1\n' },
            },
          ],
          endpoints: {
            model: { url: 'http://127.0.0.1:4100/v1', modelId: 'claude-sonnet-4-5' },
            sandbox: { url: 'http://127.0.0.1:4200/mcp' },
            mcp: { url: 'http://127.0.0.1:4300/mcp', toolkits: ['sentry', 'linear'] },
          },
        },
      });

      const agentsStat = statSync(manifest.agentsPath);
      assert.equal(agentsStat.mode & 0o777, 0o444, `${harness}: AGENTS.md should be 0444`);
      assert.equal(readFileSync(manifest.agentsPath, 'utf8'), '# Agent Instructions\nFollow sandbox rules.\n');

      assert.equal(statSync(manifest.skillsDir).mode & 0o777, 0o555, `${harness}: skillsDir should be 0555`);
      const skillDir = join(manifest.skillsDir, 'deploy-check');
      assert.equal(statSync(skillDir).mode & 0o777, 0o555, `${harness}: skill dir should be 0555`);
      assert.equal(statSync(join(skillDir, 'SKILL.md')).mode & 0o777, 0o444, `${harness}: SKILL.md should be 0444`);
      assert.equal(statSync(join(skillDir, 'notes')).mode & 0o777, 0o555, `${harness}: nested skill dir should be 0555`);
      assert.equal(statSync(join(skillDir, 'notes', 'checklist.txt')).mode & 0o777, 0o444);

      assert.deepEqual(manifest.enabledTools, ['bash', 'read', 'write', 'edit']);
      assert.equal(manifest.hasSandbox, true);
      assert.equal(manifest.hasMcp, true);

      const combinedConfig = manifest.configFiles.map(file => readFileSync(file, 'utf8')).join('\n');
      assert.match(combinedConfig, /127\.0\.0\.1:4100\/v1/);
      assert.match(combinedConfig, /127\.0\.0\.1:4200\/mcp/);
      assert.match(combinedConfig, /127\.0\.0\.1:4300\/mcp/);
    });
  }
});

test('materializeHarnessConfig: omits shell/workspace tools when sandbox is absent and omits MCP when no toolkit is configured', () => {
  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        template: {
          instructions: 'Chat-only assistant.\n',
          skills: [],
          endpoints: {
            model: 'http://127.0.0.1:4100/v1',
            mcp: { url: 'http://127.0.0.1:4300/mcp', toolkits: [] },
          },
        },
      });

      assert.deepEqual(manifest.enabledTools, []);
      assert.equal(manifest.hasSandbox, false);
      assert.equal(manifest.hasMcp, false);
      assert.deepEqual(manifest.mcpServers, []);

      if (harness === 'pi') {
        const cfg = JSON.parse(readFileSync(join(dir, 'pi', 'config.json'), 'utf8'));
        assert.equal(cfg.builtinTools, false);
        assert.equal(cfg.localExecution, false);
        assert.deepEqual(cfg.tools, []);
        assert.equal(cfg.sandbox, undefined);
        assert.equal(cfg.mcp, undefined);
      } else if (harness === 'claude') {
        const mcp = JSON.parse(readFileSync(join(dir, '.claude', 'mcp.json'), 'utf8'));
        const settings = JSON.parse(readFileSync(join(dir, '.claude', 'settings.json'), 'utf8'));
        assert.deepEqual(mcp.mcpServers, {});
        assert.deepEqual(settings.allowedTools, []);
        assert.equal(settings.disableBuiltinTools, true);
      } else if (harness === 'codex') {
        const toml = readFileSync(join(dir, '.codex', 'config.toml'), 'utf8');
        assert.match(toml, /local_shell = false/);
        assert.doesNotMatch(toml, /\[mcp_servers\./);
      } else if (harness === 'agy') {
        const cfg = JSON.parse(readFileSync(join(dir, '.agy', 'config.json'), 'utf8'));
        assert.equal(cfg.localToolsEnabled, false);
        assert.deepEqual(cfg.tools, []);
        assert.equal(cfg.sandbox, undefined);
        assert.equal(cfg.mcpServers, undefined);
      }
    });
  }
});

test('materializeHarnessConfig: rejects path traversal in skill names and files', () => {
  withTempDir(dir => {
    assert.throws(
      () => materializeHarnessConfig({
        harness: 'pi',
        targetDir: dir,
        template: {
          instructions: 'hi',
          skills: [{ name: '../escape', content: 'bad' }],
          endpoints: { model: 'http://127.0.0.1:4100/v1' },
        },
      }),
      /Invalid skill name/,
    );

    assert.throws(
      () => materializeHarnessConfig({
        harness: 'agy',
        targetDir: dir,
        template: {
          instructions: 'hi',
          skills: [{ name: 'good', files: { '../../escape.txt': 'bad' } }],
          endpoints: { model: 'http://127.0.0.1:4100/v1' },
        },
      }),
      /path traversal/i,
    );
  });
});

test('materializeHarnessConfig: wires mcpToolkits URLs + Bearer tokens across all 4 harnesses even without sandbox', () => {
  const toolkits = [
    { name: 'sentry', url: 'http://127.0.0.1:8082/mcp/sentry', token: 'ap_mcp_sentry_tok_123' },
    { name: 'linear', url: 'http://127.0.0.1:8082/mcp/linear', token: 'ap_mcp_linear_tok_456' },
  ];

  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        sandboxEndpoint: null,
        mcpToolkits: toolkits,
        template: {
          instructions: 'MCP-only triage assistant.\n',
          skills: [],
          endpoints: {
            model: { url: 'http://127.0.0.1:4100/v1', modelId: 'claude-sonnet-4-5' },
            sandbox: { url: 'http://127.0.0.1:4200/mcp' },
          },
        },
      });

      assert.equal(manifest.hasSandbox, false, `${harness}: sandbox must be omitted`);
      assert.deepEqual(manifest.enabledTools, [], `${harness}: no sandbox tools when sandboxEndpoint is null`);
      assert.equal(manifest.hasMcp, true, `${harness}: MCP must be configured`);
      assert.deepEqual(manifest.mcpServers, ['sentry', 'linear']);

      if (harness === 'pi') {
        const cfg = JSON.parse(readFileSync(join(dir, 'pi', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox, undefined);
        assert.deepEqual(cfg.tools, []);
        assert.equal(cfg.mcp.servers.sentry.url, 'http://127.0.0.1:8082/mcp/sentry');
        assert.equal(cfg.mcp.servers.sentry.headers.Authorization, 'Bearer ap_mcp_sentry_tok_123');
        assert.equal(cfg.mcp.servers.linear.headers.Authorization, 'Bearer ap_mcp_linear_tok_456');
      } else if (harness === 'claude') {
        const mcp = JSON.parse(readFileSync(join(dir, '.claude', 'mcp.json'), 'utf8'));
        const settings = JSON.parse(readFileSync(join(dir, '.claude', 'settings.json'), 'utf8'));
        assert.equal(mcp.mcpServers.sandbox, undefined);
        assert.deepEqual(settings.allowedTools, []);
        assert.equal(mcp.mcpServers.sentry.url, 'http://127.0.0.1:8082/mcp/sentry');
        assert.equal(mcp.mcpServers.sentry.headers.Authorization, 'Bearer ap_mcp_sentry_tok_123');
        assert.equal(mcp.mcpServers.linear.headers.Authorization, 'Bearer ap_mcp_linear_tok_456');
      } else if (harness === 'codex') {
        const toml = readFileSync(join(dir, '.codex', 'config.toml'), 'utf8');
        assert.doesNotMatch(toml, /\[mcp_servers\.sandbox\]/);
        assert.match(toml, /\[mcp_servers\.sentry\]/);
        assert.match(toml, /url = "http:\/\/127\.0\.0\.1:8082\/mcp\/sentry"/);
        assert.match(toml, /"Authorization" = "Bearer ap_mcp_sentry_tok_123"/);
        assert.match(toml, /\[mcp_servers\.linear\]/);
        assert.match(toml, /"Authorization" = "Bearer ap_mcp_linear_tok_456"/);
      } else if (harness === 'agy') {
        const cfg = JSON.parse(readFileSync(join(dir, '.agy', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox, undefined);
        assert.deepEqual(cfg.tools, []);
        assert.equal(cfg.mcpServers.sentry.url, 'http://127.0.0.1:8082/mcp/sentry');
        assert.equal(cfg.mcpServers.sentry.headers.Authorization, 'Bearer ap_mcp_sentry_tok_123');
        assert.equal(cfg.mcpServers.linear.headers.Authorization, 'Bearer ap_mcp_linear_tok_456');
      }
    });
  }
});

test('materializeHarnessConfig: omits MCP cleanly when mcpToolkits is empty while keeping sandboxEndpoint', () => {
  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        sandboxEndpoint: { url: 'http://127.0.0.1:4200/mcp' },
        mcpToolkits: [],
        template: {
          instructions: 'Sandbox-only coder.\n',
          skills: [],
          endpoints: {
            model: 'http://127.0.0.1:4100/v1',
          },
        },
      });

      assert.equal(manifest.hasSandbox, true);
      assert.deepEqual(manifest.enabledTools, ['bash', 'read', 'write', 'edit']);
      assert.equal(manifest.hasMcp, false);
      assert.deepEqual(manifest.mcpServers, []);

      if (harness === 'pi') {
        const cfg = JSON.parse(readFileSync(join(dir, 'pi', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox.url, 'http://127.0.0.1:4200/mcp');
        assert.equal(cfg.mcp, undefined);
      } else if (harness === 'claude') {
        const mcp = JSON.parse(readFileSync(join(dir, '.claude', 'mcp.json'), 'utf8'));
        assert.deepEqual(Object.keys(mcp.mcpServers), ['sandbox']);
      } else if (harness === 'codex') {
        const toml = readFileSync(join(dir, '.codex', 'config.toml'), 'utf8');
        assert.match(toml, /\[mcp_servers\.sandbox\]/);
        assert.doesNotMatch(toml, /\[mcp_servers\.(?!sandbox\])/);
      } else if (harness === 'agy') {
        const cfg = JSON.parse(readFileSync(join(dir, '.agy', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox.url, 'http://127.0.0.1:4200/mcp');
        assert.equal(cfg.mcpServers, undefined);
      }
    });
  }
});

test('materializeHarnessConfig: sandboxCapability registers sandbox MCP endpoint, binds defaultSandboxId, and injects 0444 sandbox-compute/SKILL.md', () => {
  const expectedTools = [
    'create_sandbox',
    'list_sandboxes',
    'cancel_sandbox',
    'exec',
    'read_file',
    'write_file',
    'wait_sandbox',
    'sandbox_logs',
    'read_sandbox_artifact',
  ];

  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        sandboxCapability: {
          endpoint: 'http://127.0.0.1:8082/mcp/sandbox',
          token: 'ap_mcp_sandbox_tok_789',
          defaultSandboxId: 'sbx-default-001',
          allowedFeatures: ['linux', 'xcode', 'cuda'],
          computeBounds: { cpu: 2, memory: '4GiB', maxConcurrent: 2 },
        },
        template: {
          instructions: 'Unified sandbox agent.\n',
          skills: [],
          endpoints: {
            model: { url: 'http://127.0.0.1:4100/v1', modelId: 'claude-sonnet-4-5' },
          },
        },
      });

      assert.equal(manifest.hasSandbox, true);
      assert.equal(manifest.hasMcp, true);
      assert.equal(manifest.defaultSandboxId, 'sbx-default-001');
      assert.deepEqual(manifest.enabledTools, ['bash', 'read', 'write', 'edit']);
      assert.ok(manifest.mcpServers.includes('sandbox'), `${harness}: mcpServers should include sandbox`);

      const skillDir = join(manifest.skillsDir, 'sandbox-compute');
      const skillPath = join(skillDir, 'SKILL.md');
      assert.equal(existsSync(skillPath), true, `${harness}: sandbox-compute/SKILL.md should exist`);
      assert.equal(statSync(skillDir).mode & 0o777, 0o555, `${harness}: sandbox-compute dir should be 0555`);
      assert.equal(statSync(skillPath).mode & 0o777, 0o444, `${harness}: sandbox-compute/SKILL.md should be 0444`);

      const skillBody = readFileSync(skillPath, 'utf8');
      assert.match(skillBody, /linux/);
      assert.match(skillBody, /xcode/);
      assert.match(skillBody, /cuda/);
      assert.match(skillBody, /cpu.*2/);
      assert.match(skillBody, /memory.*4GiB/);
      assert.match(skillBody, /max_concurrent.*2/);
      assert.match(skillBody, /sbx-default-001/);
      for (const toolName of expectedTools) {
        assert.match(skillBody, new RegExp(`\`${toolName}\``), `${harness}: skill should document ${toolName}`);
      }

      if (harness === 'pi') {
        const cfg = JSON.parse(readFileSync(join(dir, 'pi', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox.url, 'http://127.0.0.1:8082/mcp/sandbox');
        assert.equal(cfg.sandbox.defaultSandboxId, 'sbx-default-001');
        assert.equal(cfg.mcp.servers.sandbox.url, 'http://127.0.0.1:8082/mcp/sandbox');
        assert.equal(cfg.mcp.servers.sandbox.headers.Authorization, 'Bearer ap_mcp_sandbox_tok_789');
      } else if (harness === 'claude') {
        const mcp = JSON.parse(readFileSync(join(dir, '.claude', 'mcp.json'), 'utf8'));
        const settings = JSON.parse(readFileSync(join(dir, '.claude', 'settings.json'), 'utf8'));
        assert.equal(mcp.mcpServers.sandbox.url, 'http://127.0.0.1:8082/mcp/sandbox');
        assert.equal(mcp.mcpServers.sandbox.defaultSandboxId, 'sbx-default-001');
        assert.equal(mcp.mcpServers.sandbox.headers.Authorization, 'Bearer ap_mcp_sandbox_tok_789');
        assert.equal(settings.env.AP_DEFAULT_SANDBOX_ID, 'sbx-default-001');
        assert.ok(settings.allowedTools.includes('mcp__sandbox__bash'));
        assert.ok(settings.allowedTools.includes('mcp__sandbox__create_sandbox'));
        assert.ok(settings.allowedTools.includes('mcp__sandbox__read_sandbox_artifact'));
      } else if (harness === 'codex') {
        const toml = readFileSync(join(dir, '.codex', 'config.toml'), 'utf8');
        assert.match(toml, /\[mcp_servers\.sandbox\]/);
        assert.match(toml, /url = "http:\/\/127\.0\.0\.1:8082\/mcp\/sandbox"/);
        assert.match(toml, /default_sandbox_id = "sbx-default-001"/);
        assert.match(toml, /"Authorization" = "Bearer ap_mcp_sandbox_tok_789"/);
        assert.match(toml, /"create_sandbox"/);
      } else if (harness === 'agy') {
        const cfg = JSON.parse(readFileSync(join(dir, '.agy', 'config.json'), 'utf8'));
        assert.equal(cfg.sandbox.url, 'http://127.0.0.1:8082/mcp/sandbox');
        assert.equal(cfg.sandbox.defaultSandboxId, 'sbx-default-001');
        assert.equal(cfg.mcpServers.sandbox.url, 'http://127.0.0.1:8082/mcp/sandbox');
        assert.equal(cfg.mcpServers.sandbox.headers.Authorization, 'Bearer ap_mcp_sandbox_tok_789');
      }
    });
  }
});

test('materializeHarnessConfig: without sandbox grant, omits sandbox MCP config and sandbox-compute skill', () => {
  for (const harness of SUPPORTED_HARNESSES) {
    withTempDir(dir => {
      const manifest = materializeHarnessConfig({
        harness,
        targetDir: dir,
        sandboxEndpoint: null,
        sandboxCapability: null,
        template: {
          instructions: 'No-sandbox chat assistant.\n',
          skills: [],
          endpoints: {
            model: 'http://127.0.0.1:4100/v1',
          },
        },
      });

      assert.equal(manifest.hasSandbox, false);
      assert.deepEqual(manifest.enabledTools, []);
      assert.equal(manifest.mcpServers.includes('sandbox'), false);
      assert.equal(existsSync(join(manifest.skillsDir, 'sandbox-compute')), false, `${harness}: sandbox-compute skill must not exist without sandbox grant`);
    });
  }
});

test('loadHarnessRegistry: validates uniform outside-sandbox adapter manifests for pi, claude, codex, and agy', () => {
  const registry = loadHarnessRegistry();
  assert.deepEqual(Object.keys(registry), ['pi', 'claude', 'codex', 'agy']);

  for (const harness of SUPPORTED_HARNESSES) {
    assert.equal(isSupportedHarness(harness), true);
    const adapter = getHarnessAdapter(harness);
    assert.ok(adapter);
    assert.equal(adapter.harness, harness);
    assert.equal(adapter.adapter_protocol, 'ap-adapter-v1');
    assert.equal(adapter.runs_outside_sandbox, true);
    assert.equal(adapter.local_execution_disabled, true);
    assert.equal(adapter.sandbox_optional, true);
    assert.ok(adapter.supported_interfaces.length > 0);
    assert.equal(existsSync(join(adapter.directory, adapter.dockerfile)), true);
    assert.equal(existsSync(join(adapter.directory, adapter.launcher)), true);
  }

  assert.equal(isSupportedHarness('unsupported-harness'), false);
  assert.equal(getHarnessAdapter('unsupported-harness'), null);
});

test('CLI: normalizes thinking/reasoning deltas and deduplicates final thinking blocks across pi, claude, codex, and agy', () => {
  const piEvents = runAdapterCli('pi', [
    { type: 'turn_start' },
    { type: 'message_update', assistantMessageEvent: { type: 'thinking_delta', delta: 'Step 1. ' } },
    { type: 'message_update', assistantMessageEvent: { type: 'thinking_delta', delta: 'Step 2.' } },
    { type: 'message_end', message: { role: 'assistant', content: [{ type: 'thinking', thinking: 'Step 1. Step 2.' }] } },
    { type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'Answer' } },
    { type: 'agent_end' },
  ]);
  assert.deepEqual(
    piEvents.filter(e => e.type === 'thinking_delta').map(e => e.text),
    ['Step 1. ', 'Step 2.'],
  );

  const piFallback = runAdapterCli('pi', [
    { type: 'message_start' },
    { type: 'message_end', message: { role: 'assistant', content: [{ type: 'thinking', thinking: 'Fallback thought' }] } },
    { type: 'agent_end' },
  ]);
  assert.deepEqual(
    piFallback.filter(e => e.type === 'thinking_delta').map(e => e.text),
    ['Fallback thought'],
  );

  const claudeEvents = runAdapterCli('claude', [
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'thinking_delta', thinking: 'Analyzing ' } } },
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'thinking_delta', thinking: 'code.' } } },
    { type: 'assistant', message: { content: [{ type: 'thinking', thinking: 'Analyzing code.' }, { type: 'text', text: 'Done.' }] } },
    { type: 'assistant', message: { content: [{ type: 'thinking', thinking: 'Second turn thought.' }] } },
    { type: 'result', is_error: false },
  ]);
  assert.deepEqual(
    claudeEvents.filter(e => e.type === 'thinking_delta').map(e => e.text),
    ['Analyzing ', 'code.', 'Second turn thought.'],
  );

  const codexEvents = runAdapterCli('codex', [
    { type: 'response.reasoning_summary_text.delta', item_id: 'r1', delta: 'Checking repo.' },
    { type: 'item.completed', item: { id: 'r1', type: 'reasoning', text: 'Checking repo.' } },
    { type: 'item.completed', item: { id: 'r2', type: 'reasoning', summary: [{ text: 'Line 1' }, { text: 'Line 2' }] } },
    { type: 'turn.completed' },
  ]);
  assert.deepEqual(
    codexEvents.filter(e => e.type === 'thinking_delta').map(e => e.text),
    ['Checking repo.', 'Line 1\nLine 2'],
  );

  const agyEvents = runAdapterCli('agy', [
    { type: 'thinking_delta', text: 'Plan A. ' },
    { type: 'agent_thought_chunk', content: { type: 'text', text: 'Plan B.' } },
    { type: 'invocation_complete' },
  ]);
  assert.deepEqual(
    agyEvents.filter(e => e.type === 'thinking_delta').map(e => e.text),
    ['Plan A. ', 'Plan B.'],
  );
});

test('P3-BUG-001 & P3-BUG-006: agy stream-json init/step_update/result emit tool_call, tool_result, diffs, htmlRender, and non-duplicated text', () => {
  const frames = [
    { event: 'init', conversation_id: 'conv-1', init: { model: 'gemini-4-carbon' } },
    {
      event: 'step_update',
      step_update: {
        step_index: 1,
        state: 'RUNNING',
        tool_name: 'sandbox:write',
        tool_info: { name: 'sandbox:write', parameters: { path: '/workspace/repo/demo.txt', content: 'hello\n' } },
      },
    },
    {
      event: 'step_update',
      step_update: {
        step_index: 1,
        state: 'DONE',
        tool_name: 'sandbox:write',
        tool_info: { name: 'sandbox:write', parameters: { path: '/workspace/repo/demo.txt', content: 'hello\n' }, output: 'wrote 6 bytes' },
      },
    },
    {
      event: 'step_update',
      step_update: {
        step_index: 2,
        state: 'DONE',
        tool_name: 't3:html_render',
        tool_info: {
          name: 't3:html_render',
          parameters: { title: 'AGY Render', html: '<h1>OK</h1>', height: 200 },
          output: JSON.stringify({ htmlRender: { attachmentId: 'att-1', title: 'AGY Render', height: 200 } }),
        },
      },
    },
    {
      event: 'step_update',
      step_update: {
        step_index: 3,
        state: 'ERROR',
        tool_name: 'sandbox:bash',
        tool_info: { name: 'sandbox:bash', parameters: { command: 'cat /missing' }, error: { type: 'ToolError', message: 'No such file' } },
      },
    },
    { event: 'step_update', step_update: { step_index: 4, state: 'RUNNING', text_delta: 'All done.' } },
    { event: 'result', result: { status: 'OK', response: 'All done.', usage: { input_tokens: 10, output_tokens: 5 } } },
  ];

  const out = runAdapterCli('agy', frames);

  const calls = out.filter(e => e.type === 'tool_call');
  assert.deepEqual(
    calls.map(c => ({ tool: c.tool, toolkit: c.toolkit ?? null })),
    [
      { tool: 'write', toolkit: null },
      { tool: 'html_render', toolkit: 't3' },
      { tool: 'bash', toolkit: null },
    ],
  );

  const results = out.filter(e => e.type === 'tool_result');
  assert.equal(results.length, 3);
  assert.equal(results[0].tool, 'write');
  assert.ok(results[0].diff, 'expected diff metadata for sandbox:write');
  assert.equal(results[1].tool, 'html_render');
  assert.match(results[1].output, /"htmlRender"/);
  assert.equal(results[2].tool, 'bash');
  assert.equal(results[2].is_error, true);
  assert.match(results[2].output, /No such file/);

  const texts = out.filter(e => e.type === 'text_delta').map(e => e.text);
  assert.deepEqual(texts, ['All done.']);
  assert.equal(out.filter(e => e.type === 'invocation_complete').length, 1);
});

test('codex adapter suppresses transient Reconnecting... N/M errors while preserving fatal errors', () => {
  const frames = [
    { type: 'thread.started', thread_id: 'thread_reconnect' },
    { type: 'turn.started' },
    { type: 'error', message: 'Reconnecting... 1/5 (stream disconnected before completion: 502 Bad Gateway)' },
    { type: 'error', message: 'Reconnecting... 2/5 (retrying)' },
    { type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: 'Recovered cleanly.' } },
    { type: 'turn.completed', usage: { input_tokens: 10, output_tokens: 4 } },
  ];

  const out = runAdapterCli('codex', frames);
  assert.equal(out.filter(e => e.type === 'error').length, 0);
  assert.deepEqual(
    out.filter(e => e.type === 'text_delta').map(e => e.text),
    ['Recovered cleanly.'],
  );
  assert.equal(out.filter(e => e.type === 'invocation_complete').length, 1);

  const fatalOut = runAdapterCli('codex', [
    { type: 'turn.started' },
    { type: 'error', message: 'Quota exceeded' },
  ]);
  const fatalErrors = fatalOut.filter(e => e.type === 'error');
  assert.equal(fatalErrors.length, 1);
  assert.equal(fatalErrors[0].message, 'Quota exceeded');
});

test('HL-BUG-002: pi adapter unwraps double-underscore MCP tool names like t3__html_render', () => {
  const frames = [
    {
      type: 'tool_execution_start',
      toolCallId: 'toolu_pi_html',
      toolName: 't3__html_render',
      args: { html: '<h1>HL_PI_RENDER_OK</h1>', title: 'HL PI', height: 150 },
    },
    {
      type: 'tool_execution_end',
      toolCallId: 'toolu_pi_html',
      toolName: 't3__html_render',
      result: JSON.stringify({ htmlRender: { attachmentId: 'att-pi-1', title: 'HL PI', height: 150 } }),
      isError: false,
    },
  ];

  const out = runAdapterCli('pi', frames);
  const call = out.find(e => e.type === 'tool_call');
  const res = out.find(e => e.type === 'tool_result');
  assert.equal(call.tool, 'html_render');
  assert.equal(call.toolkit, 't3');
  assert.equal(res.tool, 'html_render');
  assert.equal(res.toolkit, 't3');
});

test('SWARM4-002: extractTranscriptThinking extracts new agy PLANNER_RESPONSE thinking blocks without duplicates', async () => {
  const { extractTranscriptThinking } = await import('../../shared/launch.mjs');
  const emitted = new Set();
  const sample = [
    JSON.stringify({ step_index: 0, type: 'USER_INPUT', content: 'hi' }),
    JSON.stringify({ step_index: 1, type: 'PLANNER_RESPONSE', thinking: 'Checking primes between 40 and 70.' }),
    'not-json',
    JSON.stringify({ step_index: 2, type: 'GENERIC', content: 'REASON_OK' }),
  ].join('\n');

  assert.deepEqual(
    extractTranscriptThinking(sample, 'conv-1', emitted),
    ['Checking primes between 40 and 70.'],
  );
  assert.deepEqual(extractTranscriptThinking(sample, 'conv-1', emitted), []);

  const updated = `${sample}\n${JSON.stringify({ step_index: 3, type: 'PLANNER_RESPONSE', thinking: 'Verifying count.' })}`;
  assert.deepEqual(
    extractTranscriptThinking(updated, 'conv-1', emitted),
    ['Verifying count.'],
  );
});

test('CLI: drops empty text_delta and thinking_delta blocks across agy, pi, claude, and codex', () => {
  const agyOut = runAdapterCli('agy', [
    { type: 'thinking_delta', text: 'Thinking before answer.' },
    { type: 'text_delta', text: '' },
    { type: 'assistant_delta', delta: '' },
    { type: 'content_delta', text: '' },
    { event: 'step_update', step_update: { step_index: 1, state: 'RUNNING', text_delta: '' } },
    { type: 'text_delta', text: 'Real answer.' },
    { type: 'text_delta', text: '' },
    { type: 'invocation_complete' },
  ]);
  assert.deepEqual(
    agyOut.filter(e => e.type === 'text_delta'),
    [{ type: 'text_delta', text: 'Real answer.' }],
  );
  assert.deepEqual(
    agyOut.filter(e => e.type === 'thinking_delta'),
    [{ type: 'thinking_delta', text: 'Thinking before answer.' }],
  );

  const piOut = runAdapterCli('pi', [
    { type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: '' } },
    { type: 'text_delta', text: '' },
    { type: 'text_delta', text: 'Pi answer' },
    { type: 'agent_end' },
  ]);
  assert.deepEqual(
    piOut.filter(e => e.type === 'text_delta'),
    [{ type: 'text_delta', text: 'Pi answer' }],
  );

  const claudeOut = runAdapterCli('claude', [
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'text_delta', text: '' } } },
    { type: 'assistant', message: { content: [{ type: 'text', text: '' }, { type: 'text', text: 'Claude answer' }] } },
    { type: 'result', is_error: false },
  ]);
  assert.deepEqual(
    claudeOut.filter(e => e.type === 'text_delta'),
    [{ type: 'text_delta', text: 'Claude answer' }],
  );

  const codexOut = runAdapterCli('codex', [
    { type: 'item.delta', item_id: 'm1', delta: '' },
    { type: 'item.completed', item: { id: 'm1', type: 'agent_message', text: '' } },
    { type: 'item.completed', item: { id: 'm2', type: 'agent_message', text: 'Codex answer' } },
    { type: 'turn.completed' },
  ]);
  assert.deepEqual(
    codexOut.filter(e => e.type === 'text_delta'),
    [{ type: 'text_delta', text: 'Codex answer' }],
  );
});

test('ejects hardcoded GUI_TOOLS and unwraps arbitrary attached client MCP tools generically', async () => {
  const adapterMod = await import('../index.mjs');
  assert.equal('GUI_TOOLS' in adapterMod, false, 'adapter must not export hardcoded GUI_TOOLS');

  assert.deepEqual(
    adapterMod.unwrapToolCall('mcp__client__custom_panel', { panel: 'diff' }),
    { tool: 'custom_panel', args: { panel: 'diff' } },
  );
  assert.deepEqual(
    adapterMod.unwrapToolCall('call_mcp_tool', {
      ServerName: 'agent_plane',
      ToolName: 'client__custom_card',
      Arguments: { id: 1 },
    }),
    { tool: 'custom_card', args: { id: 1 } },
  );
  assert.deepEqual(
    adapterMod.unwrapToolCall('mcp__agent_plane__html_render', { html: '<p>x</p>' }),
    { toolkit: 'agent_plane', tool: 'html_render', args: { html: '<p>x</p>' } },
  );
});

test('CLI: Pi RPC aggregates assistant message usage ({ input, output, cacheRead, cacheWrite, totalTokens, cost }) onto invocation_complete', () => {
  const events = runAdapterCli('pi', [
    { type: 'agent_start' },
    {
      type: 'message_end',
      message: {
        role: 'assistant',
        content: [{ type: 'text', text: 'Step 1' }],
        usage: { input: 10, output: 5, cacheRead: 2, cacheWrite: 4, totalTokens: 15, cost: { total: 0.001 } },
      },
    },
    {
      type: 'message_end',
      message: {
        role: 'assistant',
        content: [{ type: 'text', text: 'Done' }],
        usage: { input: 20, output: 10, cacheRead: 8, cacheWrite: 6, totalTokens: 30, cost: { total: 0.002 } },
      },
    },
    { type: 'agent_end', messages: [] },
  ]);

  const complete = events.find(e => e.type === 'invocation_complete');
  assert.deepEqual(complete, {
    type: 'invocation_complete',
    usage: {
      input_tokens: 30,
      output_tokens: 15,
      total_tokens: 45,
      cache_read_tokens: 10,
      cache_creation_input_tokens: 10,
      cost_usd: 0.003,
    },
  });
});

test('CLI: Claude result preserves cache_read_tokens, cache_creation_input_tokens, and total_cost_usd without conflating OpenAI cached_input_tokens', () => {
  const claudeEvents = runAdapterCli('claude', [
    {
      type: 'result',
      subtype: 'success',
      is_error: false,
      total_cost_usd: 0.0125,
      usage: {
        input_tokens: 1000,
        output_tokens: 200,
        cache_read_input_tokens: 500,
        cache_creation_input_tokens: 2000,
      },
    },
  ]);

  assert.deepEqual(claudeEvents.find(e => e.type === 'invocation_complete'), {
    type: 'invocation_complete',
    usage: {
      input_tokens: 1000,
      output_tokens: 200,
      total_tokens: 1200,
      cache_read_tokens: 500,
      cache_creation_input_tokens: 2000,
      cost_usd: 0.0125,
    },
  });

  const codexEvents = runAdapterCli('codex', [
    {
      type: 'turn.completed',
      usage: { input_tokens: 1000, cached_input_tokens: 500, output_tokens: 200 },
    },
  ]);

  assert.deepEqual(codexEvents.find(e => e.type === 'invocation_complete'), {
    type: 'invocation_complete',
    usage: {
      input_tokens: 1000,
      output_tokens: 200,
      total_tokens: 1200,
      cached_input_tokens: 500,
    },
  });
});
