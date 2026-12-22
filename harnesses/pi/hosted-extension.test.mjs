import assert from 'node:assert/strict';
import { test } from 'node:test';
import { calculateCost } from '@earendil-works/pi-ai';
import { hostedExtension } from './hosted-extension.mjs';

test('a model completion with token usage finishes without provider billing data', t => {
  const fetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetch; });
  let model;
  hostedExtension({ modelId: 'local', modelUrl: 'http://127.0.0.1:8000/v1', sandbox: false })({
    registerProvider(_name, provider) { model = provider.models[0]; },
    on() {},
  });
  const usage = { input: 30, output: 5, cacheRead: 0, cacheWrite: 0, cost: {} };
  assert.equal(calculateCost(model, usage).total, 0);
});

test('Anthropic models register with forceAdaptiveThinking so Pi sends adaptive thinking + effort (SWARM4-002)', t => {
  const fetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetch; });
  const providers = new Map();
  hostedExtension({ modelId: 'claude-sonnet-5-5', modelUrl: 'http://127.0.0.1:8000/v1', sandbox: false })({
    registerProvider(name, provider) { providers.set(name, provider); },
    on() {},
  });
  assert.equal(providers.get('agent-plane').models[0].compat?.forceAdaptiveThinking, true);
  assert.equal(providers.get('agent-plane-anthropic').models[0].compat?.forceAdaptiveThinking, true);
  assert.equal(providers.get('agent-plane-openai').models[0].compat?.forceAdaptiveThinking, undefined);
});

test('registers pure in-session update_steps checklist tool even without a sandbox', async t => {
  const fetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetch; });
  const tools = new Map();
  hostedExtension({ modelId: 'local', modelUrl: 'http://127.0.0.1:8000/v1', sandbox: false })({
    registerProvider() {},
    registerTool(tool) { tools.set(tool.name, tool); },
    on() {},
  });
  const updateSteps = tools.get('update_steps');
  assert.ok(updateSteps, 'expected update_steps tool to be registered');
  assert.equal(tools.has('bash'), false, 'sandbox bash tool must remain absent when sandbox is false');
  const steps = [
    { title: 'Check DOM', status: 'done' },
    { title: 'Render HTML', status: 'in_progress' },
    { title: 'Verify', status: 'pending' },
  ];
  const result = await updateSteps.execute('call-1', { steps });
  assert.equal(result.content[0].text, 'OK');
  assert.deepEqual(result.details.steps, steps);
});

test('registers sandbox read tool with optional offset and limit parameters', t => {
  const fetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetch; });
  const tools = new Map();
  hostedExtension({ modelId: 'local', modelUrl: 'http://127.0.0.1:8000/v1', sandbox: true }, 'tok')({
    registerProvider() {},
    registerTool(tool) { tools.set(tool.name, tool); },
    on() {},
  });
  const readTool = tools.get('read');
  assert.ok(readTool, 'expected read tool to be registered');
  assert.deepEqual(readTool.parameters.required, ['path']);
  assert.equal(readTool.parameters.properties.offset?.type, 'integer');
  assert.equal(readTool.parameters.properties.limit?.type, 'integer');
});
