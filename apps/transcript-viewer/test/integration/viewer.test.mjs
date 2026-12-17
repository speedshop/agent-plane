import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VIEWER_HTML_PATH = path.resolve(__dirname, '../../index.html');

function makeElement(id = '') {
  const classes = new Set();
  const attrs = new Map();
  return {
    id,
    innerHTML: '',
    textContent: '',
    value: '',
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) {
          classes.add(c);
        } else {
          classes.delete(c);
        }
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => attrs.get(k) ?? null,
    addEventListener: () => {},
    click: () => {},
    scrollIntoView: () => {},
  };
}

async function renderInViewer(transcriptDoc) {
  const html = fs.readFileSync(VIEWER_HTML_PATH, 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'Expected inline <script> in apps/transcript-viewer/index.html');

  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  const documentObj = {
    title: 'Agent Plane Transcript',
    documentElement: makeElement('html'),
    getElementById: (id) => getEl(id),
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(tag),
  };

  const windowObj = {
    location: {
      origin: 'https://transcripts.speedshop.co',
      pathname: '/',
      href: 'https://transcripts.speedshop.co/#url=https%3A%2F%2Fexample.test%2Ftranscript.json',
      hash: '#url=https%3A%2F%2Fexample.test%2Ftranscript.json',
    },
    matchMedia: () => ({ matches: false }),
    addEventListener: () => {},
  };

  const sandbox = {
    window: windowObj,
    document: documentObj,
    history: { pushState: () => {} },
    localStorage: { getItem: () => null, setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    URL,
    Blob,
    setTimeout,
    clearTimeout,
    console,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => transcriptDoc,
      text: async () => JSON.stringify(transcriptDoc),
    }),
  };

  vm.runInNewContext(scriptMatch[1], sandbox, { filename: VIEWER_HTML_PATH });
  // Allow async route() microtasks to settle
  await new Promise((resolve) => setTimeout(resolve, 20));

  const appHtml = getEl('app').innerHTML;
  const h1Match = appHtml.match(/<h1 class="session-title">([\s\S]*?)<\/h1>/);
  const jumpMatches = [...appHtml.matchAll(/<option value="turn-\d+">([\s\S]*?)<\/option>/g)].map(m => m[1]);

  return {
    documentTitle: documentObj.title,
    h1: h1Match ? h1Match[1] : null,
    jumpOptions: jumpMatches,
    appHtml,
  };
}

describe('transcript viewer title and jump-to-prompt derivation (SWARM4-001)', () => {
  test('strips T3 Code interaction mode boilerplate from <title>, <h1>, and Jump-to-prompt options', async () => {
    const doc = {
      schema: 'agent-plane.transcript.v1',
      session: { id: '69a2131dc7a2c2aa64efd4aecbe0bb5d', harness: 'codex' },
      entries: [
        {
          seq: 0,
          kind: 'user_prompt',
          prompt: [
            '## T3 Code interaction mode: Default',
            '',
            "Prefer making reasonable assumptions and carrying out the user's request. Treat this mode as active until T3 Code supplies a different interaction-mode instruction.",
            '',
            '[QA] Explain the difference between broker and dispatcher in one sentence.',
          ].join('\n'),
        },
        {
          seq: 1,
          kind: 'assistant_turn',
          blocks: [{ type: 'text', text: 'Broker manages sandboxes and dispatcher orchestrates sessions.' }],
        },
        {
          seq: 2,
          kind: 'user_prompt',
          prompt: [
            '## T3 Code interaction mode: Plan',
            '',
            'Work in plan mode without editing files. Treat this mode as active until T3 Code supplies a different interaction-mode instruction.',
            '',
            'Now summarize the preview gateway.',
          ].join('\n'),
        },
      ],
    };

    const rendered = await renderInViewer(doc);
    assert.equal(rendered.h1, '[QA] Explain the difference between broker and dispatcher in one sentence.');
    assert.equal(rendered.documentTitle, '[QA] Explain the difference between broker and dispatcher in one sentence. — Agent Plane');
    assert.equal(rendered.jumpOptions.length, 2);
    assert.ok(rendered.jumpOptions[0].startsWith('#1 [QA] Explain the difference'), `got: ${rendered.jumpOptions[0]}`);
    assert.ok(!rendered.jumpOptions[0].includes('T3 Code interaction mode'), `leaked boilerplate: ${rendered.jumpOptions[0]}`);
    assert.equal(rendered.jumpOptions[1], '#2 Now summarize the preview gateway.');
  });

  test('strips XML t3_code_instructions, runtime_info, and /btw side-chat handoff wrappers', async () => {
    const doc = {
      schema: 'agent-plane.transcript.v1',
      session: { id: '11112222333344445555666677778888', harness: 'claude' },
      entries: [
        {
          seq: 0,
          kind: 'user_prompt',
          prompt: [
            '<t3_code_instructions>',
            '## T3 Code interaction mode: Default',
            '',
            'Instructions here.',
            '</t3_code_instructions>',
            '',
            '<user_request>',
            '## Fix the flaky `session_resume` test',
            '</user_request>',
            '<runtime_info>Running in T3 Code</runtime_info>',
          ].join('\n'),
        },
        {
          seq: 1,
          kind: 'user_prompt',
          prompt: [
            '## T3 Code interaction mode: Default',
            '',
            'Treat this mode as active until T3 Code supplies a different interaction-mode instruction.',
            '',
            'Context handoff (full_thread_summary):',
            'Provider context handoff. Thread: abc-123.',
            '',
            'You are in a side chat beside the main thread.',
            '',
            'User message:',
            'Check whether **CI** is green on [PR #301](https://github.com/speedshop/agent-plane/pull/301)',
          ].join('\n'),
        },
      ],
    };

    const rendered = await renderInViewer(doc);
    assert.equal(rendered.h1, 'Fix the flaky session_resume test');
    assert.ok(!rendered.h1.includes('##'), `raw markdown heading leaked: ${rendered.h1}`);
    assert.equal(rendered.jumpOptions[0], '#1 Fix the flaky session_resume test');
    assert.equal(rendered.jumpOptions[1], '#2 Check whether CI is green on PR #301');
  });

  test('falls back to Session <id> when prompt contains only handoff boilerplate and strips markdown headings from explicit session.title', async () => {
    const boilerplateOnly = {
      schema: 'agent-plane.transcript.v1',
      session: { id: 'abcdef0123456789' },
      entries: [
        {
          seq: 0,
          kind: 'user_prompt',
          prompt: 'Context handoff (full_thread_summary):\nProvider context handoff. Thread: abc',
        },
      ],
    };
    const renderedFallback = await renderInViewer(boilerplateOnly);
    assert.equal(renderedFallback.h1, 'Session abcdef012345');

    const noisyTitle = {
      schema: 'agent-plane.transcript.v1',
      session: { id: 'abcdef0123456789', title: '## T3 Code interaction mode: Default' },
      entries: [
        {
          seq: 0,
          kind: 'user_prompt',
          prompt: 'Investigate preview websocket reconnects',
        },
      ],
    };
    const renderedNoisy = await renderInViewer(noisyTitle);
    assert.equal(renderedNoisy.h1, 'Investigate preview websocket reconnects');
  });
});
