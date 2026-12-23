import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { createConnection } from 'node:net';
import { resolve, sep } from 'node:path';
import { createSandboxClient, sandboxToolFields, sandboxToolOptionalIntFields, shellOutput } from './sandbox.mjs';

const SKILLS_ROOT = '/config/skills';

function readConfigSkillFile(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new Error('Skill path is required');
  }
  const resolvedRoot = realpathSync(SKILLS_ROOT);
  const candidate = resolve(SKILLS_ROOT, rawPath);
  const realTarget = realpathSync(candidate);
  if (realTarget !== resolvedRoot && !realTarget.startsWith(`${resolvedRoot}${sep}`)) {
    throw new Error('Path must be inside /config/skills');
  }
  return readFileSync(realTarget, 'utf8');
}

const tuiCommands = new Set([
  '/compact', '/copy', '/hotkeys', '/name', '/quit', '/session', '/tree',
]);

const toolDescriptions = {
  read: 'Read a text file in the remote sandbox. Output is truncated to 2000 lines or 50KB (whichever is hit first). Use offset/limit to paginate large files.',
  write: 'Write text to a file in the remote sandbox.',
  edit: 'Replace exact (or fuzzy whitespace/punctuation fallback) text in a file in the remote sandbox and return a unified diff.',
  bash: 'Run a shell command in the remote sandbox. Output is tail-truncated to the last 2000 lines or 50KB (full output saved to a /tmp file when truncated).',
};

const optionalIntDescriptions = {
  offset: 'Line number to start reading from (1-indexed)',
  limit: 'Maximum number of lines to read',
};

export function hostedExtension(config, token, CustomEditor, { mcpClient, mcpTools = [], hasSkills = false } = {}) {
  const callSandbox = config.sandbox
    ? createSandboxClient(token, config.sandboxMcpUrl ? { mcpUrl: config.sandboxMcpUrl } : {})
    : undefined;
  return pi => {
    const fetch = globalThis.fetch;
    const isAnthropicModel = id => typeof id === 'string' && id.startsWith('claude-');
    const openaiBaseUrl = config.modelUrl.replace(/\/+$/, '');
    const anthropicBaseUrl = openaiBaseUrl.replace(/\/v1$/, '');
    const anthropicUrl = `${anthropicBaseUrl}/v1/messages`;
    const openaiUrl = `${openaiBaseUrl}/chat/completions`;
    const allowedUrls = new Set([anthropicUrl, openaiUrl]);
    const isAnthropic = isAnthropicModel(config.modelId);
    const baseUrl = isAnthropic ? anthropicBaseUrl : openaiBaseUrl;
    globalThis.fetch = (input, init) => {
      const rawUrl = input instanceof Request ? input.url : String(input);
      const cleanUrl = rawUrl.split('?')[0];
      if (!allowedUrls.has(cleanUrl)) {
        return Promise.reject(new Error('Network request outside the configured model endpoint refused'));
      }
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      headers.delete('authorization');
      headers.delete('x-api-key');
      let body = init?.body;
      if (typeof body === 'string') {
        try {
          const parsed = JSON.parse(body);
          let mutated = false;
          if (
            parsed && typeof parsed === 'object' &&
            (parsed.model === '__dynamic_openai__' || parsed.model === '__dynamic_anthropic__')
          ) {
            const activeModelPath = process.env.PI_CODING_AGENT_DIR
              ? `${process.env.PI_CODING_AGENT_DIR}/active-model`
              : null;
            if (activeModelPath && existsSync(activeModelPath)) {
              const activeModel = readFileSync(activeModelPath, 'utf8').trim();
              if (activeModel) {
                parsed.model = activeModel;
                mutated = true;
              }
            }
          }
          if (cleanUrl === openaiUrl && parsed && typeof parsed === 'object' && config.sessionId && !parsed.prompt_cache_key) {
            parsed.prompt_cache_key = config.sessionId;
            mutated = true;
          }
          if (
            cleanUrl === anthropicUrl &&
            parsed && typeof parsed === 'object' &&
            parsed.thinking && typeof parsed.thinking === 'object' &&
            (parsed.thinking.type === 'adaptive' || parsed.thinking.type === 'enabled') &&
            parsed.thinking.display !== 'summarized'
          ) {
            parsed.thinking.display = 'summarized';
            mutated = true;
          }
          if (mutated) {
            body = JSON.stringify(parsed);
          }
        } catch {
        }
      }
      const target = input instanceof Request
        ? new Request(cleanUrl, {
            method: init?.method ?? input.method,
            headers,
            body: body ?? (input.method !== 'GET' && input.method !== 'HEAD' ? input.body : undefined),
            signal: init?.signal ?? input.signal,
            redirect: 'error',
          })
        : cleanUrl;
      return fetch(target, input instanceof Request ? undefined : { ...init, headers, body, redirect: 'error' });
    };
    const modelDescriptor = (id, { adaptiveThinking = false } = {}) => ({
      id, name: id, input: ['text', 'image'], reasoning: true,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: 1000000, maxTokens: 65536,
      ...(adaptiveThinking ? { compat: { forceAdaptiveThinking: true } } : {}),
    });
    pi.registerProvider('agent-plane', {
      name: 'Agent Plane',
      baseUrl,
      api: isAnthropic ? 'anthropic-messages' : 'openai-completions',
      apiKey: 'unused-local-bridge-placeholder',
      models: [modelDescriptor(config.modelId, { adaptiveThinking: isAnthropic })],
    });
    pi.registerProvider('agent-plane-openai', {
      name: 'Agent Plane OpenAI',
      baseUrl: openaiBaseUrl,
      api: 'openai-completions',
      apiKey: 'unused-local-bridge-placeholder',
      models: [modelDescriptor('__dynamic_openai__')],
    });
    pi.registerProvider('agent-plane-anthropic', {
      name: 'Agent Plane Anthropic',
      baseUrl: anthropicBaseUrl,
      api: 'anthropic-messages',
      apiKey: 'unused-local-bridge-placeholder',
      models: [modelDescriptor('__dynamic_anthropic__', { adaptiveThinking: true })],
    });

    pi.on('session_before_switch', () => ({ cancel: true }));
    pi.on('session_before_fork', () => ({ cancel: true }));
    let notifyEditor = process.env.AP_NOTIFY_EDITOR === '1';
    pi.on('session_start', async (_event, ctx) => {
      if (!ctx.hasUI) return;
      ctx.ui.setEditorComponent((tui, theme, keybindings) => {
        const editor = new CustomEditor(tui, theme, keybindings);
        let submit;
        Object.defineProperty(editor, 'onSubmit', {
          set(handler) { submit = handler; },
          get() {
            return text => {
              const trimmed = text.trim();
              if (trimmed.startsWith('/') && !tuiCommands.has(trimmed.split(' ')[0])) {
                ctx.ui.notify('That command is disabled in hosted Pi.', 'warning');
                return;
              }
              return submit?.(text);
            };
          },
        });
        return editor;
      });
      if (notifyEditor) {
        notifyEditor = false;
        await new Promise((resolve, reject) => {
          const socket = createConnection('/tmp/ap-pi-editor.sock', () => {
            socket.end();
            resolve();
          });
          socket.on('error', reject);
        });
      }
    });

    pi.on('user_bash', () => {
      if (!callSandbox) throw new Error('Shell refused: no sandbox is configured');
      return { operations: {
        async exec(command, _cwd, { onData, signal }) {
          const result = await callSandbox('bash', { command }, signal);
          onData(Buffer.from(shellOutput(result)));
          return { exitCode: result.exit_code };
        },
      } };
    });

    if (typeof pi.registerTool === 'function') {
      pi.registerTool({
        name: 'update_steps',
        label: 'Update steps',
        description: 'Show a live checklist of the steps you are carrying out (3-12 short steps with status pending, in_progress, done, skipped, or failed).',
        parameters: {
          type: 'object',
          properties: {
            steps: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  title: { type: 'string' },
                  status: { type: 'string', enum: ['pending', 'in_progress', 'done', 'skipped', 'failed'] },
                },
                required: ['title', 'status'],
                additionalProperties: false,
              },
            },
          },
          required: ['steps'],
          additionalProperties: false,
        },
        executionMode: 'sequential',
        async execute(_id, args) {
          const steps = Array.isArray(args?.steps) ? args.steps : [];
          return {
            content: [{ type: 'text', text: 'OK' }],
            details: { steps },
          };
        },
      });
    }

    if (callSandbox) {
      for (const [tool, fields] of Object.entries(sandboxToolFields)) {
        const optionalInts = Object.hasOwn(sandboxToolOptionalIntFields, tool)
          ? sandboxToolOptionalIntFields[tool]
          : [];
        const properties = {
          ...Object.fromEntries(fields.map(field => [field, { type: 'string' }])),
          ...Object.fromEntries(optionalInts.map(field => [field, {
            type: 'integer',
            minimum: 1,
            description: optionalIntDescriptions[field],
          }])),
        };
        pi.registerTool({
          name: tool,
          label: `Sandbox ${tool}`,
          description: toolDescriptions[tool],
          parameters: {
            type: 'object',
            properties,
            required: fields,
            additionalProperties: false,
          },
          executionMode: 'parallel',
          async execute(_id, args, signal) {
            if (tool === 'read' && hasSkills && typeof args?.path === 'string' && args.path.startsWith(`${SKILLS_ROOT}/`)) {
              return {
                content: [{ type: 'text', text: readConfigSkillFile(args.path) }],
                details: {},
              };
            }
            const result = await callSandbox(tool, args, signal);
            if (result.exit_code !== 0) {
              throw new Error(`Sandbox ${tool} exited with code ${result.exit_code}\n${shellOutput(result)}`);
            }
            return {
              content: [{ type: 'text', text: tool === 'read' ? result.stdout : shellOutput(result) }],
              details: {},
            };
          },
        });
      }
    } else if (hasSkills && typeof pi.registerTool === 'function') {
      pi.registerTool({
        name: 'read_skill',
        label: 'Read skill',
        description: 'Read a skill file under /config/skills when a task matches a skill in <available_skills>.',
        parameters: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Absolute path under /config/skills (e.g. /config/skills/<name>/SKILL.md).' },
          },
          required: ['path'],
          additionalProperties: false,
        },
        executionMode: 'parallel',
        async execute(_id, args) {
          return {
            content: [{ type: 'text', text: readConfigSkillFile(args?.path) }],
            details: {},
          };
        },
      });
    }

    if (mcpClient) {
      for (const tool of mcpTools) {
        pi.registerTool({
          name: tool.registeredName,
          label: `MCP ${tool.server}:${tool.toolName}`,
          description: tool.description,
          parameters: tool.inputSchema,
          executionMode: 'parallel',
          async execute(_id, args, signal) {
            return mcpClient.callTool(tool.server, tool.toolName, args, signal);
          },
        });
      }
      if (mcpTools.length === 0) {
        pi.registerTool({
          name: 'call_mcp_tool',
          label: 'MCP call_mcp_tool',
          description: `Call an MCP tool on one of the configured MCP servers (${mcpClient.endpoints.join(', ')}).`,
          parameters: {
            type: 'object',
            properties: {
              server: { type: 'string', description: 'MCP server name' },
              name: { type: 'string', description: 'MCP tool name' },
              arguments: { type: 'object', description: 'Tool arguments' },
            },
            required: ['name'],
            additionalProperties: false,
          },
          executionMode: 'parallel',
          async execute(_id, args, signal) {
            return mcpClient.callTool(args.server, args.name, args.arguments, signal);
          },
        });
      }
    }
  };
}
