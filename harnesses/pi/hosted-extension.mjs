import { createConnection } from 'node:net';
import { createSandboxClient, sandboxToolFields, shellOutput } from './sandbox.mjs';

const tuiCommands = new Set([
  '/compact', '/copy', '/hotkeys', '/name', '/quit', '/session', '/tree',
]);

const toolDescriptions = {
  read: 'Read a text file in the remote sandbox.',
  write: 'Write text to a file in the remote sandbox.',
  edit: 'Replace exact text in a file in the remote sandbox.',
  bash: 'Run a shell command in the remote sandbox.',
};

export function hostedExtension(config, token, CustomEditor, { mcpClient, mcpTools = [] } = {}) {
  const callSandbox = config.sandbox ? createSandboxClient(token) : undefined;
  return pi => {
    const fetch = globalThis.fetch;
    const isAnthropic = typeof config.modelId === 'string' && config.modelId.startsWith('claude-');
    const baseUrl = isAnthropic ? config.modelUrl.replace(/\/v1\/?$/, '') : config.modelUrl;
    const allowedPrefix = isAnthropic ? `${baseUrl}/v1/messages` : `${config.modelUrl}/chat/completions`;
    globalThis.fetch = (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url !== allowedPrefix && !url.startsWith(`${allowedPrefix}?`)) {
        return Promise.reject(new Error('Network request outside the configured model endpoint refused'));
      }
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      headers.delete('authorization');
      headers.delete('x-api-key');
      let body = init?.body;
      if (!isAnthropic && typeof body === 'string' && config.sessionId) {
        try {
          const parsed = JSON.parse(body);
          if (parsed && typeof parsed === 'object' && !parsed.prompt_cache_key) {
            parsed.prompt_cache_key = config.sessionId;
            body = JSON.stringify(parsed);
          }
        } catch {
          // Leave body unchanged if not JSON.
        }
      }
      return fetch(input, { ...init, headers, body, redirect: 'error' });
    };
    pi.registerProvider('agent-plane', {
      name: 'Agent Plane',
      baseUrl,
      api: isAnthropic ? 'anthropic-messages' : 'openai-completions',
      apiKey: 'unused-local-bridge-placeholder',
      models: [{
        id: config.modelId, name: config.modelId, input: ['text', 'image'], reasoning: true,
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 1000000, maxTokens: 65536,
      }],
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

    if (callSandbox) {
      for (const [tool, fields] of Object.entries(sandboxToolFields)) {
        pi.registerTool({
          name: tool,
          label: `Sandbox ${tool}`,
          description: toolDescriptions[tool],
          parameters: {
            type: 'object',
            properties: Object.fromEntries(fields.map(field => [field, { type: 'string' }])),
            required: fields,
            additionalProperties: false,
          },
          executionMode: 'sequential',
          async execute(_id, args, signal) {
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
    }

    if (mcpClient) {
      for (const tool of mcpTools) {
        pi.registerTool({
          name: tool.registeredName,
          label: `MCP ${tool.server}:${tool.toolName}`,
          description: tool.description,
          parameters: tool.inputSchema,
          executionMode: 'sequential',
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
          executionMode: 'sequential',
          async execute(_id, args, signal) {
            return mcpClient.callTool(args.server, args.name, args.arguments, signal);
          },
        });
      }
    }
  };
}
