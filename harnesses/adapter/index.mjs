import {
  SUPPORTED_HARNESSES,
  SANDBOX_TOOLS,
  SANDBOX_CAPABILITY_TOOLS,
  materializeHarnessConfig,
} from './config_layout.mjs';

export { SUPPORTED_HARNESSES, SANDBOX_TOOLS, SANDBOX_CAPABILITY_TOOLS, materializeHarnessConfig };

export const LOCAL_SANDBOX_TOOLS = new Set(['bash', 'read', 'write', 'edit']);
export const CLIENT_MCP_SERVERS = new Set(['client', 'ap_client', 'agent_plane_client']);
export const BARE_TOOLS = new Set([...LOCAL_SANDBOX_TOOLS]);

const INTERNAL_SERVERS = new Set([
  'agent_plane',
  'agent-plane',
  'sandbox',
  'local',
  'default',
]);

const META_TOOLS = new Set([
  'call_mcp_tool',
  'mcp_call',
  'invoke_mcp_tool',
]);

const GENERIC_RESULT_NAMES = new Set([
  '',
  'tool_result',
  'tool_output',
  'function_call_output',
  'function_result',
  'mcp_tool_call',
  'mcp_tool_result',
  'call_mcp_tool',
  'unknown',
]);

const TOOL_ALIASES = new Map([
  ['bash', 'bash'],
  ['shell', 'bash'],
  ['run_command', 'bash'],
  ['command_execution', 'bash'],
  ['read', 'read'],
  ['read_file', 'read'],
  ['write', 'write'],
  ['write_file', 'write'],
  ['edit', 'edit'],
  ['edit_file', 'edit'],
]);

const STATE_MAP = new Map([
  ['running', 'running'],
  ['in_progress', 'running'],
  ['working', 'running'],
  ['started', 'running'],
  ['needs_input', 'needs_input'],
  ['needs input', 'needs_input'],
  ['waiting_for_input', 'needs_input'],
  ['input_requested', 'needs_input'],
  ['needs_approval', 'needs_approval'],
  ['needs approval', 'needs_approval'],
  ['awaiting_approval', 'needs_approval'],
  ['approval_requested', 'needs_approval'],
  ['permission_request', 'needs_approval'],
  ['finished', 'finished'],
  ['completed', 'finished'],
  ['done', 'finished'],
  ['idle', 'finished'],
  ['failed', 'failed'],
  ['error', 'failed'],
]);

function normalizeState(raw) {
  if (typeof raw !== 'string') return null;
  const key = raw.trim().toLowerCase().replace(/-/g, '_');
  return STATE_MAP.get(key) ?? null;
}

function parseArgsObject(raw) {
  if (raw == null) return {};
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return {};
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
      return { value: parsed };
    } catch {
      return { raw: trimmed };
    }
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    return raw;
  }
  return { value: raw };
}

function canonicalBareTool(name) {
  if (typeof name !== 'string') return null;
  const lowered = name.trim().toLowerCase();
  const aliased = TOOL_ALIASES.get(lowered);
  return aliased && BARE_TOOLS.has(aliased) ? aliased : null;
}

/**
 * Unwraps meta-tool calls (e.g. `call_mcp_tool` or `mcp__agent_plane__*`) into bare tool names
 * for local sandbox tools (`bash`, `read`, `write`, `edit`) and attached client MCP tools
 * (`client`, `ap_client`, `agent_plane_client`), while preserving `toolkit` grouping
 * for external MCP gateway tools.
 */
export function unwrapToolCall(rawTool, rawArgs = {}, explicitServer = undefined) {
  const argsObj = parseArgsObject(rawArgs);
  const toolName = typeof rawTool === 'string' ? rawTool.trim() : '';

  if (META_TOOLS.has(toolName.toLowerCase())) {
    const server = String(
      argsObj.ServerName
      ?? argsObj.server_name
      ?? argsObj.server
      ?? argsObj.toolkit
      ?? explicitServer
      ?? '',
    ).trim();
    const innerTool = String(
      argsObj.ToolName
      ?? argsObj.tool_name
      ?? argsObj.tool
      ?? argsObj.name
      ?? '',
    ).trim();
    const innerArgs = parseArgsObject(
      argsObj.Arguments
      ?? argsObj.arguments
      ?? argsObj.args
      ?? argsObj.input
      ?? {},
    );
    if (innerTool) {
      return unwrapToolCall(innerTool, innerArgs, server || undefined);
    }
    return { tool: toolName, args: argsObj };
  }

  if (explicitServer) {
    const serverLower = explicitServer.toLowerCase();
    if (CLIENT_MCP_SERVERS.has(serverLower)) {
      return { tool: toolName, args: argsObj };
    }
    const bare = canonicalBareTool(toolName);
    if (bare && INTERNAL_SERVERS.has(serverLower)) {
      return { tool: bare, args: argsObj };
    }
    if (INTERNAL_SERVERS.has(serverLower) && toolName.includes('__')) {
      const idx = toolName.indexOf('__');
      const nestedToolkit = toolName.slice(0, idx);
      const nestedTool = toolName.slice(idx + 2);
      if (nestedToolkit && nestedTool) {
        if (CLIENT_MCP_SERVERS.has(nestedToolkit.toLowerCase())) {
          return { tool: nestedTool, args: argsObj };
        }
        return { toolkit: nestedToolkit, tool: nestedTool, args: argsObj };
      }
    }
    if (bare && !serverLower) {
      return { tool: bare, args: argsObj };
    }
    return { toolkit: explicitServer, tool: toolName, args: argsObj };
  }

  if (toolName.startsWith('mcp__')) {
    const rest = toolName.slice(5);
    const sepIndex = rest.indexOf('__');
    if (sepIndex > 0 && sepIndex < rest.length - 2) {
      const server = rest.slice(0, sepIndex);
      const innerTool = rest.slice(sepIndex + 2);
      return unwrapToolCall(innerTool, argsObj, server);
    }
  }

  const delimited = /^([A-Za-z0-9_-]+)[/:]([A-Za-z0-9_.-]+)$/.exec(toolName);
  if (delimited) {
    const [, server, innerTool] = delimited;
    return unwrapToolCall(innerTool, argsObj, server);
  }

  const dunder = /^([A-Za-z0-9-]+)__([A-Za-z0-9_.-]+)$/.exec(toolName);
  if (dunder) {
    const [, server, innerTool] = dunder;
    return unwrapToolCall(innerTool, argsObj, server);
  }

  const bare = canonicalBareTool(toolName);
  if (bare) {
    return { tool: bare, args: argsObj };
  }

  return { tool: toolName || 'unknown', args: argsObj };
}

function splitLines(text) {
  if (text === '') return [];
  const normalized = text.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function generateUnifiedDiff(path, before, after) {
  const afterLines = typeof after === 'string' ? splitLines(after) : [];
  if (typeof before !== 'string') {
    const header = [
      '--- /dev/null',
      `+++ b/${path}`,
      `@@ -0,0 +1,${afterLines.length} @@`,
    ];
    return [...header, ...afterLines.map(line => `+${line}`)].join('\n');
  }

  const beforeLines = splitLines(before);
  const header = [
    `--- a/${path}`,
    `+++ b/${path}`,
    `@@ -1,${beforeLines.length} +1,${afterLines.length} @@`,
  ];
  return [
    ...header,
    ...beforeLines.map(line => `-${line}`),
    ...afterLines.map(line => `+${line}`),
  ].join('\n');
}

/**
 * Builds uniform structured diff metadata (`{ path, before?, after?, unified? }`)
 * for `write` and `edit` `tool_result` events across all harnesses.
 */
export function buildDiffMetadata({ tool, args = {}, rawDiff = undefined, isError = false }) {
  if (isError || (tool !== 'write' && tool !== 'edit')) {
    return undefined;
  }

  const diffObj = rawDiff && typeof rawDiff === 'object' ? rawDiff : {};
  const rawUnified = typeof rawDiff === 'string'
    ? rawDiff
    : (typeof diffObj.unified === 'string'
      ? diffObj.unified
      : (typeof diffObj.patch === 'string'
        ? diffObj.patch
        : (typeof diffObj.diff === 'string' ? diffObj.diff : undefined)));

  const path = diffObj.path
    ?? diffObj.file_path
    ?? diffObj.filePath
    ?? args.path
    ?? args.file_path
    ?? args.filePath
    ?? args.Path;

  if (typeof path !== 'string' || path.trim().length === 0) {
    return undefined;
  }

  let before = diffObj.before ?? diffObj.oldText ?? diffObj.old_string ?? diffObj.old_str;
  let after = diffObj.after ?? diffObj.newText ?? diffObj.new_string ?? diffObj.new_str;

  if (tool === 'edit') {
    if (before === undefined) {
      before = args.oldText ?? args.old_string ?? args.old_str ?? args.Target ?? args.before;
    }
    if (after === undefined) {
      after = args.newText ?? args.new_string ?? args.new_str ?? args.Replacement ?? args.after;
    }
  } else if (tool === 'write') {
    if (after === undefined) {
      after = args.content ?? args.Content ?? args.text ?? args.after;
    }
  }

  const diff = { path: path.trim() };
  if (typeof before === 'string') diff.before = before;
  if (typeof after === 'string') diff.after = after;

  if (typeof rawUnified === 'string' && rawUnified.length > 0) {
    diff.unified = rawUnified;
  } else if (typeof after === 'string' || typeof before === 'string') {
    diff.unified = generateUnifiedDiff(diff.path, diff.before, diff.after);
  }

  return diff;
}

function extractTextOutput(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    return value
      .map(part => {
        if (typeof part === 'string') return part;
        if (part && typeof part === 'object') {
          if (typeof part.text === 'string') return part.text;
          if (typeof part.content === 'string') return part.content;
        }
        return JSON.stringify(part);
      })
      .join('');
  }
  if (typeof value === 'object') {
    if (Array.isArray(value.content)) {
      return extractTextOutput(value.content);
    }
    if (typeof value.text === 'string') return value.text;
    if (typeof value.output === 'string') return value.output;
    if (typeof value.stdout === 'string' || typeof value.stderr === 'string') {
      const stdout = typeof value.stdout === 'string' ? value.stdout : '';
      const stderr = typeof value.stderr === 'string' ? value.stderr : '';
      return stderr ? (stdout ? `${stdout}\n${stderr}` : stderr) : stdout;
    }
    return JSON.stringify(value);
  }
  return String(value);
}

function normalizeUsage(raw, extraCostUsd) {
  if (!raw || typeof raw !== 'object') return undefined;
  const inputTokens = raw.input_tokens ?? raw.inputTokens ?? raw.prompt_tokens ?? raw.input;
  const outputTokens = raw.output_tokens ?? raw.outputTokens ?? raw.completion_tokens ?? raw.output;
  const totalTokens = raw.total_tokens ?? raw.totalTokens;
  const inclusiveCachedTokens = raw.cached_input_tokens ?? raw.cachedInputTokens;
  const disjointCacheReadTokens = raw.cache_read_input_tokens ?? raw.cache_read_tokens ?? raw.cacheReadTokens ?? raw.cacheRead;
  const cacheCreationTokens =
    raw.cache_creation_input_tokens ?? raw.cache_creation_tokens ?? raw.cache_write_tokens ?? raw.cacheWriteTokens ?? raw.cacheWrite;
  const rawCostUsd =
    raw.cost_usd ??
    (raw.cost && typeof raw.cost === 'object' ? (raw.cost.total ?? raw.cost.amount) : undefined) ??
    extraCostUsd;

  const usage = {};
  if (typeof inputTokens === 'number') usage.input_tokens = inputTokens;
  if (typeof outputTokens === 'number') usage.output_tokens = outputTokens;
  if (typeof totalTokens === 'number') {
    usage.total_tokens = totalTokens;
  } else if (typeof inputTokens === 'number' && typeof outputTokens === 'number') {
    usage.total_tokens = inputTokens + outputTokens;
  }
  if (typeof inclusiveCachedTokens === 'number') {
    usage.cached_input_tokens = inclusiveCachedTokens;
  } else if (typeof disjointCacheReadTokens === 'number') {
    usage.cache_read_tokens = disjointCacheReadTokens;
  }
  if (typeof cacheCreationTokens === 'number') {
    usage.cache_creation_input_tokens = cacheCreationTokens;
  }
  if (typeof rawCostUsd === 'number' && Number.isFinite(rawCostUsd) && rawCostUsd > 0) {
    usage.cost_usd = rawCostUsd;
  }

  return Object.keys(usage).length > 0 ? usage : undefined;
}

function addUsageTotals(acc, usage) {
  if (!usage) return acc;
  const next = acc ? { ...acc } : {};
  if (typeof usage.input_tokens === 'number') {
    next.input_tokens = (next.input_tokens ?? 0) + usage.input_tokens;
  }
  if (typeof usage.output_tokens === 'number') {
    next.output_tokens = (next.output_tokens ?? 0) + usage.output_tokens;
  }
  if (typeof usage.total_tokens === 'number') {
    next.total_tokens = (next.total_tokens ?? 0) + usage.total_tokens;
  } else if (typeof next.input_tokens === 'number' && typeof next.output_tokens === 'number') {
    next.total_tokens = next.input_tokens + next.output_tokens;
  }
  if (typeof usage.cached_input_tokens === 'number') {
    next.cached_input_tokens = (next.cached_input_tokens ?? 0) + usage.cached_input_tokens;
  }
  if (typeof usage.cache_read_tokens === 'number') {
    next.cache_read_tokens = (next.cache_read_tokens ?? 0) + usage.cache_read_tokens;
  }
  if (typeof usage.cache_creation_input_tokens === 'number') {
    next.cache_creation_input_tokens = (next.cache_creation_input_tokens ?? 0) + usage.cache_creation_input_tokens;
  }
  if (typeof usage.cost_usd === 'number') {
    next.cost_usd = Number(((next.cost_usd ?? 0) + usage.cost_usd).toFixed(12));
  }
  return Object.keys(next).length > 0 ? next : undefined;
}

/**
 * Creates a stateful harness adapter for `pi`, `claude`, `codex`, or `agy`.
 */
export function createAdapter(harness) {
  if (!SUPPORTED_HARNESSES.includes(harness)) {
    throw new Error(`Unsupported harness "${harness}". Expected one of: ${SUPPORTED_HARNESSES.join(', ')}`);
  }

  const pendingCalls = new Map();
  const streamedItemIds = new Set();
  const streamedReasoningIds = new Set();
  const emittedPiErrors = new Set();
  const agySteps = new Map();
  let piTurnUsage = undefined;
  let sawPiThinkingDelta = false;
  let sawClaudeStreamDelta = false;
  let sawClaudeThinkingDelta = false;
  let sawAgyTextDelta = false;
  let syntheticCallCounter = 0;

  function extractPiMessageErrors(messages) {
    const errors = [];
    for (const msg of messages) {
      if (
        msg
        && typeof msg === 'object'
        && msg.stopReason === 'error'
        && typeof msg.errorMessage === 'string'
        && msg.errorMessage.length > 0
      ) {
        if (!emittedPiErrors.has(msg.errorMessage)) {
          emittedPiErrors.add(msg.errorMessage);
          errors.push({ type: 'error', message: msg.errorMessage });
        }
      }
    }
    return errors;
  }

  function nextCallId() {
    syntheticCallCounter += 1;
    return `${harness}-call-${syntheticCallCounter}`;
  }

  function recordToolCall({ callId, rawTool, rawArgs, explicitServer }) {
    const id = typeof callId === 'string' && callId.length > 0 ? callId : nextCallId();
    const unwrapped = unwrapToolCall(rawTool, rawArgs, explicitServer);
    const entry = {
      tool: unwrapped.tool,
      ...(unwrapped.toolkit ? { toolkit: unwrapped.toolkit } : {}),
      args: unwrapped.args,
    };
    pendingCalls.set(id, entry);
    return {
      type: 'tool_call',
      call_id: id,
      tool: entry.tool,
      ...(entry.toolkit ? { toolkit: entry.toolkit } : {}),
      args: entry.args,
    };
  }

  function buildToolResult({ callId, rawTool, explicitServer, output, isError = false, rawDiff }) {
    const id = typeof callId === 'string' && callId.length > 0 ? callId : nextCallId();
    const tracked = pendingCalls.get(id);
    if (tracked) {
      pendingCalls.delete(id);
    }

    let tool;
    let toolkit;
    let args = {};
    if (tracked) {
      tool = tracked.tool;
      toolkit = tracked.toolkit;
      args = tracked.args;
    } else if (typeof rawTool === 'string' && !GENERIC_RESULT_NAMES.has(rawTool.trim().toLowerCase())) {
      const unwrapped = unwrapToolCall(rawTool, {}, explicitServer);
      tool = unwrapped.tool;
      toolkit = unwrapped.toolkit;
    } else {
      tool = 'unknown';
    }

    const normalizedError = Boolean(isError);
    const diff = buildDiffMetadata({
      tool,
      args,
      rawDiff,
      isError: normalizedError,
    });

    return {
      type: 'tool_result',
      call_id: id,
      tool,
      ...(toolkit ? { toolkit } : {}),
      output: extractTextOutput(output),
      is_error: normalizedError,
      ...(diff ? { diff } : {}),
    };
  }

  function pushTextDelta(events, text) {
    if (typeof text === 'string' && text.length > 0) {
      events.push({ type: 'text_delta', text });
      return true;
    }
    return false;
  }

  function pushThinkingDelta(events, text) {
    if (typeof text === 'string' && text.length > 0) {
      events.push({ type: 'thinking_delta', text });
      return true;
    }
    return false;
  }

  function handlePiEvent(ev) {
    const events = [];
    switch (ev.type) {
      case 'agent_start':
        emittedPiErrors.clear();
        piTurnUsage = undefined;
        events.push({ type: 'state_change', state: 'running' });
        break;

      case 'turn_start':
      case 'message_start':
        sawPiThinkingDelta = false;
        if (ev.type === 'turn_start') {
          events.push({ type: 'state_change', state: 'running' });
        }
        break;

      case 'message_end': {
        const msg = ev.message && typeof ev.message === 'object' ? ev.message : ev;
        if (msg.role === 'assistant' && msg.usage) {
          piTurnUsage = addUsageTotals(piTurnUsage, normalizeUsage(msg.usage));
        }
        if (!sawPiThinkingDelta && Array.isArray(msg.content)) {
          for (const block of msg.content) {
            if (block?.type === 'thinking') {
              pushThinkingDelta(events, block.thinking);
            }
          }
        }
        sawPiThinkingDelta = false;
        events.push(...extractPiMessageErrors([msg]));
        break;
      }

      case 'message_update': {
        const sub = ev.assistantMessageEvent ?? ev.delta ?? ev;
        if (sub?.type === 'text_delta') {
          pushTextDelta(events, sub.delta ?? sub.text);
        } else if (sub?.type === 'thinking_delta' || sub?.type === 'thought_delta') {
          if (pushThinkingDelta(events, sub.delta ?? sub.thinking ?? sub.text)) {
            sawPiThinkingDelta = true;
          }
        }
        break;
      }

      case 'text_delta':
      case 'content_delta':
        pushTextDelta(events, ev.text ?? ev.delta);
        break;

      case 'thinking_delta':
      case 'thought_delta': {
        if (pushThinkingDelta(events, ev.text ?? ev.thinking ?? ev.delta)) {
          sawPiThinkingDelta = true;
        }
        break;
      }

      case 'tool_execution_start':
        events.push(recordToolCall({
          callId: ev.toolCallId ?? ev.call_id ?? ev.id,
          rawTool: ev.toolName ?? ev.tool ?? ev.name,
          rawArgs: ev.args ?? ev.arguments ?? ev.input,
        }));
        break;

      case 'tool_execution_end':
        events.push(buildToolResult({
          callId: ev.toolCallId ?? ev.call_id ?? ev.id,
          rawTool: ev.toolName ?? ev.tool ?? ev.name,
          output: ev.result ?? ev.output,
          isError: ev.isError ?? ev.is_error ?? false,
          rawDiff: ev.diff ?? ev.result?.details?.diff ?? ev.details?.diff,
        }));
        break;

      case 'extension_ui_request': {
        if (ev.method === 'confirm') {
          events.push({ type: 'state_change', state: 'needs_approval' });
        } else if (ev.method === 'input' || ev.method === 'select' || ev.method === 'editor') {
          events.push({ type: 'state_change', state: 'needs_input' });
        }
        break;
      }

      case 'state_hook':
      case 'state_change':
      case 'status': {
        const state = normalizeState(ev.state ?? ev.status);
        if (state) events.push({ type: 'state_change', state });
        break;
      }

      case 'agent_end':
      case 'invocation_complete': {
        const candidateMessages = [];
        if (Array.isArray(ev.messages)) {
          candidateMessages.push(...ev.messages);
        }
        if (ev.message && typeof ev.message === 'object') {
          candidateMessages.push(ev.message);
        }
        candidateMessages.push(ev);
        events.push(...extractPiMessageErrors(candidateMessages));
        emittedPiErrors.clear();

        let usage = normalizeUsage(ev.usage) ?? piTurnUsage;
        if (!usage && Array.isArray(ev.messages)) {
          for (const msg of ev.messages) {
            if (msg?.role === 'assistant' && msg.usage) {
              usage = addUsageTotals(usage, normalizeUsage(msg.usage));
            }
          }
        }
        piTurnUsage = undefined;
        events.push({
          type: 'invocation_complete',
          ...(usage ? { usage } : {}),
        });
        events.push({ type: 'state_change', state: 'finished' });
        break;
      }

      case 'response':
        if (ev.success === false) {
          events.push({ type: 'error', message: String(ev.error ?? 'Pi RPC command failed') });
        }
        break;

      case 'error':
        events.push({ type: 'error', message: String(ev.message ?? ev.error ?? 'Unknown Pi error') });
        break;

      default:
        break;
    }
    return events;
  }

  function handleClaudeEvent(ev) {
    const events = [];
    switch (ev.type) {
      case 'system':
        if (ev.subtype === 'init') {
          events.push({ type: 'state_change', state: 'running' });
        }
        break;

      case 'stream_event': {
        const inner = ev.event;
        if (inner?.type === 'content_block_delta' && inner.delta?.type === 'text_delta') {
          if (pushTextDelta(events, inner.delta.text)) {
            sawClaudeStreamDelta = true;
          }
        } else if (inner?.type === 'content_block_delta' && inner.delta?.type === 'thinking_delta') {
          if (pushThinkingDelta(events, inner.delta.thinking)) {
            sawClaudeThinkingDelta = true;
          }
        } else if (inner?.type === 'message_stop') {
          sawClaudeStreamDelta = false;
          sawClaudeThinkingDelta = false;
        }
        break;
      }

      case 'assistant': {
        const blocks = Array.isArray(ev.message?.content) ? ev.message.content : [];
        for (const block of blocks) {
          if (block?.type === 'thinking') {
            if (!sawClaudeThinkingDelta) {
              pushThinkingDelta(events, block.thinking);
            }
          } else if (block?.type === 'text') {
            if (!sawClaudeStreamDelta) {
              pushTextDelta(events, block.text);
            }
          } else if (block?.type === 'tool_use') {
            events.push(recordToolCall({
              callId: block.id,
              rawTool: block.name,
              rawArgs: block.input,
            }));
          }
        }
        sawClaudeStreamDelta = false;
        sawClaudeThinkingDelta = false;
        break;
      }

      case 'user': {
        const blocks = Array.isArray(ev.message?.content) ? ev.message.content : [];
        const rawDiff = ev.tool_use_result?.diff
          ?? (ev.tool_use_result?.filePath ? ev.tool_use_result : undefined);
        for (const block of blocks) {
          if (block?.type === 'tool_result') {
            events.push(buildToolResult({
              callId: block.tool_use_id ?? block.id,
              rawTool: block.name ?? 'tool_result',
              output: block.content,
              isError: block.is_error ?? false,
              rawDiff: block.diff ?? rawDiff,
            }));
          }
        }
        break;
      }

      case 'permission_request':
        events.push({ type: 'state_change', state: 'needs_approval' });
        break;

      case 'state_hook':
      case 'state_change': {
        const state = normalizeState(ev.state ?? ev.status);
        if (state) events.push({ type: 'state_change', state });
        break;
      }

      case 'result': {
        const isErr = Boolean(ev.is_error) || (typeof ev.subtype === 'string' && ev.subtype.startsWith('error'));
        if (isErr) {
          events.push({
            type: 'error',
            message: String(ev.error ?? ev.result ?? 'Claude invocation failed'),
          });
          events.push({ type: 'state_change', state: 'failed' });
        } else {
          const usage = normalizeUsage(ev.usage, ev.total_cost_usd);
          events.push({
            type: 'invocation_complete',
            ...(usage ? { usage } : {}),
          });
          events.push({ type: 'state_change', state: 'finished' });
        }
        break;
      }

      case 'error':
        events.push({
          type: 'error',
          message: String(ev.error?.message ?? ev.message ?? ev.error ?? 'Unknown Claude error'),
        });
        break;

      default:
        break;
    }
    return events;
  }

  function handleCodexEvent(ev) {
    const events = [];
    switch (ev.type) {
      case 'thread.started':
      case 'turn.started':
        events.push({ type: 'state_change', state: 'running' });
        break;

      case 'item.delta':
      case 'response.output_text.delta':
      case 'agent_message_delta': {
        if (pushTextDelta(events, ev.delta ?? ev.text)) {
          if (typeof ev.item_id === 'string') {
            streamedItemIds.add(ev.item_id);
          }
        }
        break;
      }

      case 'reasoning_delta':
      case 'agent_reasoning_delta':
      case 'item.reasoning.delta':
      case 'response.reasoning_text.delta':
      case 'response.reasoning_summary_text.delta': {
        if (pushThinkingDelta(events, ev.delta ?? ev.text ?? ev.thinking)) {
          if (typeof ev.item_id === 'string') {
            streamedReasoningIds.add(ev.item_id);
          }
        }
        break;
      }

      case 'item.started': {
        const item = ev.item ?? {};
        if (item.type === 'command_execution') {
          events.push(recordToolCall({
            callId: item.id,
            rawTool: 'bash',
            rawArgs: { command: item.command ?? '' },
          }));
        } else if (item.type === 'mcp_tool_call') {
          events.push(recordToolCall({
            callId: item.id,
            rawTool: item.tool ?? item.name,
            rawArgs: item.arguments ?? item.args,
            explicitServer: item.server,
          }));
        } else if (item.type === 'function_call') {
          events.push(recordToolCall({
            callId: item.call_id ?? item.id,
            rawTool: item.name,
            rawArgs: item.arguments ?? item.args,
          }));
        } else if (item.type === 'file_change') {
          const kind = item.kind === 'create' || item.kind === 'write' ? 'write' : 'edit';
          events.push(recordToolCall({
            callId: item.id,
            rawTool: kind,
            rawArgs: {
              path: item.path,
              ...(typeof item.before === 'string' ? { oldText: item.before } : {}),
              ...(typeof item.after === 'string' ? { newText: item.after, content: item.after } : {}),
            },
          }));
        }
        break;
      }

      case 'item.completed': {
        const item = ev.item ?? {};
        if (item.type === 'agent_message') {
          if (!streamedItemIds.has(item.id)) {
            pushTextDelta(events, item.text);
          }
          streamedItemIds.delete(item.id);
        } else if (item.type === 'reasoning') {
          if (!streamedReasoningIds.has(item.id)) {
            let text = '';
            if (typeof item.text === 'string' && item.text.length > 0) {
              text = item.text;
            } else if (typeof item.summary === 'string' && item.summary.length > 0) {
              text = item.summary;
            } else if (Array.isArray(item.summary)) {
              text = item.summary
                .map(part => (typeof part === 'string' ? part : typeof part?.text === 'string' ? part.text : ''))
                .filter(Boolean)
                .join('\n');
            }
            if (text.length > 0) {
              events.push({ type: 'thinking_delta', text });
            }
          }
          streamedReasoningIds.delete(item.id);
        } else if (item.type === 'command_execution') {
          events.push(buildToolResult({
            callId: item.id,
            rawTool: 'bash',
            output: item.aggregated_output ?? item.output ?? '',
            isError: typeof item.exit_code === 'number' ? item.exit_code !== 0 : Boolean(item.is_error),
          }));
        } else if (item.type === 'mcp_tool_call') {
          events.push(buildToolResult({
            callId: item.id,
            rawTool: item.tool ?? item.name ?? 'mcp_tool_call',
            explicitServer: item.server,
            output: item.result ?? item.output ?? item.error ?? '',
            isError: Boolean(item.error) || Boolean(item.is_error) || item.status === 'failed',
            rawDiff: item.diff,
          }));
        } else if (item.type === 'function_call_output') {
          events.push(buildToolResult({
            callId: item.call_id ?? item.id,
            rawTool: item.name ?? 'function_call_output',
            output: item.output ?? item.result ?? '',
            isError: Boolean(item.is_error),
            rawDiff: item.diff,
          }));
        } else if (item.type === 'file_change') {
          const kind = item.kind === 'create' || item.kind === 'write' ? 'write' : 'edit';
          events.push(buildToolResult({
            callId: item.id,
            rawTool: kind,
            output: item.summary ?? `Updated ${item.path ?? 'file'}`,
            isError: item.status === 'failed' || Boolean(item.is_error),
            rawDiff: item.diff ?? {
              path: item.path,
              ...(typeof item.before === 'string' ? { before: item.before } : {}),
              ...(typeof item.after === 'string' ? { after: item.after } : {}),
              ...(typeof item.patch === 'string' ? { unified: item.patch } : {}),
            },
          }));
        }
        break;
      }

      case 'approval_requested':
      case 'exec_approval_request':
        events.push({ type: 'state_change', state: 'needs_approval' });
        break;

      case 'input_requested':
        events.push({ type: 'state_change', state: 'needs_input' });
        break;

      case 'state_hook':
      case 'state_change': {
        const state = normalizeState(ev.state ?? ev.status);
        if (state) events.push({ type: 'state_change', state });
        break;
      }

      case 'turn.completed': {
        let usage = normalizeUsage(ev.usage) ?? piTurnUsage;
        if (!usage && Array.isArray(ev.messages)) {
          for (const msg of ev.messages) {
            if (msg?.role === 'assistant' && msg.usage) {
              usage = addUsageTotals(usage, normalizeUsage(msg.usage));
            }
          }
        }
        piTurnUsage = undefined;
        events.push({
          type: 'invocation_complete',
          ...(usage ? { usage } : {}),
        });
        events.push({ type: 'state_change', state: 'finished' });
        break;
      }

      case 'turn.failed':
        events.push({
          type: 'error',
          message: String(ev.error?.message ?? ev.error ?? ev.message ?? 'Codex turn failed'),
        });
        events.push({ type: 'state_change', state: 'failed' });
        break;

      case 'error': {
        const msg = String(ev.message ?? ev.error?.message ?? ev.error ?? 'Unknown Codex error');
        if (/^Reconnecting\.\.\.\s*\d+\/\d+/i.test(msg.trim())) {
          break;
        }
        events.push({
          type: 'error',
          message: msg,
        });
        break;
      }

      default:
        break;
    }
    return events;
  }

  function handleAgyEvent(ev) {
    const events = [];
    if (ev.event === 'init') {
      agySteps.clear();
      sawAgyTextDelta = false;
      events.push({ type: 'state_change', state: 'running' });
      return events;
    }
    if (ev.event === 'step_update' && ev.step_update && typeof ev.step_update === 'object') {
      const su = ev.step_update;
      const thought = su.thinking_delta ?? su.thought_delta;
      pushThinkingDelta(events, thought);
      if (pushTextDelta(events, su.text_delta)) {
        sawAgyTextDelta = true;
      }
      const toolInfo = su.tool_info && typeof su.tool_info === 'object' ? su.tool_info : null;
      const rawTool = toolInfo?.name ?? su.tool_name;
      if (typeof rawTool === 'string' && rawTool.length > 0) {
        const stepKey = su.step_index !== undefined && su.step_index !== null
          ? `step:${su.step_index}`
          : `tool:${rawTool}:${agySteps.size}`;
        let step = agySteps.get(stepKey);
        if (!step) {
          const callId = su.step_index !== undefined && su.step_index !== null
            ? `agy-step-${su.step_index}`
            : nextCallId();
          step = { callId, rawTool, started: false, ended: false };
          agySteps.set(stepKey, step);
        }
        if (!step.started) {
          step.started = true;
          events.push(recordToolCall({
            callId: step.callId,
            rawTool,
            rawArgs: toolInfo?.parameters ?? su.parameters ?? su.args,
          }));
        }
        const stateStr = typeof su.state === 'string' ? su.state.trim().toUpperCase() : '';
        const isErrorState = stateStr === 'ERROR'
          || stateStr === 'FAILED'
          || stateStr === 'CANCELED'
          || stateStr === 'CANCELLED'
          || stateStr === 'DENIED'
          || stateStr === 'REJECTED';
        const isTerminalState = isErrorState || stateStr === 'DONE' || stateStr === 'COMPLETED';
        const hasOutput = toolInfo && (toolInfo.output !== undefined || toolInfo.error !== undefined);
        if (!step.ended && (isTerminalState || hasOutput)) {
          step.ended = true;
          const errObj = toolInfo?.error;
          const errMsg = typeof errObj === 'string'
            ? errObj
            : (errObj && typeof errObj === 'object' ? (errObj.message ?? JSON.stringify(errObj)) : '');
          const isError = Boolean(errObj) || isErrorState;
          const output = toolInfo?.output !== undefined && toolInfo?.output !== null
            ? toolInfo.output
            : errMsg;
          events.push(buildToolResult({
            callId: step.callId,
            rawTool,
            output,
            isError,
          }));
        }
      }
      return events;
    }
    if (ev.event === 'result' && ev.result && typeof ev.result === 'object') {
      const res = ev.result;
      const alreadyStreamed = sawAgyTextDelta;
      sawAgyTextDelta = false;
      agySteps.clear();
      if (res.status === 'ERROR' || res.error) {
        events.push({
          type: 'error',
          message: String(res.error ?? 'Unknown agy error'),
        });
        events.push({ type: 'state_change', state: 'failed' });
      } else {
        if (!alreadyStreamed) {
          pushTextDelta(events, res.response);
        }
        const usage = normalizeUsage(res.usage);
        events.push({
          type: 'invocation_complete',
          ...(usage ? { usage } : {}),
        });
        events.push({ type: 'state_change', state: 'finished' });
      }
      return events;
    }
    switch (ev.type) {
      case 'session_start':
      case 'turn_start':
      case 'invocation_start':
        events.push({ type: 'state_change', state: 'running' });
        break;

      case 'text_delta':
      case 'assistant_delta':
      case 'content_delta': {
        pushTextDelta(events, ev.text ?? ev.delta);
        break;
      }

      case 'thinking_delta':
      case 'thought_delta':
      case 'reasoning_delta':
      case 'agent_thought_chunk': {
        pushThinkingDelta(events, ev.text ?? ev.delta ?? ev.thinking ?? ev.content?.text);
        break;
      }

      case 'tool_call':
      case 'tool_use':
      case 'function_call':
        events.push(recordToolCall({
          callId: ev.call_id ?? ev.id,
          rawTool: ev.tool ?? ev.name,
          rawArgs: ev.args ?? ev.arguments ?? ev.input,
          explicitServer: ev.server ?? ev.toolkit,
        }));
        break;

      case 'tool_result':
      case 'function_result':
        events.push(buildToolResult({
          callId: ev.call_id ?? ev.id,
          rawTool: ev.tool ?? ev.name ?? 'tool_result',
          explicitServer: ev.server ?? ev.toolkit,
          output: ev.output ?? ev.result ?? ev.content ?? '',
          isError: ev.is_error ?? ev.isError ?? false,
          rawDiff: ev.diff,
        }));
        break;

      case 'approval_request':
      case 'needs_approval':
        events.push({ type: 'state_change', state: 'needs_approval' });
        break;

      case 'user_input_request':
      case 'needs_input':
        events.push({ type: 'state_change', state: 'needs_input' });
        break;

      case 'state_hook':
      case 'state_change': {
        const state = normalizeState(ev.state ?? ev.status);
        if (state) events.push({ type: 'state_change', state });
        break;
      }

      case 'invocation_complete':
      case 'turn_complete':
      case 'done': {
        let usage = normalizeUsage(ev.usage) ?? piTurnUsage;
        if (!usage && Array.isArray(ev.messages)) {
          for (const msg of ev.messages) {
            if (msg?.role === 'assistant' && msg.usage) {
              usage = addUsageTotals(usage, normalizeUsage(msg.usage));
            }
          }
        }
        piTurnUsage = undefined;
        events.push({
          type: 'invocation_complete',
          ...(usage ? { usage } : {}),
        });
        events.push({ type: 'state_change', state: 'finished' });
        break;
      }

      case 'error':
        events.push({
          type: 'error',
          message: String(ev.message ?? ev.error?.message ?? ev.error ?? 'Unknown agy error'),
        });
        break;

      default:
        break;
    }
    return events;
  }

  function pushEvent(ev) {
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      return [{ type: 'error', message: 'Expected JSON object event' }];
    }
    if (harness === 'pi') return handlePiEvent(ev);
    if (harness === 'claude') return handleClaudeEvent(ev);
    if (harness === 'codex') return handleCodexEvent(ev);
    return handleAgyEvent(ev);
  }

  function pushLine(line) {
    if (typeof line !== 'string') {
      return pushEvent(line);
    }
    const trimmed = line.trim();
    if (!trimmed) return [];
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (error) {
      return [{ type: 'error', message: `Invalid JSON line: ${error.message}` }];
    }
    return pushEvent(parsed);
  }

  function reset() {
    pendingCalls.clear();
    streamedItemIds.clear();
    streamedReasoningIds.clear();
    piTurnUsage = undefined;
    sawPiThinkingDelta = false;
    sawClaudeStreamDelta = false;
    sawClaudeThinkingDelta = false;
    syntheticCallCounter = 0;
  }

  return {
    harness,
    push: pushLine,
    pushEvent,
    pushLine,
    reset,
  };
}

/**
 * Normalizes a native JSONL string or synchronous iterable of lines/objects
 * into the uniform Agent Plane event schema.
 */
export function normalizeHarnessStream(harness, input) {
  const adapter = createAdapter(harness);
  const lines = typeof input === 'string' ? input.split(/\r?\n/) : input;
  const output = [];
  for (const item of lines) {
    output.push(...adapter.push(item));
  }
  return output;
}

/**
 * Async generator version of `normalizeHarnessStream` for streaming inputs (e.g. stdin).
 */
export async function* normalizeHarnessAsyncStream(harness, asyncLines) {
  const adapter = createAdapter(harness);
  for await (const line of asyncLines) {
    const events = adapter.push(line);
    for (const event of events) {
      yield event;
    }
  }
}
