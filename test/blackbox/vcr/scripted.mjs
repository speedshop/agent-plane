// Deterministic Outside-World scripted inference responder for real-harness E2E tests.
// Speaks real upstream wire protocols behind model-gateway + broker:
//   - Anthropic POST /v1/messages (streaming SSE + non-streaming JSON probes)
//   - OpenAI POST /v1/chat/completions (streaming SSE + non-streaming JSON)
//   - OpenAI POST /v1/responses (streaming SSE)

let scriptedSeq = 0;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function flattenContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((block) => {
      if (!block || typeof block !== "object") return "";
      if (typeof block.text === "string") return block.text;
      if (typeof block.content === "string") return block.content;
      if (Array.isArray(block.content)) return flattenContent(block.content);
      return "";
    })
    .filter(Boolean)
    .join("\n");
}

function isToolResultMessage(msg) {
  if (!msg || typeof msg !== "object") return false;
  if (msg.role === "tool" || msg.type === "function_call_output") return true;
  if (
    msg.role === "user" &&
    Array.isArray(msg.content) &&
    msg.content.length > 0 &&
    msg.content.every((b) => b && b.type === "tool_result")
  ) {
    return true;
  }
  return false;
}

function extractTurnState(parsed) {
  const items = Array.isArray(parsed?.messages)
    ? parsed.messages
    : Array.isArray(parsed?.input)
      ? parsed.input
      : typeof parsed?.input === "string"
        ? [{ role: "user", content: parsed.input }]
        : [];

  let lastUserIdx = -1;
  let promptText = "";
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (!item || typeof item !== "object") continue;
    if (isToolResultMessage(item)) continue;
    if (item.role === "user" || (item.type === "message" && item.role === "user")) {
      const text = flattenContent(item.content);
      if (text.trim()) {
        lastUserIdx = i;
        promptText = text;
        break;
      }
    }
  }

  const toolResults = [];
  if (lastUserIdx >= 0) {
    for (let i = lastUserIdx + 1; i < items.length; i += 1) {
      const item = items[i];
      if (!item || typeof item !== "object") continue;
      if (item.role === "tool") {
        toolResults.push(flattenContent(item.content));
      } else if (item.type === "function_call_output") {
        toolResults.push(typeof item.output === "string" ? item.output : JSON.stringify(item.output ?? ""));
      } else if (item.role === "user" && Array.isArray(item.content)) {
        for (const block of item.content) {
          if (block && block.type === "tool_result") {
            toolResults.push(flattenContent(block.content));
          }
        }
      }
    }
  }

  return { promptText, toolResults };
}

function findMatchingTool(parsed, suffixes, fallbackName) {
  const tools = Array.isArray(parsed?.tools) ? parsed.tools : [];
  for (const t of tools) {
    if (t?.type === "namespace" && Array.isArray(t.tools)) {
      for (const nested of t.tools) {
        const name = nested?.name || "";
        if (suffixes.some((s) => name === s || name.endsWith(`__${s}`))) {
          return { name, namespace: t.name };
        }
      }
    }
    const name = t?.name || t?.function?.name || "";
    if (suffixes.some((s) => name === s || name.endsWith(`__${s}`))) {
      return { name, namespace: null };
    }
  }
  return { name: fallbackName, namespace: null };
}

export function hasScriptedDirective(parsed) {
  const { promptText } = extractTurnState(parsed);
  return /(?:SCRIPT_REPLY:|SCRIPT_SANDBOX_BASH:|SCRIPT_HTML_PREVIEW:|SCRIPT_ECHO_MODEL|REAL_T3_E2E_OK)/.test(
    promptText
  );
}

export function resolveScriptedPlan(parsed, model, apiKind) {
  const { promptText, toolResults } = extractTurnState(parsed);

  const bashMatch = /SCRIPT_SANDBOX_BASH:([^\r\n]+)/.exec(promptText);
  if (bashMatch) {
    const command = bashMatch[1].trim();
    if (toolResults.length > 0) {
      const combined = toolResults.join("\n").trim();
      return { kind: "text", chunks: [`SANDBOX_RESULT:${combined}`] };
    }
    const fallback = apiKind === "chat" ? "bash" : "mcp__sandbox__bash";
    const tool = findMatchingTool(parsed, ["bash", "exec"], fallback);
    const idPrefix = apiKind === "anthropic" ? "toolu_script" : "call_script";
    return {
      kind: "tool_calls",
      calls: [
        {
          id: `${idPrefix}_bash_${scriptedSeq + 1}`,
          name: tool.name,
          namespace: tool.namespace,
          arguments: { command },
        },
      ],
    };
  }

  const previewMatch = /SCRIPT_HTML_PREVIEW:([^|\r\n]+)\|([^\r\n]+)/.exec(promptText);
  if (previewMatch) {
    const title = previewMatch[1].trim();
    const html = previewMatch[2].trim();
    if (toolResults.length > 0) {
      const combined = toolResults.join("\n").trim();
      return { kind: "text", chunks: [`HTML_PREVIEW_RESULT:${combined}`] };
    }
    const fallback = apiKind === "chat" ? "html_preview" : "mcp__t3__html_preview";
    const tool = findMatchingTool(parsed, ["html_preview"], fallback);
    const idPrefix = apiKind === "anthropic" ? "toolu_script" : "call_script";
    return {
      kind: "tool_calls",
      calls: [
        {
          id: `${idPrefix}_preview_${scriptedSeq + 1}`,
          name: tool.name,
          namespace: tool.namespace,
          arguments: { title, html },
        },
      ],
    };
  }

  const replyMatch = /SCRIPT_REPLY:([^\r\n]+)/.exec(promptText);
  if (replyMatch) {
    return { kind: "text", chunks: [replyMatch[1].trim()] };
  }

  if (promptText.includes("SCRIPT_ECHO_MODEL")) {
    return { kind: "text", chunks: [`SCRIPTED_MODEL:${model || "unknown"}`] };
  }

  if (promptText.includes("REAL_T3_E2E_OK")) {
    return { kind: "text", chunks: ["REAL_T3_E2E_OK"] };
  }

  return { kind: "text", chunks: [`SCRIPTED_OK model=${model || "unknown"}`] };
}

export async function writeScriptedInferenceResponse({
  res,
  provider,
  subPath,
  parsed,
  chunkDelayMs = 1,
}) {
  const model = typeof parsed?.model === "string" && parsed.model.trim() ? parsed.model.trim() : "gpt-5.4";
  const isAnthropic = provider === "anthropic" || subPath === "/v1/messages";
  const isResponses = subPath === "/v1/responses";
  const apiKind = isAnthropic ? "anthropic" : isResponses ? "responses" : "chat";
  const stream = parsed?.stream !== false;
  const plan = resolveScriptedPlan(parsed, model, apiKind);

  scriptedSeq += 1;
  const seq = scriptedSeq;

  if (isAnthropic) {
    const msgId = `msg_script_${seq}`;
    if (!stream) {
      const text = plan.kind === "text" ? plan.chunks.join("") : "";
      const body = JSON.stringify({
        id: msgId,
        type: "message",
        role: "assistant",
        model,
        content: [{ type: "text", text }],
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 15, output_tokens: 8 },
      });
      res.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
      res.end(body);
      return;
    }

    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
    });
    const send = (eventName, data) => {
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    send("message_start", {
      type: "message_start",
      message: {
        id: msgId,
        type: "message",
        role: "assistant",
        model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 120, output_tokens: 0 },
      },
    });
    if (plan.kind === "tool_calls") {
      for (let idx = 0; idx < plan.calls.length; idx += 1) {
        const call = plan.calls[idx];
        send("content_block_start", {
          type: "content_block_start",
          index: idx,
          content_block: { type: "tool_use", id: call.id, name: call.name, input: {} },
        });
        send("content_block_delta", {
          type: "content_block_delta",
          index: idx,
          delta: { type: "input_json_delta", partial_json: JSON.stringify(call.arguments) },
        });
        send("content_block_stop", { type: "content_block_stop", index: idx });
      }
      send("message_delta", {
        type: "message_delta",
        delta: { stop_reason: "tool_use", stop_sequence: null },
        usage: { output_tokens: 24 },
      });
      send("message_stop", { type: "message_stop" });
      res.end();
      return;
    }
    send("content_block_start", {
      type: "content_block_start",
      index: 0,
      content_block: { type: "text", text: "" },
    });
    for (const chunk of plan.chunks) {
      send("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: chunk },
      });
      if (chunkDelayMs > 0) await sleep(chunkDelayMs);
    }
    send("content_block_stop", { type: "content_block_stop", index: 0 });
    send("message_delta", {
      type: "message_delta",
      delta: { stop_reason: "end_turn", stop_sequence: null },
      usage: { output_tokens: 30 },
    });
    send("message_stop", { type: "message_stop" });
    res.end();
    return;
  }

  if (isResponses) {
    const respId = `resp_script_${seq}`;
    const responseBase = {
      id: respId,
      object: "response",
      created_at: Math.floor(Date.now() / 1000),
      model,
    };
    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
    });
    const send = (eventName, data) => {
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    send("response.created", {
      type: "response.created",
      response: { ...responseBase, status: "in_progress", output: [] },
    });
    send("response.in_progress", {
      type: "response.in_progress",
      response: { ...responseBase, status: "in_progress", output: [] },
    });

    if (plan.kind === "tool_calls") {
      const completedItems = [];
      for (let idx = 0; idx < plan.calls.length; idx += 1) {
        const call = plan.calls[idx];
        const itemId = `fc_script_${seq}_${idx}`;
        const argsStr = JSON.stringify(call.arguments);
        const nsField = call.namespace ? { namespace: call.namespace } : {};
        const completedItem = {
          id: itemId,
          type: "function_call",
          status: "completed",
          call_id: call.id,
          name: call.name,
          ...nsField,
          arguments: argsStr,
        };
        send("response.output_item.added", {
          type: "response.output_item.added",
          output_index: idx,
          item: {
            id: itemId,
            type: "function_call",
            status: "in_progress",
            call_id: call.id,
            name: call.name,
            ...nsField,
            arguments: "",
          },
        });
        send("response.function_call_arguments.delta", {
          type: "response.function_call_arguments.delta",
          item_id: itemId,
          output_index: idx,
          delta: argsStr,
        });
        send("response.function_call_arguments.done", {
          type: "response.function_call_arguments.done",
          item_id: itemId,
          output_index: idx,
          arguments: argsStr,
        });
        send("response.output_item.done", {
          type: "response.output_item.done",
          output_index: idx,
          item: completedItem,
        });
        completedItems.push(completedItem);
      }
      send("response.completed", {
        type: "response.completed",
        response: {
          ...responseBase,
          status: "completed",
          output: completedItems,
          usage: {
            input_tokens: 120,
            input_tokens_details: { cached_tokens: 0 },
            output_tokens: 24,
            output_tokens_details: { reasoning_tokens: 0 },
            total_tokens: 144,
          },
        },
      });
      res.end();
      return;
    }

    const itemId = `msg_script_${seq}`;
    const fullText = plan.chunks.join("");
    const messageItem = {
      id: itemId,
      type: "message",
      status: "completed",
      role: "assistant",
      content: [{ type: "output_text", text: fullText, annotations: [] }],
    };
    send("response.output_item.added", {
      type: "response.output_item.added",
      output_index: 0,
      item: { id: itemId, type: "message", status: "in_progress", role: "assistant", content: [] },
    });
    send("response.content_part.added", {
      type: "response.content_part.added",
      item_id: itemId,
      output_index: 0,
      content_index: 0,
      part: { type: "output_text", text: "", annotations: [] },
    });
    for (const chunk of plan.chunks) {
      send("response.output_text.delta", {
        type: "response.output_text.delta",
        item_id: itemId,
        output_index: 0,
        content_index: 0,
        delta: chunk,
      });
      if (chunkDelayMs > 0) await sleep(chunkDelayMs);
    }
    send("response.output_text.done", {
      type: "response.output_text.done",
      item_id: itemId,
      output_index: 0,
      content_index: 0,
      text: fullText,
    });
    send("response.content_part.done", {
      type: "response.content_part.done",
      item_id: itemId,
      output_index: 0,
      content_index: 0,
      part: { type: "output_text", text: fullText, annotations: [] },
    });
    send("response.output_item.done", {
      type: "response.output_item.done",
      output_index: 0,
      item: messageItem,
    });
    send("response.completed", {
      type: "response.completed",
      response: {
        ...responseBase,
        status: "completed",
        output: [messageItem],
        usage: {
          input_tokens: 120,
          input_tokens_details: { cached_tokens: 0 },
          output_tokens: 30,
          output_tokens_details: { reasoning_tokens: 0 },
          total_tokens: 150,
        },
      },
    });
    res.end();
    return;
  }

  // OpenAI Chat Completions (/v1/chat/completions)
  const chatId = `chatcmpl_script_${seq}`;
  const created = Math.floor(Date.now() / 1000);
  if (!stream) {
    const text = plan.kind === "text" ? plan.chunks.join("") : "";
    const body = JSON.stringify({
      id: chatId,
      object: "chat.completion",
      created,
      model,
      choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: "stop" }],
      usage: { prompt_tokens: 120, completion_tokens: 30, total_tokens: 150 },
    });
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    res.end(body);
    return;
  }

  res.writeHead(200, {
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-cache",
  });
  if (plan.kind === "tool_calls") {
    for (let idx = 0; idx < plan.calls.length; idx += 1) {
      const call = plan.calls[idx];
      const delta = {
        ...(idx === 0 ? { role: "assistant", content: null } : {}),
        tool_calls: [
          {
            index: idx,
            id: call.id,
            type: "function",
            function: { name: call.name, arguments: JSON.stringify(call.arguments) },
          },
        ],
      };
      res.write(
        `data: ${JSON.stringify({
          id: chatId,
          object: "chat.completion.chunk",
          created,
          model,
          choices: [{ index: 0, delta, finish_reason: null }],
        })}\n\n`
      );
    }
    res.write(
      `data: ${JSON.stringify({
        id: chatId,
        object: "chat.completion.chunk",
        created,
        model,
        choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
        usage: { prompt_tokens: 120, completion_tokens: 24, total_tokens: 144 },
      })}\n\n`
    );
    res.write("data: [DONE]\n\n");
    res.end();
    return;
  }

  for (let i = 0; i < plan.chunks.length; i += 1) {
    res.write(
      `data: ${JSON.stringify({
        id: chatId,
        object: "chat.completion.chunk",
        created,
        model,
        choices: [
          {
            index: 0,
            delta: i === 0 ? { role: "assistant", content: plan.chunks[i] } : { content: plan.chunks[i] },
            finish_reason: null,
          },
        ],
      })}\n\n`
    );
    if (chunkDelayMs > 0) await sleep(chunkDelayMs);
  }
  res.write(
    `data: ${JSON.stringify({
      id: chatId,
      object: "chat.completion.chunk",
      created,
      model,
      choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
      usage: { prompt_tokens: 120, completion_tokens: 30, total_tokens: 150 },
    })}\n\n`
  );
  res.write("data: [DONE]\n\n");
  res.end();
}
