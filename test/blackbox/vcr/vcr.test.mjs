import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { createVcrServer } from "./server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CASSETTES_DIR = path.resolve(__dirname, "../cassettes");

function listenEphemeral(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

describe("Roach-style VCR proxy", () => {
  let vcr;
  let baseUrl;

  before(async () => {
    vcr = createVcrServer({ mode: "replay", cassettesDir: CASSETTES_DIR, chunkDelayMs: 1 });
    baseUrl = await listenEphemeral(vcr.server);
  });

  after(() => {
    vcr.server.close();
  });

  test("health and stats endpoints report active replay mode", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.mode, "replay");
    assert.ok(body.cassette_interactions >= 6);
  });

  test("replays OpenAI Chat SSE, Anthropic Messages SSE, multi-turn tool calls, and models.dev", async () => {
    const openaiRes = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vcr-session": "sse-openai" },
      body: JSON.stringify({ model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "hi" }] }),
    });
    assert.equal(openaiRes.status, 200);
    assert.match(openaiRes.headers.get("content-type"), /text\/event-stream/);
    const openaiText = await openaiRes.text();
    assert.match(openaiText, /Hello /);
    assert.match(openaiText, /from VCR OpenAI\./);
    assert.match(openaiText, /\[DONE\]/);

    const anthropicRes = await fetch(`${baseUrl}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vcr-session": "sse-anthropic" },
      body: JSON.stringify({ model: "claude-sonnet-4-5", stream: true, messages: [{ role: "user", content: "hi" }] }),
    });
    assert.equal(anthropicRes.status, 200);
    const anthropicText = await anthropicRes.text();
    assert.match(anthropicText, /Hello from VCR Anthropic\./);

    const turn1 = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vcr-session": "tool-turns" },
      body: JSON.stringify({
        model: "gpt-5.4",
        stream: true,
        tools: [{ type: "function", function: { name: "read_status" } }],
        messages: [{ role: "user", content: "check status" }],
      }),
    });
    assert.equal(turn1.status, 200);
    assert.match(await turn1.text(), /read_status/);

    const turn2 = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vcr-session": "tool-turns" },
      body: JSON.stringify({
        model: "gpt-5.4",
        stream: true,
        messages: [
          { role: "user", content: "check status" },
          { role: "tool", tool_call_id: "call_vcr_1", content: "ok" },
        ],
      }),
    });
    assert.equal(turn2.status, 200);
    assert.match(await turn2.text(), /Tool reported healthy\./);

    const modelsDev = await fetch(`${baseUrl}/models.dev/api.json`);
    assert.equal(modelsDev.status, 200);
    const modelsJson = await modelsDev.json();
    assert.equal(modelsJson.anthropic.models["claude-sonnet-4-5"].family, "claude-sonnet");
  });

  test("fails loudly with 599 on cassette miss in replay mode", async () => {
    const res = await fetch(`${baseUrl}/google-vertex/v1/unknown/endpoint`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vcr-session": "miss-test" },
      body: JSON.stringify({ model: "nonexistent-model" }),
    });
    assert.equal(res.status, 599);
    const body = await res.json();
    assert.equal(body.error, "vcr_cassette_miss");
    assert.equal(body.provider, "google-vertex");
  });

  test("injects deterministic 429/502/503/403 faults per session and isolates 16 parallel workers", async () => {
    const workers = Array.from({ length: 16 }, (_, idx) => async () => {
      const sid = `parallel-worker-${idx}`;
      const createRes = await fetch(`${baseUrl}/__vcr/sessions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: sid }),
      });
      assert.equal(createRes.status, 201);

      if (idx % 2 === 0) {
        const faultRes = await fetch(`${baseUrl}/__vcr/sessions/${sid}/faults`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ route: "openai", status: 429, retry_after: 1, count: 2 }),
        });
        assert.equal(faultRes.status, 200);

        for (let attempt = 0; attempt < 2; attempt++) {
          const r = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
            method: "POST",
            headers: { "content-type": "application/json", "x-vcr-session": sid },
            body: JSON.stringify({ model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "retry" }] }),
          });
          assert.equal(r.status, 429);
          assert.equal(r.headers.get("retry-after"), "1");
        }
      }

      const okRes = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-vcr-session": sid },
        body: JSON.stringify({ model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "ok" }] }),
      });
      assert.equal(okRes.status, 200);
      assert.match(await okRes.text(), /from VCR OpenAI/);

      const delRes = await fetch(`${baseUrl}/__vcr/sessions/${sid}`, { method: "DELETE" });
      assert.equal(delRes.status, 200);
    });

    await Promise.all(workers.map((fn) => fn()));

    const statsRes = await fetch(`${baseUrl}/__vcr/stats`);
    const stats = await statsRes.json();
    assert.ok(stats.faults_injected >= 16);
    assert.ok(stats.hits >= 16);
  });

  test("records scrubbed cassettes in record mode and replays them without upstream", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vcr-record-"));
    const upstream = http.createServer((req, res) => {
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "x-request-id": "req-volatile-999",
        "set-cookie": "session=secret-cookie",
      });
      res.write('data: {"choices":[{"delta":{"content":"recorded-ok"}}]}\n\n');
      res.end("data: [DONE]\n\n");
    });

    const upstreamUrl = await listenEphemeral(upstream);
    const recorder = createVcrServer({
      mode: "record",
      cassettesDir: tmpDir,
      chunkDelayMs: 0,
      upstreams: { openai: upstreamUrl },
    });
    const recUrl = await listenEphemeral(recorder.server);

    try {
      const res = await fetch(`${recUrl}/openai/v1/chat/completions`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer sk-super-secret-do-not-save",
          "x-request-id": "client-volatile-123",
          "x-vcr-cassette": "scrub_check",
        },
        body: JSON.stringify({ model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "record me" }] }),
      });
      assert.equal(res.status, 200);
      assert.match(await res.text(), /recorded-ok/);

      const savedRaw = fs.readFileSync(path.join(tmpDir, "scrub_check.json"), "utf8");
      assert.doesNotMatch(savedRaw, /sk-super-secret-do-not-save/);
      assert.doesNotMatch(savedRaw, /req-volatile-999/);
      assert.doesNotMatch(savedRaw, /secret-cookie/);
      assert.doesNotMatch(savedRaw, /client-volatile-123/);

      upstream.close();
      const replayer = createVcrServer({ mode: "replay", cassettesDir: tmpDir, chunkDelayMs: 0 });
      const repUrl = await listenEphemeral(replayer.server);
      try {
        const rep = await fetch(`${repUrl}/openai/v1/chat/completions`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-vcr-cassette": "scrub_check" },
          body: JSON.stringify({ model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "record me" }] }),
        });
        assert.equal(rep.status, 200);
        assert.match(await rep.text(), /recorded-ok/);
      } finally {
        replayer.server.close();
      }
    } finally {
      recorder.server.close();
      upstream.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("serves deterministic scripted inference for Anthropic (SSE + non-streaming probe), OpenAI Chat, and OpenAI Responses", async () => {
    const probeRes = await fetch(`${baseUrl}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "claude-sonnet-4-5",
        stream: false,
        messages: [{ role: "user", content: "SCRIPT_REPLY:PROBE_OK" }],
      }),
    });
    assert.equal(probeRes.status, 200);
    const probeJson = await probeRes.json();
    assert.equal(probeJson.type, "message");
    assert.equal(probeJson.content[0].text, "PROBE_OK");

    const claudeTool1 = await fetch(`${baseUrl}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "claude-sonnet-4-5",
        stream: true,
        tools: [{ name: "mcp__sandbox__bash", input_schema: {} }],
        messages: [{ role: "user", content: "SCRIPT_SANDBOX_BASH:echo HELLO_SBX" }],
      }),
    });
    assert.equal(claudeTool1.status, 200);
    const claudeTool1Text = await claudeTool1.text();
    assert.match(claudeTool1Text, /mcp__sandbox__bash/);
    assert.match(claudeTool1Text, /echo HELLO_SBX/);

    const claudeTool2 = await fetch(`${baseUrl}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "claude-sonnet-4-5",
        stream: true,
        tools: [{ name: "mcp__sandbox__bash", input_schema: {} }],
        messages: [
          { role: "user", content: "SCRIPT_SANDBOX_BASH:echo HELLO_SBX" },
          { role: "assistant", content: [{ type: "tool_use", id: "toolu_1", name: "mcp__sandbox__bash", input: { command: "echo HELLO_SBX" } }] },
          { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "HELLO_SBX" }] },
        ],
      }),
    });
    assert.equal(claudeTool2.status, 200);
    assert.match(await claudeTool2.text(), /SANDBOX_RESULT:HELLO_SBX/);

    const codexRes = await fetch(`${baseUrl}/openai/v1/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "gpt-5.4",
        stream: true,
        tools: [{ type: "namespace", name: "mcp__sandbox", tools: [{ type: "function", name: "bash" }] }],
        input: [{ role: "user", content: [{ type: "input_text", text: "SCRIPT_SANDBOX_BASH:uname -s" }] }],
      }),
    });
    assert.equal(codexRes.status, 200);
    const codexText = await codexRes.text();
    assert.match(codexText, /event: response\.output_item\.done/);
    assert.match(codexText, /"namespace":"mcp__sandbox"/);
    assert.match(codexText, /uname -s/);

    const turn2 = await fetch(`${baseUrl}/openai/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "gpt-5.4",
        stream: true,
        tools: [{ type: "function", function: { name: "bash" } }],
        messages: [
          { role: "user", content: "SCRIPT_SANDBOX_BASH:echo OLD" },
          { role: "tool", tool_call_id: "call_old", content: "OLD" },
          { role: "assistant", content: "SANDBOX_RESULT:OLD" },
          { role: "user", content: "SCRIPT_ECHO_MODEL" },
        ],
      }),
    });
    assert.equal(turn2.status, 200);
    assert.match(await turn2.text(), /SCRIPTED_MODEL:gpt-5\.4/);
  });

  test("fake runtime /v1/sandboxes/:id/cancel returns spec-compliant exited receipt", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vcr-rt-"));
    const sockPath = path.join(tmpDir, "runtime.sock");
    const token = "rt-test-token";
    const rt = vcr.startFakeRuntime(sockPath, token);

    const unixRequest = (method, reqPath, body) =>
      new Promise((resolve, reject) => {
        const payload = body ? JSON.stringify(body) : "";
        const req = http.request(
          {
            socketPath: sockPath,
            path: reqPath,
            method,
            headers: {
              authorization: `Bearer ${token}`,
              "content-type": "application/json",
              ...(payload ? { "content-length": Buffer.byteLength(payload) } : {}),
            },
          },
          (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => {
              resolve({
                status: res.statusCode,
                json: JSON.parse(Buffer.concat(chunks).toString("utf8")),
              });
            });
          }
        );
        req.on("error", reject);
        if (payload) req.write(payload);
        req.end();
      });

    try {
      const sandboxId = "0123456789abcdef0123456789abcdef";
      const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).toString("base64url");
      const claims = Buffer.from(
        JSON.stringify({ sub: sandboxId, cpus: 1, memory_mib: 512, repository: "org/repo" })
      ).toString("base64url");
      const lease = `${header}.${claims}.sig`;

      const createRes = await unixRequest("POST", "/v1/sandboxes", { lease });
      assert.equal(createRes.status, 200);
      assert.deepEqual(createRes.json, { sandbox_id: sandboxId, status: "running" });

      const cancelRes = await unixRequest("POST", `/v1/sandboxes/${sandboxId}/cancel`, { lease });
      assert.equal(cancelRes.status, 200);
      assert.deepEqual(cancelRes.json, { sandbox_id: sandboxId, status: "exited" });

      const showRes = await unixRequest("GET", `/v1/sandboxes/${sandboxId}`);
      assert.equal(showRes.status, 200);
      assert.equal(showRes.json.status, "exited");
      assert.equal(showRes.json.exit_code, 143);
    } finally {
      rt.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
