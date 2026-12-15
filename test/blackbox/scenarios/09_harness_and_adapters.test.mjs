import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

import { materializeHarnessConfig, SUPPORTED_HARNESSES } from "../../../harnesses/adapter/config_layout.mjs";
import { loadHarnessRegistry } from "../../../harnesses/adapter/registry.mjs";
import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, httpRequest, loadTarget, REPO_ROOT, signEd25519Jws, signHostedResumeLaunch } from "../lib/target.mjs";

const SCENARIO = "09_harness_and_adapters";
const ADAPTER_BIN = path.join(REPO_ROOT, "harnesses", "adapter", "bin", "ap-adapter.mjs");

// Minimal valid 1x1 transparent PNG (67 bytes).
const PNG_1X1_DATA_URI =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

function runAdapterCli(harness, lines) {
  const input = `${lines.map((item) => (typeof item === "string" ? item : JSON.stringify(item))).join("\n")}\n`;
  const res = spawnSync(process.execPath, [ADAPTER_BIN, "--harness", harness], {
    cwd: REPO_ROOT,
    input,
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(res.status, 0, `ap-adapter --harness ${harness} exited ${res.status}: ${res.stderr}`);
  return res.stdout
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function makeWritableRecursive(dir) {
  fs.chmodSync(dir, 0o755);
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      makeWritableRecursive(full);
    } else {
      fs.chmodSync(full, 0o644);
    }
  }
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ap-blackbox-09-"));
  try {
    return fn(dir);
  } finally {
    makeWritableRecursive(dir);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function deriveModelToken(leasePrivPemPath, sessionId, harnessId) {
  const privKey = crypto.createPrivateKey(fs.readFileSync(leasePrivPemPath, "utf8"));
  const sig = crypto.sign(null, Buffer.from(`ap-model-v1:${sessionId}:${harnessId}`, "utf8"), privKey);
  return sig.toString("base64url");
}

async function createSessionWithParams(
  target,
  { template = "scratch", harness = "pi", iface = "rpc", model_id = "gpt-5.4", project = target.project, compartment = target.compartment, repository = target.repository } = {}
) {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = crypto.randomBytes(16).toString("hex");
  const harnessId = crypto.randomBytes(16).toString("hex");
  const claims = {
    aud: target.broker_id,
    jti: harnessId,
    session_id: sessionId,
    project,
    compartment,
    repository,
    template,
    policy_revision: target.policy_revision,
    harness,
    interface: iface,
    model_id,
    lease_seconds: 300,
    sandbox_id: null,
    resume_from: null,
    iat: now,
    exp: now + 120,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.operator}` },
    body: { launch },
  });
  return { res, sessionId, harnessId };
}

describe("09: Harness adapters, config layout, hosted placement, MCP/model gateways, and GUI session APIs", () => {
  const target = loadTarget();
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  test("supported harness releases run outside sandboxes, adapter registry validates all 4, and unsupported harnesses are rejected", async (t) => {
    await verifyOaths(
      ["HARNESS-SUPPORTED-RELEASES-OUTSIDE-SANDBOX", "CLI-SUPPORTED-HARNESS-ADAPTER"],
      SCENARIO,
      async () => {
        // 1. Validate all 4 supported harness adapter manifests & entrypoints on disk.
        const registry = loadHarnessRegistry();
        assert.deepEqual(Object.keys(registry).sort(), ["agy", "claude", "codex", "pi"]);
        for (const name of SUPPORTED_HARNESSES) {
          const manifest = registry[name];
          assert.equal(manifest.runs_outside_sandbox, true, `${name}: runs_outside_sandbox must be true`);
          assert.equal(manifest.local_execution_disabled, true, `${name}: local_execution_disabled must be true`);
          assert.equal(manifest.sandbox_optional, true, `${name}: sandbox_optional must be true`);
          assert.ok(fs.existsSync(path.join(manifest.directory, manifest.launcher)), `${name}: launcher must exist`);
          assert.ok(fs.existsSync(path.join(manifest.directory, manifest.dockerfile)), `${name}: dockerfile must exist`);
        }

        // 2. Real ap-adapter CLI rejects unsupported harness with exit code 2.
        const badAdapter = spawnSync(process.execPath, [ADAPTER_BIN, "--harness", "unsupported-harness"], {
          cwd: REPO_ROOT,
          input: "",
          encoding: "utf8",
        });
        assert.equal(badAdapter.status, 2, `expected exit code 2 for unsupported harness, got ${badAdapter.status}`);

        if (target.isLive) return;

        // 3. Launch hosted sessions via Dispatcher for pi, claude, codex outside any sandbox.
        const launches = [
          { harness: "pi", iface: "rpc", model_id: "gpt-5.4" },
          { harness: "claude", iface: "stream-json", model_id: "claude-sonnet-4-5" },
          { harness: "codex", iface: "rpc", model_id: "gpt-5.4" },
        ];
        for (const cfg of launches) {
          const { res, sessionId } = await createSessionWithParams(target, cfg);
          assert.equal(res.status, 200, `launch ${cfg.harness} failed: ${res.text}`);
          assert.equal(res.json.session_id, sessionId);
          assert.equal(res.json.harness, cfg.harness);
          assert.ok(res.json.harness_id, `${cfg.harness}: expected harness_id`);
          assert.equal(res.json.sandbox_id ?? null, null, `${cfg.harness}: must run outside any sandbox`);
        }

        // 4. Dispatcher rejects unsupported harness both at launch and model validation.
        const badLaunch = await createSessionWithParams(target, {
          harness: "unsupported-harness",
          iface: "rpc",
          model_id: "gpt-5.4",
        });
        assert.ok(
          [400, 422].includes(badLaunch.res.status),
          `expected 400/422 for unsupported harness launch, got ${badLaunch.res.status}: ${badLaunch.res.text}`
        );

        const badValidate = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: target.project,
            template: "scratch",
            harness: "unsupported-harness",
            model: "gpt-5.4",
          },
        });
        assert.equal(badValidate.status, 422, `expected 422 for unsupported harness validation, got ${badValidate.status}: ${badValidate.text}`);
      }
    );
  });

  test("hosted placement places harness outside sandbox and harness outlives client attach/detach", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["HARNESS-HOSTED-PLACEMENT"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);
      const harnessId = res.json.harness_id;
      assert.ok(harnessId, "expected harness_id");
      assert.equal(res.json.sandbox_id ?? null, null, "hosted harness must not run inside a sandbox VM");

      // Attach a client and verify named pane handle is exposed through Dispatcher.
      const attachRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/clients/attach`, {
        method: "POST",
        headers: opHeaders,
        body: {},
      });
      assert.equal(attachRes.status, 200, `POST clients/attach failed: ${attachRes.text}`);
      assert.equal(attachRes.json.attach_handle?.session_id, sessionId);
      assert.equal(attachRes.json.attach_handle?.harness_id, harnessId);
      assert.equal(attachRes.json.attach_handle?.pane_path, `/v1/sessions/${sessionId}/pane`);
      assert.ok((attachRes.json.attached_clients_count || 0) >= 1);

      // Detach client -> hosted harness must keep running (outlives any client connection).
      const detachRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/clients/detach`, {
        method: "POST",
        headers: opHeaders,
        body: {},
      });
      assert.equal(detachRes.status, 200, `POST clients/detach failed: ${detachRes.text}`);
      assert.equal(detachRes.json.attached_clients_count, 0);

      const showRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}`, {
        headers: opHeaders,
      });
      assert.equal(showRes.status, 200, `GET /v1/sessions/${sessionId} failed: ${showRes.text}`);
      assert.equal(showRes.json.status, "running", `expected harness to remain running after detach, got: ${showRes.text}`);
    });
  });

  test("harness uses its session identity for inference through Broker/model gateway and rejects forged identity", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral VCR target only");
      return;
    }

    await verifyOaths(["HARNESS-MODEL-GATEWAY"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);
      const harnessId = res.json.harness_id;

      // Valid session identity proof -> ticket issued -> streaming inference succeeds.
      const now = Math.floor(Date.now() / 1000);
      const nonce = crypto.randomBytes(16).toString("hex");
      const modelToken = deriveModelToken(target.keys.lease_private_pem, sessionId, harnessId);
      const msg = ["ap-model-request-v1", harnessId, "chat/completions", "gpt-5.4", String(now), nonce].join("\n");
      const sig = crypto.createHmac("sha256", modelToken).update(msg).digest("hex");

      const ticketRes = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.gateway}` },
        body: {
          harness_id: harnessId,
          route: "chat/completions",
          model: "gpt-5.4",
          proof: `v1.${now}.${nonce}.${sig}`,
        },
      });
      assert.equal(ticketRes.status, 200, `POST /v1/inference/exchange failed: ${ticketRes.text}`);
      assert.ok(ticketRes.json?.ticket, "expected inference ticket");

      const streamRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${target.tokens.gateway}`,
          "X-Agent-Plane-Ticket": ticketRes.json.ticket,
        },
        body: {
          model: "gpt-5.4",
          stream: true,
          messages: [{ role: "user", content: "harness session identity inference check" }],
        },
      });
      assert.equal(streamRes.status, 200, `inference stream failed: ${streamRes.text}`);
      assert.match(streamRes.text, /from VCR OpenAI/);

      // Forged/wrong-session proof must be rejected.
      const badProof = `v1.${now}.${crypto.randomBytes(16).toString("hex")}.${"0".repeat(64)}`;
      const badTicketRes = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.gateway}` },
        body: {
          harness_id: harnessId,
          route: "chat/completions",
          model: "gpt-5.4",
          proof: badProof,
        },
      });
      assert.ok(
        [401, 403].includes(badTicketRes.status),
        `expected 401/403 for forged session proof, got ${badTicketRes.status}: ${badTicketRes.text}`
      );
    });
  });

  test("template config layout materializes read-only AGENTS.md/skills, independent optional sandbox & MCP tools, and MCP gateway authorization", async (t) => {
    await verifyOaths(
      ["HARNESS-TEMPLATE-CONFIG-LAYOUT", "HARNESS-OPTIONAL-INDEPENDENT-TOOLS", "HARNESS-MCP-GATEWAY-TOOLS"],
      SCENARIO,
      async () => {
        const mcpBaseUrl = target.urls.mcp_gateway || "http://127.0.0.1:8082";
        const modelUrl = `${target.urls.broker}/v1/inference`;

        for (const harness of SUPPORTED_HARNESSES) {
          // A. Full config layout: read-only AGENTS.md (0444), 0555 skills dir, sandbox capability + MCP toolkits.
          withTempDir((dir) => {
            const manifest = materializeHarnessConfig({
              harness,
              targetDir: dir,
              sandboxCapability: {
                endpoint: `${mcpBaseUrl}/mcp/sandbox`,
                token: "ap_mcp_sandbox_blackbox_tok",
                defaultSandboxId: "sbx-default-blackbox",
                allowedFeatures: ["linux"],
                computeBounds: { cpu: 1, memory: "512MiB", maxConcurrent: 1 },
              },
              mcpToolkits: [{ name: "demo-ops", url: `${mcpBaseUrl}/mcp/demo-ops`, token: "ap_mcp_ops_tok" }],
              template: {
                instructions: "# Blackbox Agent Instructions\nUse MCP tools only.\n",
                skills: [
                  {
                    name: "ops-runbook",
                    content: "# Ops Runbook\n",
                    files: { "checks/health.txt": "ok\n" },
                  },
                ],
                endpoints: { model: { url: modelUrl, modelId: "gpt-5.4" } },
              },
            });

            assert.equal(fs.statSync(manifest.agentsPath).mode & 0o777, 0o444, `${harness}: AGENTS.md must be 0444`);
            assert.equal(fs.statSync(manifest.skillsDir).mode & 0o777, 0o555, `${harness}: skillsDir must be 0555`);
            const skillDir = path.join(manifest.skillsDir, "ops-runbook");
            assert.equal(fs.statSync(skillDir).mode & 0o777, 0o555);
            assert.equal(fs.statSync(path.join(skillDir, "SKILL.md")).mode & 0o777, 0o444);
            assert.equal(fs.statSync(path.join(skillDir, "checks", "health.txt")).mode & 0o777, 0o444);

            // Sandbox compute skill injected read-only & MCP servers include both sandbox and demo-ops.
            const sbxSkillPath = path.join(manifest.skillsDir, "sandbox-compute", "SKILL.md");
            assert.equal(fs.existsSync(sbxSkillPath), true, `${harness}: sandbox-compute/SKILL.md missing`);
            assert.equal(fs.statSync(sbxSkillPath).mode & 0o777, 0o444);
            assert.equal(manifest.hasSandbox, true);
            assert.equal(manifest.hasMcp, true);
            assert.deepEqual(manifest.enabledTools, ["bash", "read", "write", "edit"]);
            assert.ok(manifest.mcpServers.includes("sandbox"));
            assert.ok(manifest.mcpServers.includes("demo-ops"));

            const combined = manifest.configFiles.map((f) => fs.readFileSync(f, "utf8")).join("\n");
            assert.ok(combined.includes(`${mcpBaseUrl}/mcp/sandbox`), `${harness}: missing sandbox MCP endpoint`);
            assert.ok(combined.includes(`${mcpBaseUrl}/mcp/demo-ops`), `${harness}: missing demo-ops MCP endpoint`);
          });

          // B. Optional & independent: neither sandbox nor MCP -> omits shell/workspace and MCP, never enables local exec.
          withTempDir((dir) => {
            const noneManifest = materializeHarnessConfig({
              harness,
              targetDir: dir,
              sandboxEndpoint: null,
              sandboxCapability: null,
              mcpToolkits: [],
              template: {
                instructions: "Chat only.\n",
                skills: [],
                endpoints: { model: modelUrl },
              },
            });
            assert.equal(noneManifest.hasSandbox, false);
            assert.deepEqual(noneManifest.enabledTools, []);
            assert.equal(noneManifest.hasMcp, false);
            assert.deepEqual(noneManifest.mcpServers, []);
            assert.equal(fs.existsSync(path.join(noneManifest.skillsDir, "sandbox-compute")), false);
          });

          // C. Optional & independent: MCP-only without sandbox -> MCP wired, shell/workspace omitted.
          withTempDir((dir) => {
            const mcpOnly = materializeHarnessConfig({
              harness,
              targetDir: dir,
              sandboxEndpoint: null,
              mcpToolkits: [{ name: "demo-ops", url: `${mcpBaseUrl}/mcp/demo-ops`, token: "ap_mcp_ops_tok" }],
              template: {
                instructions: "MCP-only.\n",
                skills: [],
                endpoints: { model: modelUrl },
              },
            });
            assert.equal(mcpOnly.hasSandbox, false);
            assert.deepEqual(mcpOnly.enabledTools, []);
            assert.equal(mcpOnly.hasMcp, true);
            assert.deepEqual(mcpOnly.mcpServers, ["demo-ops"]);
          });

          // D. Optional & independent: Sandbox-only without MCP toolkits -> sandbox wired, external MCP omitted.
          withTempDir((dir) => {
            const sbxOnly = materializeHarnessConfig({
              harness,
              targetDir: dir,
              sandboxEndpoint: { url: `${mcpBaseUrl}/mcp/sandbox` },
              mcpToolkits: [],
              template: {
                instructions: "Sandbox-only.\n",
                skills: [],
                endpoints: { model: modelUrl },
              },
            });
            assert.equal(sbxOnly.hasSandbox, true);
            assert.deepEqual(sbxOnly.enabledTools, ["bash", "read", "write", "edit"]);
            assert.equal(sbxOnly.hasMcp, false);
            assert.deepEqual(sbxOnly.mcpServers, []);
          });
        }

        // E. Path traversal in skill name is rejected.
        withTempDir((dir) => {
          assert.throws(
            () =>
              materializeHarnessConfig({
                harness: "pi",
                targetDir: dir,
                template: {
                  instructions: "hi",
                  skills: [{ name: "../escape", content: "bad" }],
                  endpoints: { model: modelUrl },
                },
              }),
            /Invalid skill name/
          );
        });

        if (target.isLive) return;

        // F. Live Broker MCP token issuance & tool authorization for sandbox compute + catalog MCP toolkits.
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
        const sessionId = crypto.randomBytes(16).toString("hex");

        const sbxTokRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: sessionId,
            compartment: target.compartment,
            toolkit: "sandbox",
            allowed_tools: ["exec", "read_file", "write_file", "create_sandbox"],
            forbidden_tools: ["cancel_sandbox"],
            ttl_seconds: 120,
          },
        });
        assert.equal(sbxTokRes.status, 201, `POST /v1/mcp/tokens (sandbox) failed: ${sbxTokRes.text}`);
        const rawMcpToken = sbxTokRes.json.token;
        assert.ok(rawMcpToken?.startsWith("ap_mcp_"), `expected ap_mcp_ token, got ${sbxTokRes.text}`);

        // Allowed sandbox tool -> authorized.
        const allowRes = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: rawMcpToken, toolkit: "sandbox", method: "tools/call", tool_name: "exec" },
        });
        assert.equal(allowRes.status, 200, `expected 200 for granted sandbox exec, got ${allowRes.status}: ${allowRes.text}`);
        assert.equal(allowRes.json.authorized, true);

        // Forbidden sandbox tool -> 403 tool_forbidden.
        const forbidRes = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: rawMcpToken, toolkit: "sandbox", method: "tools/call", tool_name: "cancel_sandbox" },
        });
        assert.equal(forbidRes.status, 403, `expected 403 for forbidden tool, got ${forbidRes.status}: ${forbidRes.text}`);

        // Ungranted tool -> 403 tool_not_granted.
        const ungrantedRes = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: rawMcpToken, toolkit: "sandbox", method: "tools/call", tool_name: "delete_all" },
        });
        assert.equal(ungrantedRes.status, 403, `expected 403 for ungranted tool, got ${ungrantedRes.status}: ${ungrantedRes.text}`);

        // If the real Go MCP gateway is running (Docker stack), verify it enforces fail-closed refusal over Streamable HTTP.
        if (target.isDocker && target.urls.mcp_gateway) {
          const gwRefuse = await httpRequest(`${target.urls.mcp_gateway}/mcp/sandbox`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${rawMcpToken}`,
              "Content-Type": "application/json",
            },
            body: {
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              params: { name: "cancel_sandbox", arguments: {} },
            },
          });
          assert.equal(
            gwRefuse.status,
            403,
            `expected Go mcp-gateway 403 for forbidden tool, got ${gwRefuse.status}: ${gwRefuse.text}`
          );
        }
      }
    );
  });

  test("ap-adapter normalizes uniform events, unwraps meta-tools, preserves external toolkits, and emits identical diffs & tool identity across all 4 harnesses", async () => {
    await verifyOaths(
      ["HARNESS-ADAPTER-UNIFORM-EVENTS", "HARNESS-META-TOOL-UNWRAPPING", "HARNESS-UNIFORM-DIFFS-AND-TOOL-IDENTITY"],
      SCENARIO,
      async () => {
        // 1. Uniform events + meta-tool unwrapping + toolkit preservation across all 4 harnesses.
        const piEvents = runAdapterCli("pi", [
          { type: "agent_start" },
          { type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "Working..." } },
          {
            type: "tool_execution_start",
            toolCallId: "c1",
            toolName: "call_mcp_tool",
            args: { ServerName: "sandbox", ToolName: "edit", Arguments: { path: "app.rb", oldText: "v1", newText: "v2" } },
          },
          {
            type: "tool_execution_end",
            toolCallId: "c1",
            toolName: "tool_result",
            result: { content: [{ type: "text", text: "ok" }] },
            isError: false,
          },
          {
            type: "tool_execution_start",
            toolCallId: "c2",
            toolName: "call_mcp_tool",
            args: { ServerName: "agent_plane", ToolName: "html_render", Arguments: { html: "<p>hi</p>" } },
          },
          {
            type: "tool_execution_end",
            toolCallId: "c2",
            toolName: "tool_result",
            result: { content: [{ type: "text", text: "rendered" }] },
            isError: false,
          },
          {
            type: "tool_execution_start",
            toolCallId: "c3",
            toolName: "call_mcp_tool",
            args: { ServerName: "sentry", ToolName: "list_issues", Arguments: { project: "web" } },
          },
          {
            type: "tool_execution_end",
            toolCallId: "c3",
            toolName: "tool_result",
            result: { content: [{ type: "text", text: "[]" }] },
            isError: false,
          },
          { type: "agent_end", usage: { inputTokens: 100, outputTokens: 25 } },
        ]);

        assert.deepEqual(piEvents[0], { type: "state_change", state: "running" });
        assert.deepEqual(piEvents[1], { type: "text_delta", text: "Working..." });
        assert.deepEqual(piEvents[2], {
          type: "tool_call",
          call_id: "c1",
          tool: "edit",
          args: { path: "app.rb", oldText: "v1", newText: "v2" },
        });
        assert.equal("toolkit" in piEvents[2], false, "unwrapped sandbox tool must not have toolkit");
        assert.equal(piEvents[3].tool, "edit", "tool_result must retain normalized tool name over fallback");
        assert.equal(piEvents[3].diff.path, "app.rb");
        assert.deepEqual(piEvents[4], {
          type: "tool_call",
          call_id: "c2",
          tool: "html_render",
          args: { html: "<p>hi</p>" },
        });
        assert.equal("toolkit" in piEvents[4], false, "unwrapped GUI tool must not have toolkit");
        assert.equal(piEvents[5].tool, "html_render");
        assert.deepEqual(piEvents[6], {
          type: "tool_call",
          call_id: "c3",
          tool: "list_issues",
          toolkit: "sentry",
          args: { project: "web" },
        });
        assert.deepEqual(piEvents[7], {
          type: "tool_result",
          call_id: "c3",
          tool: "list_issues",
          toolkit: "sentry",
          output: "[]",
          is_error: false,
        });
        assert.deepEqual(piEvents[8], {
          type: "invocation_complete",
          usage: { input_tokens: 100, output_tokens: 25, total_tokens: 125 },
        });
        assert.deepEqual(piEvents[9], { type: "state_change", state: "finished" });

        // 2. Identical diff + tool identity across ALL FOUR harnesses (pi, claude, codex, agy).
        const editStreams = {
          pi: [
            {
              type: "tool_execution_start",
              toolCallId: "e1",
              toolName: "call_mcp_tool",
              args: { ServerName: "sandbox", ToolName: "edit", Arguments: { path: "README.txt", oldText: "alpha", newText: "beta" } },
            },
            { type: "tool_execution_end", toolCallId: "e1", toolName: "tool_result", result: "ok", isError: false },
          ],
          claude: [
            {
              type: "assistant",
              message: {
                content: [{ type: "tool_use", id: "e1", name: "mcp__sandbox__edit", input: { path: "README.txt", oldText: "alpha", newText: "beta" } }],
              },
            },
            {
              type: "user",
              message: { content: [{ type: "tool_result", tool_use_id: "e1", content: "ok", is_error: false }] },
            },
          ],
          codex: [
            {
              type: "item.started",
              item: { id: "e1", type: "function_call", name: "mcp__sandbox__edit", arguments: JSON.stringify({ path: "README.txt", oldText: "alpha", newText: "beta" }) },
            },
            {
              type: "item.completed",
              item: { id: "e1", call_id: "e1", type: "function_call_output", output: "ok" },
            },
          ],
          agy: [
            {
              type: "tool_call",
              call_id: "e1",
              tool: "call_mcp_tool",
              args: { ServerName: "sandbox", ToolName: "edit", Arguments: { path: "README.txt", oldText: "alpha", newText: "beta" } },
            },
            { type: "tool_result", call_id: "e1", tool: "call_mcp_tool", output: "ok", is_error: false },
          ],
        };

        const editResults = Object.entries(editStreams).map(([harness, lines]) => {
          const evs = runAdapterCli(harness, lines);
          return evs.find((e) => e.type === "tool_result");
        });
        for (let i = 1; i < editResults.length; i += 1) {
          assert.deepEqual(editResults[i], editResults[0], `harness index ${i} edit tool_result diverged`);
        }
        assert.deepEqual(editResults[0].diff, {
          path: "README.txt",
          before: "alpha",
          after: "beta",
          unified: "--- a/README.txt\n+++ b/README.txt\n@@ -1,1 +1,1 @@\n-alpha\n+beta",
        });

        // 3. Also verify Dispatcher ingests the uniform adapter output directly via POST /v1/sessions/:id/events.
        if (!target.isLive) {
          const { res, sessionId } = await createHostedSession(target, { template: "scratch", harness: "pi", model_id: "gpt-5.4" });
          assert.equal(res.status, 200);
          const ingest = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
            method: "POST",
            headers: opHeaders,
            body: {
              events: piEvents.map((ev) => ({ type: ev.type, payload: ev })),
            },
          });
          assert.equal(ingest.status, 201, `POST normalized events failed: ${ingest.text}`);
          assert.equal(ingest.json.events.length, piEvents.length);
        }
      }
    );
  });

  test("state hooks record all 5 invocation state transitions and durable transcript survives harness suspension/end", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["HARNESS-STATE-HOOK", "HARNESS-DURABLE-TRANSCRIPT"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);

      const states = ["running", "needs_input", "needs_approval", "finished", "failed"];
      for (const st of states) {
        const hookRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state_hooks`, {
          method: "POST",
          headers: opHeaders,
          body: { state: st, harness: "pi", reason: `transition-to-${st}` },
        });
        assert.equal(hookRes.status, 201, `POST state_hooks (${st}) failed: ${hookRes.text}`);
        assert.equal(hookRes.json.state.state, st);
      }

      // Invalid state must be rejected with 422.
      const badState = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state_hooks`, {
        method: "POST",
        headers: opHeaders,
        body: { state: "not_a_real_state", harness: "pi" },
      });
      assert.equal(badState.status, 422, `expected 422 for invalid state, got ${badState.status}: ${badState.text}`);

      const stateRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state`, {
        headers: opHeaders,
      });
      assert.equal(stateRes.status, 200, `GET /v1/sessions/${sessionId}/state failed: ${stateRes.text}`);
      assert.equal(stateRes.json.current.state, "failed");
      const recordedStates = stateRes.json.history.map((h) => h.state);
      assert.deepEqual(recordedStates.slice(-5), states);

      // Durable transcript saved off-host survives harness suspension & session end.
      const appendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        method: "POST",
        headers: opHeaders,
        body: {
          kind: "assistant_message",
          payload: { role: "assistant", content: "durable-transcript-survives-disposable-pane" },
        },
      });
      assert.ok([200, 201].includes(appendRes.status), `POST transcript failed: ${appendRes.text}`);

      const suspendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/harness/suspend`, {
        method: "POST",
        headers: opHeaders,
        body: { reason: "pane_disposed" },
      });
      assert.equal(suspendRes.status, 200, `POST harness/suspend failed: ${suspendRes.text}`);

      const transcriptRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        headers: opHeaders,
      });
      assert.equal(transcriptRes.status, 200, `GET transcript after harness suspend failed: ${transcriptRes.text}`);
      assert.match(transcriptRes.text, /durable-transcript-survives-disposable-pane/);
    });
  });

  test("GUI session API: structured SSE streaming with Last-Event-ID resume, mid-flight cancel, and transparent wake on follow-up", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["CLI-GUI-STRUCTURED-EVENTS", "CLI-GUI-INTEGRATION", "CLI-GUI-STREAM-CANCEL-RESUME"],
      SCENARIO,
      async () => {
        const { res, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);
        const initialHarnessId = res.json.harness_id;

        // 1. Submit invocation 1.
        const inv1Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Inspect repository and summarize" },
        });
        assert.equal(inv1Res.status, 201, `POST invocations failed: ${inv1Res.text}`);
        const inv1Id = inv1Res.json.invocation_id;
        assert.ok(inv1Id);

        // 2. Post incremental structured events (text_delta, tool_call, tool_result, thread_title).
        const batch1 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
          method: "POST",
          headers: opHeaders,
          body: {
            events: [
              { type: "text_delta", invocation_id: inv1Id, payload: { text: "Checking " } },
              { type: "tool_call", invocation_id: inv1Id, payload: { call_id: "t1", tool: "read", args: { path: "README.md" } } },
              { type: "tool_result", invocation_id: inv1Id, payload: { call_id: "t1", tool: "read", output: "# Hello", is_error: false } },
              { type: "thread_title", invocation_id: inv1Id, payload: { title: "Repo summary" } },
            ],
          },
        });
        assert.equal(batch1.status, 201, `POST events batch failed: ${batch1.text}`);
        const seqAfterBatch1 = batch1.json.last_sequence;
        assert.ok(seqAfterBatch1 >= 4);

        // 3. Consume via SSE (Accept: text/event-stream) and verify SSE frames.
        const sse1 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
          headers: { ...opHeaders, Accept: "text/event-stream" },
        });
        assert.equal(sse1.status, 200, `GET SSE events failed: ${sse1.text}`);
        assert.match(sse1.headers.get("content-type") || "", /text\/event-stream/);
        assert.match(sse1.text, /event: text_delta/);
        assert.match(sse1.text, /event: thread_title/);

        // 4. Cancel invocation 1 mid-flight -> cleanly cancelled without breaking session.
        const cancelRes = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations/${inv1Id}/cancel`,
          { method: "POST", headers: opHeaders, body: {} }
        );
        assert.equal(cancelRes.status, 200, `POST cancel failed: ${cancelRes.text}`);
        assert.equal(cancelRes.json.status, "cancelled");

        // 5. Reconnect SSE with Last-Event-ID -> receives only events after batch1 (the cancelled state_change).
        const sseResume = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
          headers: { ...opHeaders, Accept: "text/event-stream", "Last-Event-ID": String(seqAfterBatch1) },
        });
        assert.equal(sseResume.status, 200, `GET SSE resume failed: ${sseResume.text}`);
        assert.doesNotMatch(sseResume.text, /event: thread_title/, "Last-Event-ID resume must not replay older events");
        assert.match(sseResume.text, /"state":"cancelled"/);

        // 6. Suspend harness: invoking without resume_launch returns 409 resume_launch_required;
        //    invoking with a signed resume_launch wakes with a fresh broker-issued harness_id.
        const suspendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/harness/suspend`, {
          method: "POST",
          headers: opHeaders,
          body: { reason: "idle_test" },
        });
        assert.equal(suspendRes.status, 200, `POST harness/suspend failed: ${suspendRes.text}`);

        const missingResumeRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Follow-up without resume_launch" },
        });
        assert.equal(missingResumeRes.status, 409, `expected 409 resume_launch_required, got ${missingResumeRes.status}: ${missingResumeRes.text}`);
        assert.equal(missingResumeRes.json?.error, "resume_launch_required");

        const resumeLaunch = signHostedResumeLaunch(target, {
          sessionId,
          resumeFrom: initialHarnessId,
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        const inv2Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Follow-up after suspension", resume_launch: resumeLaunch },
        });
        assert.equal(inv2Res.status, 201, `follow-up invocation after suspend failed: ${inv2Res.text}`);
        assert.equal(inv2Res.json.resumed_from, initialHarnessId, "follow-up must record resumed_from previous harness_id");

        const eventsAfterWake = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions/${sessionId}/events?after=${seqAfterBatch1}`,
          { headers: opHeaders }
        );
        assert.equal(eventsAfterWake.status, 200);
        const resumedEvent = eventsAfterWake.json.events.find(
          (e) => (e.type || e.event_type) === "state_change" && e.payload?.resumed === true
        );
        assert.ok(resumedEvent, `expected resumed state_change event, got: ${eventsAfterWake.text}`);
        assert.notEqual(resumedEvent.payload.harness_id, initialHarnessId, "wake must open fresh harness identity");
      }
    );
  });

  test("GUI attachments validation and per-session token/cost usage tracking via Dispatcher", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-GUI-ATTACHMENTS-AND-USAGE"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);

      // Valid PNG data URI attachment -> 201 Created with metadata.
      const attachRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/attachments`, {
        method: "POST",
        headers: opHeaders,
        body: { data_uri: PNG_1X1_DATA_URI, filename: "screenshot.png" },
      });
      assert.equal(attachRes.status, 201, `POST attachments failed: ${attachRes.text}`);
      assert.equal(attachRes.json.media_type, "image/png");
      assert.equal(attachRes.json.filename, "screenshot.png");
      assert.ok(attachRes.json.byte_size > 0);
      assert.ok(attachRes.json.sha256);

      // Non-image data URI -> 422 invalid_attachment.
      const badAttach = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/attachments`, {
        method: "POST",
        headers: opHeaders,
        body: { data_uri: "data:text/plain;base64,aGVsbG8=", filename: "notes.txt" },
      });
      assert.equal(badAttach.status, 422, `expected 422 for non-image attachment, got ${badAttach.status}: ${badAttach.text}`);

      // Forward attachment in invocation.
      const invRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
        method: "POST",
        headers: opHeaders,
        body: {
          prompt: "Describe this screenshot",
          attachments: [{ data_uri: PNG_1X1_DATA_URI, filename: "screenshot.png" }],
        },
      });
      assert.equal(invRes.status, 201, `POST invocation with attachment failed: ${invRes.text}`);

      // Record and read back cumulative token & cost usage from Dispatcher.
      const rec1 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
        method: "POST",
        headers: opHeaders,
        body: { input_tokens: 400, output_tokens: 150, cache_read_tokens: 50, cost_usd_micros: 12500, request_count: 1 },
      });
      assert.equal(rec1.status, 200, `POST usage failed: ${rec1.text}`);

      const rec2 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
        method: "POST",
        headers: opHeaders,
        body: { input_tokens: 100, output_tokens: 50, cost_usd_micros: 2500, request_count: 1 },
      });
      assert.equal(rec2.status, 200, `POST usage 2 failed: ${rec2.text}`);

      const usageRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
        headers: opHeaders,
      });
      assert.equal(usageRes.status, 200, `GET usage failed: ${usageRes.text}`);
      assert.equal(usageRes.json.input_tokens, 500);
      assert.equal(usageRes.json.output_tokens, 200);
      assert.equal(usageRes.json.total_tokens, 700);
      assert.equal(usageRes.json.request_count, 2);
      assert.equal(usageRes.json.cost_usd_micros, 15000);
      assert.equal(usageRes.json.cost_usd, 0.015);
    });
  });

  test("in-place cross-harness handoff rotates harness identity, validates policy, and preserves session_id", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-GUI-CROSS-HARNESS-HANDOFF"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);
      const oldHarnessId = res.json.harness_id;

      // Seed transcript before handoff.
      const trRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        method: "POST",
        headers: opHeaders,
        body: { kind: "user_message", payload: { role: "user", content: "pre-handoff work in progress" } },
      });
      assert.ok([200, 201].includes(trRes.status));

      // Handoff to unsupported harness -> 422 rejected.
      const badHandoff = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/handoff`, {
        method: "POST",
        headers: opHeaders,
        body: { target_harness: "unsupported-harness" },
      });
      assert.equal(badHandoff.status, 422, `expected 422 for unsupported handoff target, got ${badHandoff.status}: ${badHandoff.text}`);

      // Handoff to claude with incompatible OpenAI model -> 422 rejected.
      const badModelHandoff = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/handoff`, {
        method: "POST",
        headers: opHeaders,
        body: { target_harness: "claude", model: "gpt-5.4" },
      });
      assert.equal(badModelHandoff.status, 422, `expected 422 for incompatible handoff model, got ${badModelHandoff.status}: ${badModelHandoff.text}`);

      // Valid in-place handoff pi -> claude with claude-sonnet-4-5 and Broker closure confirmation.
      const handoffRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/handoff`, {
        method: "POST",
        headers: opHeaders,
        body: { target_harness: "claude", model: "claude-sonnet-4-5", confirm_broker_closure: true },
      });
      assert.equal(handoffRes.status, 200, `POST handoff failed: ${handoffRes.text}`);
      assert.equal(handoffRes.json.session_id, sessionId, "in-place handoff must preserve session_id");
      assert.equal(handoffRes.json.harness, "claude");
      assert.ok(handoffRes.json.harness_id && handoffRes.json.harness_id !== oldHarnessId, "handoff must rotate harness_id");

      // Transcript preserves pre-handoff context and records handoff.
      const afterTr = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        headers: opHeaders,
      });
      assert.equal(afterTr.status, 200);
      assert.match(afterTr.text, /pre-handoff work in progress/);
    });
  });

  test("context forking creates an isolated session with seeded transcript, nil sandbox_endpoint_id, and isolated writes", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-GUI-CONTEXT-FORKING"], SCENARIO, async () => {
      const { res, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(res.status, 200, `createHostedSession failed: ${res.text}`);
      const sourceHarnessId = res.json.harness_id;

      const seedRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
        method: "POST",
        headers: opHeaders,
        body: { prompt: "source-fork-seed-marker" },
      });
      assert.equal(seedRes.status, 201, `POST invocation to seed transcript failed: ${seedRes.text}`);

      const forkRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/fork`, {
        method: "POST",
        headers: opHeaders,
        body: { harness: "claude", model: "claude-sonnet-4-5" },
      });
      assert.equal(forkRes.status, 201, `POST fork failed: ${forkRes.text}`);
      const forkedId = forkRes.json.session_id;
      assert.ok(forkedId && forkedId !== sessionId, "fork must create a fresh session_id");
      assert.equal(forkRes.json.forked_from_session_id, sessionId);
      assert.equal(forkRes.json.harness, "claude");
      assert.ok(forkRes.json.harness_id && forkRes.json.harness_id !== sourceHarnessId, "fork must open fresh harness_id");
      assert.equal(forkRes.json.sandbox_endpoint_id, null, "fork must not inherit source sandbox_endpoint_id");
      assert.ok((forkRes.json.seeded_entries || 0) >= 1, `expected seeded_entries >= 1, got ${forkRes.text}`);

      // Forked transcript contains seeded context.
      const forkedTr = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${forkedId}/transcript`, {
        headers: opHeaders,
      });
      assert.equal(forkedTr.status, 200);
      assert.match(forkedTr.text, /source-fork-seed-marker/);

      // Writing to forked session via invocation does NOT leak back into source session transcript.
      const forkOnly = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${forkedId}/invocations`, {
        method: "POST",
        headers: opHeaders,
        body: { prompt: "fork-exclusive-secret-note" },
      });
      assert.equal(forkOnly.status, 201, `POST forked invocation failed: ${forkOnly.text}`);

      const sourceTr = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        headers: opHeaders,
      });
      assert.equal(sourceTr.status, 200);
      assert.doesNotMatch(sourceTr.text, /fork-exclusive-secret-note/, "forked writes must remain isolated from source session");
    });
  });

  test("up-front model validation rejects invalid (harness, model, thinking_level) cleanly without leaving failed sessions", async (t) => {
    await verifyOaths(["CLI-GUI-UPFRONT-MODEL-VALIDATION"], SCENARIO, async () => {
      if (!target.isLive) {
        // 1. Valid combination -> 200 OK.
        const okRes = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: target.project,
            template: "scratch",
            harness: "pi",
            model: "gpt-5.4",
            thinking_level: "medium",
          },
        });
        assert.equal(okRes.status, 200, `expected 200 for valid model selection, got ${okRes.status}: ${okRes.text}`);

        // 2. Incompatible (harness, model) -> 422.
        const badCombo = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: target.project,
            template: "scratch",
            harness: "claude",
            model: "gpt-5.4",
          },
        });
        assert.equal(badCombo.status, 422, `expected 422 for claude+gpt-5.4, got ${badCombo.status}: ${badCombo.text}`);

        // 3. Invalid thinking_level -> 422.
        const badThinking = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: target.project,
            template: "scratch",
            harness: "pi",
            model: "gpt-5.4",
            thinking_level: "galaxy-brain",
          },
        });
        assert.equal(badThinking.status, 422, `expected 422 for invalid thinking_level, got ${badThinking.status}: ${badThinking.text}`);

        // 4. Attempting to launch a session with invalid (harness, model) fails up front and leaves NO stuck session.
        const { res: badLaunch, sessionId: rejectedSessionId } = await createSessionWithParams(target, {
          template: "scratch",
          harness: "claude",
          iface: "stream-json",
          model_id: "gpt-5.4",
        });
        assert.equal(badLaunch.status, 422, `expected 422 up-front rejection on session create, got ${badLaunch.status}: ${badLaunch.text}`);

        const showRejected = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${rejectedSessionId}`, {
          headers: opHeaders,
        });
        assert.equal(
          showRejected.status,
          404,
          `rejected launch must not leave a stuck session record, got ${showRejected.status}: ${showRejected.text}`
        );
      } else {
        // Live mode: non-mutating validation check against Dispatcher.
        const badCombo = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: target.project,
            harness: "unsupported-harness",
            model: "nonexistent-model-xyz",
          },
        });
        assert.equal(badCombo.status, 422, `expected 422 on live model validation, got ${badCombo.status}: ${badCombo.text}`);
      }
    });
  });
});
