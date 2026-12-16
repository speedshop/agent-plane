import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, httpRequest, loadTarget, signEd25519Jws } from "../lib/target.mjs";

const SCENARIO = "15_kvm_provisioner_and_sandbox";

function computeWorkspaceToken(leasePrivatePemPath, sessionId, sandboxId) {
  const privPem = fs.readFileSync(leasePrivatePemPath, "utf8");
  const privKey = crypto.createPrivateKey(privPem);
  return crypto
    .sign(null, Buffer.from(`ap-tools-v1:${sessionId}:${sandboxId}`, "utf8"), privKey)
    .toString("base64url");
}

function computeBoundWorkspaceToken(leasePrivatePemPath, sessionId, harnessId, sandboxId) {
  const privPem = fs.readFileSync(leasePrivatePemPath, "utf8");
  const privKey = crypto.createPrivateKey(privPem);
  const handoffKey = crypto
    .sign(null, Buffer.from(`ap-rebind-v1:${sessionId}:${harnessId}`, "utf8"), privKey)
    .toString("base64url");
  return crypto.createHmac("sha512", handoffKey).update(`ap-workspace-v1:${sandboxId}`).digest("base64url");
}

function computeDemandProof(leasePrivatePemPath, sessionId, harnessId, after = "new") {
  const privPem = fs.readFileSync(leasePrivatePemPath, "utf8");
  const privKey = crypto.createPrivateKey(privPem);
  const demandToken = crypto
    .sign(null, Buffer.from(`ap-demand-v1:${sessionId}:${harnessId}`, "utf8"), privKey)
    .toString("base64url");
  const issued = String(Math.floor(Date.now() / 1000));
  const msg = ["ap-workspace-demand-v1", harnessId, after, issued].join("\n");
  const sig = crypto.createHmac("sha256", demandToken).update(msg).digest("hex");
  return `v1.${issued}.${after}.${sig}`;
}

function unixJsonRequest(socketPath, reqPath, { method = "POST", headers = {}, body = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), "utf8");
    const reqHeaders = {
      accept: "application/json",
      ...headers,
    };
    if (payload !== null) {
      reqHeaders["content-type"] = "application/json";
      reqHeaders["content-length"] = String(payload.length);
    }
    const req = http.request({ socketPath, method, path: reqPath, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = text ? JSON.parse(text) : null;
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode || 0, text, json });
      });
    });
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function pollSandbox(target, sandboxId, predicate, { timeoutMs = 120_000, intervalMs = 500 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const res = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}`, {
      headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    });
    last = res;
    if (res.status === 200 && res.json && predicate(res.json)) {
      return res.json;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(
    `Timed out waiting for sandbox ${sandboxId}; last status=${last?.status} body=${last?.text}`
  );
}

async function launchSandbox(target, claims) {
  const token = signEd25519Jws(target.keys.operator_private_pem, claims, "JWT");
  return httpRequest(`${target.urls.broker}/v1/sandboxes`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: token },
  });
}

async function lifecycleSandbox(target, sandboxId, action, { sessionId, project, policyRevision }) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    sub: sandboxId,
    session_id: sessionId,
    project,
    compartment: target.compartment,
    policy_revision: policyRevision,
    repository: target.repository,
    iat: now,
    exp: now + 60,
  };
  const token = signEd25519Jws(target.keys.operator_private_pem, claims, `ap-${action}+jwt`);
  return httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}/${action}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: token },
  });
}

async function mcpRpc(target, bearerToken, method, params = {}, id = 1) {
  const res = await httpRequest(`${target.urls.mcp_gateway}/mcp/sandbox`, {
    method: "POST",
    headers: { Authorization: `Bearer ${bearerToken}` },
    body: { jsonrpc: "2.0", id, method, params },
  });
  return res;
}

async function mcpToolCall(target, bearerToken, name, args = {}, id = 1) {
  const res = await mcpRpc(target, bearerToken, "tools/call", { name, arguments: args }, id);
  assert.equal(res.status, 200, `MCP tools/call ${name} HTTP ${res.status}: ${res.text}`);
  assert.equal(res.json?.error, undefined, `MCP tools/call ${name} JSON-RPC error: ${res.text}`);
  assert.equal(res.json?.result?.isError, false, `MCP tool ${name} returned isError: ${res.text}`);
  return res.json.result.structuredContent;
}

function findSnapshotScopes(runtimeDir) {
  const root = path.join(runtimeDir, "snapshots");
  if (!fs.existsSync(root)) return [];
  return fs
    .readdirSync(root)
    .filter((entry) => /^[0-9a-f]{64}$/.test(entry))
    .map((scope) => {
      const dir = path.join(root, scope);
      const imagePath = path.join(dir, "current", "image");
      let image = null;
      if (fs.existsSync(imagePath)) {
        image = JSON.parse(fs.readFileSync(imagePath, "utf8"));
      }
      return { scope, dir, image };
    });
}

describe("15: Provisioner & Sandbox oaths (MCP capability, surfaces, identities, KVM deferred workspace, commit identity, snapshots)", () => {
  const target = loadTarget();
  const kvmEnabled = process.env.AP_E2E_KVM === "1" && !target.isLive;
  const runtimeDir = process.env.AP_BLACKBOX_RUNTIME_DIR || "";

  test("Unified sandbox MCP API, initialize instructions, scratch Git handoff, and pre-teardown artifact return", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "PROV-SANDBOX-COMPUTE-CAPABILITY",
        "PROV-SANDBOX-MCP-INSTRUCTIONS",
        "SANDBOX-UNIFIED-API",
        "SANDBOX-GIT-ONLY-HANDOFF",
        "SANDBOX-ARTIFACT-RETURN",
      ],
      SCENARIO,
      async () => {
        const sessionA = `sess-15a-${crypto.randomBytes(6).toString("hex")}`;
        const sessionB = `sess-15b-${crypto.randomBytes(6).toString("hex")}`;

        // 1. Issue built-in `sandbox` MCP tokens via Access Broker with explicit sandbox_grant metadata.
        const tokARes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {
            session_id: sessionA,
            compartment: target.compartment,
            toolkit: "sandbox",
            sandbox_grant: {
              network: { mode: "allowlist", allow_hosts: ["github.com"] },
              max_cpus: 2,
              max_memory_mib: 1024,
              max_concurrent: 2,
              allowed_features: ["docker"],
              requestable: { max_cpus: 4, max_memory_mib: 4096 },
              snapshot_status: "warm",
              can_propose_catalog_change: true,
            },
          },
        });
        assert.equal(tokARes.status, 201, `issue sandbox MCP token A failed: ${tokARes.text}`);
        const tokenA = tokARes.json.token;

        const tokBRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {
            session_id: sessionB,
            compartment: target.compartment,
            toolkit: "sandbox",
            sandbox_grant: {
              network: "none",
              max_cpus: 1,
              max_memory_mib: 512,
              snapshot_status: "base",
              can_propose_catalog_change: false,
            },
          },
        });
        assert.equal(tokBRes.status, 201, `issue sandbox MCP token B failed: ${tokBRes.text}`);
        const tokenB = tokBRes.json.token;

        // 2. Verify MCP initialize instructions advertise active network policy, granted/requestable bounds,
        // allowed features, snapshot status, and conditional propose_catalog_change guidance.
        const initA = await mcpRpc(target, tokenA, "initialize", {});
        assert.equal(initA.status, 200, `MCP initialize A failed: ${initA.text}`);
        assert.equal(initA.json?.result?.serverInfo?.name, "agent-plane-sandbox");
        const instrA = initA.json?.result?.instructions || "";
        assert.match(instrA, /Network policy: allowlist \(allow_hosts=github\.com\)/);
        assert.match(instrA, /Granted compute bounds:.*cpu=2.*memory_mib=1024.*max_concurrent=2.*allowed_features=docker/);
        assert.match(instrA, /Requestable compute bounds:/);
        assert.match(instrA, /Snapshot status: warm \(pre-built project snapshot\)/);
        assert.match(instrA, /propose_catalog_change/);

        const initB = await mcpRpc(target, tokenB, "initialize", {});
        assert.equal(initB.status, 200, `MCP initialize B failed: ${initB.text}`);
        const instrB = initB.json?.result?.instructions || "";
        assert.match(instrB, /Network policy: none/);
        assert.match(instrB, /Snapshot status: base \(bare base image\)/);
        assert.ok(!instrB.includes("propose_catalog_change"), "propose_catalog_change should be omitted when not granted");

        // 3. Verify all 9 unified sandbox tools are exposed through MCP Gateway -> Provisioner.
        const listTools = await mcpRpc(target, tokenA, "tools/list", {});
        assert.equal(listTools.status, 200, `tools/list failed: ${listTools.text}`);
        const toolNames = (listTools.json?.result?.tools || []).map((t) => t.name);
        for (const expected of [
          "create_sandbox",
          "list_sandboxes",
          "cancel_sandbox",
          "exec",
          "read_file",
          "write_file",
          "wait_sandbox",
          "sandbox_logs",
          "read_sandbox_artifact",
        ]) {
          assert.ok(toolNames.includes(expected), `missing unified tool ${expected} in ${JSON.stringify(toolNames)}`);
        }

        // 4. Interactive default workspace: create -> write_file -> read_file -> exec.
        const defaultSb = await mcpToolCall(target, tokenA, "create_sandbox", {
          name: "default-ws",
          mode: "interactive",
        });
        assert.equal(defaultSb.status, "running");
        assert.equal(defaultSb.is_default, true);

        const writeRes = await mcpToolCall(target, tokenA, "write_file", {
          path: "notes/handoff.txt",
          content: "UNCOMMITTED_CANARY_15\n",
        });
        assert.ok(writeRes.bytes_written > 0);

        const readRes = await mcpToolCall(target, tokenA, "read_file", { path: "notes/handoff.txt" });
        assert.equal(readRes.content, "UNCOMMITTED_CANARY_15\n");

        const execRes = await mcpToolCall(target, tokenA, "exec", { command: "cat notes/handoff.txt" });
        assert.equal(execRes.exit_code, 0);
        assert.match(execRes.stdout, /UNCOMMITTED_CANARY_15/);

        // 5. Git-only scratch handoff (omitting `ref`) + pre-teardown artifact capture on PASSING command.
        const childPass = await mcpToolCall(target, tokenA, "create_sandbox", {
          name: "handoff-pass",
          command: "mkdir -p tmp && cat notes/handoff.txt > tmp/report.txt && echo CHILD_MUTATED > notes/handoff.txt",
          artifacts: ["tmp/report.txt"],
          wait_seconds: 15,
        });
        assert.equal(childPass.status, "finished", `childPass failed: ${JSON.stringify(childPass)}`);
        assert.equal(childPass.exit_code, 0);
        assert.deepEqual(
          childPass.artifacts.map((a) => a.path),
          ["tmp/report.txt"]
        );

        // Parent workspace MUST NOT be mutated by child sandbox (pure Git handoff, no shared mount!).
        const parentAfter = await mcpToolCall(target, tokenA, "read_file", { path: "notes/handoff.txt" });
        assert.equal(parentAfter.content, "UNCOMMITTED_CANARY_15\n");

        // Artifact is readable post-teardown as untrusted data with SHA-256 digest.
        const artPass = await mcpToolCall(target, tokenA, "read_sandbox_artifact", {
          sandbox_id: childPass.sandbox_id,
          path: "tmp/report.txt",
        });
        assert.equal(artPass.untrusted, true);
        assert.equal(artPass.content, "UNCOMMITTED_CANARY_15\n");
        assert.match(artPass.sha256, /^[0-9a-f]{64}$/);

        // 6. Pre-teardown artifact capture on FAILING command (exit 7).
        const childFail = await mcpToolCall(target, tokenA, "create_sandbox", {
          name: "handoff-fail",
          command: "mkdir -p tmp && echo FAILURE_TRACE_15 > tmp/failure.log && exit 7",
          artifacts: ["tmp/failure.log"],
          wait_seconds: 15,
        });
        assert.equal(childFail.status, "failed");
        assert.equal(childFail.exit_code, 7);
        const artFail = await mcpToolCall(target, tokenA, "read_sandbox_artifact", {
          sandbox_id: childFail.sandbox_id,
          path: "tmp/failure.log",
        });
        assert.equal(artFail.untrusted, true);
        assert.equal(artFail.content, "FAILURE_TRACE_15\n");

        // 7. Live output streaming with `until` readiness matching, `wait_sandbox`, and `supersede_key`.
        const oldRun = await mcpToolCall(target, tokenA, "create_sandbox", {
          name: "build-old",
          supersede_key: "ci-15",
          command: "sleep 20",
        });
        const newRun = await mcpToolCall(target, tokenA, "create_sandbox", {
          name: "build-new",
          supersede_key: "ci-15",
          command: "echo BOOTING && sleep 0.2 && echo READY_TOKEN_15 && sleep 0.2 && echo DONE",
        });
        const listA = await mcpToolCall(target, tokenA, "list_sandboxes", {});
        const oldEntry = listA.sandboxes.find((s) => s.sandbox_id === oldRun.sandbox_id);
        assert.equal(oldEntry?.status, "cancelled", `expected supersede_key cancel, got ${JSON.stringify(oldEntry)}`);

        const logsRes = await mcpToolCall(target, tokenA, "sandbox_logs", {
          sandbox_id: newRun.sandbox_id,
          until: "READY_TOKEN_15",
          timeout_seconds: 10,
        });
        assert.equal(logsRes.matched, true);
        assert.match(logsRes.output, /READY_TOKEN_15/);

        const waitRes = await mcpToolCall(target, tokenA, "wait_sandbox", {
          sandbox_ids: [newRun.sandbox_id],
          timeout_seconds: 10,
        });
        assert.equal(waitRes.sandboxes[0].status, "finished");

        // 8. Cross-session isolation: Session B cannot see Session A's sandboxes or artifacts.
        const listB = await mcpToolCall(target, tokenB, "list_sandboxes", {});
        assert.equal(listB.sandboxes.length, 0);

        const artBRes = await mcpRpc(target, tokenB, "tools/call", {
          name: "read_sandbox_artifact",
          arguments: { sandbox_id: childPass.sandbox_id, path: "tmp/report.txt" },
        });
        assert.equal(artBRes.json?.result?.isError, true);

        // 9. Revoke Session A on Broker and verify MCP gateway immediately rejects subsequent calls.
        const revA = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionA}/revoke`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {},
        });
        assert.equal(revA.status, 200, `revoke sessionA failed: ${revA.text}`);

        const afterRevoke = await mcpRpc(target, tokenA, "tools/list", {});
        assert.ok(
          afterRevoke.status === 401 || afterRevoke.status === 403,
          `expected revoked MCP token to be rejected, got ${afterRevoke.status}: ${afterRevoke.text}`
        );

        await httpRequest(`${target.urls.broker}/v1/sessions/${sessionB}/revoke`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {},
        });
      }
    );
  });

  test("Compute surface abstraction, hosted harness placement without sandbox, and capability filtering", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "PROV-COMPUTE-SURFACE-ABSTRACTION",
        "PROV-HOSTED-HARNESS-PLACEMENT",
        "PROV-SURFACE-CAPABILITIES-AND-FILTERING",
      ],
      SCENARIO,
      async () => {
        const brokerAuth = { Authorization: `Bearer ${target.tokens.broker}` };

        // 1. Both direct and nomad Provisioner instances expose declared compute surfaces with static capabilities.
        const directSurfacesRes = await httpRequest(`${target.urls.provisioner}/v1/surfaces`, {
          headers: brokerAuth,
        });
        assert.equal(directSurfacesRes.status, 200, `GET /v1/surfaces (direct) failed: ${directSurfacesRes.text}`);
        const directSurfaces = directSurfacesRes.json?.surfaces || [];
        assert.ok(directSurfaces.length >= 1, `expected >=1 direct surface, got ${directSurfacesRes.text}`);

        const primary = directSurfaces[0];
        assert.ok(typeof primary.id === "string" && primary.id.length > 0);
        assert.ok(Array.isArray(primary.runtimes) && primary.runtimes.length >= 1);
        assert.ok(typeof primary.os === "string" && primary.os.length > 0);
        assert.ok(typeof primary.arch === "string" && primary.arch.length > 0);
        assert.ok(["owned", "elastic"].includes(primary.tier), `unexpected tier: ${primary.tier}`);
        assert.ok(primary.workloads.includes("sandbox") && primary.workloads.includes("harness"));

        const nomadSurfacesRes = await httpRequest(`${target.urls.provisioner_nomad}/v1/surfaces`, {
          headers: brokerAuth,
        });
        assert.equal(nomadSurfacesRes.status, 200, `GET /v1/surfaces (nomad) failed: ${nomadSurfacesRes.text}`);
        assert.ok((nomadSurfacesRes.json?.surfaces || []).length >= 1);

        // 2. Sandbox placement on a qualifying surface succeeds.
        const placeSandbox = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "sandbox",
            runtime: primary.runtimes[0],
            os: primary.os,
            arch: primary.arch,
            resources: { cpus: 1, memory_mib: 512 },
            preferred_surfaces: [primary.id],
          },
        });
        assert.equal(placeSandbox.status, 200, `POST /v1/surfaces/place (sandbox) failed: ${placeSandbox.text}`);
        assert.equal(placeSandbox.json.workload, "sandbox");
        assert.equal(placeSandbox.json.compute_surface, primary.id);
        assert.ok(placeSandbox.json.tried_surfaces.includes(primary.id));

        // 3. Hosted harness placement on an allowed surface with session identity & configured endpoints only,
        // without creating or requiring a sandbox.
        const harnessSessId = crypto.randomBytes(16).toString("hex");
        const placeHarness = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "harness",
            harness: "pi",
            interface: "rpc",
            session_id: harnessSessId,
            model_id: "gpt-5.4",
            model_url: "http://127.0.0.1:18267",
            mcp_url: target.urls.mcp_gateway,
            required_surfaces: [primary.id],
          },
        });
        assert.equal(placeHarness.status, 200, `POST /v1/surfaces/place (harness) failed: ${placeHarness.text}`);
        assert.equal(placeHarness.json.compute_surface, primary.id);
        assert.equal(placeHarness.json.sandbox_id ?? null, null);

        // Also verify real Dispatcher -> Broker hosted harness creation succeeds with sandbox_id: null.
        const hosted = await createHostedSession(target, { template: "scratch", harness: "pi", model_id: "gpt-5.4" });
        assert.equal(hosted.res.status, 200, `createHostedSession failed: ${hosted.res.text}`);
        assert.ok(
          ["starting", "running"].includes(hosted.res.json.status),
          `expected starting or running harness status, got: ${hosted.res.text}`
        );
        assert.equal(hosted.res.json.sandbox_id, null);
        // Cleanly suspend the real hosted harness so its microVM reservation is released.
        await httpRequest(`${target.urls.dispatcher}/v1/sessions/${hosted.sessionId}/harness/suspend`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.operator}` },
          body: { reason: "test_cleanup" },
        });

        // 4. Hard requirement filtering & compartment surface pinning reject non-qualifying requests with 503.
        const badFeature = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "sandbox",
            runtime: primary.runtimes[0],
            features: ["nonexistent-gpu-feature-xyz"],
          },
        });
        assert.equal(badFeature.status, 503, `expected 503 for missing feature, got ${badFeature.status}: ${badFeature.text}`);
        assert.equal(badFeature.json.error, "no_qualifying_surface");

        const badRuntime = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "sandbox",
            runtime: "nonexistent-runtime-xyz",
          },
        });
        assert.equal(badRuntime.status, 503, `expected 503 for unsupported runtime, got ${badRuntime.status}: ${badRuntime.text}`);
        assert.equal(badRuntime.json.error, "no_qualifying_surface");

        const pinnedSandbox = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "sandbox",
            runtime: primary.runtimes[0],
            required_surfaces: ["isolated-compartment-hardware"],
          },
        });
        assert.equal(pinnedSandbox.status, 503);
        assert.equal(pinnedSandbox.json.error, "no_qualifying_surface");

        const pinnedHarness = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: brokerAuth,
          body: {
            workload: "harness",
            harness: "pi",
            interface: "rpc",
            session_id: crypto.randomBytes(16).toString("hex"),
            model_id: "gpt-5.4",
            model_url: "http://127.0.0.1:18267",
            required_surfaces: ["isolated-compartment-hardware"],
          },
        });
        assert.equal(pinnedHarness.status, 503);
        assert.equal(pinnedHarness.json.error, "no_qualifying_surface");
      }
    );
  });

  test("Sandbox separate identity, repo-scoped stand-ins & dynamic secrets, and denial at gateways/requests", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["SANDBOX-SEPARATE-IDENTITY", "SANDBOX-GRANTS-AND-STAND-INS", "SANDBOX-NO-GATEWAYS-OR-REQUESTS"],
      SCENARIO,
      async () => {
        const dispAuth = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const sessionId = `sess-id-${crypto.randomBytes(6).toString("hex")}`;
        const sandboxId = `sb-id-${crypto.randomBytes(6).toString("hex")}`;

        // 1. Issue distinct session identity and sandbox identity tokens via Broker.
        const sessTokRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
          method: "POST",
          headers: dispAuth,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            audience: "broker",
            ttl_seconds: 60,
            compartment: target.compartment,
          },
        });
        assert.equal(sessTokRes.status, 201, `issue session token failed: ${sessTokRes.text}`);

        const sbTokRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
          method: "POST",
          headers: dispAuth,
          body: {
            identity_type: "sandbox",
            identity_id: sandboxId,
            session_id: sessionId,
            audience: "broker",
            ttl_seconds: 60,
            compartment: target.compartment,
          },
        });
        assert.equal(sbTokRes.status, 201, `issue sandbox token failed: ${sbTokRes.text}`);
        assert.equal(sbTokRes.json.identity_type, "sandbox");
        assert.notEqual(sbTokRes.json.identity_id, sessTokRes.json.identity_id);
        const sandboxToken = sbTokRes.json.token;
        const sessionToken = sessTokRes.json.token;

        // 2. Sandbox identity reaches neither gateway and files no access requests.
        const mcpDenied = await mcpRpc(target, sandboxToken, "tools/list", {});
        assert.ok(
          mcpDenied.status === 401 || mcpDenied.status === 403,
          `sandbox token must be rejected by MCP gateway, got ${mcpDenied.status}`
        );

        const inferDenied = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
          method: "POST",
          headers: { Authorization: `Bearer ${sandboxToken}` },
          body: { model_id: "gpt-5.4" },
        });
        assert.ok(
          inferDenied.status === 401 || inferDenied.status === 403,
          `sandbox token must be rejected by inference exchange, got ${inferDenied.status}`
        );

        const reqDenied = await httpRequest(`${target.urls.broker}/v1/access_requests`, {
          method: "POST",
          headers: { Authorization: `Bearer ${sandboxToken}` },
          body: {
            session_id: sessionId,
            capability: "mcp",
            target: "demo-ops:deploy_release",
            reason: "sandbox must not file access requests",
          },
        });
        assert.ok(
          reqDenied.status === 401 || reqDenied.status === 403,
          `sandbox token must not file access requests, got ${reqDenied.status}`
        );

        const dispDenied = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
          headers: { Authorization: `Bearer ${sandboxToken}` },
        });
        assert.ok(
          dispDenied.status === 401 || dispDenied.status === 403,
          `sandbox token must be rejected by dispatcher, got ${dispDenied.status}`
        );

        // 3. Closing the sandbox identity revokes the sandbox token WITHOUT revoking the session's token!
        const closeSb = await httpRequest(`${target.urls.broker}/v1/identities/sandbox/${sandboxId}/close`, {
          method: "POST",
          headers: dispAuth,
          body: {},
        });
        assert.equal(closeSb.status, 200, `close sandbox identity failed: ${closeSb.text}`);

        const verifySbAfter = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
          method: "POST",
          headers: dispAuth,
          body: { token: sandboxToken, expected_audience: "broker" },
        });
        assert.notEqual(verifySbAfter.status, 200, "closed sandbox token must no longer verify");

        const verifySessAfter = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
          method: "POST",
          headers: dispAuth,
          body: { token: sessionToken, expected_audience: "broker" },
        });
        assert.equal(verifySessAfter.status, 200, `session token should remain valid: ${verifySessAfter.text}`);
        assert.equal(verifySessAfter.json.valid, true);

        // 4. Sandbox grants & stand-ins: repo-scoped stand-in + dynamic secret lifecycle.
        const connName = `gh-sb-${crypto.randomBytes(4).toString("hex")}`;
        const connRes = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispAuth,
          body: {
            name: connName,
            kind: "static_token",
            service: "github",
            compartment: target.compartment,
            secret: `dummy-repo-token-${crypto.randomBytes(8).toString("hex")}`,
            metadata: { repositories: [target.repository] },
          },
        });
        assert.equal(connRes.status, 201, `create connection failed: ${connRes.text}`);

        const standInRes = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: dispAuth,
          body: {
            sandbox_id: sandboxId,
            session_id: sessionId,
            compartment: target.compartment,
            env_var: "GITHUB_TOKEN",
            connection_name: connName,
            repository: target.repository,
          },
        });
        assert.equal(standInRes.status, 201, `issue stand-in failed: ${standInRes.text}`);
        const standInToken = standInRes.json.token;

        // Allowed repository succeeds at egress authorization.
        const egressOk = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: target.repository },
        });
        assert.equal(egressOk.status, 200, `allowed repo egress failed: ${egressOk.text}`);
        assert.equal(egressOk.json.authorized, true);
        assert.equal(egressOk.json.repository, target.repository);

        // Disallowed repository is refused (403).
        const egressBad = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: "other-org/unauthorized-repo" },
        });
        assert.equal(egressBad.status, 403, `expected 403 for unauthorized repo, got ${egressBad.status}`);
        assert.equal(egressBad.json.error, "repository_not_authorized");

        // Revoking sandbox stand-ins immediately invalidates the stand-in token.
        const revStandIn = await httpRequest(`${target.urls.broker}/v1/stand_ins/${sandboxId}/revoke`, {
          method: "POST",
          headers: dispAuth,
          body: {},
        });
        assert.equal(revStandIn.status, 200);
        const egressAfterRevoke = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: target.repository },
        });
        assert.equal(egressAfterRevoke.status, 401);

        // Dynamic secret issuance and revocation for sandbox test-suite use.
        const dynRes = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets`, {
          method: "POST",
          headers: dispAuth,
          body: {
            session_id: sessionId,
            sandbox_id: sandboxId,
            compartment: target.compartment,
            credential_name: "test-db",
            provider: "vault",
            engine: "database",
            database: "app_test",
            role: "readonly",
            ttl_seconds: 60,
          },
        });
        assert.equal(dynRes.status, 201, `issue dynamic secret failed: ${dynRes.text}`);
        assert.ok(dynRes.json.secret_id, `expected secret_id in ${dynRes.text}`);
        assert.ok(dynRes.json.password, `expected password in ${dynRes.text}`);

        const dynRev = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets/${dynRes.json.secret_id}/revoke`, {
          method: "POST",
          headers: dispAuth,
          body: {},
        });
        assert.equal(dynRev.status, 200, `revoke dynamic secret failed: ${dynRev.text}`);
        assert.equal(dynRev.json.status, "revoked");
      }
    );
  });

  test("KVM: deferred workspace on-demand placement, commit identity co-author hook, and harness/sandbox VM separation", async (t) => {
    if (!kvmEnabled) {
      t.skip("requires AP_E2E_KVM=1 with real ap-runtime + smolvm");
      return;
    }
    assert.ok(runtimeDir && fs.existsSync(runtimeDir), `AP_BLACKBOX_RUNTIME_DIR missing: ${runtimeDir}`);

    await verifyOaths(
      ["SANDBOX-DEFERRED-WORKSPACE", "SANDBOX-COMMIT-IDENTITY", "PROV-HARNESS-SANDBOX-VM-SEPARATION"],
      SCENARIO,
      async () => {
        const dispAuth = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const now = Math.floor(Date.now() / 1000);

        // 1. Hosted harness WITHOUT workspace authority cannot demand a workspace.
        const noWsSessionId = crypto.randomBytes(16).toString("hex");
        const noWsOpId = crypto.randomBytes(16).toString("hex");
        const noWsLaunch = signEd25519Jws(
          target.keys.operator_private_pem,
          {
            aud: target.broker_id,
            jti: noWsOpId,
            session_id: noWsSessionId,
            project: "kvm-demo",
            compartment: target.compartment,
            repository: target.repository,
            template: "kvm-allowlist",
            policy_revision: target.policy_revision,
            harness: "pi",
            interface: "rpc",
            model_id: "claude-sonnet-4-5",
            lease_seconds: 180,
            sandbox_id: null,
            resume_from: null,
            iat: now,
            exp: now + 120,
          },
          "ap-host+jwt"
        );
        const noWsRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
          method: "POST",
          headers: dispAuth,
          body: { launch: noWsLaunch },
        });
        assert.equal(noWsRes.status, 200, `launch no-workspace harness failed: ${noWsRes.text}`);
        const noWsHarnessId = noWsRes.json.harness_id;
        try {
          const noWsProof = computeDemandProof(target.keys.lease_private_pem, noWsSessionId, noWsHarnessId, "new");
          const deniedDemand = await httpRequest(`${target.urls.broker}/v1/harnesses/${noWsHarnessId}/workspace`, {
            method: "POST",
            headers: dispAuth,
            body: { launch: noWsProof },
          });
          assert.ok(
            deniedDemand.status === 401 || deniedDemand.status === 403 || deniedDemand.status === 409,
            `harness without workspace_seconds must not materialize workspace, got ${deniedDemand.status}: ${deniedDemand.text}`
          );
        } finally {
          const suspNow = Math.floor(Date.now() / 1000);
          const suspToken = signEd25519Jws(
            target.keys.operator_private_pem,
            {
              aud: target.broker_id,
              sub: noWsHarnessId,
              session_id: noWsSessionId,
              project: "kvm-demo",
              compartment: target.compartment,
              policy_revision: target.policy_revision,
              repository: target.repository,
              iat: suspNow,
              exp: suspNow + 60,
            },
            "ap-host-suspend+jwt"
          );
          await httpRequest(`${target.urls.broker}/v1/harnesses/${noWsHarnessId}/suspend`, {
            method: "POST",
            headers: dispAuth,
            body: { launch: suspToken },
          });
        }

        // 2. Hosted harness WITH deferred workspace (workspace_seconds: 240, sandbox_id: null) starts running
        // BEFORE any sandbox exists!
        const sessionId = crypto.randomBytes(16).toString("hex");
        const opId = crypto.randomBytes(16).toString("hex");
        const deferredLaunch = signEd25519Jws(
          target.keys.operator_private_pem,
          {
            aud: target.broker_id,
            jti: opId,
            session_id: sessionId,
            project: "kvm-demo",
            compartment: target.compartment,
            repository: target.repository,
            template: "kvm-allowlist",
            policy_revision: target.policy_revision,
            harness: "pi",
            interface: "rpc",
            model_id: "claude-sonnet-4-5",
            lease_seconds: 240,
            workspace_seconds: 240,
            sandbox_id: null,
            resume_from: null,
            iat: now,
            exp: now + 120,
          },
          "ap-host+jwt"
        );
        const harnessRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
          method: "POST",
          headers: dispAuth,
          body: { launch: deferredLaunch },
        });
        assert.equal(harnessRes.status, 200, `launch deferred-workspace harness failed: ${harnessRes.text}`);
        assert.ok(
          ["starting", "running"].includes(harnessRes.json.status),
          `expected starting or running harness status, got: ${harnessRes.text}`
        );
        const harnessId = harnessRes.json.harness_id;
        // Wait for real smolvm harness microVM to finish booting before verifying running state later.
        {
          const hDeadline = Date.now() + 90_000;
          let hLast = harnessRes;
          while (Date.now() < hDeadline) {
            if (hLast.status === 200 && hLast.json?.status === "running") break;
            await new Promise((r) => setTimeout(r, 400));
            hLast = await httpRequest(`${target.urls.broker}/v1/harnesses/${harnessId}`, { headers: dispAuth });
          }
          assert.equal(hLast.json?.status, "running", `real smolvm harness failed to reach running: ${hLast.text}`);
        }

        // 3. Demand workspace on first tool call -> Broker places a real smolvm microVM on demand!
        const demandProof = computeDemandProof(target.keys.lease_private_pem, sessionId, harnessId, "new");
        const demandRes = await httpRequest(`${target.urls.broker}/v1/harnesses/${harnessId}/workspace`, {
          method: "POST",
          headers: dispAuth,
          body: { launch: demandProof },
        });
        assert.equal(demandRes.status, 200, `deferred workspace demand failed: ${demandRes.text}`);
        const sandboxId = demandRes.json.sandbox_id;
        assert.match(sandboxId, /^[0-9a-f]{32}$/);
        assert.notEqual(sandboxId, harnessId);

        const running = await pollSandbox(
          target,
          sandboxId,
          (s) => s.status === "running" || s.status === "exited",
          { timeoutMs: 120_000 }
        );
        assert.equal(running.status, "running", `deferred workspace microVM failed to start: ${JSON.stringify(running)}`);

        const toolSock = path.join(runtimeDir, "tools", sandboxId);
        assert.ok(fs.existsSync(toolSock), `expected tool socket at ${toolSock}`);
        const wsToken = computeBoundWorkspaceToken(target.keys.lease_private_pem, sessionId, harnessId, sandboxId);
        const toolAuth = { Authorization: `Bearer ${wsToken}` };

        // 4. Verify SANDBOX-COMMIT-IDENTITY inside the real smolvm microVM:
        // - kvm-demo declares no git_author -> user.name / user.email left unconfigured.
        // - session has harness=pi, model_id=claude-sonnet-4-5 -> prepare-commit-msg hook installed
        //   and appends `Co-authored-by: claude-sonnet-4-5 (pi) <noreply@anthropic.com>` unless already present.
        const gitCheck = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: [
                "set -eu",
                "UNSET_NAME=$(git config --get user.name || true)",
                "UNSET_EMAIL=$(git config --get user.email || true)",
                "HOOKS_PATH=$(git config --get core.hooksPath)",
                "test -x \"$HOOKS_PATH/prepare-commit-msg\"",
                "git -c user.name='Test Dev' -c user.email='dev@example.com' commit --allow-empty -m 'feat: verify co-author hook' >/dev/null",
                "MSG1=$(git log -1 --format=%B)",
                "git -c user.name='Test Dev' -c user.email='dev@example.com' commit --allow-empty -m 'feat: already attributed' -m 'Co-authored-by: Existing <noreply@anthropic.com>' >/dev/null",
                "MSG2_COUNT=$(git log -1 --format=%B | grep -ci '^Co-authored-by:')",
                "printf 'unset_name=%s|unset_email=%s|hooks=%s|msg2_count=%s\\n---MSG1---\\n%s\\n' \"$UNSET_NAME\" \"$UNSET_EMAIL\" \"$HOOKS_PATH\" \"$MSG2_COUNT\" \"$MSG1\"",
              ].join("\n"),
            },
          },
        });
        assert.equal(gitCheck.status, 200, `gitCheck HTTP failed: ${gitCheck.text}`);
        assert.equal(gitCheck.json.exit_code, 0, `gitCheck script failed: ${gitCheck.text}`);
        assert.match(gitCheck.json.stdout, /unset_name=\|unset_email=\|hooks=\/etc\/agent-plane\/git-hooks\|msg2_count=1/);
        assert.match(
          gitCheck.json.stdout,
          /Co-authored-by: claude-sonnet-4-5 \(pi\) <noreply@anthropic\.com>/,
          `expected Co-authored-by trailer in commit message: ${gitCheck.json.stdout}`
        );

        // 5. Verify PROV-HARNESS-SANDBOX-VM-SEPARATION:
        // Sandbox runs in its own isolated microVM; suspending the sandbox MUST NOT suspend the hosted harness.
        const isoRes = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: `test ! -e ${JSON.stringify(runtimeDir)} && echo vm-isolated`,
            },
          },
        });
        assert.equal(isoRes.json.exit_code, 0);
        assert.match(isoRes.json.stdout, /vm-isolated/);

        const policyRes = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/policy`, {
          headers: dispAuth,
        });
        const pinnedRev = policyRes.json?.policy_revision || target.policy_revision;

        const suspendSb = await lifecycleSandbox(target, sandboxId, "suspend", {
          sessionId,
          project: "kvm-demo",
          policyRevision: pinnedRev,
        });
        assert.equal(suspendSb.status, 200, `suspend sandbox failed: ${suspendSb.text}`);
        await pollSandbox(target, sandboxId, (s) => s.status === "suspended", { timeoutMs: 60_000 });

        // Harness MUST still be running after its sandbox is suspended!
        const harnessAfterSbSuspend = await httpRequest(`${target.urls.broker}/v1/harnesses/${harnessId}`, {
          headers: dispAuth,
        });
        assert.equal(harnessAfterSbSuspend.status, 200);
        assert.equal(harnessAfterSbSuspend.json.status, "running");

        // Cleanup: archive sandbox and suspend hosted harnesses to release Broker capacity.
        const archiveSb = await lifecycleSandbox(target, sandboxId, "archive", {
          sessionId,
          project: "kvm-demo",
          policyRevision: pinnedRev,
        });
        assert.equal(archiveSb.status, 200, `archive sandbox failed: ${archiveSb.text}`);

        for (const [hId, sId] of [
          [harnessId, sessionId],
          [noWsHarnessId, noWsSessionId],
        ]) {
          const suspNow = Math.floor(Date.now() / 1000);
          const suspTok = signEd25519Jws(
            target.keys.operator_private_pem,
            {
              aud: target.broker_id,
              sub: hId,
              session_id: sId,
              project: "kvm-demo",
              compartment: target.compartment,
              policy_revision: pinnedRev,
              repository: target.repository,
              iat: suspNow,
              exp: suspNow + 60,
            },
            "ap-host-suspend+jwt"
          );
          await httpRequest(`${target.urls.broker}/v1/harnesses/${hId}/suspend`, {
            method: "POST",
            headers: dispAuth,
            body: { launch: suspTok },
          });
        }
      }
    );
  });

  test("KVM: snapshot build, failed-build preservation, per-project isolation, and superseded snapshot GC", async (t) => {
    if (!kvmEnabled) {
      t.skip("requires AP_E2E_KVM=1 with real ap-runtime + smolvm");
      return;
    }
    assert.ok(runtimeDir && fs.existsSync(runtimeDir), `AP_BLACKBOX_RUNTIME_DIR missing: ${runtimeDir}`);

    await verifyOaths(["PROV-SNAPSHOT-BUILD", "PROV-SNAPSHOT-ISOLATION-AND-GC"], SCENARIO, async () => {
      const now = Math.floor(Date.now() / 1000);

      // 1. Build snapshot #1 for kvm-demo via Broker -> Provisioner -> ap-runtime -> smolvm.
      const build1Res = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "kvm-demo",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "kvm-allowlist",
        repository: target.repository,
        snapshot: "build",
        cpus: 2,
        memory_mib: 1024,
        lease_seconds: 180,
        iat: now,
        exp: now + 180,
      });
      assert.equal(build1Res.status, 200, `snapshot build #1 launch failed: ${build1Res.text}`);
      const build1Done = await pollSandbox(target, build1Res.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(build1Done.exit_code, 0, `snapshot build #1 failed: ${JSON.stringify(build1Done)}`);

      const scopesAfter1 = findSnapshotScopes(runtimeDir).filter((s) => s.image !== null);
      assert.ok(scopesAfter1.length >= 1, `expected promoted snapshot in ${runtimeDir}/snapshots`);
      const scopeRec = scopesAfter1[0];
      const snap1Id = scopeRec.image.id;
      assert.match(snap1Id, /^[0-9a-f]{32}$/);
      assert.match(scopeRec.image.commit, /^[0-9a-f]{40}$/);
      assert.ok(fs.existsSync(path.join(scopeRec.dir, "current", "storage.raw")));
      assert.ok(fs.existsSync(path.join(scopeRec.dir, "current", "overlay.raw")));
      // Saved snapshot disk directory contains only metadata + disks, no live identity/token files.
      const snapEntries = fs.readdirSync(path.join(scopeRec.dir, "current")).sort();
      assert.deepEqual(snapEntries, ["image", "overlay.raw", "storage.raw"]);

      // 2. A failing snapshot build (network: none -> checkout fails) leaves snapshot #1 untouched in place.
      const failNow = Math.floor(Date.now() / 1000);
      const failBuildRes = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "kvm-demo",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "scratch", // network: none
        repository: target.repository,
        snapshot: "build",
        cpus: 1,
        memory_mib: 512,
        lease_seconds: 120,
        iat: failNow,
        exp: failNow + 120,
      });
      assert.equal(failBuildRes.status, 200, `failing snapshot build launch failed: ${failBuildRes.text}`);
      const failDone = await pollSandbox(target, failBuildRes.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.notEqual(failDone.exit_code, 0, "airgapped snapshot build should fail");
      const currentAfterFail = JSON.parse(fs.readFileSync(path.join(scopeRec.dir, "current", "image"), "utf8"));
      assert.equal(currentAfterFail.id, snap1Id, "failed snapshot build must preserve existing current snapshot");

      // 3. Start workspace sandbox A in kvm-demo from snapshot #1, write a marker file.
      const sessionA = crypto.randomBytes(16).toString("hex");
      const wsNow = Math.floor(Date.now() / 1000);
      const wsARes = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "kvm-demo",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "kvm-allowlist",
        repository: target.repository,
        workspace: { session_id: sessionA, resume_from: null },
        cpus: 1,
        memory_mib: 512,
        lease_seconds: 240,
        iat: wsNow,
        exp: wsNow + 240,
      });
      assert.equal(wsARes.status, 200, `launch workspace A failed: ${wsARes.text}`);
      const sandboxA = wsARes.json.sandbox_id;
      const runningA = await pollSandbox(target, sandboxA, (s) => s.status === "running" || s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(runningA.status, "running", `workspace A failed to start: ${JSON.stringify(runningA)}`);

      const sockA = path.join(runtimeDir, "tools", sandboxA);
      const authA = { Authorization: `Bearer ${computeWorkspaceToken(target.keys.lease_private_pem, sessionA, sandboxA)}` };
      const writeMarkerA = await unixJsonRequest(sockA, "/v1/tools", {
        headers: authA,
        body: { tool: "write", arguments: { path: "snap1-live-marker.txt", content: "alive-on-snap1\n" } },
      });
      assert.equal(writeMarkerA.json.exit_code, 0);

      // 4. Build snapshot #2 for kvm-demo while sandbox A is running.
      const build2Now = Math.floor(Date.now() / 1000);
      const build2Res = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "kvm-demo",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "kvm-allowlist",
        repository: target.repository,
        snapshot: "build",
        cpus: 1,
        memory_mib: 512,
        lease_seconds: 180,
        iat: build2Now,
        exp: build2Now + 180,
      });
      assert.equal(build2Res.status, 200, `snapshot build #2 launch failed: ${build2Res.text}`);
      const build2Done = await pollSandbox(target, build2Res.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(build2Done.exit_code, 0, `snapshot build #2 failed: ${JSON.stringify(build2Done)}`);

      const currentAfter2 = JSON.parse(fs.readFileSync(path.join(scopeRec.dir, "current", "image"), "utf8"));
      assert.notEqual(currentAfter2.id, snap1Id, "snapshot #2 should promote a new snapshot id");

      // Running sandbox A is completely unaffected by snapshot #2!
      const markerAfter2 = await unixJsonRequest(sockA, "/v1/tools", {
        headers: authA,
        body: { tool: "read", arguments: { path: "snap1-live-marker.txt" } },
      });
      assert.equal(markerAfter2.json.exit_code, 0);
      assert.equal(markerAfter2.json.stdout, "alive-on-snap1\n");

      // 5. Project isolation: a sandbox in `demo-app` MUST NOT start from `kvm-demo`'s snapshot.
      const isoNow = Math.floor(Date.now() / 1000);
      const otherProjRes = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "demo-app",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "kvm-allowlist",
        repository: target.repository,
        command: "test ! -e .ap-setup-marker && echo no-kvm-demo-snapshot",
        cpus: 1,
        memory_mib: 512,
        lease_seconds: 120,
        iat: isoNow,
        exp: isoNow + 120,
      });
      assert.equal(otherProjRes.status, 200, `launch demo-app sandbox failed: ${otherProjRes.text}`);
      const otherDone = await pollSandbox(target, otherProjRes.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(otherDone.exit_code, 0, `demo-app unexpectedly inherited kvm-demo snapshot: ${JSON.stringify(otherDone)}`);
      assert.match(otherDone.stdout, /no-kvm-demo-snapshot/);

      // 6. Suspend + archive sandbox A and verify superseded snapshot #1 is garbage-collected.
      const policyA = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionA}/policy`, {
        headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
      });
      const revA = policyA.json?.policy_revision || target.policy_revision;
      const suspA = await lifecycleSandbox(target, sandboxA, "suspend", {
        sessionId: sessionA,
        project: "kvm-demo",
        policyRevision: revA,
      });
      assert.equal(suspA.status, 200);
      await pollSandbox(target, sandboxA, (s) => s.status === "suspended", { timeoutMs: 60_000 });

      const archA = await lifecycleSandbox(target, sandboxA, "archive", {
        sessionId: sessionA,
        project: "kvm-demo",
        policyRevision: revA,
      });
      assert.equal(archA.status, 200);
      assert.equal(archA.json.status, "archived");
      assert.ok(!fs.existsSync(path.join(scopeRec.dir, "previous")), "superseded snapshot directory should be GC'd");
    });
  });
});
