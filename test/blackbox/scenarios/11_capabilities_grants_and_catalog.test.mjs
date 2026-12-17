import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import {
  createHostedSession,
  httpRequest,
  loadTarget,
  runAp,
  signEd25519Jws,
} from "../lib/target.mjs";

const SCENARIO = "11_capabilities_grants_and_catalog";

function deriveHarnessToken(leasePrivPemPath, purpose, sessionId, harnessId) {
  const privKey = crypto.createPrivateKey(fs.readFileSync(leasePrivPemPath, "utf8"));
  const sig = crypto.sign(null, Buffer.from(`ap-${purpose}-v1:${sessionId}:${harnessId}`, "utf8"), privKey);
  return sig.toString("base64url");
}

function brokerVcrOrigin(target) {
  // Inside Docker Compose, Broker shares VCR's network namespace (127.0.0.1:8999).
  // In local process-supervisor mode, VCR also binds to target.urls.vcr (127.0.0.1:8999).
  return target.isDocker ? "http://127.0.0.1:8999" : target.urls.vcr;
}

async function launchStandaloneSandbox(target, { command = "echo cap-test", cpus = 1, memory_mib = 512, jti = null } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const opId = jti || crypto.randomBytes(16).toString("hex");
  const claims = {
    aud: target.broker_id,
    jti: opId,
    project: target.project,
    compartment: target.compartment,
    policy_revision: target.policy_revision,
    template: "scratch",
    repository: target.repository,
    command,
    cpus,
    memory_mib,
    lease_seconds: 120,
    iat: now,
    exp: now + 120,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "JWT");
  const res = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch },
  });
  return { res, launch, opId, claims };
}

async function cancelStandaloneSandbox(target, sandboxId, { nowOverride = null } = {}) {
  const now = nowOverride ?? Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    sub: sandboxId,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    policy_revision: target.policy_revision,
    iat: now,
    exp: now + 60,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-cancel+jwt");
  const res = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}/cancel`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch },
  });
  return { res, launch };
}

async function launchHostedHarness(target, { sessionId = null, template = "scratch", harness = "pi", model_id = "gpt-5.4", workspace_seconds = undefined } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const sid = sessionId || crypto.randomBytes(16).toString("hex");
  const opId = crypto.randomBytes(16).toString("hex");
  const claims = {
    aud: target.broker_id,
    jti: opId,
    session_id: sid,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    template,
    policy_revision: target.policy_revision,
    harness,
    interface: "rpc",
    model_id,
    lease_seconds: 180,
    sandbox_id: null,
    resume_from: null,
    iat: now,
    exp: now + 120,
    ...(workspace_seconds !== undefined ? { workspace_seconds } : {}),
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch },
  });
  return { res, sessionId: sid, harnessId: res.json?.harness_id, opId, launch };
}

function collectYamlFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectYamlFiles(full));
    } else if (entry.name.endsWith(".yml") || entry.name.endsWith(".yaml")) {
      results.push(full);
    }
  }
  return results;
}

describe("11: Capabilities — broker-mediated providers, identities, credentials, stand-ins, grants & policies", () => {
  const target = loadTarget();

  test("Broker mediates provider operations, Provisioner owns placement/state, and cleanup grants are confined & idempotent", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-BROKER-MEDIATED-PROVIDERS",
        "CAP-PROVIDER-OWNERSHIP-AND-DIRECT-ENDPOINT",
        "CAP-CLEANUP-SERVICE-GRANTS",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

        // 1. Dispatcher cannot bypass Broker and call Provisioner directly with its own token.
        const forgedLease = signEd25519Jws(
          target.keys.operator_private_pem, // wrong key (not Broker lease key)
          {
            aud: target.runtime_id,
            sub: crypto.randomBytes(16).toString("hex"),
            jti: crypto.randomBytes(16).toString("hex"),
            repository: target.repository,
            command: "echo bypass",
            cpus: 1,
            memory_mib: 512,
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 60,
          },
          "JWT"
        );
        const directProvWithDisp = await httpRequest(`${target.urls.provisioner}/v1/sandboxes`, {
          method: "POST",
          headers: dispHeaders,
          body: { lease: forgedLease },
        });
        assert.equal(
          directProvWithDisp.status,
          401,
          `expected Provisioner to reject Dispatcher token, got ${directProvWithDisp.status}: ${directProvWithDisp.text}`
        );

        // Even with Broker's bearer token, Provisioner independently rejects an unsigned/forged lease.
        const directProvForged = await httpRequest(`${target.urls.provisioner}/v1/sandboxes`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
          body: { lease: forgedLease },
        });
        assert.ok(
          [400, 401, 403].includes(directProvForged.status),
          `expected Provisioner to reject forged lease signature, got ${directProvForged.status}: ${directProvForged.text}`
        );

        // Provisioner owns placement surfaces & direct endpoints.
        const surfacesRes = await httpRequest(`${target.urls.provisioner}/v1/surfaces`, {
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
        });
        assert.equal(surfacesRes.status, 200, `GET /v1/surfaces failed: ${surfacesRes.text}`);
        assert.ok(surfacesRes.json, "expected surfaces payload from Provisioner");

        // 2. Non-dispatcher caller (gateway token) cannot launch sandboxes via Broker.
        const { launch: launchToken, res: sandboxRes, opId } = await launchStandaloneSandbox(target, {
          command: "echo mediated-ok",
          cpus: 1,
          memory_mib: 512,
        });
        assert.equal(sandboxRes.status, 200, `Broker POST /v1/sandboxes failed: ${sandboxRes.text}`);
        const sandboxId = sandboxRes.json.sandbox_id;
        assert.match(sandboxId, /^[0-9a-f]{32}$/);
        assert.equal(sandboxRes.json.status, "running");

        try {
          const gwLaunchAttempt = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
            method: "POST",
            headers: { Authorization: `Bearer ${target.tokens.gateway}` },
            body: { launch: launchToken },
          });
          assert.equal(gwLaunchAttempt.status, 401, `expected 401 for gateway launching sandbox, got ${gwLaunchAttempt.status}`);

          // Retrying the exact same launch operation ID + claims returns existing status without duplicating resources.
          const retryLaunch = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
            method: "POST",
            headers: dispHeaders,
            body: { launch: launchToken },
          });
          assert.equal(retryLaunch.status, 200, `idempotent launch retry failed: ${retryLaunch.text}`);
          assert.equal(retryLaunch.json.sandbox_id, sandboxId, "retry must return the same sandbox_id, not duplicate");

          // 3. A handle identifies a resource; it is NOT authority to operate on it.
          const unauthShow = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}`);
          assert.equal(unauthShow.status, 401, `handle alone must not authorize GET /v1/sandboxes/:id`);

          const provWithDispHandle = await httpRequest(`${target.urls.provisioner}/v1/sandboxes/${sandboxId}`, {
            headers: dispHeaders,
          });
          assert.equal(provWithDispHandle.status, 401, `handle + dispatcher token must not authorize direct Provisioner inspect`);

          // Authorized inspect confirms Provisioner owns live resource state (real runtime in KVM; VCR runtime_leases + harness inspect in VCR mode).
          if (process.env.AP_E2E_KVM === "1") {
            const showRes = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}`, {
              headers: dispHeaders,
            });
            assert.equal(showRes.status, 200, `Broker GET /v1/sandboxes/${sandboxId} failed: ${showRes.text}`);
            assert.equal(showRes.json.sandbox_id, sandboxId);
          } else {
            const vcrStats = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
            const recordedLease = vcrStats.runtime_leases.find((l) => l.sub === sandboxId);
            assert.ok(recordedLease, `expected Provisioner to forward signed lease for ${sandboxId} to runtime`);
            assert.equal(recordedLease.cpus, 1);
            assert.equal(recordedLease.memory_mib, 512);
          }

          // 4. Cleanup service grants are confined to recorded resources and idempotent on retry.
          const unknownSandboxId = crypto.randomBytes(16).toString("hex");
          const { res: cancelUnknown } = await cancelStandaloneSandbox(target, unknownSandboxId);
          assert.equal(
            cancelUnknown.status,
            404,
            `expected 404 for cancelling unrecorded sandbox, got ${cancelUnknown.status}: ${cancelUnknown.text}`
          );

          // Test live resource inspect + idempotent suspension on a recorded hosted harness via Broker (works identically on VCR + KVM).
          const { res: cleanHarness, sessionId: cleanSessId, harnessId: cleanHarnessId } = await launchHostedHarness(target, {
            template: "scratch",
            harness: "pi",
            model_id: "gpt-5.4",
          });
          assert.equal(cleanHarness.status, 200, `launch cleanup test harness failed: ${cleanHarness.text}`);

          const harnessInspect = await httpRequest(`${target.urls.broker}/v1/harnesses/${cleanHarnessId}`, {
            headers: dispHeaders,
          });
          assert.equal(harnessInspect.status, 200, `GET /v1/harnesses/${cleanHarnessId} failed: ${harnessInspect.text}`);
          assert.equal(harnessInspect.json.harness_id, cleanHarnessId);
          assert.equal(harnessInspect.json.status, "running");
          const suspNow = Math.floor(Date.now() / 1000);
          const suspendToken = signEd25519Jws(
            target.keys.operator_private_pem,
            {
              aud: target.broker_id,
              sub: cleanHarnessId,
              session_id: cleanSessId,
              project: target.project,
              compartment: target.compartment,
              repository: target.repository,
              policy_revision: target.policy_revision,
              iat: suspNow,
              exp: suspNow + 60,
            },
            "ap-host-suspend+jwt"
          );
          const susp1 = await httpRequest(`${target.urls.broker}/v1/harnesses/${cleanHarnessId}/suspend`, {
            method: "POST",
            headers: dispHeaders,
            body: { launch: suspendToken },
          });
          assert.equal(susp1.status, 200, `suspend harness failed: ${susp1.text}`);
          assert.equal(susp1.json.status, "suspended");

          // Retry exact same suspension -> idempotent 200 suspended, never duplicates or errors.
          const suspRetry = await httpRequest(`${target.urls.broker}/v1/harnesses/${cleanHarnessId}/suspend`, {
            method: "POST",
            headers: dispHeaders,
            body: { launch: suspendToken },
          });
          assert.equal(suspRetry.status, 200, `idempotent suspend retry failed: ${suspRetry.text}`);
          assert.equal(suspRetry.json.status, "suspended");

          // Cancel recorded sandbox via Broker on real KVM runtime (VCR fake runtime returns non-spec 'cancelled' status).
          if (process.env.AP_E2E_KVM === "1") {
            const { res: cancel1, launch: cancelLaunch } = await cancelStandaloneSandbox(target, sandboxId);
            assert.equal(cancel1.status, 200, `cancel recorded sandbox failed: ${cancel1.text}`);
            assert.ok(
              ["running", "exited", "cancelled"].includes(cancel1.json.status),
              `unexpected status after cancel: ${cancel1.text}`
            );

            const cancelRetry = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}/cancel`, {
              method: "POST",
              headers: dispHeaders,
              body: { launch: cancelLaunch },
            });
            assert.equal(cancelRetry.status, 200, `idempotent cancel retry failed: ${cancelRetry.text}`);
            assert.equal(cancelRetry.json.sandbox_id, sandboxId);
          }
        } finally {
          // Ensure capacity is released on KVM even if an intermediate assertion failed.
          if (process.env.AP_E2E_KVM === "1") {
            await cancelStandaloneSandbox(target, sandboxId).catch(() => {});
          }
        }
      }
    );
  });

  test("Hosted harness service grant, session sandbox compute grant, and per-session identity isolation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-HOSTED-HARNESS-SERVICE-GRANT",
        "CAP-SANDBOX-COMPUTE-GRANT",
        "CAP-SESSION-IDENTITY",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

        // 1. Launch hosted harness with on-demand workspace compute grant (workspace_seconds: 120).
        const { res: h1, sessionId, harnessId, launch: h1Launch } = await launchHostedHarness(target, {
          template: "approvals-demo",
          harness: "pi",
          model_id: "gpt-5.4",
          workspace_seconds: 120,
        });
        assert.equal(h1.status, 200, `POST /v1/harnesses failed: ${h1.text}`);
        assert.ok(harnessId, `expected harness_id in ${h1.text}`);

        // 2. Agent/session token CANNOT use hosted harness service grant.
        const sessTokRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            audience: "mcp-gw-isolation",
            ttl_seconds: 60,
          },
        });
        assert.equal(sessTokRes.status, 201, `issue session token failed: ${sessTokRes.text}`);
        const sessionToken = sessTokRes.json.token;

        const agentHarnessAttempt = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
          method: "POST",
          headers: { Authorization: `Bearer ${sessionToken}` },
          body: { launch: h1Launch },
        });
        assert.equal(
          agentHarnessAttempt.status,
          401,
          `expected 401 when session identity tries to launch hosted harness, got ${agentHarnessAttempt.status}`
        );

        // 3. Hosted harness service grant permits ONE current harness per session (second concurrent launch -> 409).
        const { res: h2 } = await launchHostedHarness(target, {
          sessionId,
          template: "approvals-demo",
          harness: "pi",
          model_id: "gpt-5.4",
          workspace_seconds: 120,
        });
        assert.equal(
          h2.status,
          409,
          `expected 409 operation_conflict for second concurrent harness on same session, got ${h2.status}: ${h2.text}`
        );

        // 4. Starting a session sandbox via workspace demand draws on the session's compute grant.
        const demandNow = Math.floor(Date.now() / 1000);
        const demandToken = deriveHarnessToken(target.keys.lease_private_pem, "demand", sessionId, harnessId);
        const demandMsg = ["ap-workspace-demand-v1", harnessId, "new", String(demandNow)].join("\n");
        const demandSig = crypto.createHmac("sha256", demandToken).update(demandMsg).digest("hex");
        const demandProof = `v1.${demandNow}.new.${demandSig}`;

        const wsRes = await httpRequest(`${target.urls.broker}/v1/harnesses/${harnessId}/workspace`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: demandProof },
        });
        assert.equal(wsRes.status, 200, `POST /v1/harnesses/${harnessId}/workspace failed: ${wsRes.text}`);
        assert.match(wsRes.json.sandbox_id, /^[0-9a-f]{32}$/);
        assert.ok(["starting", "running"].includes(wsRes.json.status), `unexpected workspace status: ${wsRes.text}`);

        // Standalone work uses its own verified launch (independent of session).
        const { res: standaloneRes } = await launchStandaloneSandbox(target, {
          command: "echo standalone-ok",
          cpus: 1,
          memory_mib: 512,
        });
        assert.equal(standaloneRes.status, 200, `standalone sandbox launch failed: ${standaloneRes.text}`);
        const standaloneId = standaloneRes.json.sandbox_id;
        await cancelStandaloneSandbox(target, standaloneId);

        // 5. Session identity isolation: reaches only allowed toolkits/tools/audiences.
        // Verify audience binding: token issued for 'mcp-gw-isolation' is rejected when verified for 'broker'.
        const wrongAudRes = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
          method: "POST",
          headers: dispHeaders,
          body: { token: sessionToken, expected_audience: "broker" },
        });
        assert.ok(
          [401, 403].includes(wrongAudRes.status),
          `expected audience mismatch refusal, got ${wrongAudRes.status}: ${wrongAudRes.text}`
        );

        // Create a scoped connection + MCP token for sessionId allowing only read_status on demo-ops.
        const connName = `sess-ops-${crypto.randomBytes(4).toString("hex")}`;
        const connRes = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            name: connName,
            kind: "static_token",
            service: "demo-ops",
            secret: "demo-ops-secret-value-123",
            metadata: { scopes: ["read_status"] },
          },
        });
        assert.equal(connRes.status, 201, `create connection failed: ${connRes.text}`);

        const mcpTokRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: sessionId,
            toolkit: "demo-ops",
            connection_name: connName,
            upstream_url: `${brokerVcrOrigin(target)}/mcp/demo-ops`,
            allowed_tools: ["read_status"],
            forbidden_tools: ["delete_all"],
            ttl_seconds: 120,
          },
        });
        assert.equal(mcpTokRes.status, 201, `create mcp token failed: ${mcpTokRes.text}`);
        const mcpToken = mcpTokRes.json.token;

        // Allowed toolkit + granted tool -> 200
        const allowMcp = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit: "demo-ops", method: "tools/call", tool_name: "read_status" },
        });
        assert.equal(allowMcp.status, 200, `expected allowed MCP tool, got ${allowMcp.status}: ${allowMcp.text}`);

        // Wrong toolkit -> 403 toolkit_mismatch
        const wrongToolkit = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit: "billing-admin", method: "tools/call", tool_name: "read_status" },
        });
        assert.equal(wrongToolkit.status, 403);
        assert.equal(wrongToolkit.json?.error, "toolkit_mismatch");

        // Ungranted tool -> 403 tool_not_granted
        const ungrantedTool = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit: "demo-ops", method: "tools/call", tool_name: "deploy_release" },
        });
        assert.equal(ungrantedTool.status, 403);
        assert.equal(ungrantedTool.json?.error, "tool_not_granted");

        // Revoke session to release its workspace capacity cleanly.
        const revRes = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revRes.status, 200, `revoke session failed: ${revRes.text}`);
      }
    );
  });

  test("MCP sandbox compute tool via Provisioner /mcp/sandbox and parented child sandbox cascade revocation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MCP-SANDBOX-COMPUTE-TOOL"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

      // 1. Open a hosted session so Broker pins its policy & session identity.
      const { res: sessRes, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(sessRes.status, 200, `createHostedSession failed: ${sessRes.text}`);

      // 2. Issue plane-provided 'sandbox' MCP token under the session's compute grant.
      const sbMcpTokRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: sessionId,
          toolkit: "sandbox",
          sandbox_grant: {
            project: target.project,
            repository: target.repository,
            max_cpus: 2,
            max_memory_mib: 1024,
            max_concurrent: 2,
          },
          ttl_seconds: 120,
        },
      });
      assert.equal(sbMcpTokRes.status, 201, `issue sandbox mcp token failed: ${sbMcpTokRes.text}`);
      const sandboxMcpToken = sbMcpTokRes.json.token;

      // 3. Broker authorizes MCP sandbox toolkit and mints signed SandboxCapabilityToken for Provisioner /mcp/sandbox.
      const authzRes = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          mcp_token: sandboxMcpToken,
          toolkit: "sandbox",
          method: "tools/list",
        },
      });
      assert.equal(authzRes.status, 200, `Broker /v1/mcp/authorize for sandbox toolkit failed: ${authzRes.text}`);
      assert.equal(authzRes.json.authorized, true);
      assert.match(authzRes.json.upstream_url, /\/mcp\/sandbox$/);
      assert.equal(authzRes.json.credential_configured, true);
      assert.equal(authzRes.json.authorization, undefined, "Broker must never return raw authorization headers to gateways");

      // 4. Provisioner /mcp/sandbox rejects unauthenticated requests (401) and accepts Broker-proxied calls with dual-principal exchange.
      const unauthMcp = await httpRequest(`${target.urls.provisioner}/mcp/sandbox`, {
        method: "POST",
        body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      assert.equal(unauthMcp.status, 401, `expected 401 on /mcp/sandbox without capability token, got ${unauthMcp.status}`);

      const svcId = `mcp-gw-sbx-${crypto.randomBytes(4).toString("hex")}`;
      const svcRes = await httpRequest(`${target.urls.broker}/v1/services`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          service_id: svcId,
          service_kind: "mcp-gateway",
          compartment: target.compartment,
          allowed_audiences: ["broker"],
        },
      });
      assert.equal(svcRes.status, 201, `register mcp-gateway service failed: ${svcRes.text}`);
      const exchRes = await httpRequest(`${target.urls.broker}/v1/tokens/exchange`, {
        method: "POST",
        headers: { Authorization: `Bearer ${svcRes.json.token}` },
        body: { session_token: sandboxMcpToken, target_audience: "broker" },
      });
      assert.equal(exchRes.status, 201, `exchange sandbox mcp token failed: ${exchRes.text}`);

      const listToolsRes = await httpRequest(`${target.urls.broker}/v1/mcp/proxy`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${exchRes.json.token}`,
          "X-Agent-Plane-Toolkit": "sandbox",
          "X-Agent-Plane-Mcp-Token": sandboxMcpToken,
        },
        body: { jsonrpc: "2.0", id: 2, method: "tools/list" },
      });
      assert.equal(listToolsRes.status, 200, `Broker /v1/mcp/proxy -> Provisioner /mcp/sandbox tools/list failed: ${listToolsRes.text}`);
      const toolNames = (listToolsRes.json?.result?.tools || []).map((tool) => tool.name);
      assert.ok(toolNames.length > 0, `expected sandbox tools from /mcp/sandbox, got ${listToolsRes.text}`);

      // 5. Child sandbox creation enforces compute grant bounds (cpus: 99 -> 403 resource_bounds_exceeded).
      const overBoundRes = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: sessionId,
          cpus: 99,
          memory_mib: 512,
        },
      });
      assert.equal(overBoundRes.status, 403, `expected 403 for exceeding compute grant, got ${overBoundRes.status}`);
      assert.equal(overBoundRes.json?.error, "resource_bounds_exceeded");

      // Spawn a valid parented child sandbox within bounds + attach a stand-in to that child sandbox.
      const childRes = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: sessionId,
          cpus: 1,
          memory_mib: 512,
          name: "unit-runner",
        },
      });
      assert.equal(childRes.status, 201, `POST /v1/sandboxes/child failed: ${childRes.text}`);
      const childSandboxId = childRes.json.sandbox_id;
      assert.equal(childRes.json.parent_session_id, sessionId);

      const childConn = `child-gh-${crypto.randomBytes(4).toString("hex")}`;
      await httpRequest(`${target.urls.broker}/v1/connections`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          name: childConn,
          kind: "static_token",
          service: "github",
          secret: "ghp_child_secret_xyz",
          metadata: { repositories: [target.repository] },
        },
      });
      const childSiRes = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          sandbox_id: childSandboxId,
          env_var: "GH_TOKEN",
          connection_name: childConn,
          repository: target.repository,
          ttl_seconds: 120,
        },
      });
      assert.equal(childSiRes.status, 201, `create child stand-in failed: ${childSiRes.text}`);
      const childStandInToken = childSiRes.json.token;

      // 6. Revoking parent session automatically cascades revocation to parent MCP token AND child sandbox stand-in!
      const revokeSess = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/revoke`, {
        method: "POST",
        headers: dispHeaders,
      });
      assert.equal(revokeSess.status, 200, `revoke session failed: ${revokeSess.text}`);

      const mcpAfterRevoke = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
        method: "POST",
        headers: gwHeaders,
        body: { mcp_token: sandboxMcpToken, toolkit: "sandbox", method: "tools/list" },
      });
      assert.equal(mcpAfterRevoke.status, 403, `expected revoked parent MCP token refusal, got ${mcpAfterRevoke.status}`);
      assert.equal(mcpAfterRevoke.json?.error, "mcp_token_revoked");

      const childSiAfterRevoke = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
        method: "POST",
        headers: dispHeaders,
        body: { stand_in_token: childStandInToken, repository: target.repository },
      });
      assert.equal(
        childSiAfterRevoke.status,
        401,
        `expected child sandbox stand-in to be cascade-revoked on session close, got ${childSiAfterRevoke.status}: ${childSiAfterRevoke.text}`
      );
      assert.equal(childSiAfterRevoke.json?.error, "stand_in_revoked");
    });
  });

  test("No default credentials, Broker holds all credentials, and Broker injects credentials on egress without leaking them", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-NO-DEFAULT-CREDENTIALS",
        "CAP-BROKER-HOLDS-CREDENTIALS",
        "CAP-BROKER-CREDENTIAL-INJECTION",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
        const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

        // 1. No credential is stored in catalog templates or YAML files.
        const yamlFiles = collectYamlFiles(target.catalog_dir);
        assert.ok(yamlFiles.length > 0, `expected YAML catalog files in ${target.catalog_dir}`);
        for (const file of yamlFiles) {
          const content = fs.readFileSync(file, "utf8");
          assert.doesNotMatch(content, /vcr-dummy-/, `raw dummy API key must not appear in catalog file ${file}`);
          assert.doesNotMatch(content, /sk-[a-zA-Z0-9]{20,}/, `raw secret key must not appear in catalog file ${file}`);
        }

        // 2. Register a credential and a connection in Broker; listing endpoints NEVER disclose raw secrets.
        const rawCredSecret = `ghp_broker_held_secret_${crypto.randomBytes(8).toString("hex")}`;
        const rawConnSecret = `tok_egress_injected_${crypto.randomBytes(8).toString("hex")}`;
        const credName = `cred-held-${crypto.randomBytes(4).toString("hex")}`;
        const connName = `conn-held-${crypto.randomBytes(4).toString("hex")}`;

        const regCred = await httpRequest(`${target.urls.broker}/v1/credentials`, {
          method: "POST",
          headers: opHeaders,
          body: {
            name: credName,
            provider: "github",
            kind: "static",
            secret: rawCredSecret,
            declared_scopes: { repositories: [target.repository], permissions: { contents: "read" } },
          },
        });
        assert.equal(regCred.status, 201, `register credential failed: ${regCred.text}`);
        assert.doesNotMatch(regCred.text, new RegExp(rawCredSecret), "POST /v1/credentials must not echo raw secret");

        const listCreds = await httpRequest(`${target.urls.broker}/v1/credentials`, { headers: opHeaders });
        assert.equal(listCreds.status, 200);
        assert.doesNotMatch(listCreds.text, new RegExp(rawCredSecret), "GET /v1/credentials must not expose raw secret");

        const regConn = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            name: connName,
            kind: "static_token",
            service: "github",
            secret: rawConnSecret,
            metadata: { repositories: [target.repository] },
          },
        });
        assert.equal(regConn.status, 201, `register connection failed: ${regConn.text}`);
        assert.doesNotMatch(regConn.text, new RegExp(rawConnSecret), "POST /v1/connections must not echo raw secret");

        const listConns = await httpRequest(`${target.urls.broker}/v1/connections`, { headers: dispHeaders });
        assert.equal(listConns.status, 200);
        assert.doesNotMatch(listConns.text, new RegExp(rawConnSecret), "GET /v1/connections must not expose raw secret");

        // 3. Fresh session/harness holds NO default credentials or grants.
        const { res: hRes, sessionId, harnessId } = await launchHostedHarness(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(hRes.status, 200, `launch harness failed: ${hRes.text}`);
        assert.doesNotMatch(hRes.text, /vcr-dummy-openai-api-key/, "harness launch response must not contain upstream API key");
        assert.doesNotMatch(hRes.text, /vcr-dummy-anthropic-api-key/, "harness launch response must not contain upstream API key");

        const defaultAuthz = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            capability: "git",
            target: { repository: target.repository, permission: "contents:read" },
          },
        });
        assert.equal(defaultAuthz.status, 403, `fresh session must have no default grants, got ${defaultAuthz.status}`);

        // 4. Broker injects upstream API key on inference egress without client holding it and without leaking it.
        const now = Math.floor(Date.now() / 1000);
        const nonce = crypto.randomBytes(16).toString("hex");
        const modelToken = deriveHarnessToken(target.keys.lease_private_pem, "model", sessionId, harnessId);
        const proofMsg = ["ap-model-request-v1", harnessId, "chat/completions", "gpt-5.4", String(now), nonce].join("\n");
        const proof = `v1.${now}.${nonce}.${crypto.createHmac("sha256", modelToken).update(proofMsg).digest("hex")}`;

        const ticketRes = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
          method: "POST",
          headers: gwHeaders,
          body: { harness_id: harnessId, route: "chat/completions", model: "gpt-5.4", proof },
        });
        assert.equal(ticketRes.status, 200, `inference exchange failed: ${ticketRes.text}`);

        const inferRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
          method: "POST",
          headers: { ...gwHeaders, "X-Agent-Plane-Ticket": ticketRes.json.ticket },
          body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "credential injection check" }] },
        });
        assert.equal(inferRes.status, 200, `brokered inference failed: ${inferRes.text}`);
        assert.match(inferRes.text, /from VCR OpenAI/);
        assert.doesNotMatch(inferRes.text, /vcr-dummy-openai-api-key/, "inference stream must never leak injected API key");

        // 5. Broker injects connection secret on stand-in egress for egress proxy, but NEVER discloses raw secret to sandbox itself.
        const sbId = `sb-inj-${crypto.randomBytes(4).toString("hex")}`;
        const siRes = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: sbId,
            session_id: sessionId,
            env_var: "GH_TOKEN",
            connection_name: connName,
            repository: target.repository,
            ttl_seconds: 120,
          },
        });
        assert.equal(siRes.status, 201, `issue stand-in failed: ${siRes.text}`);
        const standInToken = siRes.json.token;
        assert.notEqual(standInToken, rawConnSecret, "stand-in token must be opaque, not the real secret");

        // Calling egress as the sandbox (only stand-in bearer) -> authorized metadata ONLY, no raw authorization header!
        const sandboxSelfEgress = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: target.repository },
        });
        assert.equal(sandboxSelfEgress.status, 200, `sandbox self-check egress failed: ${sandboxSelfEgress.text}`);
        assert.equal(sandboxSelfEgress.json.authorized, true);
        assert.equal(sandboxSelfEgress.json.authorization, undefined, "sandbox must not receive raw upstream credential");

        // Calling egress as the Broker egress proxy -> Broker authorizes without returning raw secret!
        const proxyEgress = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            stand_in_token: standInToken,
            repository: target.repository,
            sandbox_attestation: siRes.json.sandbox_attestation,
          },
        });
        assert.equal(proxyEgress.status, 200, `egress proxy check failed: ${proxyEgress.text}`);
        assert.equal(proxyEgress.json.authorized, true);
        assert.equal(proxyEgress.json.credential_configured, true);
        assert.equal(proxyEgress.json.authorization, undefined, "broker must never return raw upstream secrets to gateways");
        assert.ok(!proxyEgress.text.includes(rawConnSecret), "raw upstream secret must not appear in broker egress response");
      }
    );
  });

  test("Sandbox identity grants (attached & standalone, narrowing & escalation refusal) and scoped grant lifetime & transfer", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["CAP-SANDBOX-IDENTITY-GRANTS", "CAP-SCOPED-GRANTS-AND-LIFETIME"],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const sessionId = `sess-grants-${crypto.randomBytes(6).toString("hex")}`;
        const attachedSb = `sb-att-${crypto.randomBytes(4).toString("hex")}`;
        const replacementSb = `sb-rep-${crypto.randomBytes(4).toString("hex")}`;
        const standaloneSb = `sb-std-${crypto.randomBytes(4).toString("hex")}`;
        const replacementSessIdentity = `sess-id2-${crypto.randomBytes(4).toString("hex")}`;

        const templateSandboxGrants = [
          {
            capability: "git",
            scope: {
              repositories: ["acme/web-app", "acme/shared-lib"],
              permissions: { contents: "write", pull_requests: "write" },
              branches: ["main", "feat/work"],
            },
          },
          {
            capability: "upstream_api",
            scope: {
              host: "api.sentry.io",
              paths: ["/api/0/projects/acme/web-app/issues/", "/api/0/events/"],
              methods: ["GET", "POST"],
              connection: "acme-sentry",
              env_var: "SENTRY_AUTH_TOKEN",
            },
          },
          {
            capability: "dynamic_secret",
            scope: {
              engine: "postgres",
              database: "app_dev",
              role: "readonly",
              ttl_seconds: 900,
            },
          },
        ];

        // 1. Attached sandbox issued a narrower subset of template sandbox grants.
        const attRes = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: attachedSb,
            session_id: sessionId,
            template_sandbox_grants: templateSandboxGrants,
            requested_grants: [
              {
                capability: "git",
                scope: {
                  repositories: ["acme/web-app"],
                  permissions: { contents: "read" },
                  branches: ["feat/work"],
                },
              },
              {
                capability: "upstream_api",
                scope: {
                  host: "api.sentry.io",
                  paths: ["/api/0/projects/acme/web-app/issues/"],
                  methods: ["GET"],
                  connection: "acme-sentry",
                  env_var: "SENTRY_AUTH_TOKEN",
                },
              },
              {
                capability: "dynamic_secret",
                scope: {
                  engine: "postgres",
                  database: "app_dev",
                  role: "readonly",
                  ttl_seconds: 600,
                },
              },
            ],
          },
        });
        assert.equal(attRes.status, 201, `issue attached sandbox grants failed: ${attRes.text}`);
        assert.equal(attRes.json.standalone, false);
        assert.equal(attRes.json.grants.length, 3);

        // Narrowed scope allowed; wider template scope refused!
        const allowNarrowGit = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: attachedSb,
            session_id: sessionId,
            capability: "git",
            target: { repository: "acme/web-app", permission: "contents:read", branch: "feat/work" },
          },
        });
        assert.equal(allowNarrowGit.status, 200);

        const denyWideGit = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: attachedSb,
            session_id: sessionId,
            capability: "git",
            target: { repository: "acme/shared-lib", permission: "contents:read", branch: "feat/work" },
          },
        });
        assert.equal(denyWideGit.status, 403);
        assert.equal(denyWideGit.json?.error, "grant_denied");

        // 2. Standalone sandbox (no session_id) gets template sandbox grants directly.
        const stdRes = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: standaloneSb,
            template_sandbox_grants: templateSandboxGrants,
          },
        });
        assert.equal(stdRes.status, 201, `issue standalone sandbox grants failed: ${stdRes.text}`);
        assert.equal(stdRes.json.standalone, true);

        const allowStd = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: standaloneSb,
            capability: "git",
            target: { repository: "acme/shared-lib", permission: "contents:write", branch: "main" },
          },
        });
        assert.equal(allowStd.status, 200);

        // 3. Escalation outside template sandbox grants or session-only capability -> 403 grant_escalation_forbidden.
        const escRepo = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: `sb-esc-${crypto.randomBytes(4).toString("hex")}`,
            session_id: sessionId,
            template_sandbox_grants: templateSandboxGrants,
            requested_grants: [
              {
                capability: "git",
                scope: { repositories: ["acme/secret-billing"], permissions: { contents: "write" }, branches: ["main"] },
              },
            ],
          },
        });
        assert.equal(escRepo.status, 403);
        assert.equal(escRepo.json?.error, "grant_escalation_forbidden");

        const escMcp = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: `sb-esc2-${crypto.randomBytes(4).toString("hex")}`,
            session_id: sessionId,
            template_sandbox_grants: templateSandboxGrants,
            requested_grants: [
              {
                capability: "mcp",
                scope: { server: "demo-ops", tools: ["deploy_release"] },
              },
            ],
          },
        });
        assert.equal(escMcp.status, 403);
        assert.equal(escMcp.json?.error, "grant_escalation_forbidden");

        // 4. Sandbox replacement moves grants to the new sandbox identity and revokes the old one.
        const replaceSbRes = await httpRequest(`${target.urls.broker}/v1/sandboxes/${attachedSb}/replace`, {
          method: "POST",
          headers: dispHeaders,
          body: { to_sandbox_id: replacementSb, session_id: sessionId },
        });
        assert.equal(replaceSbRes.status, 200, `replace sandbox failed: ${replaceSbRes.text}`);
        assert.equal(replaceSbRes.json.transferred_count, 3);

        const oldSbAfter = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: attachedSb,
            session_id: sessionId,
            capability: "git",
            target: { repository: "acme/web-app", permission: "contents:read", branch: "feat/work" },
          },
        });
        assert.equal(oldSbAfter.status, 403, "old sandbox identity must be denied after replacement");

        const newSbAfter = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: replacementSb,
            session_id: sessionId,
            capability: "git",
            target: { repository: "acme/web-app", permission: "contents:read", branch: "feat/work" },
          },
        });
        assert.equal(newSbAfter.status, 200, "replacement sandbox identity must inherit transferred grants");

        // 5. Session grant (including approved_access_request) transfers on harness/session identity replacement.
        const approvedGrantRes = await httpRequest(`${target.urls.broker}/v1/grants`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            capability: "mcp",
            scope: { server: "demo-ops", tools: ["deploy_release"] },
            source: "approved_access_request",
            ttl_seconds: 120,
          },
        });
        assert.equal(approvedGrantRes.status, 201, `issue approved_access_request grant failed: ${approvedGrantRes.text}`);

        const transferSessRes = await httpRequest(`${target.urls.broker}/v1/grants/transfer`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            from_identity_id: sessionId,
            to_identity_id: replacementSessIdentity,
            session_id: sessionId,
          },
        });
        assert.equal(transferSessRes.status, 200, `transfer session grants failed: ${transferSessRes.text}`);
        assert.ok(transferSessRes.json.transferred_count >= 1);

        const newSessAuthz = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: replacementSessIdentity,
            session_id: sessionId,
            capability: "mcp",
            target: { server: "demo-ops", tool: "deploy_release" },
          },
        });
        assert.equal(newSessAuthz.status, 200, "transferred approved_access_request grant must authorize new session identity");

        // 6. Closing the session revokes both the session's grants AND its child sandbox's grants immediately.
        const closeSess = await httpRequest(`${target.urls.broker}/v1/identities/session/${sessionId}/close`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(closeSess.status, 200, `close session failed: ${closeSess.text}`);

        const sessAfterClose = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: replacementSessIdentity,
            session_id: sessionId,
            capability: "mcp",
            target: { server: "demo-ops", tool: "deploy_release" },
          },
        });
        assert.equal(sessAfterClose.status, 403, "session grant must be revoked on session close");

        const sbAfterClose = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: replacementSb,
            session_id: sessionId,
            capability: "git",
            target: { repository: "acme/web-app", permission: "contents:read", branch: "feat/work" },
          },
        });
        assert.equal(sbAfterClose.status, 403, "child sandbox grant must be revoked when parent session closes");
      }
    );
  });

  test("Sandbox stand-ins, minted downscoped GitHub App credentials, and MCP-only enforcement for unscoped personal tokens", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-SANDBOX-STAND-INS",
        "CAP-MINTED-DOWNSCOPED-CREDENTIALS",
        "CAP-UNSCOPED-TOKENS-MCP-ONLY",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const suffix = crypto.randomBytes(4).toString("hex");

        // 1. Scoped static_token connection -> stand-in egress swap, repo scoping, and revocation.
        const scopedConn = `gh-scoped-${suffix}`;
        const realPat = `github_pat_scoped_${suffix}`;
        const c1 = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            name: scopedConn,
            kind: "static_token",
            service: "github",
            secret: realPat,
            metadata: { repositories: [target.repository] },
          },
        });
        assert.equal(c1.status, 201, `create scoped connection failed: ${c1.text}`);

        const sbId = `sb-si-${suffix}`;
        const si1 = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: sbId,
            env_var: "GH_TOKEN",
            connection_name: scopedConn,
            repository: target.repository,
            ttl_seconds: 120,
          },
        });
        assert.equal(si1.status, 201, `issue stand-in failed: ${si1.text}`);
        assert.match(si1.json.token, /^ap_si_/);

        const swapOk = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            stand_in_token: si1.json.token,
            repository: target.repository,
            sandbox_attestation: si1.json.sandbox_attestation,
          },
        });
        assert.equal(swapOk.status, 200);
        assert.equal(swapOk.json.authorized, true);
        assert.equal(swapOk.json.credential_configured, true);
        assert.equal(swapOk.json.authorization, undefined, "broker must never return raw PAT to gateways");
        assert.ok(!swapOk.text.includes(realPat), "raw PAT must not appear in broker egress response");

        const swapWrongRepo = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            stand_in_token: si1.json.token,
            repository: "other-org/other-repo",
            sandbox_attestation: si1.json.sandbox_attestation,
          },
        });
        assert.equal(swapWrongRepo.status, 403);
        assert.equal(swapWrongRepo.json?.error, "repository_not_authorized");

        const revSi1 = await httpRequest(`${target.urls.broker}/v1/stand_ins/${sbId}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revSi1.status, 200);

        const swapAfterRev = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: dispHeaders,
          body: { stand_in_token: si1.json.token, repository: target.repository },
        });
        assert.equal(swapAfterRev.status, 401);
        assert.equal(swapAfterRev.json?.error, "stand_in_revoked");

        // 2. Unscoped personal token -> REFUSED as sandbox stand-in (422 unscoped_token_disallowed), ALLOWED via MCP!
        const unscopedConn = `linear-personal-${suffix}`;
        const c2 = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            name: unscopedConn,
            kind: "static_token",
            service: "linear",
            secret: `lin_api_unscoped_${suffix}`,
            metadata: { personal_token: true },
          },
        });
        assert.equal(c2.status, 201, `create unscoped connection failed: ${c2.text}`);

        const refusedSi = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: `sb-unscoped-${suffix}`,
            env_var: "LINEAR_API_KEY",
            connection_name: unscopedConn,
            ttl_seconds: 120,
          },
        });
        assert.equal(
          refusedSi.status,
          422,
          `expected 422 unscoped_token_disallowed for personal token stand-in, got ${refusedSi.status}: ${refusedSi.text}`
        );
        assert.equal(refusedSi.json?.error, "unscoped_token_disallowed");

        const allowedMcp = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: `sess-unscoped-${suffix}`,
            toolkit: "linear",
            connection_name: unscopedConn,
            upstream_url: `${brokerVcrOrigin(target)}/mcp/linear`,
            allowed_tools: ["list_issues"],
            ttl_seconds: 120,
          },
        });
        assert.equal(allowedMcp.status, 201, `unscoped personal token must remain allowed via MCP gateway: ${allowedMcp.text}`);

        // 3. Minted downscoped credentials (GitHub App) via VCR-backed GitHub API endpoint + revocation on sandbox close.
        const { privateKey: rsaPriv } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        const rsaPrivPem = rsaPriv.export({ type: "pkcs1", format: "pem" }).toString();
        const ghAppPrefix = `/mcp/gh-app-${suffix}`;
        const mintedToken = `ghs_minted_ephemeral_${suffix}`;
        const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();

        // Program VCR to respond to GitHub App installation token mint (POST) and revocation (DELETE).
        const vcrMintFault = await httpRequest(`${target.urls.vcr}/__vcr/sessions/default/faults`, {
          method: "POST",
          body: {
            faults: [
              {
                route: `${ghAppPrefix}/app/installations/98765/access_tokens`,
                status: 201,
                count: 1,
                body: {
                  token: mintedToken,
                  expires_at: expiresAt,
                  permissions: { contents: "write", pull_requests: "write" },
                },
              },
              {
                route: `${ghAppPrefix}/installation/token`,
                status: 204,
                count: 1,
                body: {},
              },
            ],
          },
        });
        assert.equal(vcrMintFault.status, 200, `program VCR github app mock failed: ${vcrMintFault.text}`);

        const ghAppConn = `gh-app-${suffix}`;
        const c3 = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            name: ghAppConn,
            kind: "github_app",
            service: "github",
            metadata: {
              app_id: "424242",
              installation_id: "98765",
              api_base_url: `${brokerVcrOrigin(target)}${ghAppPrefix}`,
              permissions: { contents: "write", pull_requests: "write" },
            },
            secret: rsaPrivPem,
          },
        });
        assert.equal(c3.status, 201, `create github_app connection failed: ${c3.text}`);

        const mintSbId = `sb-mint-${suffix}`;
        const mintSi = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            sandbox_id: mintSbId,
            env_var: "GH_TOKEN",
            connection_name: ghAppConn,
            repository: target.repository,
            ttl_seconds: 120,
          },
        });
        assert.equal(mintSi.status, 201, `create github_app stand-in failed: ${mintSi.text}`);

        const mintEgress = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            stand_in_token: mintSi.json.token,
            repository: target.repository,
            sandbox_attestation: mintSi.json.sandbox_attestation,
          },
        });
        assert.equal(mintEgress.status, 200, `github_app stand-in egress mint failed: ${mintEgress.text}`);
        assert.equal(mintEgress.json.authorized, true);
        assert.equal(mintEgress.json.credential_configured, true);
        assert.equal(mintEgress.json.authorization, undefined, "broker must never return raw minted token to gateways");
        assert.ok(!mintEgress.text.includes(mintedToken), "minted token must not appear in broker egress response");
        assert.deepEqual(mintEgress.json.repositories, ["Hello-World"]);
        assert.deepEqual(mintEgress.json.permissions, { contents: "write", pull_requests: "write" });

        // Revoking the sandbox revokes the stand-in AND calls GitHub's DELETE /installation/token!
        const statsBefore = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
        const revMint = await httpRequest(`${target.urls.broker}/v1/stand_ins/${mintSbId}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revMint.status, 200, `revoke minted stand-in failed: ${revMint.text}`);

        const statsAfter = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
        const newVcrReqs = statsAfter.requests.slice(statsBefore.requests.length);
        assert.ok(
          newVcrReqs.some((r) => r.method === "DELETE" && r.path.includes(`gh-app-${suffix}/installation/token`)),
          `expected Broker to call DELETE /installation/token on sandbox revoke, got ${JSON.stringify(newVcrReqs)}`
        );
      }
    );
  });

  test("Scoped static credentials introspection, ap credential plan/doctor, dynamic secrets, and operator-only disclosure", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-SCOPED-STATIC-CREDENTIALS-INTROSPECTION",
        "CAP-DYNAMIC-AND-STATIC-SECRETS",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
        const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
        const suffix = crypto.randomBytes(4).toString("hex");

        // 1. Register scoped static credentials with live VCR-backed provider introspection endpoints.
        const okPath = `/mcp/introspect-ok-${suffix}`;
        const badPath = `/mcp/introspect-bad-${suffix}`;
        const vcrIntrospect = await httpRequest(`${target.urls.vcr}/__vcr/sessions/default/faults`, {
          method: "POST",
          body: {
            faults: [
              {
                route: okPath,
                status: 200,
                count: 1,
                body: {
                  active: true,
                  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
                  scopes: ["project:read", "event:read"],
                },
              },
              {
                route: badPath,
                status: 200,
                count: 1,
                body: {
                  active: false,
                  scopes: ["project:read", "admin:org"],
                },
              },
            ],
          },
        });
        assert.equal(vcrIntrospect.status, 200);

        const okCredName = `sentry-ok-${suffix}`;
        const badCredName = `sentry-bad-${suffix}`;
        const secretVal = `sntrys_static_secret_${suffix}`;

        const r1 = await httpRequest(`${target.urls.broker}/v1/credentials`, {
          method: "POST",
          headers: opHeaders,
          body: {
            name: okCredName,
            provider: "sentry",
            kind: "static",
            secret: secretVal,
            declared_scopes: { scopes: ["project:read", "event:read"] },
            introspection_url: `${brokerVcrOrigin(target)}${okPath}`,
          },
        });
        assert.equal(r1.status, 201, `register ok cred failed: ${r1.text}`);

        const r2 = await httpRequest(`${target.urls.broker}/v1/credentials`, {
          method: "POST",
          headers: opHeaders,
          body: {
            name: badCredName,
            provider: "sentry",
            kind: "static",
            secret: `sntrys_bad_${suffix}`,
            declared_scopes: { scopes: ["project:read", "event:read"] },
            introspection_url: `${brokerVcrOrigin(target)}${badPath}`,
          },
        });
        assert.equal(r2.status, 201, `register bad cred failed: ${r2.text}`);

        const introspectRes = await httpRequest(`${target.urls.broker}/v1/credentials/introspect`, {
          method: "POST",
          headers: opHeaders,
          body: {
            names: [okCredName, badCredName],
            expected_scopes: {
              [okCredName]: { scopes: ["project:read", "event:read"] },
              [badCredName]: { scopes: ["project:read", "event:read"] },
            },
          },
        });
        assert.equal(introspectRes.status, 200, `POST /v1/credentials/introspect failed: ${introspectRes.text}`);
        assert.equal(introspectRes.json.healthy, false);
        const okEntry = introspectRes.json.credentials.find((c) => c.name === okCredName);
        const badEntry = introspectRes.json.credentials.find((c) => c.name === badCredName);
        assert.equal(okEntry?.status, "ok");
        assert.equal(okEntry?.introspection_checked, true);
        assert.equal(badEntry?.status, "issue");
        assert.equal(badEntry?.expired, true, "inactive introspection response must flag expired");
        assert.ok(badEntry?.missing_scopes?.includes("event:read"), `expected missing event:read in ${JSON.stringify(badEntry)}`);
        assert.ok(badEntry?.over_privileged_scopes?.includes("admin:org"), `expected over_privileged admin:org in ${JSON.stringify(badEntry)}`);

        // Broker credential plan + real `ap credential plan` + `ap doctor`.
        const planApi = await httpRequest(`${target.urls.broker}/v1/credentials/plan`, {
          method: "POST",
          headers: opHeaders,
          body: { template: "approvals-demo" },
        });
        assert.equal(planApi.status, 200, `POST /v1/credentials/plan failed: ${planApi.text}`);
        assert.equal(planApi.json.template, "approvals-demo");

        const planCli = runAp(target, ["credential", "plan", "approvals-demo", "--catalog", target.catalog_dir, "--format", "json"]);
        assert.equal(planCli.status, 0, `ap credential plan failed: ${planCli.stderr}`);
        assert.ok(JSON.parse(planCli.stdout), "expected valid JSON from ap credential plan");

        const doctorCli = runAp(target, ["doctor", "--catalog", target.catalog_dir]);
        assert.equal(doctorCli.status, 0, `ap doctor failed: ${doctorCli.stderr}`);

        // 2. Static credential disclosure is operator-only (dispatcher and gateway rejected with 403 operator_only_disclosure).
        const dispDisclose = await httpRequest(`${target.urls.broker}/v1/credentials/${okCredName}/disclose`, {
          method: "POST",
          headers: dispHeaders,
          body: {},
        });
        assert.equal(dispDisclose.status, 403);
        assert.equal(dispDisclose.json?.error, "operator_only_disclosure");

        const gwDisclose = await httpRequest(`${target.urls.broker}/v1/credentials/${okCredName}/disclose`, {
          method: "POST",
          headers: gwHeaders,
          body: {},
        });
        assert.equal(gwDisclose.status, 403);
        assert.equal(gwDisclose.json?.error, "operator_only_disclosure");

        const opDisclose = await httpRequest(`${target.urls.broker}/v1/credentials/${okCredName}/disclose`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(opDisclose.status, 200, `operator disclose failed: ${opDisclose.text}`);
        assert.equal(opDisclose.json.secret, secretVal);

        // 3. Dynamic secret lifecycle: broker creates session-scoped DB login and deletes it on revoke.
        const dynSession = `sess-dyn-${suffix}`;
        const dynRes = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: dynSession,
            credential_name: `db-ro-${suffix}`,
            provider: "postgres",
            engine: "postgres",
            database: "app_dev",
            role: "readonly",
            ttl_seconds: 300,
          },
        });
        assert.equal(dynRes.status, 201, `POST /v1/dynamic_secrets failed: ${dynRes.text}`);
        assert.ok(dynRes.json.secret_id);
        assert.ok(dynRes.json.password, "dynamic secret must disclose ephemeral password");
        assert.equal(dynRes.json.status, "active");

        const revDyn = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets/${dynRes.json.secret_id}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revDyn.status, 200, `revoke dynamic secret failed: ${revDyn.text}`);
        assert.equal(revDyn.json.status, "revoked");
        assert.equal(revDyn.json.cleanup_status, "deleted");
      }
    );
  });

  test("Grant policy evaluation (blank/granted/requestable/forbidden + sandbox requestable refusal) and native scope dimensions", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["CAP-GRANT-POLICY-EVALUATION", "CAP-NATIVE-SCOPE-DIMENSIONS"],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
        const suffix = crypto.randomBytes(4).toString("hex");

        // 1. Blank template grants nothing (everything forbidden, no access request offered).
        const blankEval = await httpRequest(`${target.urls.broker}/v1/policies/evaluate`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            grants: {},
            use: { capability: "mcp", toolkit: "demo-ops", tool: "read_status" },
          },
        });
        assert.equal(blankEval.status, 200, `blank policy evaluate failed: ${blankEval.text}`);
        assert.equal(blankEval.json.classification, "forbidden");
        assert.equal(blankEval.json.decision, "refuse");
        assert.equal(blankEval.json.offer_access_request, false);

        // 2. Opt-in grant policy: granted -> allow, requestable -> refuse + offer_access_request, omitted -> forbidden.
        const sampleGrants = {
          mcp: {
            "demo-ops": {
              granted: ["read_status"],
              requestable: ["deploy_release"],
            },
          },
        };

        const grantedEval = await httpRequest(`${target.urls.broker}/v1/policies/evaluate`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            grants: sampleGrants,
            use: { capability: "mcp", toolkit: "demo-ops", tool: "read_status" },
          },
        });
        assert.equal(grantedEval.status, 200);
        assert.equal(grantedEval.json.classification, "granted");
        assert.equal(grantedEval.json.decision, "allow");

        const requestableEval = await httpRequest(`${target.urls.broker}/v1/policies/evaluate`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            grants: sampleGrants,
            use: { capability: "mcp", toolkit: "demo-ops", tool: "deploy_release" },
          },
        });
        assert.equal(requestableEval.status, 200);
        assert.equal(requestableEval.json.classification, "requestable");
        assert.equal(requestableEval.json.decision, "refuse");
        assert.equal(requestableEval.json.offer_access_request, true);

        const omittedEval = await httpRequest(`${target.urls.broker}/v1/policies/evaluate`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            grants: sampleGrants,
            use: { capability: "mcp", toolkit: "demo-ops", tool: "drop_database" },
          },
        });
        assert.equal(omittedEval.status, 200);
        assert.equal(omittedEval.json.classification, "forbidden");
        assert.equal(omittedEval.json.decision, "refuse");
        assert.equal(omittedEval.json.offer_access_request, false);

        // 3. Broker rejects `requestable` on grants.env (sandbox identities cannot file access requests).
        const envReqEval = await httpRequest(`${target.urls.broker}/v1/policies/evaluate`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            grants: {
              env: {
                GH_TOKEN: {
                  connection: "acme-gh",
                  requestable: { repositories: ["acme/prod"] },
                },
              },
            },
            use: { capability: "env", env_var: "GH_TOKEN" },
          },
        });
        assert.equal(envReqEval.status, 422);
        assert.equal(envReqEval.json?.error, "sandbox_requestable_forbidden");

        // 4. Native scope dimensions: canonical scopes validate; unsupported constraints, cross-scope mixing,
        // and promises finer than underlying static credential are rejected with 422.
        const canonicalCases = [
          ["mcp", { server: "sentry", tools: ["list_issues"], resources: ["sentry/proj-1"] }],
          ["git", { repositories: ["acme/web-app"], permissions: { contents: "write" }, branches: ["main"] }],
          ["compute", { runtime: "firecracker", cpus: 2, memory_mib: 1024, disk_gb: 20, network: "egress-only", surfaces: ["owned"] }],
          ["inference", { providers: ["openai"], models: ["gpt-5.4"], routes: ["openai-direct"], budgets: { tokens: 50000, usd: 5.0 } }],
          ["database", { engine: "postgres", database: "app_dev", role: "readonly", ttl_seconds: 600 }],
        ];
        for (const [capability, scope] of canonicalCases) {
          const valRes = await httpRequest(`${target.urls.broker}/v1/policies/validate_scope`, {
            method: "POST",
            headers: dispHeaders,
            body: { capability, scope },
          });
          assert.equal(valRes.status, 200, `expected canonical ${capability} scope to validate: ${valRes.text}`);
          assert.equal(valRes.json.valid, true);
        }

        // Unsupported constraint rejected (not ignored).
        const unsupRes = await httpRequest(`${target.urls.broker}/v1/policies/validate_scope`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            capability: "git",
            scope: { repositories: ["acme/web-app"], http_path_regex: "/repos/.*" },
          },
        });
        assert.equal(unsupRes.status, 422);
        assert.equal(unsupRes.json?.error, "unsupported_scope_constraint");

        // Cross-scope mixing rejected.
        const mixRes = await httpRequest(`${target.urls.broker}/v1/policies/validate_scope`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            capability: "mcp",
            scope: { server: "sentry", tools: ["list_issues"] },
            action_scope: "mcp:sentry",
            resource_scope: "git:acme/web-app",
          },
        });
        assert.equal(mixRes.status, 422);
        assert.equal(mixRes.json?.error, "cross_scope_mixing");

        // Stand-in / disclosed secret cannot promise finer control than underlying static credential allows.
        const broadCred = `gh-broad-${suffix}`;
        const regBroad = await httpRequest(`${target.urls.broker}/v1/credentials`, {
          method: "POST",
          headers: opHeaders,
          body: {
            name: broadCred,
            provider: "github",
            kind: "static",
            secret: `ghp_broad_${suffix}`,
            declared_scopes: {
              repositories: ["acme/web-app", "acme/billing"],
              permissions: { contents: "write", pull_requests: "write" },
            },
          },
        });
        assert.equal(regBroad.status, 201, `register broad cred failed: ${regBroad.text}`);

        const coarseRes = await httpRequest(`${target.urls.broker}/v1/policies/validate_scope`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            capability: "git",
            scope: { repositories: ["acme/web-app"], permissions: { contents: "read", pull_requests: "write" } },
            credential_name: broadCred,
            delivery: "stand_in",
          },
        });
        assert.equal(coarseRes.status, 422);
        assert.equal(coarseRes.json?.error, "coarse_credential");

        // Exact match with underlying static credential validates.
        const exactRes = await httpRequest(`${target.urls.broker}/v1/policies/validate_scope`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            capability: "git",
            scope: {
              repositories: ["acme/web-app", "acme/billing"],
              permissions: { contents: "write", pull_requests: "write" },
            },
            credential_name: broadCred,
            delivery: "stand_in",
          },
        });
        assert.equal(exactRes.status, 200);
        assert.equal(exactRes.json.valid, true);
      }
    );
  });
});
