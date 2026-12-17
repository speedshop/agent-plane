import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { findApBinary, httpRequest, loadTarget, REPO_ROOT, signEd25519Jws } from "../lib/target.mjs";

const SCENARIO = "12_capabilities_gateways_and_leases";

function randomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString("hex");
}

function generateRogueEd25519PrivateKey() {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  return privateKey;
}

function signWithKeyObject(privateKey, claims, typ = "JWT") {
  const headerB64 = Buffer.from(JSON.stringify({ alg: "EdDSA", typ })).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const sig = crypto.sign(null, signingInput, privateKey).toString("base64url");
  return `${headerB64}.${payloadB64}.${sig}`;
}

function deriveModelToken(leasePrivPemPath, sessionId, harnessId) {
  const privKey = crypto.createPrivateKey(fs.readFileSync(leasePrivPemPath, "utf8"));
  const sig = crypto.sign(null, Buffer.from(`ap-model-v1:${sessionId}:${harnessId}`, "utf8"), privKey);
  return sig.toString("base64url");
}

function makeSandboxClaims(target, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  const jti = overrides.jti || randomHex(16);
  return {
    aud: target.broker_id,
    jti,
    project: target.project,
    compartment: target.compartment,
    policy_revision: target.policy_revision,
    template: "scratch",
    repository: target.repository,
    command: "echo cap-test-ok",
    cpus: 1,
    memory_mib: 512,
    lease_seconds: 120,
    iat: now,
    exp: now + 120,
    ...overrides,
  };
}

function makeHarnessClaims(target, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = overrides.session_id || randomHex(16);
  const harnessId = overrides.jti || randomHex(16);
  return {
    aud: target.broker_id,
    jti: harnessId,
    session_id: sessionId,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    template: "scratch",
    policy_revision: target.policy_revision,
    harness: "pi",
    interface: "rpc",
    model_id: "gpt-5.4",
    lease_seconds: 300,
    sandbox_id: null,
    resume_from: null,
    iat: now,
    exp: now + 120,
    ...overrides,
  };
}

async function cancelSandboxBestEffort(target, sandboxId) {
  if (!sandboxId) return;
  const now = Math.floor(Date.now() / 1000);
  const cancelToken = signEd25519Jws(
    target.keys.operator_private_pem,
    {
      aud: target.broker_id,
      sub: sandboxId,
      project: target.project,
      compartment: target.compartment,
      repository: target.repository,
      policy_revision: target.policy_revision,
      iat: now,
      exp: now + 30,
    },
    "ap-cancel+jwt"
  );
  return httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}/cancel`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: cancelToken },
  });
}

async function revokeSessionBestEffort(target, sessionId) {
  if (!sessionId) return;
  return httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/revoke`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
  });
}

async function exchangeInferenceTicket(target, { sessionId, harnessId, route, model }) {
  const now = Math.floor(Date.now() / 1000);
  const nonce = randomHex(16);
  const modelToken = deriveModelToken(target.keys.lease_private_pem, sessionId, harnessId);
  const msg = ["ap-model-request-v1", harnessId, route, model, String(now), nonce].join("\n");
  const sig = crypto.createHmac("sha256", modelToken).update(msg).digest("hex");
  const proof = `v1.${now}.${nonce}.${sig}`;
  return httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.gateway}` },
    body: { harness_id: harnessId, route, model, proof },
  });
}

async function isMcpGatewayReachable(target) {
  if (!target.urls?.mcp_gateway) return false;
  try {
    const res = await httpRequest(`${target.urls.mcp_gateway}/health`);
    return res.status === 200;
  } catch {
    return false;
  }
}

function runApAsync(target, args, extraEnv = {}) {
  const bin = findApBinary();
  const fullArgs = target.ap_home ? ["--home", target.ap_home, ...args] : args;
  return new Promise((resolve, reject) => {
    const child = spawn(bin, fullArgs, {
      cwd: REPO_ROOT,
      env: { ...process.env, ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`ap timed out: ${fullArgs.join(" ")}`));
    }, 30_000);
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code ?? 1, stdout, stderr });
    });
  });
}

function startEphemeralMcpServer(tools) {
  return new Promise((resolve, reject) => {
    const received = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        received.push({ auth: req.headers.authorization || "", body });
        const payload = JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            tools: tools.map((name) => ({ name, description: `Tool ${name}` })),
          },
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(payload);
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/mcp/sentry`,
        received,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

describe("12: Capabilities — Launch Verification, Policy Pinning, Leases, MCP Gateway & Model Gateway", () => {
  const target = loadTarget();

  test("Broker independently enforces catalog revision and rejects unknown templates or dispatcher-injected grants", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-INDEPENDENT-CATALOG-REVISION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. Unknown / superseded policy_revision is refused by Broker.
      const supersededToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeHarnessClaims(target, { policy_revision: "superseded-rev-000" }),
        "ap-host+jwt"
      );
      const supersededRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: supersededToken },
      });
      assert.ok(
        [403, 409].includes(supersededRes.status),
        `expected 403/409 for superseded policy_revision, got ${supersededRes.status}: ${supersededRes.text}`
      );

      // 2. Unknown template reference is refused.
      const unknownTplToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeHarnessClaims(target, { template: "nonexistent-template-xyz" }),
        "ap-host+jwt"
      );
      const unknownTplRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: unknownTplToken },
      });
      assert.equal(unknownTplRes.status, 403, `expected 403 for unknown template, got ${unknownTplRes.status}: ${unknownTplRes.text}`);

      // 3. Dispatcher/caller cannot supply an inline grants list in the launch token.
      const injectedGrantsToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { grants: { sandbox: { cpu: 64 } } }),
        "JWT"
      );
      const injectedRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: injectedGrantsToken },
      });
      assert.equal(injectedRes.status, 403, `expected 403 for injected grants claim, got ${injectedRes.status}: ${injectedRes.text}`);
      assert.equal(injectedRes.json?.error, "launch_not_authorized");

      // 4. Current reviewed policy_revision + valid template reference succeeds.
      const validClaims = makeHarnessClaims(target, { template: "scratch" });
      const validToken = signEd25519Jws(target.keys.operator_private_pem, validClaims, "ap-host+jwt");
      const validRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: validToken },
      });
      try {
        assert.equal(validRes.status, 200, `expected 200 for current catalog revision, got ${validRes.status}: ${validRes.text}`);
        assert.equal(validRes.json.status, "running");
      } finally {
        await revokeSessionBestEffort(target, validClaims.session_id);
      }
    });
  });

  test("Broker verifies single-use Ed25519 launch signatures and fails closed on rogue, tampered, mismatched, expired, or replayed tokens", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-ED25519-LAUNCH-VERIFICATION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. Missing launch token -> 400.
      const missingRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: {},
      });
      assert.equal(missingRes.status, 400, `expected 400 for missing launch, got ${missingRes.status}`);

      // 2. Rogue Ed25519 keypair -> 403.
      const rogueKey = generateRogueEd25519PrivateKey();
      const rogueToken = signWithKeyObject(rogueKey, makeHarnessClaims(target), "ap-host+jwt");
      const rogueRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: rogueToken },
      });
      assert.equal(rogueRes.status, 403, `expected 403 for rogue signature, got ${rogueRes.status}: ${rogueRes.text}`);
      assert.equal(rogueRes.json?.error, "launch_not_authorized");

      // 3. Tampered payload with valid operator signature -> 403.
      const origClaims = makeHarnessClaims(target, { template: "scratch" });
      const origToken = signEd25519Jws(target.keys.operator_private_pem, origClaims, "ap-host+jwt");
      const [hPart, , sPart] = origToken.split(".");
      const tamperedPayload = Buffer.from(JSON.stringify({ ...origClaims, template: "compute-2g" })).toString("base64url");
      const tamperedRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: `${hPart}.${tamperedPayload}.${sPart}` },
      });
      assert.equal(tamperedRes.status, 403, `expected 403 for tampered payload, got ${tamperedRes.status}: ${tamperedRes.text}`);

      // 4. Mismatched audience (wrong broker_id) -> 403.
      const wrongAudToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeHarnessClaims(target, { aud: crypto.randomUUID() }),
        "ap-host+jwt"
      );
      const wrongAudRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: wrongAudToken },
      });
      assert.equal(wrongAudRes.status, 403, `expected 403 for wrong aud, got ${wrongAudRes.status}`);

      // 5. Expired launch token -> 403.
      const past = Math.floor(Date.now() / 1000) - 600;
      const expiredToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeHarnessClaims(target, { iat: past, exp: past + 60 }),
        "ap-host+jwt"
      );
      const expiredRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: expiredToken },
      });
      assert.equal(expiredRes.status, 403, `expected 403 for expired launch, got ${expiredRes.status}`);

      // 6. Valid launch succeeds, and reusing the same jti with different arguments is refused (409).
      const validClaims = makeHarnessClaims(target, { model_id: "gpt-5.4" });
      const validToken = signEd25519Jws(target.keys.operator_private_pem, validClaims, "ap-host+jwt");
      const validRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: validToken },
      });
      try {
        assert.equal(validRes.status, 200, `expected 200 for valid launch, got ${validRes.status}: ${validRes.text}`);

        const replayDifferentToken = signEd25519Jws(
          target.keys.operator_private_pem,
          { ...validClaims, model_id: "gpt-5.2" },
          "ap-host+jwt"
        );
        const replayRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: replayDifferentToken },
        });
        assert.equal(
          replayRes.status,
          409,
          `expected 409 operation_conflict on jti replay with different args, got ${replayRes.status}: ${replayRes.text}`
        );
        assert.equal(replayRes.json?.error, "operation_conflict");
      } finally {
        await revokeSessionBestEffort(target, validClaims.session_id);
      }
    });
  });

  test("Broker resolves effective inference policy and enforces template model set, route policy, and allowed_harnesses", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-INFERENCE-POLICY-RESOLUTION"], SCENARIO, async () => {
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. client-strict (zero-data-retention) resolves claude-sonnet-4-5 for claude onto baseten-zdr.
      const strictRes = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "claude",
          model_id: "claude-sonnet-4-5",
          compartment: "strict-client",
          template: "client-strict",
          inference_policy: "zero-data-retention",
        },
      });
      assert.equal(strictRes.status, 200, `expected 200 for strict policy resolve, got ${strictRes.status}: ${strictRes.text}`);
      assert.equal(strictRes.json.route_name, "baseten-zdr");
      assert.ok(strictRes.json.allowed_harnesses.includes("claude"));

      // 2. Disallowed harness (codex for claude-sonnet-4-0, which is only on anthropic-direct [claude, pi]) -> 403.
      const badHarnessRes = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "codex",
          model_id: "claude-sonnet-4-0",
          compartment: target.compartment,
          template: "scratch",
        },
      });
      assert.equal(badHarnessRes.status, 403, `expected 403 for disallowed harness, got ${badHarnessRes.status}: ${badHarnessRes.text}`);
      assert.equal(badHarnessRes.json?.error, "route_not_allowed");

      // 3. Policy not accepted by any route (hipaa-baa) is refused with 403 route_not_allowed.
      const badPolicyRes = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "pi",
          model_id: "gpt-5.4",
          compartment: target.compartment,
          inference_policy: "hipaa-baa",
        },
      });
      assert.equal(badPolicyRes.status, 403, `expected 403 for unsupported policy, got ${badPolicyRes.status}: ${badPolicyRes.text}`);
      assert.equal(badPolicyRes.json?.error, "route_not_allowed");

      // 4. Launching a harness with a disallowed (harness, model_id) pair fails closed at launch time.
      const disallowedLaunchToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeHarnessClaims(target, { template: "scratch", harness: "codex", model_id: "claude-sonnet-4-0" }),
        "ap-host+jwt"
      );
      const disallowedLaunchRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: disallowedLaunchToken },
      });
      assert.equal(
        disallowedLaunchRes.status,
        403,
        `expected 403 for disallowed harness/model launch, got ${disallowedLaunchRes.status}: ${disallowedLaunchRes.text}`
      );
    });
  });

  test("Broker pins session policy revision, preserves spent approvals & reservations across wake/replace, and rejects sandbox grant escalation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-PINNED-POLICY-REVISION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const claims = makeHarnessClaims(target, { template: "approvals-demo", harness: "pi", model_id: "gpt-5.4" });
      const launchToken = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");

      const launchRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: launchToken },
      });
      assert.equal(launchRes.status, 200, `harness launch failed: ${launchRes.text}`);

      try {
        // 1. Inspect pinned policy.
        const policyRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/policy`, {
          headers: dispHeaders,
        });
        assert.equal(policyRes.status, 200, `GET /v1/sessions/:id/policy failed: ${policyRes.text}`);
        assert.equal(policyRes.json.policy_revision, target.policy_revision);
        assert.equal(policyRes.json.template_name, "approvals-demo");

        // 2. Record a spent approval and verify duplicate spend is rejected with 409.
        const approvalId = `apr_${randomHex(8)}`;
        const spendRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/approvals/spend`, {
          method: "POST",
          headers: dispHeaders,
          body: { approval_id: approvalId, metadata: { tool: "deploy_release" } },
        });
        assert.equal(spendRes.status, 200, `spend approval failed: ${spendRes.text}`);

        const doubleSpendRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/approvals/spend`, {
          method: "POST",
          headers: dispHeaders,
          body: { approval_id: approvalId },
        });
        assert.equal(doubleSpendRes.status, 409, `expected 409 approval_already_spent, got ${doubleSpendRes.status}`);
        assert.equal(doubleSpendRes.json?.error, "approval_already_spent");

        // 3. Record capacity reservations.
        const reserveRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/reservations`, {
          method: "POST",
          headers: dispHeaders,
          body: { reservations: { cpu: 1, memory_mib: 512 } },
        });
        assert.equal(reserveRes.status, 200, `update reservations failed: ${reserveRes.text}`);

        // 4. Wake with escalated sandbox grants -> 403 sandbox_grant_escalation.
        const escalateRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/wake`, {
          method: "POST",
          headers: dispHeaders,
          body: { sandbox_grants: { sandbox: { granted: { cpu: 8, memory: "8192MiB" } } } },
        });
        assert.equal(escalateRes.status, 403, `expected 403 sandbox_grant_escalation, got ${escalateRes.status}: ${escalateRes.text}`);
        assert.equal(escalateRes.json?.error, "sandbox_grant_escalation");

        // 5. Wake with valid subset preserves pinned revision, spent approvals, and reservations.
        const wakeRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/wake`, {
          method: "POST",
          headers: dispHeaders,
          body: { sandbox_grants: { sandbox: { granted: { cpu: 1, memory: "512MiB" } } } },
        });
        assert.equal(wakeRes.status, 200, `wake failed: ${wakeRes.text}`);
        assert.equal(wakeRes.json.policy_revision, target.policy_revision);
        assert.ok(
          wakeRes.json.spent_approvals.some((a) => (a.id || a.approval_id) === approvalId),
          `spent approval lost on wake: ${wakeRes.text}`
        );
        assert.equal(wakeRes.json.reservations?.cpu, 1);

        // 6. Replace identity preserves pinned policy, spent approvals, and reservations.
        const replaceRes = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/replace`, {
          method: "POST",
          headers: dispHeaders,
          body: {},
        });
        assert.equal(replaceRes.status, 200, `replace failed: ${replaceRes.text}`);
        assert.equal(replaceRes.json.policy_revision, target.policy_revision);
        assert.ok(
          replaceRes.json.spent_approvals.some((a) => (a.id || a.approval_id) === approvalId),
          `spent approval lost on replace: ${replaceRes.text}`
        );
        assert.equal(replaceRes.json.reservations?.cpu, 1);

        // 7. Previously spent approval is still rejected after wake & replace.
        const replayAfterReplace = await httpRequest(`${target.urls.broker}/v1/sessions/${claims.session_id}/approvals/spend`, {
          method: "POST",
          headers: dispHeaders,
          body: { approval_id: approvalId },
        });
        assert.equal(replayAfterReplace.status, 409, `expected 409 after replace, got ${replayAfterReplace.status}`);
      } finally {
        await revokeSessionBestEffort(target, claims.session_id);
      }
    });
  });

  test("Broker persists signed compute leases with idempotent retry on matching operation ID and 409 conflict on argument mismatch", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-SIGNED-COMPUTE-LEASES"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const opId = randomHex(16);
      const claims = makeSandboxClaims(target, { jti: opId, command: "echo lease-idempotent", lease_seconds: 20 });
      const launchToken = signEd25519Jws(target.keys.operator_private_pem, claims, "JWT");

      let sandboxId = null;
      try {
        // 1. Initial reservation & signed lease launch.
        const firstRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: launchToken },
        });
        assert.equal(firstRes.status, 200, `POST /v1/sandboxes failed: ${firstRes.text}`);
        sandboxId = firstRes.json.sandbox_id;
        assert.match(sandboxId, /^[0-9a-f]{32}$/);
        assert.equal(firstRes.json.status, "running");

        // 2. Retry with identical operation ID and arguments returns the exact same lease/sandbox_id.
        const retryRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: launchToken },
        });
        assert.equal(retryRes.status, 200, `idempotent retry failed: ${retryRes.text}`);
        assert.equal(retryRes.json.sandbox_id, sandboxId);

        // 3. Reusing the same operation ID with different arguments is refused with 409 operation_conflict.
        const conflictToken = signEd25519Jws(
          target.keys.operator_private_pem,
          { ...claims, command: "echo different-command" },
          "JWT"
        );
        const conflictRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: conflictToken },
        });
        assert.equal(
          conflictRes.status,
          409,
          `expected 409 operation_conflict on mismatched retry, got ${conflictRes.status}: ${conflictRes.text}`
        );
        assert.equal(conflictRes.json?.error, "operation_conflict");

        // 4. Confirm the signed lease reached the compute runtime (real KVM or VCR fake runtime).
        if (process.env.AP_E2E_KVM === "1") {
          const showRes = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}`, {
            headers: dispHeaders,
          });
          assert.equal(showRes.status, 200, `GET /v1/sandboxes/:id failed: ${showRes.text}`);
          assert.equal(showRes.json.sandbox_id, sandboxId);
        } else {
          const stats = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
          const rec = (stats?.runtime_leases || []).find((l) => l.sub === sandboxId);
          assert.ok(rec, `expected signed lease ${sandboxId} recorded by runtime`);
          assert.equal(rec.cpus, 1);
          assert.equal(rec.memory_mib, 512);
        }
      } finally {
        await cancelSandboxBestEffort(target, sandboxId);
      }
    });
  });

  test("Broker releases capacity on confirmed sandbox cancellation and immediately invalidates authorization on session revocation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-LEASE-RELEASE-AND-REVOCATION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. Launch hosted session + harness, then create a child sandbox with a supersede_key.
      const hClaims = makeHarnessClaims(target, { template: "scratch", harness: "pi", model_id: "gpt-5.4" });
      const hToken = signEd25519Jws(target.keys.operator_private_pem, hClaims, "ap-host+jwt");
      const hRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: hToken },
      });
      assert.equal(hRes.status, 200, `harness launch failed: ${hRes.text}`);
      const harnessId = hRes.json.harness_id || hClaims.jti;

      const firstChild = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: hClaims.session_id,
          parent_harness_id: harnessId,
          supersede_key: "ci-build",
          command: "echo child-1",
          cpus: 1,
          memory_mib: 512,
        },
      });
      assert.equal(firstChild.status, 201, `first child sandbox creation failed: ${firstChild.text}`);
      const firstChildId = firstChild.json.sandbox_id;

      // 2. Creating a successor with the same supersede_key releases/cancels the prior child sandbox lease.
      const secondChild = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: hClaims.session_id,
          parent_harness_id: harnessId,
          supersede_key: "ci-build",
          command: "echo child-2",
          cpus: 1,
          memory_mib: 512,
        },
      });
      assert.equal(secondChild.status, 201, `second child sandbox creation failed: ${secondChild.text}`);
      const secondChildId = secondChild.json.sandbox_id;
      assert.ok(
        (secondChild.json.superseded_sandbox_ids || []).includes(firstChildId),
        `expected ${firstChildId} in superseded_sandbox_ids: ${secondChild.text}`
      );

      // 3. Session revocation immediately stops the harness and cancels remaining active child sandboxes.
      const revokeRes = await revokeSessionBestEffort(target, hClaims.session_id);
      assert.equal(revokeRes.status, 200, `session revoke failed: ${revokeRes.text}`);
      assert.equal(revokeRes.json.status, "revoked");
      assert.ok(
        revokeRes.json.cancelled_sandbox_ids.includes(secondChildId),
        `expected child sandbox ${secondChildId} in cancelled_sandbox_ids: ${revokeRes.text}`
      );
      assert.ok(
        revokeRes.json.stopped_harness_ids.includes(harnessId),
        `expected harness ${harnessId} in stopped_harness_ids: ${revokeRes.text}`
      );

      // 4. Subsequent inference exchange AND new child sandbox creation for the revoked session are immediately refused.
      const postRevokeTicket = await exchangeInferenceTicket(target, {
        sessionId: hClaims.session_id,
        harnessId,
        route: "chat/completions",
        model: "gpt-5.4",
      });
      assert.equal(
        postRevokeTicket.status,
        403,
        `expected 403 for inference after session revocation, got ${postRevokeTicket.status}: ${postRevokeTicket.text}`
      );

      const postRevokeChild = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          session_id: hClaims.session_id,
          command: "echo after-revoke",
          cpus: 1,
          memory_mib: 512,
        },
      });
      assert.equal(
        postRevokeChild.status,
        403,
        `expected 403 for child sandbox after session revocation, got ${postRevokeChild.status}: ${postRevokeChild.text}`
      );

      // 5. Audit log records the session's launch and revocation decisions.
      const auditRes = await httpRequest(`${target.urls.broker}/v1/audit?session_id=${hClaims.session_id}`, {
        headers: dispHeaders,
      });
      assert.equal(auditRes.status, 200, `GET /v1/audit failed: ${auditRes.text}`);
      assert.ok(
        (auditRes.json?.entries || []).some((e) => e.event_type === "revoke" && e.session_id === hClaims.session_id),
        `expected revoke audit entry for ${hClaims.session_id}: ${auditRes.text}`
      );
    });
  });

  test("Provisioner enforces Ed25519 lease signatures, audience binding, and expiry windows", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-PROVIDER-LEASE-ENFORCEMENT"], SCENARIO, async () => {
      const provHeaders = { Authorization: `Bearer ${target.tokens.broker}` };
      const provUrl = `${target.urls.provisioner_nomad}/v1/nomad/sandboxes`;
      const now = Math.floor(Date.now() / 1000);

      // 1. Malformed / unsigned lease -> refused.
      const malformedRes = await httpRequest(provUrl, {
        method: "POST",
        headers: provHeaders,
        body: { lease: "not.a.valid.jws" },
      });
      assert.ok([400, 403].includes(malformedRes.status), `expected 400/403 for malformed lease, got ${malformedRes.status}`);

      // 2. Lease signed by rogue key -> refused (403).
      const rogueKey = generateRogueEd25519PrivateKey();
      const rogueId = randomHex(16);
      const rogueLease = signWithKeyObject(
        rogueKey,
        {
          aud: target.runtime_id,
          sub: rogueId,
          jti: rogueId,
          repository: target.repository,
          command: "echo rogue",
          cpus: 1,
          memory_mib: 512,
          iat: now,
          exp: now + 60,
        },
        "JWT"
      );
      const rogueRes = await httpRequest(provUrl, {
        method: "POST",
        headers: provHeaders,
        body: { lease: rogueLease },
      });
      assert.equal(rogueRes.status, 403, `expected 403 for rogue-signed lease, got ${rogueRes.status}: ${rogueRes.text}`);

      // 3. Expired Broker-signed lease -> refused (403).
      const expId = randomHex(16);
      const expiredLease = signEd25519Jws(
        target.keys.lease_private_pem,
        {
          aud: target.runtime_id,
          sub: expId,
          jti: expId,
          repository: target.repository,
          command: "echo expired",
          cpus: 1,
          memory_mib: 512,
          iat: now - 120,
          exp: now - 10,
        },
        "JWT"
      );
      const expiredRes = await httpRequest(provUrl, {
        method: "POST",
        headers: provHeaders,
        body: { lease: expiredLease },
      });
      assert.equal(expiredRes.status, 403, `expected 403 for expired lease, got ${expiredRes.status}: ${expiredRes.text}`);

      // 4. Wrong audience (runtime_id mismatch) -> refused (403).
      const wrongAudId = randomHex(16);
      const wrongAudLease = signEd25519Jws(
        target.keys.lease_private_pem,
        {
          aud: crypto.randomUUID(),
          sub: wrongAudId,
          jti: wrongAudId,
          repository: target.repository,
          command: "echo wrong-aud",
          cpus: 1,
          memory_mib: 512,
          iat: now,
          exp: now + 60,
        },
        "JWT"
      );
      const wrongAudRes = await httpRequest(provUrl, {
        method: "POST",
        headers: provHeaders,
        body: { lease: wrongAudLease },
      });
      assert.equal(wrongAudRes.status, 403, `expected 403 for wrong aud lease, got ${wrongAudRes.status}: ${wrongAudRes.text}`);

      // 5. Valid Broker-signed lease -> accepted (200).
      const validId = randomHex(16);
      const validLease = signEd25519Jws(
        target.keys.lease_private_pem,
        {
          aud: target.runtime_id,
          sub: validId,
          jti: validId,
          repository: target.repository,
          command: "echo valid-lease",
          cpus: 1,
          memory_mib: 512,
          iat: now,
          exp: now + 60,
        },
        "JWT"
      );
      const validRes = await httpRequest(provUrl, {
        method: "POST",
        headers: provHeaders,
        body: { lease: validLease },
      });
      assert.equal(validRes.status, 200, `expected 200 for valid Broker-signed lease, got ${validRes.status}: ${validRes.text}`);
      assert.equal(validRes.json.sandbox_id, validId);
      assert.equal(validRes.json.status, "running");
    });
  });

  test("Config-driven MCP toolkits enforce granted/forbidden tools, toolkit scoping, broker credential injection, and revocation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MCP-CONFIG-DRIVEN-TOOLKITS", "CAP-MCP-GATEWAY-ENFORCEMENT"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
      const suffix = randomHex(4);
      const connName = `mcp-conn-${suffix}`;
      const toolkit = `custom-saas-${suffix}`;
      const sessionId = randomHex(16);
      const upstreamSecret = `mcp-upstream-secret-${suffix}`;
      const upstreamUrl = "http://127.0.0.1:8999/mcp/demo";

      // 1. Register a config-driven connection in Broker (zero service-specific code).
      const connRes = await httpRequest(`${target.urls.broker}/v1/connections`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          name: connName,
          compartment: target.compartment,
          kind: "static_token",
          service: "mcp-demo",
          secret: upstreamSecret,
        },
      });
      assert.equal(connRes.status, 201, `POST /v1/connections failed: ${connRes.text}`);

      try {
        // 2. Issue toolkit-scoped ap_mcp_ token with granted + forbidden tool lists.
        const tokRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: sessionId,
            compartment: target.compartment,
            toolkit,
            connection_name: connName,
            upstream_url: upstreamUrl,
            allowed_tools: ["read_status"],
            forbidden_tools: ["delete_all"],
            ttl_seconds: 120,
          },
        });
        assert.equal(tokRes.status, 201, `POST /v1/mcp/tokens failed: ${tokRes.text}`);
        const mcpToken = tokRes.json.token;
        assert.ok(mcpToken.startsWith("ap_mcp_"), `expected ap_mcp_ prefix, got ${mcpToken}`);

        // 3. Session's MCP token cannot manage Broker MCP token issuance (401).
        const manageAttempt = await httpRequest(`${target.urls.broker}/v1/mcp/tokens`, {
          method: "POST",
          headers: { Authorization: `Bearer ${mcpToken}` },
          body: { session_id: sessionId, toolkit, connection_name: connName, upstream_url: upstreamUrl },
        });
        assert.equal(manageAttempt.status, 401, `expected 401 when session MCP token tries to manage tokens, got ${manageAttempt.status}`);

        // 4. Broker /v1/mcp/authorize allows granted tool and injects upstream credential.
        const authOk = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit, method: "tools/call", tool_name: "read_status" },
        });
        assert.equal(authOk.status, 200, `expected 200 for granted tool, got ${authOk.status}: ${authOk.text}`);
        assert.equal(authOk.json.authorized, true);
        assert.equal(authOk.json.upstream_url, upstreamUrl);
        assert.equal(authOk.json.credential_configured, true);
        assert.equal(authOk.json.authorization, undefined, "broker must never return raw MCP upstream credentials to gateways");
        assert.ok(!authOk.text.includes(upstreamSecret), "upstream secret must not appear in /v1/mcp/authorize response");

        // 5. Broker refuses ungranted tool, explicitly forbidden tool, and wrong toolkit.
        const authUngranted = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit, method: "tools/call", tool_name: "write_secret" },
        });
        assert.equal(authUngranted.status, 403);
        assert.equal(authUngranted.json?.error, "tool_not_granted");

        const authForbidden = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit, method: "tools/call", tool_name: "delete_all" },
        });
        assert.equal(authForbidden.status, 403);
        assert.equal(authForbidden.json?.error, "tool_forbidden");

        const authWrongToolkit = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit: "other-toolkit", method: "tools/call", tool_name: "read_status" },
        });
        assert.equal(authWrongToolkit.status, 403);
        assert.equal(authWrongToolkit.json?.error, "toolkit_mismatch");

        // 6. When the real Go mcp-gateway is running (Docker+VCR & KVM+smolvm), exercise Streamable HTTP end-to-end.
        const gwLive = await isMcpGatewayReachable(target);
        if (target.isDocker || gwLive) {
          assert.equal(gwLive, true, "expected mcp-gateway /health to be reachable in Docker stack");
          const gwUrl = `${target.urls.mcp_gateway}/mcp/${toolkit}`;

          const callOk = await httpRequest(gwUrl, {
            method: "POST",
            headers: { Authorization: `Bearer ${mcpToken}` },
            body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_status", arguments: {} } },
          });
          assert.equal(callOk.status, 200, `mcp-gateway allowed call failed: ${callOk.status} ${callOk.text}`);
          assert.match(callOk.text, /mcp-vcr-ok/);

          const callUngranted = await httpRequest(gwUrl, {
            method: "POST",
            headers: { Authorization: `Bearer ${mcpToken}` },
            body: { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "write_secret", arguments: {} } },
          });
          assert.equal(callUngranted.status, 403, `expected 403 from mcp-gateway for ungranted tool, got ${callUngranted.status}`);

          const callForbidden = await httpRequest(gwUrl, {
            method: "POST",
            headers: { Authorization: `Bearer ${mcpToken}` },
            body: { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "delete_all", arguments: {} } },
          });
          assert.equal(callForbidden.status, 403, `expected 403 from mcp-gateway for forbidden tool, got ${callForbidden.status}`);

          const callWrongToolkit = await httpRequest(`${target.urls.mcp_gateway}/mcp/other-toolkit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${mcpToken}` },
            body: { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "read_status", arguments: {} } },
          });
          assert.equal(callWrongToolkit.status, 403, `expected 403 from mcp-gateway for wrong toolkit, got ${callWrongToolkit.status}`);
        }

        // 7. Revoking the session's MCP token immediately blocks further calls.
        const revRes = await httpRequest(`${target.urls.broker}/v1/mcp/tokens/${sessionId}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revRes.status, 200, `revoke MCP session failed: ${revRes.text}`);

        const authAfterRevoke = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: gwHeaders,
          body: { mcp_token: mcpToken, toolkit, method: "tools/call", tool_name: "read_status" },
        });
        assert.equal(authAfterRevoke.status, 403);
        assert.equal(authAfterRevoke.json?.error, "mcp_token_revoked");

        if (gwLive) {
          const gwAfterRevoke = await httpRequest(`${target.urls.mcp_gateway}/mcp/${toolkit}`, {
            method: "POST",
            headers: { Authorization: `Bearer ${mcpToken}` },
            body: { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "read_status", arguments: {} } },
          });
          assert.equal(gwAfterRevoke.status, 403, `expected 403 from mcp-gateway after revoke, got ${gwAfterRevoke.status}`);
        }
      } finally {
        await httpRequest(`${target.urls.broker}/v1/connections/${connName}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
      }
    });
  });

  test("ap doctor validates template MCP tool lists against live tools/list schema and ap credential plan scaffolds allowlists", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MCP-SCHEMA-VALIDATION"], SCENARIO, async () => {
      const mcpServer = await startEphemeralMcpServer(["list_issues", "get_issue", "resolve_issue", "extra_tool"]);
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ap-mcp-schema-"));
      try {
        const validCat = path.join(tmpDir, "valid");
        fs.mkdirSync(path.join(validCat, "templates"), { recursive: true });
        fs.writeFileSync(
          path.join(validCat, "routes.yml"),
          "anthropic-direct:\n  provider: anthropic\n  inference_policies: [unrestricted]\n",
          "utf8"
        );
        fs.writeFileSync(
          path.join(validCat, "projects.yml"),
          "default_template: web-dev\nprojects:\n  - name: acme/web-app\n    default_template: web-dev\n",
          "utf8"
        );
        fs.writeFileSync(
          path.join(validCat, "templates", "web-dev.yml"),
          [
            "name: web-dev",
            "grants:",
            "  env:",
            "    GH_TOKEN:",
            "      connection: acme-github",
            "      repositories: [acme/web-app]",
            "      permissions:",
            "        contents: write",
            "        pull_requests: write",
            "  mcp:",
            "    sentry:",
            "      connection: acme-sentry",
            "      granted: [list_issues, get_issue]",
            "      requestable: [resolve_issue]",
            "",
          ].join("\n"),
          "utf8"
        );

        // 1. Valid catalog passes ap doctor against live MCP tools/list.
        const okDoc = await runApAsync(target, [
          "doctor",
          "--catalog",
          validCat,
          "--mcp-url",
          mcpServer.url,
          "--mcp-token",
          "ap_mcp_schema_check_token",
        ]);
        assert.equal(okDoc.status, 0, `expected ap doctor to pass: stdout=${okDoc.stdout} stderr=${okDoc.stderr}`);
        assert.match(okDoc.stdout, /Doctor OK/);
        assert.ok(
          mcpServer.received.some((r) => r.auth === "Bearer ap_mcp_schema_check_token" && r.body.includes("tools/list")),
          "expected ap doctor to query live MCP tools/list with Bearer token"
        );

        // 2. Drifted template tool name fails ap doctor and names the unknown tool.
        const driftedCat = path.join(tmpDir, "drifted");
        fs.mkdirSync(path.join(driftedCat, "templates"), { recursive: true });
        fs.writeFileSync(
          path.join(driftedCat, "templates", "triage.yml"),
          [
            "name: triage",
            "grants:",
            "  mcp:",
            "    sentry:",
            "      connection: acme-sentry",
            "      granted: [list_issues, ghost_drifted_tool]",
            "",
          ].join("\n"),
          "utf8"
        );
        const badDoc = await runApAsync(target, ["doctor", "--catalog", driftedCat, "--mcp-url", mcpServer.url]);
        assert.notEqual(badDoc.status, 0, `expected ap doctor to fail on drifted MCP tool: stdout=${badDoc.stdout}`);
        assert.match(badDoc.stdout, /ghost_drifted_tool/);

        // 3. ap credential plan scaffolds minimal provider permissions and MCP allowlist.
        const planRes = await runApAsync(target, ["credential", "plan", "web-dev", "--catalog", validCat]);
        assert.equal(planRes.status, 0, `ap credential plan failed: stderr=${planRes.stderr}`);
        const plan = JSON.parse(planRes.stdout);
        assert.equal(plan.template, "web-dev");
        assert.deepEqual(plan.mcp?.sentry?.granted, ["list_issues", "get_issue"]);
        assert.deepEqual(plan.mcp?.sentry?.requestable, ["resolve_issue"]);
      } finally {
        await mcpServer.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  test("Model gateway reaches inference providers through Access Broker egress without exposing raw provider credentials", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MODEL-GATEWAY-BROKERED-EGRESS"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
      const dummyKey = "vcr-dummy-openai-api-key-00000000";

      const claims = makeHarnessClaims(target, { template: "scratch", harness: "pi", model_id: "gpt-5.4" });
      const launchToken = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
      const hRes = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: launchToken },
      });
      assert.equal(hRes.status, 200, `harness launch failed: ${hRes.text}`);
      const harnessId = hRes.json.harness_id || claims.jti;

      try {
        // 1. Exchange single-use gateway ticket -> must never contain raw upstream API key.
        const ticketRes = await exchangeInferenceTicket(target, {
          sessionId: claims.session_id,
          harnessId,
          route: "chat/completions",
          model: "gpt-5.4",
        });
        assert.equal(ticketRes.status, 200, `exchange failed: ${ticketRes.text}`);
        assert.ok(ticketRes.json.ticket, "expected ticket in exchange response");
        assert.ok(!ticketRes.text.includes(dummyKey), "exchange response leaked raw provider API key!");

        // 2. Unauthenticated inference request is refused (401).
        const unauthRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
          method: "POST",
          headers: { "X-Agent-Plane-Ticket": ticketRes.json.ticket },
          body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "unauth" }] },
        });
        assert.equal(unauthRes.status, 401, `expected 401 without gateway auth, got ${unauthRes.status}`);

        // 3. Broker injects upstream credential on egress to VCR and streams SSE back without leaking key.
        const streamRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
          method: "POST",
          headers: { ...gwHeaders, "X-Agent-Plane-Ticket": ticketRes.json.ticket },
          body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "brokered egress test" }] },
        });
        assert.equal(streamRes.status, 200, `brokered inference stream failed: ${streamRes.text}`);
        assert.match(streamRes.text, /from VCR OpenAI/);
        assert.ok(!streamRes.text.includes(dummyKey), "stream response leaked raw provider API key!");

        // 4. Replaying the consumed single-use ticket is refused (403).
        const replayRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
          method: "POST",
          headers: { ...gwHeaders, "X-Agent-Plane-Ticket": ticketRes.json.ticket },
          body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "replay" }] },
        });
        assert.equal(replayRes.status, 403, `expected 403 on ticket replay, got ${replayRes.status}: ${replayRes.text}`);

        // 5. Audit log for this session never records the raw upstream API key.
        const auditRes = await httpRequest(`${target.urls.broker}/v1/audit?session_id=${claims.session_id}`, {
          headers: dispHeaders,
        });
        assert.equal(auditRes.status, 200);
        assert.ok(!auditRes.text.includes(dummyKey), "audit log leaked raw provider API key!");
      } finally {
        await revokeSessionBestEffort(target, claims.session_id);
      }
    });
  });

  test("API-key routes enforce allowed_harnesses + live model discovery, and multi-harness subscription routes enforce subscription rules", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MODEL-ROUTE-API-AND-MULTI-HARNESS"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

      // 1. API-key route (openai-direct) permits listed harnesses (pi, codex) and rejects unlisted (claude).
      for (const harness of ["pi", "codex"]) {
        const res = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
          method: "POST",
          headers: gwHeaders,
          body: { harness, model_id: "gpt-5.2", compartment: target.compartment },
        });
        assert.equal(res.status, 200, `expected openai-direct to allow ${harness}, got ${res.status}: ${res.text}`);
        assert.equal(res.json.route_name, "openai-direct");
        assert.equal(res.json.billing, "api_key");
        assert.equal(res.json.auth_mode, "api_key");
      }

      const claudeOnOpenai = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: { harness: "claude", model_id: "gpt-5.2", compartment: target.compartment },
      });
      assert.equal(claudeOnOpenai.status, 403, `expected 403 for claude on openai-direct, got ${claudeOnOpenai.status}`);

      // 2. Live model discovery returns active routes and discovered models.
      const discoverRes = await httpRequest(`${target.urls.broker}/v1/models/discover`, {
        headers: dispHeaders,
      });
      assert.equal(discoverRes.status, 200, `GET /v1/models/discover failed: ${discoverRes.text}`);
      assert.ok(discoverRes.json?.routes?.["openai-direct"], "expected openai-direct in discovered routes");
      assert.ok(
        (discoverRes.json?.models || []).some((m) => m.id === "gpt-5.4" && m.route === "openai-direct"),
        `expected gpt-5.4 on openai-direct in discovered models: ${discoverRes.text}`
      );

      // 3. Multi-harness subscription route (chatgpt for pi & codex) enforces subscription billing rules.
      const subRouteName = `chatgpt-sub-${randomHex(4)}`;
      const badSubWithSecret = await httpRequest(`${target.urls.broker}/v1/routes`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          name: subRouteName,
          provider: "chatgpt",
          billing: "subscription",
          priority: 25,
          inference_policies: ["unrestricted"],
          allowed_harnesses: ["pi", "codex"],
          secret: "should-be-rejected-for-subscription",
        },
      });
      assert.equal(badSubWithSecret.status, 422, `expected 422 when passing static secret to subscription route, got ${badSubWithSecret.status}`);

      const createSubRes = await httpRequest(`${target.urls.broker}/v1/routes`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          name: subRouteName,
          provider: "chatgpt",
          billing: "subscription",
          priority: 25,
          inference_policies: ["unrestricted"],
          allowed_harnesses: ["pi", "codex"],
        },
      });
      assert.equal(createSubRes.status, 201, `POST /v1/routes (subscription) failed: ${createSubRes.text}`);
      assert.equal(createSubRes.json.billing, "subscription");
      assert.deepEqual(createSubRes.json.allowed_harnesses, ["pi", "codex"]);
      assert.equal(createSubRes.json.sign_in_url, `/operator/routes/${subRouteName}/sign-in`);

      try {
        const listRes = await httpRequest(`${target.urls.broker}/v1/routes`, { headers: dispHeaders });
        assert.equal(listRes.status, 200);
        assert.ok(
          (listRes.json?.routes || []).some((r) => r.name === subRouteName && r.billing === "subscription"),
          `expected ${subRouteName} in GET /v1/routes`
        );
      } finally {
        const revRes = await httpRequest(`${target.urls.broker}/v1/routes/${subRouteName}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revRes.status, 200, `revoke subscription route failed: ${revRes.text}`);
        assert.equal(revRes.json.status, "revoked");
      }
    });
  });
});
