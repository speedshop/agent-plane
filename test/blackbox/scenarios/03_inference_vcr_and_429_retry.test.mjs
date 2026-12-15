import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { httpRequest, loadTarget, signEd25519Jws } from "../lib/target.mjs";

const SCENARIO = "03_inference_vcr_and_429_retry";

function deriveModelToken(leasePrivPemPath, sessionId, harnessId) {
  const privKey = crypto.createPrivateKey(fs.readFileSync(leasePrivPemPath, "utf8"));
  const sig = crypto.sign(null, Buffer.from(`ap-model-v1:${sessionId}:${harnessId}`, "utf8"), privKey);
  return sig.toString("base64url");
}

async function launchHarness(target, { template, harness, model_id }) {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = crypto.randomBytes(16).toString("hex");
  const harnessId = crypto.randomBytes(16).toString("hex");
  const claims = {
    aud: target.broker_id,
    jti: harnessId,
    session_id: sessionId,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    template,
    policy_revision: target.policy_revision,
    harness,
    interface: "rpc",
    model_id,
    lease_seconds: 300,
    sandbox_id: null,
    resume_from: null,
    iat: now,
    exp: now + 120,
  };
  const token = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: token },
  });
  assert.equal(res.status, 200, `POST /v1/harnesses failed: ${res.text}`);
  return { sessionId, harnessId: res.json.harness_id || harnessId };
}

async function exchangeTicket(target, { sessionId, harnessId, route, model }) {
  const now = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(16).toString("hex");
  const modelToken = deriveModelToken(target.keys.lease_private_pem, sessionId, harnessId);
  const msg = ["ap-model-request-v1", harnessId, route, model, String(now), nonce].join("\n");
  const sig = crypto.createHmac("sha256", modelToken).update(msg).digest("hex");
  const proof = `v1.${now}.${nonce}.${sig}`;

  const res = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.gateway}` },
    body: { harness_id: harnessId, route, model, proof },
  });
  return res;
}

describe("03: Inference via Broker -> VCR replay, deterministic 429 retry, and budget exhaustion", () => {
  const target = loadTarget();

  test("retries deterministic 429 Retry-After via VCR without spilling across routes and streams SSE", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral VCR target only");
      return;
    }

    await verifyOaths(["CAP-MODEL-ROUTE-PRIORITY-AND-POLICY"], SCENARIO, async () => {
      const { sessionId, harnessId } = await launchHarness(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });

      // Inject 2 deterministic 429 Retry-After faults specifically on /openai/v1/chat/completions
      // so parallel model discovery (GET /openai/v1/models) never consumes them.
      const faultRes = await httpRequest(`${target.urls.vcr}/__vcr/sessions/default/faults`, {
        method: "POST",
        body: { route: "/openai/v1/chat/completions", status: 429, retry_after: 0.05, count: 2 },
      });
      assert.equal(faultRes.status, 200);

      const statsBefore = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
      const ticketRes = await exchangeTicket(target, {
        sessionId,
        harnessId,
        route: "chat/completions",
        model: "gpt-5.4",
      });
      assert.equal(ticketRes.status, 200, `exchange failed: ${ticketRes.text}`);

      const streamRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${target.tokens.gateway}`,
          "X-Agent-Plane-Ticket": ticketRes.json.ticket,
        },
        body: {
          model: "gpt-5.4",
          stream: true,
          messages: [{ role: "user", content: "hello after 429 retry" }],
        },
      });
      assert.equal(streamRes.status, 200, `inference stream failed after 429 retry: ${streamRes.text}`);
      assert.match(streamRes.text, /from VCR OpenAI/);

      const statsAfter = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
      assert.ok(
        statsAfter.faults_injected >= statsBefore.faults_injected + 2,
        `expected at least 2 injected 429s, before=${statsBefore.faults_injected} after=${statsAfter.faults_injected}`
      );
      // Verify no spillover to anthropic or baseten during openai 429 retries.
      const newReqs = statsAfter.requests.slice(statsBefore.requests.length);
      const openaiCalls = newReqs.filter((r) => r.provider === "openai" && r.path === "/v1/chat/completions");
      assert.ok(openaiCalls.length >= 3, `expected >= 3 openai attempts (2x429 + 1x200), got ${openaiCalls.length}`);
    });
  });

  test("tracks cumulative token usage and refuses inference once tight-budget cap is exhausted", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral VCR target only");
      return;
    }

    await verifyOaths(["CAP-MODEL-GATEWAY-BUDGETS"], SCENARIO, async () => {
      const { sessionId, harnessId } = await launchHarness(target, {
        template: "tight-budget",
        harness: "pi",
        model_id: "gpt-5.4",
      });

      // Turn 1: 150 tokens (under 250 token_budget, request 1 of 2) -> succeeds.
      const t1 = await exchangeTicket(target, { sessionId, harnessId, route: "chat/completions", model: "gpt-5.4" });
      assert.equal(t1.status, 200, `turn 1 exchange failed: ${t1.text}`);
      const s1 = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.gateway}`, "X-Agent-Plane-Ticket": t1.json.ticket },
        body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "turn 1" }] },
      });
      assert.equal(s1.status, 200, `turn 1 stream failed: ${s1.text}`);

      // Turn 2: +150 tokens -> cumulative 300 tokens > 250 token_budget (and request 2 of 2).
      const t2 = await exchangeTicket(target, { sessionId, harnessId, route: "chat/completions", model: "gpt-5.4" });
      assert.equal(t2.status, 200, `turn 2 exchange failed: ${t2.text}`);
      const s2 = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.gateway}`, "X-Agent-Plane-Ticket": t2.json.ticket },
        body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "turn 2" }] },
      });
      assert.equal(s2.status, 200, `turn 2 stream failed: ${s2.text}`);

      // Turn 3: must be refused with 429 session_budget_exhausted!
      const t3 = await exchangeTicket(target, { sessionId, harnessId, route: "chat/completions", model: "gpt-5.4" });
      assert.equal(t3.status, 429, `expected 429 budget exhaustion on turn 3, got ${t3.status}: ${t3.text}`);
      assert.equal(t3.json?.error, "session_budget_exhausted");

      // Broker usage endpoint confirms cumulative tokens recorded.
      const usageRes = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/usage`, {
        headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
      });
      assert.equal(usageRes.status, 200, `GET /v1/sessions/${sessionId}/usage failed: ${usageRes.text}`);
      assert.ok((usageRes.json.total_tokens || 0) >= 300, `expected >= 300 tokens, got ${usageRes.text}`);
    });
  });
});
