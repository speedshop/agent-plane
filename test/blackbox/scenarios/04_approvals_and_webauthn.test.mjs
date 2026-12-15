import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import {
  buildWebAuthnAssertion,
  createHostedSession,
  generateP256Authenticator,
  httpRequest,
  loadTarget,
} from "../lib/target.mjs";

const SCENARIO = "04_approvals_and_webauthn";

describe("04: AccessRequest filing, operator HTML UI, P-256 WebAuthn approval, atomic single-use grant, and Dispatcher sync", () => {
  const target = loadTarget();

  test("full AccessRequest lifecycle with hardware P-256 WebAuthn approval and single-use replay refusal", async (t) => {
    if (target.isLive) {
      t.skip("mutating WebAuthn enrollment & approval test runs on ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CAP-ACCESS-REQUEST-FILING",
        "CAP-ACCESS-REQUEST-OPERATOR-UI",
        "CAP-ACCESS-REQUEST-ISSUANCE",
        "CAP-ACCESS-REQUEST-GUARDRAILS",
        "CLI-APPROVALS-OUTSIDE-CLIENT",
        "DISP-ACCESS-REQUEST-STATE",
        "SEC-P10-DESTRUCTIVE-ACTION-APPROVAL",
        "SEC-P11-HARDWARE-AUTHENTICATOR",
        "SEC-P12-APPROVAL-EXACT-ARGS",
        "SEC-P13-SINGLE-USE-APPROVAL",
        "SEC-P16-RATE-LIMIT-AND-EXPIRY",
      ],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

        // 1. Enroll a real P-256 WebAuthn hardware authenticator on Broker.
        const auth = generateP256Authenticator();
        const enrollRes = await httpRequest(`${target.urls.broker}/v1/authenticators`, {
          method: "POST",
          headers: opHeaders,
          body: {
            credential_id: auth.credentialId,
            operator_id: "blackbox-operator",
            label: "Blackbox YubiKey P-256",
            public_key_pem: auth.publicPem,
            sign_count: 0,
          },
        });
        assert.equal(enrollRes.status, 201, `enroll authenticator failed: ${enrollRes.text}`);

        // 2. Create a session on Dispatcher + issue a short-lived session identity token on Broker.
        const { res: createSession, sessionId } = await createHostedSession(target, {
          template: "approvals-demo",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createSession.status, 200, `create session failed: ${createSession.text}`);
        assert.ok(sessionId, `missing session_id in ${createSession.text}`);

        const tokenRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            audience: "broker",
            ttl_seconds: 60,
          },
        });
        assert.equal(tokenRes.status, 201, `issue session token failed: ${tokenRes.text}`);
        const sessionToken = tokenRes.json.token;

        // 3. Session files an AccessRequest (with untrusted explanation that Broker MUST ignore!).
        const canonicalArgs = { environment: "staging", version: "2.4.1" };
        const fileRes = await httpRequest(`${target.urls.broker}/v1/access_requests`, {
          method: "POST",
          headers: { Authorization: `Bearer ${sessionToken}` },
          body: {
            project: target.project,
            capability: "mcp",
            tool_name: "deploy_release",
            arguments: canonicalArgs,
            requested_scope: { toolkit: "demo-ops", tools: ["deploy_release"] },
            grant_mode: "single_use",
            explanation: "UNTRUSTED_AGENT_EXPLANATION_MUST_NOT_APPEAR",
          },
        });
        assert.equal(fileRes.status, 201, `file access request failed: ${fileRes.text}`);
        const reqId = fileRes.json.request_id;
        const challenge = fileRes.json.challenge || fileRes.json.expected_challenge_b64url;
        assert.ok(reqId);

        // 4. Sync pending access request to Dispatcher so session transitions to needs_approval.
        const syncRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/access_requests`, {
          method: "POST",
          headers: opHeaders,
          body: {
            request_id: reqId,
            capability: "mcp",
            tool_name: "deploy_release",
            status: "pending",
            approval_url: `${target.urls.broker}/approvals/${reqId}`,
          },
        });
        assert.ok([200, 201].includes(syncRes.status), `sync access_request to dispatcher failed: ${syncRes.text}`);

        const stateRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state`, {
          headers: opHeaders,
        });
        assert.equal(stateRes.status, 200);
        assert.equal(stateRes.json.current?.state ?? stateRes.json.state, "needs_approval");

        // 5. Inspect Broker's out-of-band operator HTML UI (GET /approvals/:id).
        const uiRes = await httpRequest(`${target.urls.broker}/approvals/${reqId}`);
        assert.equal(uiRes.status, 200, `GET /approvals/${reqId} failed: ${uiRes.text}`);
        assert.equal(uiRes.headers.get("x-frame-options"), "DENY");
        assert.match(uiRes.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
        assert.match(uiRes.text, /deploy_release/);
        assert.match(uiRes.text, /staging/);
        assert.doesNotMatch(uiRes.text, /UNTRUSTED_AGENT_EXPLANATION_MUST_NOT_APPEAR/);

        // Extract challenge from HTML CONFIG JSON if not returned in filing JSON.
        let effectiveChallenge = challenge;
        if (!effectiveChallenge) {
          const m = uiRes.text.match(/"challenge":"([^"]+)"/);
          assert.ok(m, "expected challenge in approval HTML CONFIG");
          effectiveChallenge = m[1];
        }

        // 6. Attempt approval WITHOUT hardware assertion -> MUST be refused!
        const noHwRes = await httpRequest(`${target.urls.broker}/approvals/${reqId}/decide`, {
          method: "POST",
          body: { decision: "approve" },
        });
        assert.ok([400, 403, 422].includes(noHwRes.status), `expected refusal without hardware assertion, got ${noHwRes.status}`);

        // 7. Approve with real P-256 WebAuthn hardware assertion!
        const assertion = buildWebAuthnAssertion({
          authenticator: auth,
          challengeB64Url: effectiveChallenge,
          origin: target.urls.broker,
          signCount: 1,
        });
        const approveRes = await httpRequest(`${target.urls.broker}/approvals/${reqId}/decide`, {
          method: "POST",
          body: { decision: "approve", assertion },
        });
        assert.equal(approveRes.status, 200, `WebAuthn approve failed: ${approveRes.text}`);
        assert.equal(approveRes.json.access_request.status, "approved");
        assert.ok(approveRes.json.grant?.grant_id, `expected issued grant in ${approveRes.text}`);

        // 8. Consume atomic single-use grant once -> allowed; replay second time -> 403 refused!
        const authzPayload = {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          compartment: target.compartment,
          capability: "mcp",
          target: { server: "demo-ops", tool: "deploy_release", arguments: canonicalArgs },
        };
        const use1 = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: authzPayload,
        });
        assert.equal(use1.status, 200, `first single-use grant consumption failed: ${use1.text}`);

        const use2 = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: authzPayload,
        });
        assert.equal(use2.status, 403, `expected 403 on single-use grant replay, got ${use2.status}: ${use2.text}`);
      }
    );
  });
});
