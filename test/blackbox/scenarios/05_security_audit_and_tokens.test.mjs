import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { httpRequest, loadTarget } from "../lib/target.mjs";

const SCENARIO = "05_security_audit_and_tokens";

describe("05: Audit hash chain integrity, short-lived identity tokens, dual-principal exchange, and compromised-gateway refusal", () => {
  const target = loadTarget();

  test("GET /v1/audit/verify confirms hash chain integrity and DELETE /v1/audit is refused", async (t) => {
    if (target.isLive && !target.tokens.dispatcher) {
      t.skip("requires dispatcher token for audit verification");
      return;
    }

    await verifyOaths(["CAP-IMMUTABLE-AUDIT-LOG", "SEC-P25-IMMUTABLE-AUDIT-LOG"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      const verifyRes = await httpRequest(`${target.urls.broker}/v1/audit/verify`, {
        headers: dispHeaders,
      });
      assert.equal(verifyRes.status, 200, `GET /v1/audit/verify failed: ${verifyRes.text}`);
      assert.equal(verifyRes.json?.valid, true, `expected valid audit chain, got: ${verifyRes.text}`);

      if (!target.isLive) {
        const delRes = await httpRequest(`${target.urls.broker}/v1/audit`, {
          method: "DELETE",
          headers: dispHeaders,
        });
        assert.equal(delRes.status, 403, `expected 403 audit_log_immutable, got ${delRes.status}: ${delRes.text}`);
        assert.equal(delRes.json?.error, "audit_log_immutable");

        // Re-verify chain after refusal entry was appended.
        const verifyAfter = await httpRequest(`${target.urls.broker}/v1/audit/verify`, {
          headers: dispHeaders,
        });
        assert.equal(verifyAfter.status, 200);
        assert.equal(verifyAfter.json?.valid, true);
      }
    });
  });

  test("short-lived identity tokens issue, verify, renew, and close immediately on session termination", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["CAP-IDENTITY-SHORT-LIVED-TOKENS", "CAP-IDENTITY-CLOSE-ONE-MINUTE"],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const sessionId = crypto.randomBytes(16).toString("hex");

        // 1. Issue short-lived session identity token.
        const issueRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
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
        assert.equal(issueRes.status, 201, `POST /v1/tokens failed: ${issueRes.text}`);
        const rawToken = issueRes.json.token;
        assert.ok(rawToken);

        // 2. Verify token.
        const verifyRes = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
          method: "POST",
          headers: dispHeaders,
          body: { token: rawToken, expected_audience: "broker" },
        });
        assert.equal(verifyRes.status, 200, `POST /v1/tokens/verify failed: ${verifyRes.text}`);
        assert.equal(verifyRes.json.valid, true);

        // 3. Renew token.
        const renewRes = await httpRequest(`${target.urls.broker}/v1/tokens/renew`, {
          method: "POST",
          headers: { Authorization: `Bearer ${rawToken}` },
          body: { ttl_seconds: 60 },
        });
        assert.equal(renewRes.status, 200, `POST /v1/tokens/renew failed: ${renewRes.text}`);
        const renewedToken = renewRes.json.token;
        assert.ok(renewedToken && renewedToken !== rawToken);

        // 4. Close identity -> renewed token is rejected immediately.
        const closeRes = await httpRequest(`${target.urls.broker}/v1/identities/session/${sessionId}/close`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(closeRes.status, 200, `close identity failed: ${closeRes.text}`);

        const afterClose = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
          method: "POST",
          headers: dispHeaders,
          body: { token: renewedToken, expected_audience: "broker" },
        });
        assert.ok([401, 403].includes(afterClose.status), `expected closed token rejection, got ${afterClose.status}`);
      }
    );
  });

  test("dual-principal gateway token exchange and compromised-gateway ungranted MCP call refusal", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["CAP-GATEWAY-TOKEN-EXCHANGE", "SEC-P15-COMPROMISED-GATEWAY-REFUSAL"],
      SCENARIO,
      async () => {
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const sessionId = crypto.randomBytes(16).toString("hex");
        const serviceId = `mcp-gw-${crypto.randomBytes(4).toString("hex")}`;

        // 1. Register a gateway service identity.
        const svcRes = await httpRequest(`${target.urls.broker}/v1/services`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            service_id: serviceId,
            service_kind: "mcp-gateway",
            allowed_audiences: ["broker"],
          },
        });
        assert.equal(svcRes.status, 201, `register service failed: ${svcRes.text}`);
        const svcToken = svcRes.json.token;

        // 2. Issue a session token with audience mcp-gateway, then exchange for dual-principal broker token.
        const sessTokRes = await httpRequest(`${target.urls.broker}/v1/tokens`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            audience: serviceId,
            ttl_seconds: 60,
          },
        });
        assert.equal(sessTokRes.status, 201, `issue session token failed: ${sessTokRes.text}`);

        const exchangeRes = await httpRequest(`${target.urls.broker}/v1/tokens/exchange`, {
          method: "POST",
          headers: { Authorization: `Bearer ${svcToken}` },
          body: {
            session_token: sessTokRes.json.token,
            target_audience: "broker",
            ttl_seconds: 60,
          },
        });
        assert.equal(exchangeRes.status, 201, `POST /v1/tokens/exchange failed: ${exchangeRes.text}`);
        const dualToken = exchangeRes.json.token;
        assert.ok(dualToken);

        // 3. Compromised gateway uses dual-principal token to request an UNGRANTED destructive MCP tool -> 403 refused!
        const authzRes = await httpRequest(`${target.urls.broker}/v1/mcp/authorize`, {
          method: "POST",
          headers: { Authorization: `Bearer ${dualToken}` },
          body: {
            toolkit: "demo-ops",
            method: "tools/call",
            tool_name: "delete_production_db",
            session_id: sessionId,
          },
        });
        assert.equal(
          authzRes.status,
          403,
          `expected 403 refusal for compromised-gateway ungranted tool, got ${authzRes.status}: ${authzRes.text}`
        );
      }
    );
  });
});
