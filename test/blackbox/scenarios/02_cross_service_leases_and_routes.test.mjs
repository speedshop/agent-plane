import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { httpRequest, loadTarget, signEd25519Jws } from "../lib/target.mjs";

const SCENARIO = "02_cross_service_leases_and_routes";

describe("02: Cross-service Broker <-> Provisioner dynamic 2GiB leases and ordered routes", () => {
  const target = loadTarget();

  test("Broker signs non-default 2GiB compute-2g sandbox lease and Provisioner (direct + nomad surface) accepts it", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["PROV-NOMAD-DYNAMIC-RESOURCES"], SCENARIO, async () => {
      const now = Math.floor(Date.now() / 1000);
      const sandboxId = crypto.randomBytes(16).toString("hex");
      const launchClaims = {
        aud: target.broker_id,
        jti: sandboxId,
        project: target.project,
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "compute-2g",
        repository: target.repository,
        command: "echo compute-2g-ok",
        cpus: 1,
        memory_mib: 2048,
        lease_seconds: 120,
        iat: now,
        exp: now + 120,
      };
      const launchToken = signEd25519Jws(target.keys.operator_private_pem, launchClaims, "JWT");

      // 1. Real Broker -> Real Provisioner -> Fake Runtime with 2048 MiB memory.
      const res = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
        body: { launch: launchToken },
      });
      assert.equal(res.status, 200, `Broker POST /v1/sandboxes (compute-2g) failed: ${res.text}`);
      const brokerSandboxId = res.json.sandbox_id;
      assert.match(brokerSandboxId, /^[0-9a-f]{32}$/);
      assert.equal(res.json.status, "running");

      // 2. Real Provisioner with PROVISIONER_SURFACE=nomad directly accepts a 2048 MiB signed Broker lease
      // (catching the exact `[1, 512]` Nomad pin drift bug!).
      const nomadSandboxId = crypto.randomBytes(16).toString("hex");
      const nomadLease = signEd25519Jws(
        target.keys.lease_private_pem,
        {
          aud: target.runtime_id,
          sub: nomadSandboxId,
          jti: nomadSandboxId,
          repository: target.repository,
          command: "echo nomad-2g-ok",
          cpus: 1,
          memory_mib: 2048,
          iat: now,
          exp: now + 120,
        },
        "JWT"
      );

      const nomadRes = await httpRequest(`${target.urls.provisioner_nomad}/v1/nomad/sandboxes`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.broker}` },
        body: { lease: nomadLease },
      });
      assert.equal(
        nomadRes.status,
        200,
        `Provisioner (PROVISIONER_SURFACE=nomad) rejected 2048 MiB sandbox lease: status=${nomadRes.status} body=${nomadRes.text}`
      );
      assert.equal(nomadRes.json.sandbox_id, nomadSandboxId);
      assert.equal(nomadRes.json.status, "running");

      // Verify fake runtime actually received both 2048 MiB leases (direct + nomad surface).
      const stats = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
      const directLease = stats.runtime_leases.find((l) => l.sub === brokerSandboxId);
      const nomadLeaseRec = stats.runtime_leases.find((l) => l.sub === nomadSandboxId);
      assert.equal(directLease?.memory_mib, 2048, `expected direct runtime lease 2048 MiB, got ${JSON.stringify(directLease)}`);
      assert.equal(nomadLeaseRec?.memory_mib, 2048, `expected nomad runtime lease 2048 MiB, got ${JSON.stringify(nomadLeaseRec)}`);
      assert.equal(nomadLeaseRec?.surface, "nomad");
    });
  });

  test("Broker resolves ordered grants.inference.routes per template priority", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["CAP-MODEL-ROUTE-PRIORITY-AND-POLICY"], SCENARIO, async () => {
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

      // client-strict lists routes: [baseten-zdr, anthropic-direct]
      const strictRes = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "claude",
          model_id: "claude-sonnet-4-5",
          compartment: "strict-client",
          template: "client-strict",
        },
      });
      assert.equal(strictRes.status, 200, `resolve client-strict failed: ${strictRes.text}`);
      assert.equal(strictRes.json.route_name, "baseten-zdr");

      // compute-2g lists routes: [anthropic-direct, baseten-zdr] -> anthropic-direct wins despite lower global priority
      const computeRes = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "claude",
          model_id: "claude-sonnet-4-5",
          compartment: "personal",
          template: "compute-2g",
        },
      });
      assert.equal(computeRes.status, 200, `resolve compute-2g failed: ${computeRes.text}`);
      assert.equal(computeRes.json.route_name, "anthropic-direct");
    });
  });
});
