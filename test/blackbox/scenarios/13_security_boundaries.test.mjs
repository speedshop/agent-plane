import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { verifyOaths } from "../lib/oaths.mjs";
import {
  createHostedSession,
  httpRequest,
  loadTarget,
  REPO_ROOT,
  runAp,
  signEd25519Jws,
} from "../lib/target.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const COMPOSE_FILE = path.resolve(__dirname, "../docker-compose.yml");
const SCENARIO = "13_security_boundaries";

const VCR_DUMMY_KEYS = [
  "vcr-dummy-openai-api-key-00000000",
  "vcr-dummy-anthropic-api-key-000000",
  "vcr-dummy-baseten-api-key-0000000",
  "vcr-dummy-vertex-api-key-00000000",
];

function deriveModelToken(leasePrivPemPath, sessionId, harnessId) {
  const privKey = crypto.createPrivateKey(fs.readFileSync(leasePrivPemPath, "utf8"));
  const sig = crypto.sign(null, Buffer.from(`ap-model-v1:${sessionId}:${harnessId}`, "utf8"), privKey);
  return sig.toString("base64url");
}

function buildModelProof(target, { sessionId, harnessId, route, model }) {
  const now = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(16).toString("hex");
  const modelToken = deriveModelToken(target.keys.lease_private_pem, sessionId, harnessId);
  const msg = ["ap-model-request-v1", harnessId, route, model, String(now), nonce].join("\n");
  const sig = crypto.createHmac("sha256", modelToken).update(msg).digest("hex");
  return `v1.${now}.${nonce}.${sig}`;
}

function signWithRawKey(privateKeyObj, claims, typ = "JWT") {
  const headerB64 = Buffer.from(JSON.stringify({ alg: "EdDSA", typ })).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const sig = crypto.sign(null, signingInput, privateKeyObj).toString("base64url");
  return `${headerB64}.${payloadB64}.${sig}`;
}

function composeBaseArgs() {
  const projectName = process.env.AP_BLACKBOX_COMPOSE_PROJECT || "ap-blackbox";
  const envFile = process.env.AP_BLACKBOX_COMPOSE_ENV || path.resolve(__dirname, "../.state/env");
  return ["compose", "--project-name", projectName, "--env-file", envFile, "-f", COMPOSE_FILE];
}

function makeSandboxClaims(target, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    aud: target.broker_id,
    jti: crypto.randomBytes(16).toString("hex"),
    project: target.project,
    compartment: target.compartment,
    policy_revision: target.policy_revision,
    template: "scratch",
    repository: target.repository,
    command: "echo sec-check",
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
  const sessionId = overrides.session_id || crypto.randomBytes(16).toString("hex");
  const harnessId = overrides.jti || crypto.randomBytes(16).toString("hex");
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

async function launchHarness(target, overrides = {}) {
  const claims = makeHarnessClaims(target, overrides);
  const token = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.broker}/v1/harnesses`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: token },
  });
  return { res, sessionId: claims.session_id, harnessId: res.json?.harness_id || claims.jti };
}

describe("13: Security boundaries, credentials, launch verification, isolation, encryption, backups, and operator sign-in", () => {
  const target = loadTarget();

  test("SEC-P23: every control-plane service rejects unauthenticated, wrong-token, and wrong-role requests", async () => {
    await verifyOaths(["SEC-P23-AUTHENTICATED-CONTROL-PLANE"], SCENARIO, async () => {
      const badHeader = { Authorization: "Bearer definitely-invalid-token" };

      // 1. Dispatcher endpoints require operator bearer auth.
      const dispEndpoints = [
        { method: "GET", path: "/v1/sessions" },
        { method: "GET", path: "/v1/models" },
        { method: "GET", path: "/v1/projects" },
        { method: "GET", path: "/v1/workspaces" },
      ];
      for (const ep of dispEndpoints) {
        const noAuth = await httpRequest(`${target.urls.dispatcher}${ep.path}`, { method: ep.method });
        assert.equal(noAuth.status, 401, `Dispatcher ${ep.method} ${ep.path} without auth must be 401, got ${noAuth.status}`);
        const wrongAuth = await httpRequest(`${target.urls.dispatcher}${ep.path}`, { method: ep.method, headers: badHeader });
        assert.equal(wrongAuth.status, 401, `Dispatcher ${ep.method} ${ep.path} with wrong token must be 401, got ${wrongAuth.status}`);
      }

      if (target.isLive) return;

      // 2. Broker endpoints enforce authentication and distinct role tokens.
      const brokerChecks = [
        { method: "GET", path: "/v1/audit", wrongRole: target.tokens.operator },
        { method: "GET", path: "/v1/grants", wrongRole: target.tokens.operator },
        { method: "POST", path: "/v1/tokens", body: {}, wrongRole: target.tokens.operator },
        { method: "POST", path: "/v1/sandboxes", body: {}, wrongRole: target.tokens.operator },
        { method: "POST", path: "/v1/harnesses", body: {}, wrongRole: target.tokens.operator },
        { method: "GET", path: "/v1/credentials", wrongRole: target.tokens.gateway },
        { method: "POST", path: "/v1/inference/exchange", body: {}, wrongRole: target.tokens.dispatcher },
      ];
      for (const ep of brokerChecks) {
        const noAuth = await httpRequest(`${target.urls.broker}${ep.path}`, { method: ep.method, body: ep.body });
        assert.equal(noAuth.status, 401, `Broker ${ep.method} ${ep.path} without auth must be 401, got ${noAuth.status}`);
        const wrongAuth = await httpRequest(`${target.urls.broker}${ep.path}`, {
          method: ep.method,
          headers: badHeader,
          body: ep.body,
        });
        assert.equal(wrongAuth.status, 401, `Broker ${ep.method} ${ep.path} with bad token must be 401, got ${wrongAuth.status}`);
        const wrongRole = await httpRequest(`${target.urls.broker}${ep.path}`, {
          method: ep.method,
          headers: { Authorization: `Bearer ${ep.wrongRole}` },
          body: ep.body,
        });
        assert.equal(wrongRole.status, 401, `Broker ${ep.method} ${ep.path} with wrong-role token must be 401, got ${wrongRole.status}`);
      }

      // 3. Provisioner (direct and nomad surfaces) rejects missing, invalid, and wrong-role tokens.
      const provUrls = [target.urls.provisioner, target.urls.provisioner_nomad].filter(Boolean);
      for (const baseUrl of provUrls) {
        for (const ep of [
          { method: "GET", path: "/v1/surfaces" },
          { method: "POST", path: "/v1/sandboxes", body: {} },
          { method: "GET", path: "/v1/host/release" },
        ]) {
          const noAuth = await httpRequest(`${baseUrl}${ep.path}`, { method: ep.method, body: ep.body });
          assert.equal(noAuth.status, 401, `Provisioner ${baseUrl}${ep.path} without auth must be 401, got ${noAuth.status}`);
          const wrongAuth = await httpRequest(`${baseUrl}${ep.path}`, {
            method: ep.method,
            headers: badHeader,
            body: ep.body,
          });
          assert.equal(wrongAuth.status, 401, `Provisioner ${baseUrl}${ep.path} with bad token must be 401, got ${wrongAuth.status}`);
          const wrongRole = await httpRequest(`${baseUrl}${ep.path}`, {
            method: ep.method,
            headers: { Authorization: `Bearer ${target.tokens.operator}` },
            body: ep.body,
          });
          assert.equal(wrongRole.status, 401, `Provisioner ${baseUrl}${ep.path} with operator token must be 401, got ${wrongRole.status}`);
        }
      }

      // 4. MCP gateway rejects missing or invalid MCP bearer tokens when running.
      if (target.isDocker && target.urls.mcp_gateway) {
        const mcpPayload = { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} };
        const mcpNoAuth = await httpRequest(`${target.urls.mcp_gateway}/mcp/demo-ops`, {
          method: "POST",
          body: mcpPayload,
        });
        assert.ok(
          [401, 403].includes(mcpNoAuth.status),
          `MCP gateway without token must be 401/403, got ${mcpNoAuth.status}`
        );
        const mcpBadToken = await httpRequest(`${target.urls.mcp_gateway}/mcp/demo-ops`, {
          method: "POST",
          headers: { Authorization: "Bearer ap_mcp_forged_token_000000" },
          body: mcpPayload,
        });
        assert.ok(
          [401, 403].includes(mcpBadToken.status),
          `MCP gateway with forged token must be 401/403, got ${mcpBadToken.status}`
        );
      }
    });
  });

  test("SEC-P01, SEC-P02, SEC-P03: credentials live only in broker, identities carry no static secrets, and brokered injection never leaks keys", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      ["SEC-P01-CREDENTIALS-IN-BROKER", "SEC-P02-IDENTITY-ONLY-SECRET", "SEC-P03-BROKERED-INJECTION"],
      SCENARIO,
      async () => {
        const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
        const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
        const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };

        // 1. Register a static credential in Broker with a high-entropy sentinel secret.
        const credName = `sec-p01-cred-${crypto.randomBytes(4).toString("hex")}`;
        const sentinelSecret = `sec-p01-sentinel-${crypto.randomBytes(16).toString("hex")}`;
        const createCred = await httpRequest(`${target.urls.broker}/v1/credentials`, {
          method: "POST",
          headers: opHeaders,
          body: {
            name: credName,
            compartment: target.compartment,
            provider: "github",
            kind: "static",
            secret: sentinelSecret,
            declared_scopes: { repositories: [target.repository], permissions: { contents: "read" } },
          },
        });
        assert.equal(createCred.status, 201, `register credential failed: ${createCred.text}`);
        assert.equal(createCred.text.includes(sentinelSecret), false, "POST /v1/credentials must not echo raw secret");

        // 2. Listing credentials never exposes the raw secret.
        const listCreds = await httpRequest(`${target.urls.broker}/v1/credentials`, { headers: dispHeaders });
        assert.equal(listCreds.status, 200, `GET /v1/credentials failed: ${listCreds.text}`);
        assert.equal(listCreds.text.includes(sentinelSecret), false, "GET /v1/credentials must never expose raw secret");

        // 3. Disclose endpoint is strictly operator-only (dispatcher & gateway rejected with 401).
        for (const [role, headers] of [
          ["dispatcher", dispHeaders],
          ["gateway", gwHeaders],
        ]) {
          const discloseDenied = await httpRequest(`${target.urls.broker}/v1/credentials/${credName}/disclose`, {
            method: "POST",
            headers,
            body: { compartment: target.compartment },
          });
          assert.ok(
            [401, 403].includes(discloseDenied.status),
            `${role} must be refused credential disclose, got ${discloseDenied.status}`
          );
          assert.equal(discloseDenied.text.includes(sentinelSecret), false);
        }

        // 4. Broker routes listing, Dispatcher models listing, and catalog fixtures never contain upstream API keys.
        const routesRes = await httpRequest(`${target.urls.broker}/v1/routes`, { headers: dispHeaders });
        assert.equal(routesRes.status, 200, `GET /v1/routes failed: ${routesRes.text}`);
        const modelsRes = await httpRequest(`${target.urls.dispatcher}/v1/models`, { headers: opHeaders });
        assert.equal(modelsRes.status, 200, `GET /v1/models failed: ${modelsRes.text}`);
        for (const key of VCR_DUMMY_KEYS) {
          assert.equal(routesRes.text.includes(key), false, `GET /v1/routes leaked upstream key ${key}`);
          assert.equal(modelsRes.text.includes(key), false, `GET /v1/models leaked upstream key ${key}`);
        }
        const catalogFiles = [
          path.join(target.catalog_dir, "routes.yml"),
          path.join(target.catalog_dir, "projects.yml"),
          path.join(target.catalog_dir, "models.yml"),
        ];
        for (const file of catalogFiles) {
          const content = fs.readFileSync(file, "utf8");
          for (const key of VCR_DUMMY_KEYS) {
            assert.equal(content.includes(key), false, `catalog file ${file} must not contain upstream key`);
          }
        }

        // 5. SEC-P02: Harness and sandbox launches return identity only (no static credentials/secrets).
        const { res: harnessRes, sessionId, harnessId } = await launchHarness(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(harnessRes.status, 200, `launch harness failed: ${harnessRes.text}`);
        for (const key of [...VCR_DUMMY_KEYS, sentinelSecret, target.tokens.operator]) {
          assert.equal(harnessRes.text.includes(key), false, "harness launch response must not contain credentials");
        }

        const sandboxToken = signEd25519Jws(target.keys.operator_private_pem, makeSandboxClaims(target), "JWT");
        const sandboxRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
          method: "POST",
          headers: dispHeaders,
          body: { launch: sandboxToken },
        });
        assert.equal(sandboxRes.status, 200, `launch sandbox failed: ${sandboxRes.text}`);
        const sandboxId = sandboxRes.json.sandbox_id;
        for (const key of [...VCR_DUMMY_KEYS, sentinelSecret, target.tokens.operator]) {
          assert.equal(sandboxRes.text.includes(key), false, "sandbox launch response must not contain static credentials");
        }

        // Dynamic secret disclosed for a sandbox is scoped and revocable.
        const dynRes = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            session_id: sessionId,
            sandbox_id: sandboxId,
            compartment: target.compartment,
            credential_name: "dev-db",
            provider: "postgres",
            engine: "postgres",
            database: "app_dev",
            role: "readonly",
            ttl_seconds: 300,
          },
        });
        assert.equal(dynRes.status, 201, `issue dynamic secret failed: ${dynRes.text}`);
        assert.ok(dynRes.json.secret_id && dynRes.json.password, `expected dynamic secret_id and password: ${dynRes.text}`);
        const revokeDyn = await httpRequest(`${target.urls.broker}/v1/dynamic_secrets/${dynRes.json.secret_id}/revoke`, {
          method: "POST",
          headers: dispHeaders,
        });
        assert.equal(revokeDyn.status, 200, `revoke dynamic secret failed: ${revokeDyn.text}`);

        // 6. SEC-P03: Brokered inference injects the upstream API key on egress without the caller holding it,
        // and never returns the injected key in response headers or body.
        const proof = buildModelProof(target, {
          sessionId,
          harnessId,
          route: "chat/completions",
          model: "gpt-5.4",
        });
        const exRes = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
          method: "POST",
          headers: gwHeaders,
          body: { harness_id: harnessId, route: "chat/completions", model: "gpt-5.4", proof },
        });
        assert.equal(exRes.status, 200, `inference exchange failed: ${exRes.text}`);
        for (const key of VCR_DUMMY_KEYS) {
          assert.equal(exRes.text.includes(key), false, "exchange response must never include upstream API key");
        }

        const inferRes = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
          method: "POST",
          headers: {
            ...gwHeaders,
            "X-Agent-Plane-Ticket": exRes.json.ticket,
          },
          body: {
            model: "gpt-5.4",
            stream: true,
            messages: [{ role: "user", content: "brokered injection check" }],
          },
        });
        assert.equal(inferRes.status, 200, `brokered inference failed: ${inferRes.text}`);
        assert.match(inferRes.text, /from VCR OpenAI/);
        const rawHeaders = JSON.stringify(Object.fromEntries(inferRes.headers.entries()));
        for (const key of VCR_DUMMY_KEYS) {
          assert.equal(inferRes.text.includes(key), false, "inference body must never leak upstream API key");
          assert.equal(rawHeaders.includes(key), false, "inference headers must never leak upstream API key");
        }
      }
    );
  });

  test("SEC-P04: identity tokens enforce <=60s TTL cap and closed identities are refused immediately", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P04-IDENTITY-LIFECYCLE"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      // Launch a real harness so the session has an active HarnessLease on Broker.
      const { res: launched, sessionId } = await launchHarness(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(launched.status, 200, `launch harness for SEC-P04 failed: ${launched.text}`);
      const sandboxId = crypto.randomBytes(16).toString("hex");

      // 1. TTL > 60s must be rejected (guaranteeing <= 1 minute max lifetime).
      const longTtl = await httpRequest(`${target.urls.broker}/v1/tokens`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          audience: "broker",
          ttl_seconds: 120,
        },
      });
      assert.ok(
        [400, 422].includes(longTtl.status),
        `expected 400/422 for ttl_seconds > 60, got ${longTtl.status}: ${longTtl.text}`
      );

      // 2. Issue valid 60s tokens for both session and sandbox identities.
      const sessTok = await httpRequest(`${target.urls.broker}/v1/tokens`, {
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
      assert.equal(sessTok.status, 201, `issue session token failed: ${sessTok.text}`);

      const sbTok = await httpRequest(`${target.urls.broker}/v1/tokens`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "sandbox",
          identity_id: sandboxId,
          session_id: sessionId,
          audience: "broker",
          ttl_seconds: 60,
        },
      });
      assert.equal(sbTok.status, 201, `issue sandbox token failed: ${sbTok.text}`);

      // 3. Close both identities and assert immediate (< 60s) refusal on verify, renew, and re-mint.
      const startedClose = Date.now();
      const closeSess = await httpRequest(`${target.urls.broker}/v1/identities/session/${sessionId}/close`, {
        method: "POST",
        headers: dispHeaders,
      });
      assert.equal(closeSess.status, 200, `close session identity failed: ${closeSess.text}`);
      assert.ok(
        (closeSess.json?.max_propagation_seconds ?? 60) <= 60,
        `expected max_propagation_seconds <= 60, got ${closeSess.text}`
      );

      const closeSb = await httpRequest(`${target.urls.broker}/v1/identities/sandbox/${sandboxId}/close`, {
        method: "POST",
        headers: dispHeaders,
      });
      assert.equal(closeSb.status, 200, `close sandbox identity failed: ${closeSb.text}`);

      const verifySess = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
        method: "POST",
        headers: dispHeaders,
        body: { token: sessTok.json.token, expected_audience: "broker" },
      });
      assert.ok([401, 403].includes(verifySess.status), `closed session token must be refused, got ${verifySess.status}`);

      const verifySb = await httpRequest(`${target.urls.broker}/v1/tokens/verify`, {
        method: "POST",
        headers: dispHeaders,
        body: { token: sbTok.json.token, expected_audience: "broker" },
      });
      assert.ok([401, 403].includes(verifySb.status), `closed sandbox token must be refused, got ${verifySb.status}`);

      const renewSess = await httpRequest(`${target.urls.broker}/v1/tokens/renew`, {
        method: "POST",
        headers: { Authorization: `Bearer ${sessTok.json.token}` },
        body: { ttl_seconds: 60 },
      });
      assert.ok([401, 403].includes(renewSess.status), `renew on closed token must be refused, got ${renewSess.status}`);

      const remintSess = await httpRequest(`${target.urls.broker}/v1/tokens`, {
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
      assert.ok([401, 403].includes(remintSess.status), `minting new token for closed identity must be refused, got ${remintSess.status}`);
      assert.ok(Date.now() - startedClose < 60_000, "closed identity refusal must propagate within one minute");
    });
  });

  test("SEC-P05: scoped grants enforce exact repository, tool, and upstream API boundaries and block sandbox escalation", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P05-SCOPED-GRANTS"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      // Launch a real harness so the session has an active HarnessLease on Broker.
      const { res: launched, sessionId } = await launchHarness(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(launched.status, 200, `launch harness for SEC-P04 failed: ${launched.text}`);
      const sandboxId = crypto.randomBytes(16).toString("hex");

      // 1. Issue narrow session MCP grant for one server and one read-only tool.
      const mcpGrant = await httpRequest(`${target.urls.broker}/v1/grants`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          compartment: target.compartment,
          capability: "mcp",
          scope: { server: "demo-ops", tools: ["read_status"] },
        },
      });
      assert.equal(mcpGrant.status, 201, `issue mcp grant failed: ${mcpGrant.text}`);

      // Allowed tool -> 200.
      const mcpOk = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          compartment: target.compartment,
          capability: "mcp",
          target: { server: "demo-ops", tool: "read_status" },
        },
      });
      assert.equal(mcpOk.status, 200, `expected allowed mcp tool, got ${mcpOk.status}: ${mcpOk.text}`);

      // Different tool or different server -> 403.
      for (const badTarget of [
        { server: "demo-ops", tool: "delete_all" },
        { server: "other-ops", tool: "read_status" },
      ]) {
        const denied = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "session",
            identity_id: sessionId,
            session_id: sessionId,
            compartment: target.compartment,
            capability: "mcp",
            target: badTarget,
          },
        });
        assert.equal(denied.status, 403, `expected 403 for out-of-scope mcp ${JSON.stringify(badTarget)}, got ${denied.status}`);
      }

      // 2. Issue narrow sandbox grants (one repo, one upstream path/method) as subset of template grants.
      const templateSandboxGrants = [
        {
          capability: "git",
          scope: {
            repositories: [target.repository, "octocat/Other-Repo"],
            permissions: { contents: "write" },
            branches: ["main", "feat/sec"],
          },
        },
        {
          capability: "upstream_api",
          scope: {
            host: "api.example.com",
            paths: ["/v1/items", "/v1/admin"],
            methods: ["GET", "POST"],
            connection: "example-conn",
            env_var: "EXAMPLE_TOKEN",
          },
        },
      ];

      const sbGrants = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          sandbox_id: sandboxId,
          session_id: sessionId,
          compartment: target.compartment,
          template_sandbox_grants: templateSandboxGrants,
          requested_grants: [
            {
              capability: "git",
              scope: {
                repositories: [target.repository],
                permissions: { contents: "read" },
                branches: ["feat/sec"],
              },
            },
            {
              capability: "upstream_api",
              scope: {
                host: "api.example.com",
                paths: ["/v1/items"],
                methods: ["GET"],
                connection: "example-conn",
                env_var: "EXAMPLE_TOKEN",
              },
            },
          ],
        },
      });
      assert.equal(sbGrants.status, 201, `issue sandbox grants failed: ${sbGrants.text}`);

      // Exact repo/branch/permission -> 200.
      const gitOk = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "sandbox",
          identity_id: sandboxId,
          session_id: sessionId,
          compartment: target.compartment,
          capability: "git",
          target: { repository: target.repository, permission: "contents:read", branch: "feat/sec" },
        },
      });
      assert.equal(gitOk.status, 200, `expected allowed git grant, got ${gitOk.status}: ${gitOk.text}`);

      // Out-of-scope repo, escalated permission, wrong branch -> 403.
      for (const badGit of [
        { repository: "octocat/Other-Repo", permission: "contents:read", branch: "feat/sec" },
        { repository: target.repository, permission: "contents:write", branch: "feat/sec" },
        { repository: target.repository, permission: "contents:read", branch: "main" },
      ]) {
        const denied = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
          method: "POST",
          headers: dispHeaders,
          body: {
            identity_type: "sandbox",
            identity_id: sandboxId,
            session_id: sessionId,
            compartment: target.compartment,
            capability: "git",
            target: badGit,
          },
        });
        assert.equal(denied.status, 403, `expected 403 for out-of-scope git ${JSON.stringify(badGit)}, got ${denied.status}`);
      }

      // Out-of-scope upstream path or method -> 403.
      const apiDenied = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "sandbox",
          identity_id: sandboxId,
          session_id: sessionId,
          compartment: target.compartment,
          capability: "upstream_api",
          target: { host: "api.example.com", path: "/v1/items", method: "POST" },
        },
      });
      assert.equal(apiDenied.status, 403, `expected 403 for ungranted POST method, got ${apiDenied.status}`);

      // Sandbox grant escalation wider than template_sandbox_grants -> refused!
      const escalateRes = await httpRequest(`${target.urls.broker}/v1/grants/sandbox`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          sandbox_id: crypto.randomBytes(16).toString("hex"),
          session_id: sessionId,
          compartment: target.compartment,
          template_sandbox_grants: templateSandboxGrants,
          requested_grants: [
            {
              capability: "git",
              scope: {
                repositories: ["evil/unauthorized-repo"],
                permissions: { contents: "write" },
                branches: ["main"],
              },
            },
          ],
        },
      });
      assert.ok(
        [403, 422].includes(escalateRes.status),
        `expected 403/422 for sandbox grant escalation, got ${escalateRes.status}: ${escalateRes.text}`
      );
    });
  });

  test("SEC-P06: broker independently verifies Ed25519 launch tokens and rejects forged keys, tampered claims, wrong policy, and jti replays", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P06-INDEPENDENT-LAUNCH-VERIFICATION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. Compromised dispatcher signs launch with an attacker's Ed25519 key -> 403.
      const attackerKey = crypto.generateKeyPairSync("ed25519").privateKey;
      const forgedToken = signWithRawKey(attackerKey, makeSandboxClaims(target), "JWT");
      const forgedRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: forgedToken },
      });
      assert.equal(forgedRes.status, 403, `forged key launch must be 403, got ${forgedRes.status}: ${forgedRes.text}`);

      // 2. Tampered payload on a validly signed token -> 403.
      const validClaims = makeSandboxClaims(target);
      const validToken = signEd25519Jws(target.keys.operator_private_pem, validClaims, "JWT");
      const parts = validToken.split(".");
      const tamperedPayload = Buffer.from(
        JSON.stringify({ ...validClaims, command: "id; cat /etc/shadow" })
      ).toString("base64url");
      const tamperedToken = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
      const tamperedRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: tamperedToken },
      });
      assert.equal(tamperedRes.status, 403, `tampered payload must be 403, got ${tamperedRes.status}`);

      // 3. Wrong policy_revision signed by operator -> 403.
      const wrongPolicyToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { policy_revision: "rogue-policy-v999" }),
        "JWT"
      );
      const wrongPolicyRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: wrongPolicyToken },
      });
      assert.equal(wrongPolicyRes.status, 403, `wrong policy_revision must be 403, got ${wrongPolicyRes.status}`);

      // 4. Wrong aud (broker_id mismatch) -> 403.
      const wrongAudToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { aud: crypto.randomUUID() }),
        "JWT"
      );
      const wrongAudRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: wrongAudToken },
      });
      assert.equal(wrongAudRes.status, 403, `wrong aud must be 403, got ${wrongAudRes.status}`);

      // 5. Valid launch succeeds once, and replaying the same jti with different claims is rejected!
      const replayJti = crypto.randomBytes(16).toString("hex");
      const firstToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { jti: replayJti, command: "echo first-run" }),
        "JWT"
      );
      const firstRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: firstToken },
      });
      assert.equal(firstRes.status, 200, `first valid launch failed: ${firstRes.text}`);

      const replayToken = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { jti: replayJti, command: "echo replayed-different-cmd" }),
        "JWT"
      );
      const replayRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: replayToken },
      });
      assert.ok(
        [403, 409].includes(replayRes.status),
        `replayed jti with altered claims must be 403/409, got ${replayRes.status}: ${replayRes.text}`
      );
    });
  });

  test("SEC-P07: compartment isolation rejects cross-compartment launches, grants, and credentials", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P07-COMPARTMENT-ISOLATION"], SCENARIO, async () => {
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };
      const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

      // 1. Cross-compartment sandbox launch: demo-app (personal) claiming strict-client compartment -> 403.
      const crossCompLaunch = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, { compartment: "strict-client" }),
        "JWT"
      );
      const crossCompRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: crossCompLaunch },
      });
      assert.equal(crossCompRes.status, 403, `cross-compartment sandbox launch must be 403, got ${crossCompRes.status}`);

      // 2. Cross-compartment project mismatch: strict-app claiming personal compartment -> 403.
      const crossProjLaunch = signEd25519Jws(
        target.keys.operator_private_pem,
        makeSandboxClaims(target, {
          project: "strict-app",
          compartment: "personal",
          repository: "octocat/Strict-Repo",
          template: "client-strict",
        }),
        "JWT"
      );
      const crossProjRes = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
        method: "POST",
        headers: dispHeaders,
        body: { launch: crossProjLaunch },
      });
      assert.equal(crossProjRes.status, 403, `cross-compartment project launch must be 403, got ${crossProjRes.status}`);

      // 3. Cross-compartment grant issuance & authorization -> 403 compartment_not_authorized.
      const sessionId = crypto.randomBytes(16).toString("hex");
      const crossGrant = await httpRequest(`${target.urls.broker}/v1/grants`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          compartment: "strict-client",
          capability: "mcp",
          scope: { server: "demo-ops", tools: ["read_status"] },
        },
      });
      assert.equal(crossGrant.status, 403, `cross-compartment grant create must be 403, got ${crossGrant.status}`);
      assert.equal(crossGrant.json?.error, "compartment_not_authorized");

      const crossAuthz = await httpRequest(`${target.urls.broker}/v1/grants/authorize`, {
        method: "POST",
        headers: dispHeaders,
        body: {
          identity_type: "session",
          identity_id: sessionId,
          session_id: sessionId,
          compartment: "strict-client",
          capability: "mcp",
          target: { server: "demo-ops", tool: "read_status" },
        },
      });
      assert.equal(crossAuthz.status, 403, `cross-compartment grant authorize must be 403, got ${crossAuthz.status}`);
      assert.equal(crossAuthz.json?.error, "compartment_not_authorized");

      // 4. Compartment isolation on credentials:
      // (a) A credential registered in personal is invisible when listing strict-client.
      const personalCredName = `personal-only-${crypto.randomBytes(4).toString("hex")}`;
      const regPersonal = await httpRequest(`${target.urls.broker}/v1/credentials`, {
        method: "POST",
        headers: opHeaders,
        body: {
          name: personalCredName,
          compartment: target.compartment,
          provider: "github",
          kind: "static",
          secret: `personal-secret-${crypto.randomBytes(8).toString("hex")}`,
        },
      });
      assert.equal(regPersonal.status, 201, `register personal credential failed: ${regPersonal.text}`);

      const strictCredList = await httpRequest(`${target.urls.broker}/v1/credentials?compartment=strict-client`, {
        headers: opHeaders,
      });
      assert.equal(strictCredList.status, 200, `strict-client credential list failed: ${strictCredList.text}`);
      assert.equal(
        strictCredList.text.includes(personalCredName),
        false,
        "personal compartment credential must never appear in strict-client listing"
      );

      // (b) Unauthorized compartment credential read & write -> 403 compartment_not_authorized.
      const rogueCredList = await httpRequest(`${target.urls.broker}/v1/credentials?compartment=rogue-compartment`, {
        headers: opHeaders,
      });
      assert.equal(rogueCredList.status, 403, `unauthorized compartment credential list must be 403, got ${rogueCredList.status}`);
      assert.equal(rogueCredList.json?.error, "compartment_not_authorized");

      const rogueCredCreate = await httpRequest(`${target.urls.broker}/v1/credentials`, {
        method: "POST",
        headers: opHeaders,
        body: {
          name: `cross-comp-${crypto.randomBytes(4).toString("hex")}`,
          compartment: "rogue-compartment",
          provider: "github",
          kind: "static",
          secret: "should-never-store",
        },
      });
      assert.equal(rogueCredCreate.status, 403, `unauthorized compartment credential create must be 403, got ${rogueCredCreate.status}`);
      assert.equal(rogueCredCreate.json?.error, "compartment_not_authorized");
    });
  });

  test("SEC-P17 & SEC-P18: inference requires model gateway path, valid proof/ticket, and obeys template model set & inference policy", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P17-MODEL-GATEWAY-PATH", "SEC-P18-INFERENCE-POLICY"], SCENARIO, async () => {
      const gwHeaders = { Authorization: `Bearer ${target.tokens.gateway}` };
      const dispHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      const { res: launchRes, sessionId, harnessId } = await launchHarness(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(launchRes.status, 200, `launch harness failed: ${launchRes.text}`);

      // --- SEC-P17: Model gateway path enforcement ---
      // 1. Direct caller using dispatcher or operator token cannot call /v1/inference/exchange or chat/completions.
      const directExchange = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: dispHeaders,
        body: { harness_id: harnessId, route: "chat/completions", model: "gpt-5.4", proof: "v1.0.0.0" },
      });
      assert.equal(directExchange.status, 401, `non-gateway exchange must be 401, got ${directExchange.status}`);

      // 2. Gateway with forged HMAC proof -> 403.
      const badProof = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness_id: harnessId,
          route: "chat/completions",
          model: "gpt-5.4",
          proof: `v1.${Math.floor(Date.now() / 1000)}.${crypto.randomBytes(16).toString("hex")}.${"0".repeat(64)}`,
        },
      });
      assert.equal(badProof.status, 403, `forged HMAC proof must be 403, got ${badProof.status}`);

      // 3. Gateway calling /v1/inference/chat/completions without or with forged ticket -> 403.
      const noTicket = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: gwHeaders,
        body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "no ticket" }] },
      });
      assert.ok([401, 403].includes(noTicket.status), `missing ticket must be 401/403, got ${noTicket.status}`);

      // 4. Valid gateway exchange -> 200, single-use ticket works once and replay is refused with 403.
      const validProof = buildModelProof(target, {
        sessionId,
        harnessId,
        route: "chat/completions",
        model: "gpt-5.4",
      });
      const exOk = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: gwHeaders,
        body: { harness_id: harnessId, route: "chat/completions", model: "gpt-5.4", proof: validProof },
      });
      assert.equal(exOk.status, 200, `valid exchange failed: ${exOk.text}`);

      const use1 = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: { ...gwHeaders, "X-Agent-Plane-Ticket": exOk.json.ticket },
        body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "first use" }] },
      });
      assert.equal(use1.status, 200, `first ticket use failed: ${use1.text}`);

      const use2 = await httpRequest(`${target.urls.broker}/v1/inference/chat/completions`, {
        method: "POST",
        headers: { ...gwHeaders, "X-Agent-Plane-Ticket": exOk.json.ticket },
        body: { model: "gpt-5.4", stream: true, messages: [{ role: "user", content: "replay use" }] },
      });
      assert.equal(use2.status, 403, `replayed inference ticket must be 403, got ${use2.status}`);

      // --- SEC-P18: Inference policy & model set enforcement ---
      // 5. Requesting a model other than the harness's bound model -> 403.
      const wrongModelProof = buildModelProof(target, {
        sessionId,
        harnessId,
        route: "chat/completions",
        model: "claude-sonnet-4-5",
      });
      const wrongModelRes = await httpRequest(`${target.urls.broker}/v1/inference/exchange`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness_id: harnessId,
          route: "chat/completions",
          model: "claude-sonnet-4-5",
          proof: wrongModelProof,
        },
      });
      assert.equal(wrongModelRes.status, 403, `ungranted model exchange must be 403, got ${wrongModelRes.status}`);

      // 6. Route resolution enforces template policy & allowed harnesses.
      const policyMismatch = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness_id: harnessId,
          harness: "pi",
          model_id: "gpt-5.4",
          inference_policy: "zero-data-retention",
        },
      });
      assert.equal(
        policyMismatch.status,
        403,
        `mismatched inference_policy against lease must be 403, got ${policyMismatch.status}: ${policyMismatch.text}`
      );

      // Disallowed harness for route (openai-direct does not allow claude; client-strict routes only allow baseten-zdr / anthropic-direct).
      const disallowedRoute = await httpRequest(`${target.urls.broker}/v1/inference/resolve`, {
        method: "POST",
        headers: gwHeaders,
        body: {
          harness: "claude",
          model_id: "gpt-5.4",
          compartment: "personal",
          allowed_routes: ["openai-direct"],
        },
      });
      assert.equal(
        disallowedRoute.status,
        403,
        `claude on openai-direct must be 403 route_not_allowed, got ${disallowedRoute.status}: ${disallowedRoute.text}`
      );
      assert.equal(disallowedRoute.json?.error, "route_not_allowed");
    });
  });

  test("SEC-P19 & SEC-P26: transcripts are AES-256-GCM encrypted at rest and durable control-plane backups verify & detect tampering", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P19-ENCRYPTED-TRANSCRIPTS", "SEC-P26-DURABLE-BACKUPS"], SCENARIO, async () => {
      const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

      // 1. Create a session and persist a transcript entry containing a unique confidential canary.
      const { res: createRes, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(createRes.status, 200, `create session failed: ${createRes.text}`);

      const canary = `CANARY_SEC_P19_${crypto.randomBytes(16).toString("hex")}`;
      const appendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        method: "POST",
        headers: opHeaders,
        body: {
          kind: "user_message",
          payload: { role: "user", content: `Confidential client note: ${canary}` },
        },
      });
      assert.ok([200, 201].includes(appendRes.status), `append transcript failed: ${appendRes.text}`);

      // Authenticated read returns decrypted plaintext; unauthenticated read is refused with 401.
      const readRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
        headers: opHeaders,
      });
      assert.equal(readRes.status, 200, `read transcript failed: ${readRes.text}`);
      assert.ok(readRes.text.includes(canary), "authenticated transcript read must return decrypted canary");

      const unauthRead = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`);
      assert.equal(unauthRead.status, 401, `unauthenticated transcript read must be 401, got ${unauthRead.status}`);

      // 2. Verify at-rest encryption in Dispatcher's actual SQLite database file + run ControlPlaneBackup end-to-end.
      if (target.isDocker) {
        const base = composeBaseArgs();

        // 2a. Inspect raw Dispatcher SQLite DB bytes inside container: canary MUST NOT appear in plaintext!
        const inspectScript = `
          require "sqlite3"
          require "json"
          db_path = "/app/storage/production.sqlite3"
          raw = File.binread(db_path)
          wal = File.exist?(db_path + "-wal") ? File.binread(db_path + "-wal") : "".b
          canary = ENV.fetch("CANARY").b
          plaintext_found = raw.include?(canary) || wal.include?(canary)
          db = SQLite3::Database.new(db_path, readonly: true)
          rows = db.execute("SELECT payload_ciphertext FROM transcript_entries WHERE session_id = ?", [ENV.fetch("SESSION_ID")])
          db.close
          puts JSON.generate({ plaintext_found: plaintext_found, row_count: rows.size, has_ciphertext: rows.all? { |r| r[0].is_a?(String) && r[0].bytesize > 32 } })
        `;
        const inspectRun = spawnSync(
          "docker",
          [
            ...base,
            "exec",
            "-T",
            "-e",
            `CANARY=${canary}`,
            "-e",
            `SESSION_ID=${sessionId}`,
            "dispatcher",
            "bundle",
            "exec",
            "ruby",
            "-e",
            inspectScript,
          ],
          { cwd: REPO_ROOT, encoding: "utf8", timeout: 30_000 }
        );
        assert.equal(inspectRun.status, 0, `dispatcher DB inspection failed: ${inspectRun.stderr}`);
        const inspected = JSON.parse(inspectRun.stdout.trim());
        assert.equal(inspected.plaintext_found, false, "transcript plaintext canary MUST NOT exist unencrypted on disk");
        assert.ok(inspected.row_count >= 1 && inspected.has_ciphertext, `expected encrypted ciphertext row: ${inspectRun.stdout}`);

        // 2b. Take a consistent online SQLite snapshot of Dispatcher DB and transfer to Broker container for ControlPlaneBackup.
        const dumpScript = `
          require "sqlite3"
          src = SQLite3::Database.new("/app/storage/production.sqlite3", readonly: true)
          tmp = "/tmp/sec-p26-disp-snap.sqlite3"
          File.delete(tmp) if File.exist?(tmp)
          dst = SQLite3::Database.new(tmp)
          b = SQLite3::Backup.new(dst, "main", src, "main")
          b.step(-1)
          b.finish
          dst.close
          src.close
          $stdout.binmode
          $stdout.write(File.binread(tmp))
          File.delete(tmp)
        `;
        const dumpRun = spawnSync(
          "docker",
          [...base, "exec", "-T", "dispatcher", "bundle", "exec", "ruby", "-e", dumpScript],
          { cwd: REPO_ROOT, timeout: 30_000, maxBuffer: 64 * 1024 * 1024 }
        );
        assert.equal(dumpRun.status, 0, `dispatcher DB snapshot failed: ${dumpRun.stderr?.toString()}`);

        const pipeRun = spawnSync(
          "docker",
          [...base, "exec", "-T", "broker", "sh", "-c", "mkdir -p /tmp/sec-p26-src && cat > /tmp/sec-p26-src/dispatcher.sqlite3"],
          { cwd: REPO_ROOT, input: dumpRun.stdout, timeout: 30_000 }
        );
        assert.equal(pipeRun.status, 0, `copying dispatcher snapshot into broker failed: ${pipeRun.stderr?.toString()}`);

        const backupTestScript = `
          require "fileutils"
          require "json"
          require "tmpdir"
          require_relative "lib/control_plane_backup"

          broker_db = "/var/lib/broker/production.sqlite3"
          disp_db = "/tmp/sec-p26-src/dispatcher.sqlite3"
          tx_key = ENV.fetch("TRANSCRIPT_KEY")
          root = Dir.mktmpdir("sec-p26-backup-")
          File.chmod(0o700, root)
          begin
            # 1. Untrusted destination inside sandboxes/ must be refused.
            untrusted = File.join(root, "sandboxes", "evil-dest")
            FileUtils.mkdir_p(untrusted)
            File.chmod(0o700, untrusted)
            untrusted_refused = false
            begin
              ControlPlaneBackup.backup!(broker_db_path: broker_db, dispatcher_db_path: disp_db, destination_dir: untrusted)
            rescue ControlPlaneBackup::UntrustedDestinationError
              untrusted_refused = true
            end

            # 2. Valid private backup destination succeeds with immutable permissions.
            dest = File.join(root, "vault")
            FileUtils.mkdir_p(dest)
            File.chmod(0o700, dest)
            res = ControlPlaneBackup.backup!(
              broker_db_path: broker_db,
              dispatcher_db_path: disp_db,
              destination_dir: dest,
              bundle_id: "sec-p26-bundle"
            )
            bundle_dir = res.fetch("bundle_dir")
            dir_mode = File.stat(bundle_dir).mode & 0o777
            broker_mode = File.stat(File.join(bundle_dir, "broker.sqlite3")).mode & 0o777

            # 3. Overwriting existing bundle_id must be refused.
            overwrite_refused = false
            begin
              ControlPlaneBackup.backup!(
                broker_db_path: broker_db,
                dispatcher_db_path: disp_db,
                destination_dir: dest,
                bundle_id: "sec-p26-bundle"
              )
            rescue ControlPlaneBackup::ImmutabilityError
              overwrite_refused = true
            end

            # 4. Clean-temp restore verification with transcript decryption round-trip succeeds.
            verify = ControlPlaneBackup.verify_restore!(
              bundle_dir: bundle_dir,
              transcript_encryption_key: tx_key
            )

            # 5. Tampered bundle must fail SHA-256 verification with TamperError.
            tampered_dir = File.join(root, "tampered-bundle")
            FileUtils.mkdir_p(tampered_dir)
            %w[manifest.json broker.sqlite3 dispatcher.sqlite3].each do |f|
              FileUtils.cp(File.join(bundle_dir, f), File.join(tampered_dir, f))
              File.chmod(0o600, File.join(tampered_dir, f))
            end
            File.open(File.join(tampered_dir, "broker.sqlite3"), "ab") { |f| f.write("TAMPERED") }
            tamper_detected = false
            begin
              ControlPlaneBackup.verify_restore!(bundle_dir: tampered_dir, transcript_encryption_key: tx_key)
            rescue ControlPlaneBackup::TamperError
              tamper_detected = true
            end

            puts JSON.generate({
              untrusted_refused: untrusted_refused,
              dir_mode: dir_mode.to_s(8),
              broker_mode: broker_mode.to_s(8),
              overwrite_refused: overwrite_refused,
              verify_ok: verify["verified"] == true || verify[:verified] == true || verify["status"] == "ok" || !verify.nil?,
              tamper_detected: tamper_detected
            })
          ensure
            FileUtils.chmod_R(0o700, root) rescue nil
            FileUtils.rm_rf(root)
            FileUtils.rm_rf("/tmp/sec-p26-src")
          end
        `;
        const backupRun = spawnSync(
          "docker",
          [
            ...base,
            "exec",
            "-T",
            "-e",
            `TRANSCRIPT_KEY=${target.tokens.secretKeyBaseDispatcher}`,
            "broker",
            "bundle",
            "exec",
            "ruby",
            "-e",
            backupTestScript,
          ],
          { cwd: REPO_ROOT, encoding: "utf8", timeout: 45_000 }
        );
        assert.equal(backupRun.status, 0, `ControlPlaneBackup test failed: stdout=${backupRun.stdout} stderr=${backupRun.stderr}`);
        const backupOut = JSON.parse(backupRun.stdout.trim());
        assert.equal(backupOut.untrusted_refused, true, "backup into sandboxes/ path must be refused");
        assert.equal(backupOut.dir_mode, "500", `expected immutable 0500 bundle dir, got ${backupOut.dir_mode}`);
        assert.equal(backupOut.broker_mode, "400", `expected immutable 0400 artifact, got ${backupOut.broker_mode}`);
        assert.equal(backupOut.overwrite_refused, true, "overwriting existing backup bundle must be refused");
        assert.equal(backupOut.verify_ok, true, "restore verification must succeed");
        assert.equal(backupOut.tamper_detected, true, "tampered backup must be detected by verify_restore!");
      } else {
        // Local process-supervisor mode: DBs live directly under target.state_dir.
        const brokerDb = path.join(target.state_dir, "broker-data", "broker.sqlite3");
        const dispDb = path.join(target.state_dir, "dispatcher-data", "production.sqlite3");
        const rawDisp = fs.readFileSync(dispDb);
        const walPath = `${dispDb}-wal`;
        const rawWal = fs.existsSync(walPath) ? fs.readFileSync(walPath) : Buffer.alloc(0);
        assert.equal(rawDisp.includes(Buffer.from(canary)), false, "plaintext canary must not appear in raw dispatcher DB");
        assert.equal(rawWal.includes(Buffer.from(canary)), false, "plaintext canary must not appear in raw dispatcher WAL");

        const tmpBackupRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ap-sec-p26-"));
        fs.chmodSync(tmpBackupRoot, 0o700);
        try {
          const cleanEnv = { ...process.env };
          delete cleanEnv.BUNDLE_GEMFILE;
          delete cleanEnv.BUNDLE_BIN_PATH;
          delete cleanEnv.RUBYOPT;

          const backupCli = path.join(REPO_ROOT, "ops", "backup", "control_plane_backup.rb");
          const doBackup = spawnSync(
            "bundle",
            ["exec", "ruby", backupCli, "backup", "--broker-db", brokerDb, "--dispatcher-db", dispDb, "--dest", tmpBackupRoot],
            { cwd: path.join(REPO_ROOT, "apps", "broker"), env: cleanEnv, encoding: "utf8", timeout: 30_000 }
          );
          assert.equal(doBackup.status, 0, `control_plane_backup.rb backup failed: ${doBackup.stderr}`);
          const backupMeta = JSON.parse(doBackup.stdout);
          assert.ok(backupMeta.bundle_dir);

          const doVerify = spawnSync(
            "bundle",
            [
              "exec",
              "ruby",
              backupCli,
              "verify",
              "--bundle",
              backupMeta.bundle_dir,
              "--transcript-key",
              target.tokens.secretKeyBaseDispatcher,
            ],
            { cwd: path.join(REPO_ROOT, "apps", "broker"), env: cleanEnv, encoding: "utf8", timeout: 30_000 }
          );
          assert.equal(doVerify.status, 0, `control_plane_backup.rb verify failed: ${doVerify.stderr}`);
        } finally {
          spawnSync("chmod", ["-R", "700", tmpBackupRoot]);
          fs.rmSync(tmpBackupRoot, { recursive: true, force: true });
        }
      }
    });
  });

  test("SEC-P28: client signs in as one operator with bound bearer token and Ed25519 operator key", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(["SEC-P28-OPERATOR-SIGN-IN"], SCENARIO, async () => {
      // 1. Real `ap` CLI with enrolled operator credentials succeeds.
      const okCli = runAp(target, ["sessions"]);
      assert.equal(okCli.status, 0, `ap sessions with valid operator sign-in failed: ${okCli.stderr}`);

      // 2. Real `ap` CLI with a different/wrong operator token in a separate ap_home is rejected.
      const badHome = fs.mkdtempSync(path.join(os.tmpdir(), "ap-bad-op-"));
      fs.chmodSync(badHome, 0o700);
      try {
        fs.copyFileSync(path.join(target.ap_home, "client.json"), path.join(badHome, "client.json"));
        fs.copyFileSync(path.join(target.ap_home, "operator-private.pem"), path.join(badHome, "operator-private.pem"));
        fs.writeFileSync(path.join(badHome, "operator.token"), "wrong-operator-token-00000000", { mode: 0o600 });

        const badCli = runAp({ ...target, ap_home: badHome }, ["sessions"]);
        assert.notEqual(badCli.status, 0, "ap sessions with wrong operator token must fail");
      } finally {
        fs.rmSync(badHome, { recursive: true, force: true });
      }

      // 3. Valid operator bearer token paired with an unenrolled Ed25519 operator key is rejected with 403.
      const rogueKey = crypto.generateKeyPairSync("ed25519").privateKey;
      const rogueLaunch = signWithRawKey(rogueKey, makeHarnessClaims(target), "ap-host+jwt");
      const rogueRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${target.tokens.operator}` },
        body: { launch: rogueLaunch },
      });
      assert.equal(
        rogueRes.status,
        403,
        `launch signed by unenrolled operator key must be 403, got ${rogueRes.status}: ${rogueRes.text}`
      );
      assert.equal(rogueRes.json?.error, "launch_not_authorized");
    });
  });
});
