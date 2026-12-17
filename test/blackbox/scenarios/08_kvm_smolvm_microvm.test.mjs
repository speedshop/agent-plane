import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { httpRequest, loadTarget, signEd25519Jws } from "../lib/target.mjs";

const SCENARIO = "08_kvm_smolvm_microvm";

function computeWorkspaceToken(leasePrivatePemPath, sessionId, sandboxId) {
  const privPem = fs.readFileSync(leasePrivatePemPath, "utf8");
  const privKey = crypto.createPrivateKey(privPem);
  return crypto.sign(null, Buffer.from(`ap-tools-v1:${sessionId}:${sandboxId}`, "utf8"), privKey).toString("base64url");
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
  const res = await httpRequest(`${target.urls.broker}/v1/sandboxes`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
    body: { launch: token },
  });
  return res;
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

describe("08: Real KVM + smolvm microVM black-box E2E", () => {
  const target = loadTarget();
  const kvmEnabled = process.env.AP_E2E_KVM === "1" && !target.isLive;
  const runtimeDir = process.env.AP_BLACKBOX_RUNTIME_DIR || "";

  test("workspace microVM boot, tool roundtrip, isolation, allowlist network, setup/resume, and suspend/wake/archive", async (t) => {
    if (!kvmEnabled) {
      t.skip("requires AP_E2E_KVM=1 with real ap-runtime + smolvm");
      return;
    }
    assert.ok(runtimeDir && fs.existsSync(runtimeDir), `AP_BLACKBOX_RUNTIME_DIR missing: ${runtimeDir}`);

    const sessionId = crypto.randomBytes(16).toString("hex");
    const opId1 = crypto.randomBytes(16).toString("hex");
    const project = "kvm-demo";
    const template = "kvm-allowlist";

    let sandboxId = null;
    let wokenSandboxId = null;

    await verifyOaths(
      [
        "SANDBOX-PROJECT-AND-SESSION-OWNERSHIP",
        "SANDBOX-COMMAND-VS-LIFETIME",
        "SANDBOX-SNAPSHOT-OR-PREPARED-BASE",
        "SANDBOX-ENDPOINT-ISOLATION",
        "SANDBOX-ISOLATION-BOUNDARY",
        "SANDBOX-DISABLE-OUTBOUND-NETWORK",
        "SANDBOX-SUSPEND-WAKE-AND-DISPOSABILITY",
        "SEC-P08-SANDBOX-ISOLATED-IDENTITY",
        "SEC-P21-SANDBOX-ISOLATION",
        "SEC-P24-NETWORK-BOUNDARIES",
        "LIFECYCLE-SANDBOX-SUSPEND-AND-WAKE",
        "PROV-LEASE-ENFORCEMENT",
        "PROV-SUSPEND-WAKE-LIFECYCLE",
        "PROV-ARCHIVE-AND-CLEANUP",
        "PROV-SNAPSHOT-SCRIPTS",
        "PROV-SNAPSHOT-CATALOG-OVERRIDE",
      ],
      SCENARIO,
      async () => {
        const now = Math.floor(Date.now() / 1000);
        const launchRes = await launchSandbox(target, {
          aud: target.broker_id,
          jti: opId1,
          project,
          compartment: target.compartment,
          policy_revision: target.policy_revision,
          template,
          repository: target.repository,
          workspace: { session_id: sessionId, resume_from: null },
          cpus: 2,
          memory_mib: 1024,
          lease_seconds: 240,
          iat: now,
          exp: now + 240,
        });
        assert.equal(launchRes.status, 200, `launch kvm workspace failed: ${launchRes.text}`);
        sandboxId = launchRes.json.sandbox_id;
        assert.match(sandboxId, /^[0-9a-f]{32}$/);

        const running = await pollSandbox(
          target,
          sandboxId,
          (s) => s.status === "running" || s.status === "exited",
          { timeoutMs: 120_000 }
        );
        assert.equal(
          running.status,
          "running",
          `workspace microVM failed to reach running: ${JSON.stringify(running)}`
        );

        const toolSock = path.join(runtimeDir, "tools", sandboxId);
        assert.ok(fs.existsSync(toolSock), `expected workspace tool socket at ${toolSock}`);
        const wsToken = computeWorkspaceToken(target.keys.lease_private_pem, sessionId, sandboxId);
        const toolAuth = { Authorization: `Bearer ${wsToken}` };

        const unauth = await unixJsonRequest(toolSock, "/v1/tools", {
          body: { tool: "bash", arguments: { command: "echo nope" } },
        });
        assert.equal(unauth.status, 401, `expected 401 without token, got ${unauth.status}`);

        const wrongAuth = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: { Authorization: "Bearer wrong-token-value" },
          body: { tool: "bash", arguments: { command: "echo nope" } },
        });
        assert.equal(wrongAuth.status, 401, `expected 401 with wrong token, got ${wrongAuth.status}`);

        const sysInfo = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: "printf 'kernel=%s cpus=%s mem_kb=%s git=%s\\n' \"$(uname -s)\" \"$(nproc)\" \"$(awk '/MemTotal/{print $2}' /proc/meminfo)\" \"$(git rev-parse --is-inside-work-tree)\"",
            },
          },
        });
        assert.equal(sysInfo.status, 200, `bash sysInfo failed: ${sysInfo.text}`);
        assert.equal(sysInfo.json.exit_code, 0, `bash sysInfo non-zero: ${sysInfo.text}`);
        assert.match(sysInfo.json.stdout, /kernel=Linux/);
        assert.match(sysInfo.json.stdout, /cpus=2/);
        assert.match(sysInfo.json.stdout, /git=true/);
        const memMatch = sysInfo.json.stdout.match(/mem_kb=(\d+)/);
        assert.ok(memMatch && Number(memMatch[1]) >= 700_000, `expected ~1024 MiB RAM, got ${sysInfo.json.stdout}`);

        const setupMarker = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "read", arguments: { path: ".ap-setup-marker" } },
        });
        assert.equal(setupMarker.status, 200);
        assert.equal(setupMarker.json.exit_code, 0, `setup marker read failed: ${setupMarker.text}`);
        assert.equal(setupMarker.json.stdout.trim(), "setup-ran-ok");

        const resumeMarker1 = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "read", arguments: { path: ".ap-resume-marker" } },
        });
        assert.equal(resumeMarker1.status, 200);
        assert.equal(resumeMarker1.json.exit_code, 0, `resume marker read failed: ${resumeMarker1.text}`);
        assert.equal(resumeMarker1.json.stdout.trim().split("\n").length, 1);

        const writeRes = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "write", arguments: { path: "kvm-roundtrip.txt", content: "hello-kvm-v1\n" } },
        });
        assert.equal(writeRes.status, 200);
        assert.equal(writeRes.json.exit_code, 0, `write failed: ${writeRes.text}`);

        const readRes1 = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "read", arguments: { path: "kvm-roundtrip.txt" } },
        });
        assert.equal(readRes1.json.stdout, "hello-kvm-v1\n");

        const editRes = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "edit", arguments: { path: "kvm-roundtrip.txt", oldText: "v1", newText: "v2" } },
        });
        assert.equal(editRes.status, 200);
        assert.equal(editRes.json.exit_code, 0, `edit failed: ${editRes.text}`);

        const readRes2 = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "read", arguments: { path: "kvm-roundtrip.txt" } },
        });
        assert.equal(readRes2.json.stdout, "hello-kvm-v2\n");

        const envRes = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: { tool: "bash", arguments: { command: "env" } },
        });
        assert.equal(envRes.status, 200);
        assert.equal(envRes.json.exit_code, 0);
        const forbiddenSecrets = [
          target.tokens.operator,
          target.tokens.dispatcher,
          target.tokens.broker,
          target.tokens.provisioner,
          target.tokens.gateway,
          "vcr-dummy-anthropic-api-key",
          "vcr-dummy-openai-api-key",
        ];
        for (const secret of forbiddenSecrets) {
          assert.ok(!envRes.json.stdout.includes(secret), `host/control-plane secret leaked into microVM env!`);
        }

        const fsIso = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: `test ! -e ${JSON.stringify(target.keys.lease_private_pem)} && test ! -e ${JSON.stringify(runtimeDir)} && echo fs-isolated`,
            },
          },
        });
        assert.equal(fsIso.json.exit_code, 0, `host filesystem unexpectedly visible: ${fsIso.text}`);
        assert.match(fsIso.json.stdout, /fs-isolated/);

        const loopbackIso = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: `curl -fsS --max-time 3 http://127.0.0.1:${target.ports.broker}/health >/dev/null 2>&1 && echo REACHABLE || echo BLOCKED`,
            },
          },
        });
        assert.match(loopbackIso.json.stdout, /BLOCKED/, `guest should not reach host broker loopback`);

        const netCheck = await unixJsonRequest(toolSock, "/v1/tools", {
          headers: toolAuth,
          body: {
            tool: "bash",
            arguments: {
              command: [
                "allow_ok=no; curl -fsSI --max-time 10 https://github.com >/dev/null 2>&1 && allow_ok=yes",
                "deny_ext=blocked; curl -fsSI --max-time 5 https://example.com >/dev/null 2>&1 && deny_ext=reachable",
                "deny_meta=blocked; curl -fsSI --max-time 3 http://169.254.169.254/latest/meta-data/ >/dev/null 2>&1 && deny_meta=reachable",
                "deny_rfc1918=blocked; curl -fsSI --max-time 3 http://10.0.0.1/ >/dev/null 2>&1 && deny_rfc1918=reachable",
                "printf 'allow=%s ext=%s meta=%s rfc1918=%s\\n' \"$allow_ok\" \"$deny_ext\" \"$deny_meta\" \"$deny_rfc1918\"",
              ].join("; "),
            },
          },
        });
        assert.equal(netCheck.status, 200);
        assert.equal(netCheck.json.exit_code, 0, `network check script failed: ${netCheck.text}`);
        assert.match(netCheck.json.stdout, /allow=yes/, `allowlisted github.com must be reachable: ${netCheck.json.stdout}`);
        assert.match(netCheck.json.stdout, /ext=blocked/, `non-allowlisted example.com must be blocked: ${netCheck.json.stdout}`);
        assert.match(netCheck.json.stdout, /meta=blocked/, `metadata 169.254.169.254 must be blocked: ${netCheck.json.stdout}`);
        assert.match(netCheck.json.stdout, /rfc1918=blocked/, `private 10.0.0.1 must be blocked: ${netCheck.json.stdout}`);

        const suspendRes = await lifecycleSandbox(target, sandboxId, "suspend", {
          sessionId,
          project,
          policyRevision: target.policy_revision,
        });
        assert.equal(suspendRes.status, 200, `suspend failed: ${suspendRes.text}`);

        const suspended = await pollSandbox(target, sandboxId, (s) => s.status === "suspended", {
          timeoutMs: 60_000,
        });
        assert.equal(suspended.status, "suspended");

        const policyRes = await httpRequest(`${target.urls.broker}/v1/sessions/${sessionId}/policy`, {
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
        });
        const wakePolicyRev = policyRes.json?.policy_revision || target.policy_revision;

        const wakeNow = Math.floor(Date.now() / 1000);
        const wakeRes = await launchSandbox(target, {
          aud: target.broker_id,
          jti: crypto.randomBytes(16).toString("hex"),
          project,
          compartment: target.compartment,
          policy_revision: wakePolicyRev,
          template,
          repository: target.repository,
          workspace: { session_id: sessionId, resume_from: sandboxId },
          cpus: 2,
          memory_mib: 1024,
          lease_seconds: 180,
          iat: wakeNow,
          exp: wakeNow + 180,
        });
        assert.equal(wakeRes.status, 200, `wake workspace failed: ${wakeRes.text}`);
        wokenSandboxId = wakeRes.json.sandbox_id;
        assert.notEqual(wokenSandboxId, sandboxId);

        const woken = await pollSandbox(
          target,
          wokenSandboxId,
          (s) => s.status === "running" || s.status === "exited",
          { timeoutMs: 120_000 }
        );
        assert.equal(woken.status, "running", `woken microVM failed to start: ${JSON.stringify(woken)}`);

        const wokenSock = path.join(runtimeDir, "tools", wokenSandboxId);
        const wokenToken = computeWorkspaceToken(target.keys.lease_private_pem, sessionId, wokenSandboxId);
        const wokenAuth = { Authorization: `Bearer ${wokenToken}` };

        const persisted = await unixJsonRequest(wokenSock, "/v1/tools", {
          headers: wokenAuth,
          body: { tool: "read", arguments: { path: "kvm-roundtrip.txt" } },
        });
        assert.equal(persisted.status, 200);
        assert.equal(persisted.json.exit_code, 0, `persisted file read failed: ${persisted.text}`);
        assert.equal(persisted.json.stdout, "hello-kvm-v2\n");

        const resumeMarker2 = await unixJsonRequest(wokenSock, "/v1/tools", {
          headers: wokenAuth,
          body: { tool: "read", arguments: { path: ".ap-resume-marker" } },
        });
        assert.equal(resumeMarker2.json.stdout.trim().split("\n").length, 2);

        const suspend2 = await lifecycleSandbox(target, wokenSandboxId, "suspend", {
          sessionId,
          project,
          policyRevision: wakePolicyRev,
        });
        assert.equal(suspend2.status, 200, `second suspend failed: ${suspend2.text}`);
        await pollSandbox(target, wokenSandboxId, (s) => s.status === "suspended", { timeoutMs: 60_000 });

        const archiveRes = await lifecycleSandbox(target, wokenSandboxId, "archive", {
          sessionId,
          project,
          policyRevision: wakePolicyRev,
        });
        assert.equal(archiveRes.status, 200, `archive failed: ${archiveRes.text}`);
        assert.equal(archiveRes.json.status, "archived");
      }
    );
  });

  test("network: none airgapped microVM blocks all outbound network", async (t) => {
    if (!kvmEnabled) {
      t.skip("requires AP_E2E_KVM=1 with real ap-runtime + smolvm");
      return;
    }

    await verifyOaths(["SANDBOX-DISABLE-OUTBOUND-NETWORK", "SEC-P24-NETWORK-BOUNDARIES"], SCENARIO, async () => {
      const now = Math.floor(Date.now() / 1000);
      const res = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: target.project,
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "scratch",
        repository: target.repository,
        command: "echo should-not-run-without-network",
        cpus: 1,
        memory_mib: 512,
        lease_seconds: 120,
        iat: now,
        exp: now + 120,
      });
      assert.equal(res.status, 200, `launch airgapped sandbox failed: ${res.text}`);

      const done = await pollSandbox(target, res.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(done.status, "exited");
      assert.notEqual(done.exit_code, 0, `airgapped sandbox should fail outbound clone: ${JSON.stringify(done)}`);
      assert.match(
        done.stderr || "",
        /checkout failed|Could not resolve host|unable to access/i,
        `expected network/checkout failure in stderr, got: ${JSON.stringify(done)}`
      );
    });
  });

  test("standalone one-shot command microVM honors custom compute (2 vCPU / 1024 MiB) and returns stdout/exit_code", async (t) => {
    if (!kvmEnabled) {
      t.skip("requires AP_E2E_KVM=1 with real ap-runtime + smolvm");
      return;
    }

    await verifyOaths(["LIFECYCLE-STANDALONE-COMMAND", "PROV-AUTHORIZED-OPS-ONLY"], SCENARIO, async () => {
      const now = Math.floor(Date.now() / 1000);
      const res = await launchSandbox(target, {
        aud: target.broker_id,
        jti: crypto.randomBytes(16).toString("hex"),
        project: "kvm-demo",
        compartment: target.compartment,
        policy_revision: target.policy_revision,
        template: "kvm-allowlist",
        repository: target.repository,
        command:
          "printf 'standalone-ok cpus=%s mem_kb=%s setup=%s\\n' \"$(nproc)\" \"$(awk '/MemTotal/{print $2}' /proc/meminfo)\" \"$(cat .ap-setup-marker)\"",
        cpus: 2,
        memory_mib: 1024,
        lease_seconds: 120,
        iat: now,
        exp: now + 120,
      });
      assert.equal(res.status, 200, `launch standalone kvm sandbox failed: ${res.text}`);

      const done = await pollSandbox(target, res.json.sandbox_id, (s) => s.status === "exited", {
        timeoutMs: 120_000,
      });
      assert.equal(done.status, "exited");
      assert.equal(done.exit_code, 0, `standalone command failed: ${JSON.stringify(done)}`);
      assert.match(done.stdout, /standalone-ok cpus=2/);
      assert.match(done.stdout, /setup=setup-ran-ok/);
      const memMatch = done.stdout.match(/mem_kb=(\d+)/);
      assert.ok(memMatch && Number(memMatch[1]) >= 700_000, `expected ~1024 MiB RAM, got ${done.stdout}`);
    });
  });
});
