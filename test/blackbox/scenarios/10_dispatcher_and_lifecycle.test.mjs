import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, httpRequest, loadTarget, runAp, signEd25519Jws, signHostedResumeLaunch } from "../lib/target.mjs";

const SCENARIO = "10_dispatcher_and_lifecycle";

function randomHex16() {
  return crypto.randomBytes(16).toString("hex");
}

function signSandboxCapabilityToken(payload, secret = "dev-sandbox-capability-secret") {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = `v1.${encoded}`;
  const sig = crypto.createHmac("sha256", secret).update(signingInput).digest("hex");
  return `${signingInput}.${sig}`;
}

async function createHostedSessionCustom(target, claimOverrides = {}, extraHeaders = {}) {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = claimOverrides.session_id || randomHex16();
  const harnessId = claimOverrides.jti || randomHex16();
  const claims = {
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
    ...claimOverrides,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${target.tokens.operator}`,
      ...extraHeaders,
    },
    body: { launch },
  });
  return { res, sessionId, harnessId, launch };
}

async function createStandaloneSandbox(target, claimOverrides = {}, extraHeaders = {}) {
  const now = Math.floor(Date.now() / 1000);
  const opId = claimOverrides.jti || randomHex16();
  const claims = {
    aud: target.broker_id,
    jti: opId,
    project: target.project,
    compartment: target.compartment,
    policy_revision: target.policy_revision,
    repository: target.repository,
    command: "echo dispatcher-sandbox-ok",
    cpus: 1,
    memory_mib: 512,
    lease_seconds: 120,
    iat: now,
    exp: now + 120,
    ...claimOverrides,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "JWT");
  const res = await httpRequest(`${target.urls.dispatcher}/v1/sandboxes`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${target.tokens.operator}`,
      ...extraHeaders,
    },
    body: { launch },
  });
  return { res, opId, launch };
}

describe("10: Dispatcher registry, catalog resolution, identity lifecycle, and session lifecycle", () => {
  const target = loadTarget();
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  test("Project model, template catalog, and launch resolution (project, template, model/route)", async (t) => {
    if (target.isLive) {
      await verifyOaths(["DISP-PROJECT-MODEL"], SCENARIO, async () => {
        const projRes = await httpRequest(`${target.urls.dispatcher}/v1/projects`, { headers: opHeaders });
        assert.equal(projRes.status, 200, `GET /v1/projects failed: ${projRes.text}`);
        assert.ok(Array.isArray(projRes.json?.projects), "expected projects array");
      });
      return;
    }

    await verifyOaths(
      [
        "DISP-PROJECT-MODEL",
        "DISP-TEMPLATE-CATALOG",
        "DISP-LAUNCH-RESOLVE-PROJECT",
        "DISP-LAUNCH-RESOLVE-TEMPLATE",
        "DISP-LAUNCH-RESOLVE-MODEL-ROUTE",
      ],
      SCENARIO,
      async () => {
        // 1. Project model: declared projects with compartment, repos, inference_policy, default_template, setup/resume, scratch.
        const projRes = await httpRequest(`${target.urls.dispatcher}/v1/projects`, { headers: opHeaders });
        assert.equal(projRes.status, 200, `GET /v1/projects failed: ${projRes.text}`);
        const projects = projRes.json.projects;
        assert.ok(Array.isArray(projects), "expected projects array");
        assert.ok(projRes.json.policy_revision, "expected catalog policy_revision");

        const demoApp = projects.find((p) => p.name === "demo-app");
        assert.ok(demoApp, "expected demo-app project");
        assert.equal(demoApp.compartment, "personal");
        assert.equal(demoApp.inference_policy, "unrestricted");
        assert.equal(demoApp.default_template, "scratch");
        assert.deepEqual(demoApp.repositories, ["octocat/Hello-World"]);

        const strictApp = projects.find((p) => p.name === "strict-app");
        assert.ok(strictApp, "expected strict-app project");
        assert.equal(strictApp.compartment, "strict-client");
        assert.equal(strictApp.inference_policy, "zero-data-retention");
        assert.equal(strictApp.default_template, "client-strict");
        assert.deepEqual(strictApp.repositories, ["octocat/Strict-Repo"]);

        const scratchProj = projects.find((p) => p.name === "scratch");
        assert.ok(scratchProj, "expected declared scratch project");
        assert.equal(scratchProj.compartment, "personal");
        assert.equal(scratchProj.inference_policy, "unrestricted");
        assert.deepEqual(scratchProj.repositories, []);

        const kvmDemo = projects.find((p) => p.name === "kvm-demo");
        assert.ok(kvmDemo, "expected kvm-demo project");
        assert.match(kvmDemo.setup_script || "", /setup-ran-ok/);
        assert.match(kvmDemo.resume_script || "", /resume-ran/);

        // 2. Project resolution by repository + scratch project (no repository) + fail-closed refusal.
        const resolveDemo = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "octocat/Hello-World" },
        });
        assert.equal(resolveDemo.status, 200, `resolve octocat/Hello-World failed: ${resolveDemo.text}`);
        assert.equal(resolveDemo.json.project.name, "demo-app");
        assert.equal(resolveDemo.json.project.compartment, "personal");
        assert.equal(resolveDemo.json.template, "scratch");

        const resolveStrict = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "octocat/Strict-Repo" },
        });
        assert.equal(resolveStrict.status, 200, `resolve octocat/Strict-Repo failed: ${resolveStrict.text}`);
        assert.equal(resolveStrict.json.project.name, "strict-app");
        assert.equal(resolveStrict.json.project.compartment, "strict-client");
        assert.equal(resolveStrict.json.template, "client-strict");

        const resolveScratch = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { project: "scratch" },
        });
        assert.equal(resolveScratch.status, 200, `resolve scratch project failed: ${resolveScratch.text}`);
        assert.equal(resolveScratch.json.project.name, "scratch");
        assert.equal(resolveScratch.json.template, "scratch");

        const resolveUnmatched = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "unknown-org/unmatched-repo" },
        });
        assert.equal(resolveUnmatched.status, 403, `expected 403 for unmatched repo, got ${resolveUnmatched.status}: ${resolveUnmatched.text}`);
        assert.equal(resolveUnmatched.json.error, "repository_not_allowed");

        const resolveInvalid = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "../bad-repo" },
        });
        assert.equal(resolveInvalid.status, 422, `expected 422 for invalid repo syntax, got ${resolveInvalid.status}`);
        assert.equal(resolveInvalid.json.error, "invalid_repository");

        // 3. Template resolution: explicit override vs default, and refusal of unknown/disallowed template.
        const resolveExplicitTpl = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "octocat/Hello-World", template: "compute-2g" },
        });
        assert.equal(resolveExplicitTpl.status, 200, `resolve explicit template failed: ${resolveExplicitTpl.text}`);
        assert.equal(resolveExplicitTpl.json.template, "compute-2g");

        const resolveBadTpl = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
          method: "POST",
          headers: opHeaders,
          body: { repository: "octocat/Hello-World", template: "nonexistent-template" },
        });
        assert.equal(resolveBadTpl.status, 403, `expected 403 for unknown template, got ${resolveBadTpl.status}`);
        assert.equal(resolveBadTpl.json.error, "template_not_allowed");

        // 4. Template catalog validation + plane-wide rules via CLI and admin reload.
        const checkCli = runAp(target, ["catalog", "check", "--catalog", target.catalog_dir, "--json"]);
        assert.equal(checkCli.status, 0, `ap catalog check failed: ${checkCli.stderr}`);
        assert.equal(JSON.parse(checkCli.stdout).ok, true);

        const reloadRes = await httpRequest(`${target.urls.dispatcher}/v1/admin/catalog/reload`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(reloadRes.status, 200, `POST /v1/admin/catalog/reload failed: ${reloadRes.text}`);

        // 5. Model & route resolution: effective inference_policy, allowed_harnesses, unknown model refusal, and launch refusal.
        const validStrict = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: "strict-app",
            template: "client-strict",
            harness: "claude",
            model: "claude-sonnet-4-5",
          },
        });
        assert.equal(validStrict.status, 200, `models/validate strict-app failed: ${validStrict.text}`);
        assert.equal(validStrict.json.model, "claude-sonnet-4-5");
        assert.equal(validStrict.json.inference_policy, "zero-data-retention");
        assert.equal(validStrict.json.route, "baseten-zdr");

        const badHarness = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: "strict-app",
            template: "client-strict",
            harness: "codex",
            model: "claude-sonnet-4-5",
          },
        });
        assert.equal(badHarness.status, 422, `expected 422 for disallowed harness codex, got ${badHarness.status}: ${badHarness.text}`);

        const badHarnessModel = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: "demo-app",
            template: "scratch",
            harness: "claude",
            model: "gpt-5.4",
          },
        });
        assert.equal(
          badHarnessModel.status,
          422,
          `expected 422 for claude + gpt-5.4, got ${badHarnessModel.status}: ${badHarnessModel.text}`
        );

        const unknownModel = await httpRequest(`${target.urls.dispatcher}/v1/models/validate`, {
          method: "POST",
          headers: opHeaders,
          body: {
            project: "demo-app",
            template: "scratch",
            harness: "pi",
            model: "nonexistent-model-xyz",
          },
        });
        assert.equal(unknownModel.status, 422, `expected 422 for unknown model, got ${unknownModel.status}`);

        // Actual session launch with disallowed harness/model combination is refused by Dispatcher.
        const refusedLaunch = await createHostedSessionCustom(target, {
          harness: "claude",
          interface: "stream-json",
          model_id: "gpt-5.4",
          template: "scratch",
        });
        assert.equal(
          refusedLaunch.res.status,
          422,
          `expected 422 refusing claude+gpt-5.4 launch, got ${refusedLaunch.res.status}: ${refusedLaunch.res.text}`
        );
      }
    );
  });

  test("Session & sandbox registry, capability operations through Broker, and hosted harness placement", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "DISP-SESSION-SANDBOX-REGISTRY",
        "DISP-CAPABILITY-OPERATIONS",
        "LIFECYCLE-HOSTED-HARNESS-PLACEMENT",
      ],
      SCENARIO,
      async () => {
        // 1. Hosted session launch -> Dispatcher -> Broker -> Provisioner -> Runtime.
        const { res: createRes, sessionId } = await createHostedSessionCustom(
          target,
          { template: "scratch", harness: "pi", model_id: "gpt-5.4" },
          { "X-Agent-Plane-Client": "blackbox-e2e-cli" }
        );
        assert.equal(createRes.status, 200, `POST /v1/sessions failed: ${createRes.text}`);
        assert.equal(createRes.json.session_id, sessionId);
        const harnessId = createRes.json.harness_id;
        assert.match(harnessId, /^[0-9a-f]{32}$/);
        assert.equal(createRes.json.status, "running");

        // Record usage deltas (tokens + cost_usd_micros) and verify registry exposes full metadata.
        const usageRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
          method: "POST",
          headers: opHeaders,
          body: {
            input_tokens: 1200,
            output_tokens: 450,
            request_count: 2,
            cost_usd_micros: 15_500,
          },
        });
        assert.equal(usageRes.status, 200, `POST /v1/sessions/${sessionId}/usage failed: ${usageRes.text}`);
        assert.equal(usageRes.json.total_tokens, 1650);
        assert.equal(usageRes.json.cost_usd_micros, 15_500);

        const listRes = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions?project=${encodeURIComponent(target.project)}&compartment=${encodeURIComponent(target.compartment)}`,
          { headers: opHeaders }
        );
        assert.equal(listRes.status, 200, `GET /v1/sessions failed: ${listRes.text}`);
        const entry = listRes.json.sessions.find((s) => s.session_id === sessionId);
        assert.ok(entry, "expected session in filtered registry list");
        assert.equal(entry.harness, "pi");
        assert.ok(entry.harness_host, "expected harness_host in registry");
        assert.equal(entry.project, target.project);
        assert.equal(entry.compartment, target.compartment);
        assert.ok(Array.isArray(entry.repositories) && entry.repositories.includes(target.repository));
        assert.ok(entry.sandbox_runtime, "expected sandbox_runtime in registry");
        assert.ok(entry.compute_surface, "expected compute_surface in registry");
        assert.equal(entry.started_by_type, "operator");
        assert.equal(entry.started_by_client, "blackbox-e2e-cli");
        assert.equal(entry.usage.total_tokens, 1650);
        assert.equal(entry.usage.cost_usd_micros, 15_500);

        // Verify harness placement reached runtime (in non-KVM VCR runtime) + Provisioner surface placement API.
        if (process.env.AP_E2E_KVM !== "1") {
          const stats = (await httpRequest(`${target.urls.vcr}/__vcr/stats`)).json;
          const harnessLease = stats.runtime_leases.find((l) => l.kind === "harness" && l.sub === harnessId);
          assert.ok(harnessLease, `expected harness runtime lease for ${harnessId}`);
          assert.equal(harnessLease.harness, "pi");
          assert.equal(harnessLease.model_id, "gpt-5.4");
        }

        const placeHarnessRes = await httpRequest(`${target.urls.provisioner}/v1/surfaces/place`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
          body: {
            workload: "harness",
            harness: "pi",
            interface: "rpc",
            session_id: sessionId,
            harness_id: harnessId,
            model_id: "gpt-5.4",
            model_url: "http://127.0.0.1:4060/v1/inference/chat/completions",
          },
        });
        assert.equal(placeHarnessRes.status, 200, `POST /v1/surfaces/place (harness) failed: ${placeHarnessRes.text}`);
        assert.ok(placeHarnessRes.json.compute_surface, "expected selected compute_surface for harness");

        // 2. Capability operation: standalone sandbox through Dispatcher -> Broker -> Provisioner + cleanup.
        const { res: sbRes, launch: rawOperatorLaunch } = await createStandaloneSandbox(
          target,
          { command: "echo cap-op-ok" },
          { "X-Agent-Plane-Client": "blackbox-cap-client" }
        );
        assert.equal(sbRes.status, 200, `POST /v1/sandboxes failed: ${sbRes.text}`);
        const sandboxId = sbRes.json.sandbox_id;
        assert.match(sandboxId, /^[0-9a-f]{32}$/);

        // Provisioner rejects raw operator launch tokens directly (Dispatcher never hands provider a whole launch).
        const directProvReject = await httpRequest(`${target.urls.provisioner}/v1/sandboxes`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.operator}` },
          body: { launch: rawOperatorLaunch },
        });
        assert.equal(directProvReject.status, 401, `expected Provisioner to reject operator token, got ${directProvReject.status}`);

        // Registry lists standalone sandbox with starter metadata, runtime, and compute surface.
        const sbListRes = await httpRequest(`${target.urls.dispatcher}/v1/sandboxes`, { headers: opHeaders });
        assert.equal(sbListRes.status, 200, `GET /v1/sandboxes failed: ${sbListRes.text}`);
        const sbEntry = sbListRes.json.sandboxes.find((s) => s.sandbox_id === sandboxId);
        assert.ok(sbEntry, "expected standalone sandbox in registry");
        assert.equal(sbEntry.project, target.project);
        assert.equal(sbEntry.compartment, target.compartment);
        assert.equal(sbEntry.started_by_type, "operator");
        assert.equal(sbEntry.started_by_client, "blackbox-cap-client");

        // Verify Broker recorded the capability operation in its immutable audit log and coordinate session cleanup.
        const auditRes = await httpRequest(`${target.urls.broker}/v1/audit?limit=50`, {
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
        });
        assert.equal(auditRes.status, 200, `GET /v1/audit failed: ${auditRes.text}`);
        assert.ok(Array.isArray(auditRes.json?.entries) && auditRes.json.entries.length > 0, `expected audit entries: ${auditRes.text}`);

        const endRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/end`, {
          method: "POST",
          headers: opHeaders,
          body: { confirm_broker_closure: true, reason: "capability-cleanup" },
        });
        assert.equal(endRes.status, 200, `POST /v1/sessions/${sessionId}/end failed: ${endRes.text}`);
        assert.ok(["ended", "exited"].includes(endRes.json.status), `unexpected end status: ${endRes.text}`);
      }
    );
  });

  test("State hooks, SSE client updates, durable encrypted transcripts, and client attach/watch", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "DISP-STATE-HOOKS",
        "DISP-DURABLE-TRANSCRIPTS",
        "LIFECYCLE-STATE-HOOK-UPDATES",
        "LIFECYCLE-ENCRYPTED-TRANSCRIPT-SAVE",
        "LIFECYCLE-CLIENT-ATTACH-AND-WATCH",
      ],
      SCENARIO,
      async () => {
        const { res: createRes, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createRes.status, 200, `create session failed: ${createRes.text}`);
        const harnessId = createRes.json.harness_id;
        assert.match(harnessId, /^[0-9a-f]{32}$/);

        // 1. Client attach returns attach handle and increments attached_clients_count.
        const attachRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/clients/attach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(attachRes.status, 200, `POST clients/attach failed: ${attachRes.text}`);
        assert.equal(attachRes.json.attach_handle.session_id, sessionId);
        assert.equal(attachRes.json.attach_handle.harness_id, harnessId);
        assert.equal(attachRes.json.attach_handle.pane_path, `/v1/sessions/${sessionId}/pane`);
        assert.equal(attachRes.json.attached_clients_count, 1);

        // 2. Submit invocation -> automatically saves encrypted user transcript entry.
        const invRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Summarize repository structure securely" },
        });
        assert.equal(invRes.status, 201, `POST invocations failed: ${invRes.text}`);
        const invocationId = invRes.json.invocation_id;
        assert.ok(invocationId);

        // 3. Report per-harness state hooks across transitions and reject invalid state.
        const badState = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state_hooks`, {
          method: "POST",
          headers: opHeaders,
          body: { invocation_id: invocationId, state: "bogus_state" },
        });
        assert.equal(badState.status, 422, `expected 422 for invalid state, got ${badState.status}`);

        for (const [state, reason] of [
          ["running", "executing tool"],
          ["needs_input", "clarifying question"],
          ["needs_approval", "waiting on operator approval"],
          ["finished", "completed task"],
        ]) {
          const hookRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state_hooks`, {
            method: "POST",
            headers: opHeaders,
            body: {
              invocation_id: invocationId,
              state,
              reason,
              harness: "pi",
              summary: state === "finished" ? "Finished summarizing repository" : undefined,
            },
          });
          assert.equal(hookRes.status, 201, `POST state_hooks (${state}) failed: ${hookRes.text}`);
          assert.equal(hookRes.json.state.state, state);
          assert.equal(hookRes.json.event.type, "state_change");
        }

        // Verify persisted state + history.
        const stateRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/state`, {
          headers: opHeaders,
        });
        assert.equal(stateRes.status, 200, `GET state failed: ${stateRes.text}`);
        assert.equal(stateRes.json.current.state, "finished");
        const statesSeen = stateRes.json.history.map((h) => h.state);
        assert.deepEqual(statesSeen, ["running", "needs_input", "needs_approval", "finished"]);

        // 4. Watch via JSON events and SSE stream (with cursor).
        const eventsJsonRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
          headers: opHeaders,
        });
        assert.equal(eventsJsonRes.status, 200, `GET events JSON failed: ${eventsJsonRes.text}`);
        assert.ok(eventsJsonRes.json.events.length >= 4, "expected state_change events");

        const sseRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/events`, {
          headers: { ...opHeaders, Accept: "text/event-stream" },
        });
        assert.equal(sseRes.status, 200, `GET events SSE failed: ${sseRes.text}`);
        assert.match(sseRes.headers.get("content-type") || "", /text\/event-stream/);
        assert.match(sseRes.text, /event: state_change/);
        assert.match(sseRes.text, /needs_approval/);

        // 5. Submit & cancel a second invocation -> verify automatic encrypted transcript persistence of both prompt & cancellation.
        const inv2Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Long-running task to cancel" },
        });
        assert.equal(inv2Res.status, 201, `POST invocation 2 failed: ${inv2Res.text}`);
        const inv2Id = inv2Res.json.invocation_id;

        const cancelInvRes = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations/${inv2Id}/cancel`,
          { method: "POST", headers: opHeaders, body: {} }
        );
        assert.equal(cancelInvRes.status, 200, `cancel invocation failed: ${cancelInvRes.text}`);
        assert.equal(cancelInvRes.json.status, "cancelled");

        // Detach client cleanly.
        const detachRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/clients/detach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(detachRes.status, 200, `POST clients/detach failed: ${detachRes.text}`);
        assert.equal(detachRes.json.attached_clients_count, 0);

        // End session and verify durable encrypted transcript remains readable and cannot be deleted via HTTP.
        const endRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/end`, {
          method: "POST",
          headers: opHeaders,
          body: { reason: "transcript-durability-check" },
        });
        assert.equal(endRes.status, 200, `POST end failed: ${endRes.text}`);

        const delTranscript = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
          method: "DELETE",
          headers: opHeaders,
        });
        assert.ok([404, 405].includes(delTranscript.status), `expected DELETE transcript refused, got ${delTranscript.status}`);

        const transcriptAfterEnd = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
          headers: opHeaders,
        });
        assert.equal(transcriptAfterEnd.status, 200, `GET transcript after end failed: ${transcriptAfterEnd.text}`);
        assert.match(transcriptAfterEnd.text, /Summarize repository structure securely/);
        assert.match(transcriptAfterEnd.text, new RegExp(inv2Id));
      }
    );
  });

  test("Deferred workspace launch verification and startup failure rollback cleanup", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "LIFECYCLE-LAUNCH-VERIFY-AND-DEFERRED-WORKSPACE",
        "LIFECYCLE-STARTUP-FAILURE-CLEANUP",
      ],
      SCENARIO,
      async () => {
        // 1. Deferred workspace launch: workspace_seconds set, sandbox_id null -> no eager sandbox reserved.
        const { res: deferredRes, sessionId: defSessionId } = await createHostedSessionCustom(
          target,
          {
            sandbox_id: null,
            workspace_seconds: 120,
            lease_seconds: 240,
          }
        );
        assert.equal(deferredRes.status, 200, `deferred workspace launch failed: ${deferredRes.text}`);
        assert.equal(deferredRes.json.session_id, defSessionId);
        const defHarnessId = deferredRes.json.harness_id;
        assert.match(defHarnessId, /^[0-9a-f]{32}$/);
        assert.equal(deferredRes.json.sandbox_id, null);
        assert.equal(deferredRes.json.workspace_seconds, 120);

        // Workspace demand endpoint requires valid proof token (rejects missing/invalid proof).
        const badDemand = await httpRequest(`${target.urls.dispatcher}/v1/harnesses/${defHarnessId}/workspace`, {
          method: "POST",
          headers: { Authorization: "Bearer invalid-proof" },
          body: {},
        });
        assert.equal(badDemand.status, 401, `expected 401 for invalid demand proof, got ${badDemand.status}`);

        // 2. Startup failure cleanup: start an eager workspace sandbox, then fail harness startup at Broker
        // (lease_seconds=600 passes Dispatcher's 1..3600 validation, rejected by Broker's max_lease_seconds=300)
        // -> HostedLaunch.start_with_rollback! closes session & eager sandbox identities and releases the sandbox.
        const failSessionId = randomHex16();
        const now = Math.floor(Date.now() / 1000);
        const wsLaunch = signEd25519Jws(
          target.keys.operator_private_pem,
          {
            aud: target.broker_id,
            jti: randomHex16(),
            project: target.project,
            compartment: target.compartment,
            policy_revision: target.policy_revision,
            repository: target.repository,
            workspace: { session_id: failSessionId, resume_from: null },
            cpus: 1,
            memory_mib: 512,
            lease_seconds: 120,
            iat: now,
            exp: now + 120,
          },
          "JWT"
        );
        const eagerSbRes = await httpRequest(`${target.urls.dispatcher}/v1/sandboxes`, {
          method: "POST",
          headers: opHeaders,
          body: { launch: wsLaunch },
        });
        assert.equal(eagerSbRes.status, 200, `eager workspace sandbox creation failed: ${eagerSbRes.text}`);
        const eagerSandboxId = eagerSbRes.json.sandbox_id;
        assert.match(eagerSandboxId, /^[0-9a-f]{32}$/);

        const failedHarness = await createHostedSessionCustom(target, {
          session_id: failSessionId,
          sandbox_id: eagerSandboxId,
          lease_seconds: 600, // Exceeds Broker BROKER_MAX_LEASE_SECONDS=300
        });
        assert.ok(
          [400, 403, 422, 502].includes(failedHarness.res.status),
          `expected Broker rejection on lease_seconds=600, got ${failedHarness.res.status}: ${failedHarness.res.text}`
        );

        // Eager sandbox was rolled back (archived) and no confirmed session remains.
        const sbAfterRollback = await httpRequest(`${target.urls.dispatcher}/v1/sandboxes`, { headers: opHeaders });
        assert.equal(sbAfterRollback.status, 200);
        const rolledBackSb = sbAfterRollback.json.sandboxes.find((s) => s.sandbox_id === eagerSandboxId);
        assert.ok(rolledBackSb, "expected eager sandbox record in Dispatcher");
        assert.equal(
          rolledBackSb.status,
          "archived",
          `expected rolled-back eager sandbox status=archived, got ${JSON.stringify(rolledBackSb)}`
        );

        const sessionAfterRollback = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${failSessionId}`, {
          headers: opHeaders,
        });
        assert.equal(sessionAfterRollback.status, 404, "expected failed session not to remain active");
      }
    );
  });

  test("Identity lifecycle for additional sandboxes and unified /mcp/sandbox + Broker child sandboxes", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "DISP-IDENTITY-LIFECYCLE",
        "LIFECYCLE-ADDITIONAL-SANDBOX-MCP",
      ],
      SCENARIO,
      async () => {
        // 1. Dispatcher additional sandbox identity lifecycle: narrow grants, escalation refusal, suspend/wake/end, session end cascade.
        const { res: createRes, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createRes.status, 200, `create session failed: ${createRes.text}`);

        const openSb = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes`, {
          method: "POST",
          headers: opHeaders,
          body: { grants: ["workspace:read"], reason: "readonly-check" },
        });
        assert.equal(openSb.status, 201, `open additional sandbox failed: ${openSb.text}`);
        const extraSbId = openSb.json.sandbox_id;
        assert.equal(openSb.json.identity_state, "open");
        assert.deepEqual(openSb.json.sandbox_grants, ["workspace:read"]);

        // Grant escalation above template's sandbox grants is refused.
        const escalateSb = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes`, {
          method: "POST",
          headers: opHeaders,
          body: { grants: ["workspace:read", "admin:root"] },
        });
        assert.equal(escalateSb.status, 403, `expected 403 grant_escalation_forbidden, got ${escalateSb.status}: ${escalateSb.text}`);
        assert.equal(escalateSb.json.error, "grant_escalation_forbidden");

        // Suspend closes sandbox identity with Broker confirmation; wake opens a new identity.
        const suspSb = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes/${extraSbId}/suspend`,
          { method: "POST", headers: opHeaders, body: { confirm_broker_closure: true } }
        );
        assert.equal(suspSb.status, 200, `suspend additional sandbox failed: ${suspSb.text}`);
        assert.equal(suspSb.json.identity_state, "closed");

        const wakeSb = await httpRequest(
          `${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes/${extraSbId}/wake`,
          { method: "POST", headers: opHeaders, body: { confirm_broker_closure: true } }
        );
        assert.equal(wakeSb.status, 201, `wake additional sandbox failed: ${wakeSb.text}`);
        const wokenSbId = wakeSb.json.sandbox_id;
        assert.notEqual(wokenSbId, extraSbId, "wake must mint a fresh sandbox identity");
        assert.equal(wakeSb.json.identity_state, "open");

        // Ending the session closes both the session identity AND all remaining open sandbox identities.
        const endSess = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/end`, {
          method: "POST",
          headers: opHeaders,
          body: { confirm_broker_closure: true, reason: "identity-cascade-check" },
        });
        assert.equal(endSess.status, 200, `end session failed: ${endSess.text}`);

        const sbsAfterEnd = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes`, {
          headers: opHeaders,
        });
        assert.equal(sbsAfterEnd.status, 200);
        for (const sb of sbsAfterEnd.json.sandboxes) {
          assert.equal(sb.identity_state, "closed", `expected sandbox ${sb.sandbox_id} identity closed after session end`);
        }

        // 2. Broker parented child sandbox identities (supersede_key + session revocation cascade).
        const { res: mcpSessRes, sessionId: mcpSessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(mcpSessRes.status, 200, `create mcp session failed: ${mcpSessRes.text}`);

        const child1 = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {
            session_id: mcpSessionId,
            compartment: target.compartment,
            project: target.project,
            repository: target.repository,
            supersede_key: "ci-build",
            cpus: 1,
            memory_mib: 512,
            lease_seconds: 120,
          },
        });
        assert.equal(child1.status, 201, `Broker POST /v1/sandboxes/child (1) failed: ${child1.text}`);
        const child1Id = child1.json.sandbox_id;
        assert.ok(child1Id);

        const child2 = await httpRequest(`${target.urls.broker}/v1/sandboxes/child`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: {
            session_id: mcpSessionId,
            compartment: target.compartment,
            project: target.project,
            repository: target.repository,
            supersede_key: "ci-build",
            cpus: 1,
            memory_mib: 512,
            lease_seconds: 120,
          },
        });
        assert.equal(child2.status, 201, `Broker POST /v1/sandboxes/child (2) failed: ${child2.text}`);
        assert.ok(
          Array.isArray(child2.json.superseded_sandbox_ids) && child2.json.superseded_sandbox_ids.includes(child1Id),
          `expected child1 ${child1Id} to be superseded: ${child2.text}`
        );

        // Revoking the parent session invalidates child sandbox identities in Broker.
        const revokeParent = await httpRequest(`${target.urls.broker}/v1/sessions/${mcpSessionId}/revoke`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.dispatcher}` },
          body: { reason: "parent-session-revoked" },
        });
        assert.equal(revokeParent.status, 200, `Broker session revoke failed: ${revokeParent.text}`);
        assert.ok(
          Array.isArray(revokeParent.json.cancelled_sandbox_ids) &&
            revokeParent.json.cancelled_sandbox_ids.includes(child2.json.sandbox_id),
          `expected parent session revoke to cancel child sandbox ${child2.json.sandbox_id}: ${revokeParent.text}`
        );

        // 3. Provisioner unified /mcp/sandbox JSON-RPC tools: initialize, tools/list, list_sandboxes, and compute grant bounds enforcement.
        const capToken = signSandboxCapabilityToken(
          {
            session_id: mcpSessionId,
            compartment: target.compartment,
            project: target.project,
            repository: target.repository,
            exp: Math.floor(Date.now() / 1000) + 300,
            max_concurrent: 4,
            max_cpus: 2,
            max_memory_mib: 1024,
          },
          target.tokens.broker
        );
        const mcpHeaders = { Authorization: `Bearer ${capToken}` };

        const initRes = await httpRequest(`${target.urls.provisioner}/mcp/sandbox`, {
          method: "POST",
          headers: mcpHeaders,
          body: { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
        });
        assert.equal(initRes.status, 200, `/mcp/sandbox initialize failed: ${initRes.text}`);
        assert.equal(initRes.json.result.serverInfo.name, "agent-plane-sandbox");
        assert.ok(initRes.json.result.instructions, "expected sandbox capability instructions");

        const toolsRes = await httpRequest(`${target.urls.provisioner}/mcp/sandbox`, {
          method: "POST",
          headers: mcpHeaders,
          body: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
        });
        assert.equal(toolsRes.status, 200, `/mcp/sandbox tools/list failed: ${toolsRes.text}`);
        const toolNames = toolsRes.json.result.tools.map((tool) => tool.name);
        assert.ok(toolNames.includes("create_sandbox") && toolNames.includes("read_sandbox_artifact") && toolNames.includes("list_sandboxes"));

        const listSbRes = await httpRequest(`${target.urls.provisioner}/mcp/sandbox`, {
          method: "POST",
          headers: mcpHeaders,
          body: {
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "list_sandboxes", arguments: {} },
          },
        });
        assert.equal(listSbRes.status, 200, `/mcp/sandbox list_sandboxes failed: ${listSbRes.text}`);
        assert.equal(listSbRes.json.result.isError, false);

        // Compute grant bounds enforcement: requesting resources exceeding max_cpus is refused.
        const overLimitRes = await httpRequest(`${target.urls.provisioner}/mcp/sandbox`, {
          method: "POST",
          headers: mcpHeaders,
          body: {
            jsonrpc: "2.0",
            id: 4,
            method: "tools/call",
            params: {
              name: "create_sandbox",
              arguments: {
                mode: "oneshot",
                command: "echo too-big",
                resources: { cpus: 99, memory_mib: 512 },
              },
            },
          },
        });
        assert.equal(overLimitRes.status, 200, `/mcp/sandbox over-limit call failed: ${overLimitRes.text}`);
        assert.equal(overLimitRes.json.result.isError, true, "expected resource bounds refusal");
      }
    );
  });

  test("Sandbox recovery, harness recovery & handoff, harness suspend & wake, and configurable thresholds", async (t) => {
    if (target.isLive) {
      t.skip("ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "LIFECYCLE-SANDBOX-RECOVERY",
        "LIFECYCLE-HARNESS-RECOVERY-AND-HANDOFF",
        "LIFECYCLE-HARNESS-SUSPEND-AND-WAKE",
        "LIFECYCLE-CONFIGURABLE-THRESHOLDS",
      ],
      SCENARIO,
      async () => {
        // 1. Sandbox recovery: interrupted command failed without retry, harness kept running, cross-session disk rejected, same-session disk allowed.
        const { res: createRes, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createRes.status, 200, `create session failed: ${createRes.text}`);
        const harnessId = createRes.json.harness_id;
        assert.match(harnessId, /^[0-9a-f]{32}$/);

        const invRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Run test suite before sandbox loss" },
        });
        assert.equal(invRes.status, 201, `submit invocation failed: ${invRes.text}`);
        const activeInvId = invRes.json.invocation_id;

        const recoverSb = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandbox/recover`, {
          method: "POST",
          headers: opHeaders,
          body: {
            reason: "compute_host_lost",
            interrupted_command: "bundle exec rake test",
            needs_workspace: true,
            confirm_broker_closure: true,
          },
        });
        assert.equal(recoverSb.status, 200, `POST sandbox/recover failed: ${recoverSb.text}`);
        assert.equal(recoverSb.json.harness_kept_running, true);
        assert.equal(recoverSb.json.harness_id, harnessId);
        assert.equal(recoverSb.json.retried, false);
        assert.equal(recoverSb.json.caller_notified, true);
        assert.equal(recoverSb.json.recovery_source, "newest_snapshot");
        assert.ok(recoverSb.json.failed_invocation_ids.includes(activeInvId), "interrupted invocation must be marked failed");
        const replacementEndpoint = recoverSb.json.sandbox_endpoint_id;
        assert.ok(replacementEndpoint);

        // Cross-session preserved disk is forbidden (403).
        const crossDisk = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandbox/recover`, {
          method: "POST",
          headers: opHeaders,
          body: {
            preserved_disk_session_id: randomHex16(),
            confirm_broker_closure: true,
          },
        });
        assert.equal(crossDisk.status, 403, `expected 403 cross_session_disk_forbidden, got ${crossDisk.status}: ${crossDisk.text}`);
        assert.equal(crossDisk.json.error, "cross_session_disk_forbidden");

        // Same-session preserved disk succeeds.
        const sameDisk = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandbox/recover`, {
          method: "POST",
          headers: opHeaders,
          body: {
            preserved_disk_session_id: sessionId,
            confirm_broker_closure: true,
          },
        });
        assert.equal(sameDisk.status, 200, `same-session preserved disk recover failed: ${sameDisk.text}`);
        assert.equal(sameDisk.json.recovery_source, "preserved_disk");

        // 2. Harness handoff (pi -> claude) & recovery: policy checked, fresh harness_id, transcript & sandbox endpoint preserved.
        const badHandoff = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/handoff`, {
          method: "POST",
          headers: opHeaders,
          body: {
            target_harness: "codex",
            model: "claude-sonnet-4-5",
            confirm_broker_closure: true,
          },
        });
        assert.equal(badHandoff.status, 422, `expected 422 for invalid handoff model/harness, got ${badHandoff.status}`);

        const handoffRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/handoff`, {
          method: "POST",
          headers: opHeaders,
          body: {
            target_harness: "claude",
            model: "claude-sonnet-4-5",
            confirm_broker_closure: true,
          },
        });
        assert.equal(handoffRes.status, 200, `POST handoff failed: ${handoffRes.text}`);
        assert.equal(handoffRes.json.session_id, sessionId);
        assert.equal(handoffRes.json.harness, "claude");
        assert.notEqual(handoffRes.json.harness_id, harnessId);
        assert.equal(handoffRes.json.sandbox_endpoint_id, sameDisk.json.sandbox_endpoint_id);
        const handedOffHarnessId = handoffRes.json.harness_id;

        const recoverHarnessRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/recover`, {
          method: "POST",
          headers: opHeaders,
          body: {
            reason: "harness_crash",
            confirm_broker_closure: true,
          },
        });
        assert.equal(recoverHarnessRes.status, 200, `POST recover failed: ${recoverHarnessRes.text}`);
        assert.equal(recoverHarnessRes.json.session_id, sessionId);
        assert.notEqual(recoverHarnessRes.json.harness_id, handedOffHarnessId);
        const recoveredHarnessId = recoverHarnessRes.json.harness_id;

        // 3. Harness suspend & wake: stays running while client attached, suspends when detached, wakes on attach with signed resume_launch.
        const { res: wakeSessionRes, sessionId: wakeSessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(wakeSessionRes.status, 200, `createHostedSession for suspend/wake failed: ${wakeSessionRes.text}`);
        const wakeInitialHarnessId = wakeSessionRes.json.harness_id;

        const seedInv = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "remember-across-suspend" },
        });
        assert.equal(seedInv.status, 201, `seed invocation failed: ${seedInv.text}`);
        const completeSeed = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/events`, {
          method: "POST",
          headers: opHeaders,
          body: {
            type: "invocation_complete",
            invocation_id: seedInv.json.invocation_id,
            payload: { status: "finished", content: "remembered" },
          },
        });
        assert.equal(completeSeed.status, 201, `complete seed invocation failed: ${completeSeed.text}`);

        const attach1 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/clients/attach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(attach1.status, 200);
        assert.equal(attach1.json.attached_clients_count, 1);

        const blockedSuspend = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/harness/suspend`, {
          method: "POST",
          headers: opHeaders,
          body: { confirm_broker_closure: true },
        });
        assert.equal(blockedSuspend.status, 409, `expected 409 client_attached, got ${blockedSuspend.status}: ${blockedSuspend.text}`);
        assert.equal(blockedSuspend.json.error, "client_attached");

        const detach1 = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/clients/detach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(detach1.status, 200);
        assert.equal(detach1.json.attached_clients_count, 0);

        const suspHarness = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/harness/suspend`, {
          method: "POST",
          headers: opHeaders,
          body: { reason: "idle_threshold", confirm_broker_closure: true },
        });
        assert.equal(suspHarness.status, 200, `POST harness/suspend failed: ${suspHarness.text}`);
        assert.equal(suspHarness.json.harness_state, "suspended");

        const wakeMissingLaunch = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/clients/attach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(wakeMissingLaunch.status, 409, `expected 409 resume_launch_required, got ${wakeMissingLaunch.status}: ${wakeMissingLaunch.text}`);
        assert.equal(wakeMissingLaunch.json?.error, "resume_launch_required");

        const wakeResumeLaunch = signHostedResumeLaunch(target, {
          sessionId: wakeSessionId,
          resumeFrom: wakeInitialHarnessId,
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        const wakeOnAttach = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/clients/attach`, {
          method: "POST",
          headers: opHeaders,
          body: { resume_launch: wakeResumeLaunch },
        });
        assert.equal(wakeOnAttach.status, 200, `wake on attach failed: ${wakeOnAttach.text}`);
        assert.equal(wakeOnAttach.json.harness_woken, true);
        assert.equal(wakeOnAttach.json.resumed_from, wakeInitialHarnessId);
        assert.notEqual(wakeOnAttach.json.harness_id, wakeInitialHarnessId);
        assert.ok(wakeOnAttach.json.transcript_entries >= 1, "expected transcript continuity on wake");

        // Detach so we can test threshold-driven idle sweep below.
        await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/clients/detach`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });

        // 4. Configurable thresholds: Provisioner surfaces & managed sandbox sweep + Dispatcher idle sweep.
        const surfacesRes = await httpRequest(`${target.urls.provisioner}/v1/surfaces`, {
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
        });
        assert.equal(surfacesRes.status, 200, `GET /v1/surfaces failed: ${surfacesRes.text}`);
        assert.ok(Array.isArray(surfacesRes.json.surfaces) && surfacesRes.json.surfaces.length >= 1);
        const primarySurface = surfacesRes.json.surfaces[0];
        assert.ok(primarySurface.id, "expected surface id");

        const reapIdleRes = await httpRequest(`${target.urls.provisioner}/v1/managed_sandboxes/reap_idle`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
          body: { idle_threshold_seconds: 900 },
        });
        assert.equal(reapIdleRes.status, 200, `reap_idle failed: ${reapIdleRes.text}`);
        assert.equal(typeof reapIdleRes.json.count, "number");

        const evictRes = await httpRequest(`${target.urls.provisioner}/v1/managed_sandboxes/evict_disk_pressure`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.tokens.broker}` },
          body: { surface_id: primarySurface.id, disk_usage_percent: 50 },
        });
        assert.equal(evictRes.status, 200, `evict_disk_pressure failed: ${evictRes.text}`);
        assert.equal(typeof evictRes.json.high_water_percent, "number", `expected numeric high_water_percent: ${evictRes.text}`);
        assert.ok(evictRes.json.high_water_percent >= 1 && evictRes.json.high_water_percent <= 100);

        // Dispatcher idle sweep: does NOT suspend before default 1800s threshold, DOES suspend past it.
        const nearFuture = new Date(Date.now() + 10_000).toISOString();
        const sweepEarly = await httpRequest(`${target.urls.dispatcher}/v1/sessions/lifecycle/sweep`, {
          method: "POST",
          headers: opHeaders,
          body: { now: nearFuture },
        });
        assert.equal(sweepEarly.status, 200, `early lifecycle sweep failed: ${sweepEarly.text}`);
        assert.ok(
          !(sweepEarly.json.suspended_harnesses || []).includes(sessionId),
          `session ${sessionId} must not be idle-suspended before threshold`
        );

        const farFuture = new Date(Date.now() + 7_200_000).toISOString();
        const sweepLate = await httpRequest(`${target.urls.dispatcher}/v1/sessions/lifecycle/sweep`, {
          method: "POST",
          headers: opHeaders,
          body: { now: farFuture },
        });
        assert.equal(sweepLate.status, 200, `late lifecycle sweep failed: ${sweepLate.text}`);
        assert.ok(
          (sweepLate.json.suspended_harnesses || []).includes(sessionId),
          `expected session ${sessionId} to be idle-suspended past threshold: ${sweepLate.text}`
        );

        // Next invocation with a signed resume_launch wakes the idle-suspended harness.
        assert.ok(
          (sweepLate.json.suspended_harnesses || []).includes(wakeSessionId),
          `expected wakeSessionId ${wakeSessionId} to be idle-suspended past threshold: ${sweepLate.text}`
        );
        const wakeByInvLaunch = signHostedResumeLaunch(target, {
          sessionId: wakeSessionId,
          resumeFrom: wakeOnAttach.json.harness_id,
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        const wakeByInv = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${wakeSessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "Wake from idle suspend", resume_launch: wakeByInvLaunch },
        });
        assert.equal(wakeByInv.status, 201, `wake via invocation failed: ${wakeByInv.text}`);
        assert.ok(wakeByInv.json.invocation_id);
      }
    );
  });
});
