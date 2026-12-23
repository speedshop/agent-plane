import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";

import { httpRequest, loadTarget, runAp, signEd25519Jws } from "../lib/target.mjs";

const HARNESS_MATRIX = [
  {
    harness: "pi",
    interfaceName: "rpc",
    initialModel: "gpt-5.4",
    switchedModel: "claude-sonnet-4-5",
  },
  {
    harness: "claude",
    interfaceName: "stream-json",
    initialModel: "claude-sonnet-4-5",
    switchedModel: "claude-sonnet-4-0",
  },
  {
    harness: "codex",
    interfaceName: "rpc",
    initialModel: "gpt-5.4",
    switchedModel: "gpt-5.2",
  },
];

function signScratchLaunch(target, { sessionId, operationId, harness, interfaceName, model_id, resume_from = null }) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    jti: operationId,
    session_id: sessionId,
    project: "scratch",
    compartment: target.compartment,
    repository: "scratch",
    template: "scratch",
    policy_revision: target.policy_revision,
    harness,
    interface: interfaceName,
    model_id,
    lease_seconds: 300,
    workspace_seconds: 300,
    sandbox_id: null,
    resume_from,
    iat: now,
    exp: now + 180,
  };
  return signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
}

function signScratchSuspend(target, { sessionId, harnessId }) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    sub: harnessId,
    session_id: sessionId,
    project: "scratch",
    compartment: target.compartment,
    repository: "scratch",
    policy_revision: target.policy_revision,
    iat: now,
    exp: now + 60,
  };
  return signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host-suspend+jwt");
}

async function pollDispatcherSession(target, sessionId, predicate, { timeoutMs = 60_000 } = {}) {
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}`, { headers: opHeaders });
    last = res;
    if (res.status === 200 && res.json && predicate(res.json)) {
      return res.json;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Timed out polling session ${sessionId}; last status=${last?.status} body=${last?.text}`);
}

async function waitForInvocationComplete(target, sessionId, invocationId, { after = 0, timeoutMs = 180_000 } = {}) {
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };
  const deadline = Date.now() + timeoutMs;
  let cursor = after;
  const collected = [];

  while (Date.now() < deadline) {
    const res = await httpRequest(
      `${target.urls.dispatcher}/v1/sessions/${sessionId}/events?after=${cursor}`,
      { headers: opHeaders }
    );
    if (res.status === 200 && Array.isArray(res.json?.events)) {
      for (const ev of res.json.events) {
        if (typeof ev.sequence === "number" && ev.sequence > cursor) {
          cursor = ev.sequence;
        }
        collected.push(ev);
        const type = ev.type || ev.event_type;
        if (
          ev.invocation_id === invocationId &&
          (type === "invocation_complete" || (type === "state_change" && ev.payload?.state === "failed"))
        ) {
          const text = collected
            .filter((e) => e.invocation_id === invocationId && (e.type || e.event_type) === "text_delta")
            .map((e) => e.payload?.text ?? e.payload?.delta ?? "")
            .join("");
          const errors = collected
            .filter((e) => e.invocation_id === invocationId && (e.type || e.event_type) === "error")
            .map((e) => e.payload?.message || JSON.stringify(e.payload));
          if (type === "state_change") {
            throw new Error(
              `Invocation failed on session=${sessionId} invocation=${invocationId}: ` +
                `reason=${ev.payload?.reason || "unknown"} errors=${JSON.stringify(errors)} text=${JSON.stringify(text)}`
            );
          }
          return { event: ev, events: collected, cursor, text, errors };
        }
      }
    }
    await new Promise((r) => setTimeout(r, 350));
  }

  throw new Error(
    `Timed out waiting for invocation_complete on session=${sessionId} invocation=${invocationId}; ` +
      `saw ${collected.length} events: ${JSON.stringify(collected.slice(-10))}`
  );
}

async function pollBrokerSandbox(target, sandboxId, predicate, { timeoutMs = 90_000 } = {}) {
  const dispAuth = { Authorization: `Bearer ${target.tokens.dispatcher}` };
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const res = await httpRequest(`${target.urls.broker}/v1/sandboxes/${sandboxId}`, { headers: dispAuth });
    last = res;
    if (res.status === 200 && res.json && predicate(res.json)) {
      return res.json;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Timed out polling sandbox ${sandboxId}; last status=${last?.status} body=${last?.text}`);
}

describe("16: Full-stack real-harness E2E (zero fake peers: real ap-runtime + smolvm harnesses + smolvm sandboxes + model-gateway)", () => {
  const target = loadTarget();
  const realHarnessEnabled =
    process.env.AP_E2E_KVM === "1" && process.env.AP_E2E_REAL_HARNESS === "1" && !target.isLive;
  const stagedSet = new Set(
    (process.env.AP_E2E_STAGED_HARNESSES || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  for (const cfg of HARNESS_MATRIX) {
    test(
      `real ${cfg.harness} harness: turn completion, usage tracking, on-demand smolvm sandbox bash, model switch, suspend (0 orphans), and recall after wake`,
      async (t) => {
        if (!realHarnessEnabled || (stagedSet.size > 0 && !stagedSet.has(cfg.harness))) {
          t.skip(`requires AP_E2E_KVM=1 AP_E2E_REAL_HARNESS=1 with staged ${cfg.harness}.tar`);
          return;
        }

        const sessionId = crypto.randomBytes(16).toString("hex");
        const initialOpId = crypto.randomBytes(16).toString("hex");
        let cursor = 0;

        const launch = signScratchLaunch(target, {
          sessionId,
          operationId: initialOpId,
          harness: cfg.harness,
          interfaceName: cfg.interfaceName,
          model_id: cfg.initialModel,
        });

        const createRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
          method: "POST",
          headers: opHeaders,
          body: { launch },
        });
        assert.equal(createRes.status, 200, `POST /v1/sessions (${cfg.harness}) failed: ${createRes.text}`);
        assert.ok(
          ["starting", "running"].includes(createRes.json.status),
          `unexpected launch status for ${cfg.harness}: ${createRes.text}`
        );
        const initialHarnessId = createRes.json.harness_id;
        assert.match(String(initialHarnessId || ""), /^[0-9a-f]{32}$/, `expected harness_id, got: ${createRes.text}`);
        let activeHarnessId = initialHarnessId;

        try {
          const turn1Marker = `REAL_E2E_${cfg.harness.toUpperCase()}_TURN1_OK`;
          let inv1Id = null;
          if (cfg.harness === "pi") {
            const cli = runAp(target, ["prompt", sessionId, `SCRIPT_REPLY:${turn1Marker}`, "--json"]);
            assert.equal(cli.status, 0, `ap prompt failed (${cli.status}): stdout=${cli.stdout} stderr=${cli.stderr}`);
            const receipt = JSON.parse(cli.stdout);
            inv1Id = receipt.invocation_id;
            assert.ok(inv1Id, `expected invocation_id from ap prompt --json, got: ${cli.stdout}`);
          } else {
            const inv1Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
              method: "POST",
              headers: opHeaders,
              body: { prompt: `SCRIPT_REPLY:${turn1Marker}` },
            });
            assert.equal(inv1Res.status, 201, `Turn 1 (${cfg.harness}) failed: ${inv1Res.text}`);
            inv1Id = inv1Res.json.invocation_id;
          }

          const turn1 = await waitForInvocationComplete(target, sessionId, inv1Id, { after: cursor });
          cursor = turn1.cursor;
          assert.equal(
            turn1.event.payload?.status || "completed",
            "completed",
            `Turn 1 (${cfg.harness}) did not complete cleanly: ${JSON.stringify(turn1.event)} errors=${JSON.stringify(turn1.errors)}`
          );
          assert.ok(
            turn1.text.includes(turn1Marker),
            `Turn 1 (${cfg.harness}) expected ${turn1Marker}, got text=${JSON.stringify(turn1.text)} errors=${JSON.stringify(turn1.errors)}`
          );

          const usageRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
            headers: opHeaders,
          });
          assert.equal(usageRes.status, 200, `GET usage failed: ${usageRes.text}`);
          assert.ok(
            (usageRes.json?.input_tokens || 0) > 0 && (usageRes.json?.output_tokens || 0) > 0,
            `Expected non-zero usage tokens for ${cfg.harness}, got: ${usageRes.text}`
          );

          const sbxMarker = `REAL_SBX_${cfg.harness.toUpperCase()}_${sessionId}`;
          const sentinel = `.ap-wake-${sessionId}`;
          const inv2Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
            method: "POST",
            headers: opHeaders,
            body: { prompt: `SCRIPT_SANDBOX_BASH:echo ${sbxMarker} > ${sentinel} && cat ${sentinel}` },
          });
          assert.equal(inv2Res.status, 201, `Turn 2 (${cfg.harness}) failed: ${inv2Res.text}`);
          const turn2 = await waitForInvocationComplete(target, sessionId, inv2Res.json.invocation_id, {
            after: cursor,
            timeoutMs: 240_000,
          });
          cursor = turn2.cursor;
          assert.ok(
            turn2.text.includes(sbxMarker),
            `Turn 2 (${cfg.harness}) expected sandbox stdout ${sbxMarker}, got text=${JSON.stringify(turn2.text)} errors=${JSON.stringify(turn2.errors)}`
          );

          const sbListRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/sandboxes`, {
            headers: opHeaders,
          });
          assert.equal(sbListRes.status, 200, `GET session sandboxes failed: ${sbListRes.text}`);
          const sandboxes = Array.isArray(sbListRes.json?.sandboxes) ? sbListRes.json.sandboxes : [];
          assert.ok(sandboxes.length >= 1, `expected materialized workspace sandbox, got: ${sbListRes.text}`);
          const sandboxId = sandboxes[sandboxes.length - 1]?.sandbox_id;
          assert.match(String(sandboxId || ""), /^[0-9a-f]{32}$/, `expected bound sandbox_id, got: ${sbListRes.text}`);

          const inv3Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
            method: "POST",
            headers: opHeaders,
            body: { prompt: "SCRIPT_ECHO_MODEL", model: cfg.switchedModel },
          });
          assert.equal(inv3Res.status, 201, `Turn 3 model switch (${cfg.harness}) failed: ${inv3Res.text}`);
          const turn3 = await waitForInvocationComplete(target, sessionId, inv3Res.json.invocation_id, {
            after: cursor,
          });
          cursor = turn3.cursor;
          assert.ok(
            turn3.text.includes(`SCRIPTED_MODEL:${cfg.switchedModel}`),
            `Turn 3 (${cfg.harness}) expected switched model ${cfg.switchedModel}, got text=${JSON.stringify(turn3.text)} errors=${JSON.stringify(turn3.errors)}`
          );

          const suspendToken = signScratchSuspend(target, { sessionId, harnessId: activeHarnessId });
          const suspendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/suspend`, {
            method: "POST",
            headers: opHeaders,
            body: { launch: suspendToken },
          });
          assert.equal(suspendRes.status, 200, `suspend (${cfg.harness}) failed: ${suspendRes.text}`);
          assert.ok(
            ["stopping", "suspended"].includes(suspendRes.json?.status),
            `unexpected suspend status for ${cfg.harness}: ${suspendRes.text}`
          );
          await pollDispatcherSession(target, sessionId, (s) => s.status === "suspended");
          const suspendedSb = await pollBrokerSandbox(target, sandboxId, (s) => s.status === "suspended");
          assert.equal(suspendedSb.status, "suspended", "sandbox must auto-suspend when harness suspends (P2-BUG-003)");

          const resumeOpId = crypto.randomBytes(16).toString("hex");
          const resumeLaunch = signScratchLaunch(target, {
            sessionId,
            operationId: resumeOpId,
            harness: cfg.harness,
            interfaceName: cfg.interfaceName,
            model_id: cfg.switchedModel,
            resume_from: initialHarnessId,
          });
          const wakeMarker = `REAL_WAKE_${cfg.harness.toUpperCase()}_OK`;
          const inv4Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
            method: "POST",
            headers: opHeaders,
            body: {
              prompt: `SCRIPT_SANDBOX_BASH:cat ${sentinel} && rm ${sentinel} && echo ${wakeMarker}`,
              model: cfg.switchedModel,
              resume_launch: resumeLaunch,
            },
          });
          assert.equal(inv4Res.status, 201, `Turn 4 wake (${cfg.harness}) failed: ${inv4Res.text}`);
          const resumedSess = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}`, {
            headers: opHeaders,
          });
          if (resumedSess.status === 200 && resumedSess.json?.harness_id) {
            activeHarnessId = resumedSess.json.harness_id;
          }
          const turn4 = await waitForInvocationComplete(target, sessionId, inv4Res.json.invocation_id, {
            after: cursor,
            timeoutMs: 240_000,
          });
          cursor = turn4.cursor;
          assert.ok(
            turn4.text.includes(sbxMarker) && turn4.text.includes(wakeMarker),
            `Turn 4 wake (${cfg.harness}) expected ${wakeMarker}, got text=${JSON.stringify(turn4.text)} errors=${JSON.stringify(turn4.errors)}`
          );

          const recall = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
            method: "POST",
            headers: opHeaders,
            body: { prompt: "SCRIPT_RECALL_FIRST_REPLY", model: cfg.switchedModel },
          });
          assert.equal(recall.status, 201, `Recall (${cfg.harness}) failed: ${recall.text}`);
          const turn5 = await waitForInvocationComplete(target, sessionId, recall.json.invocation_id, { after: cursor });
          assert.ok(
            turn5.text.includes(turn1Marker),
            `Recall (${cfg.harness}) expected ${turn1Marker}, got text=${JSON.stringify(turn5.text)} errors=${JSON.stringify(turn5.errors)}`
          );
        } finally {
          const cleanupSess = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}`, {
            headers: opHeaders,
          });
          const harnessToSuspend = cleanupSess.json?.harness_id || activeHarnessId;
          if (harnessToSuspend && !["suspended", "exited", "expired", "archived"].includes(cleanupSess.json?.status)) {
            const cleanupSuspend = signScratchSuspend(target, { sessionId, harnessId: harnessToSuspend });
            await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/suspend`, {
              method: "POST",
              headers: opHeaders,
              body: { launch: cleanupSuspend },
            });
          }
        }
      }
    );
  }
});
