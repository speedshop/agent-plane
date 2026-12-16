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

function signScratchLaunch(target, { sessionId, harnessId, harness, interfaceName, model_id, resume_from = null }) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    jti: harnessId,
    session_id: sessionId,
    project: "scratch",
    compartment: target.compartment,
    repository: null,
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
        if (ev.invocation_id === invocationId && type === "invocation_complete") {
          const text = collected
            .filter((e) => e.invocation_id === invocationId && (e.type || e.event_type) === "text_delta")
            .map((e) => e.payload?.text ?? e.payload?.delta ?? "")
            .join("");
          const errors = collected
            .filter((e) => e.invocation_id === invocationId && (e.type || e.event_type) === "error")
            .map((e) => e.payload?.message || JSON.stringify(e.payload));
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
      `real ${cfg.harness} harness: turn completion, usage tracking, on-demand smolvm sandbox bash, model switch, suspend (0 orphans), and wake`,
      async (t) => {
        if (!realHarnessEnabled || (stagedSet.size > 0 && !stagedSet.has(cfg.harness))) {
          t.skip(`requires AP_E2E_KVM=1 AP_E2E_REAL_HARNESS=1 with staged ${cfg.harness}.tar`);
          return;
        }

        const sessionId = crypto.randomBytes(16).toString("hex");
        const initialHarnessId = crypto.randomBytes(16).toString("hex");
        let cursor = 0;

        const launch = signScratchLaunch(target, {
          sessionId,
          harnessId: initialHarnessId,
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

        try {
          // 1. Turn 1: real harness completion (also exercises real `ap prompt` CLI for Pi).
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

          // Usage accounting recorded from real harness completion (BUG-012).
          const usageRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/usage`, {
            headers: opHeaders,
          });
          assert.equal(usageRes.status, 200, `GET usage failed: ${usageRes.text}`);
          assert.ok(
            (usageRes.json?.input_tokens || 0) > 0 && (usageRes.json?.output_tokens || 0) > 0,
            `Expected non-zero usage tokens for ${cfg.harness}, got: ${usageRes.text}`
          );

          // 2. Turn 2: real on-demand smolvm sandbox tool execution via bash.
          const sbxMarker = `REAL_SBX_${cfg.harness.toUpperCase()}_OK`;
          const inv2Res = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
            method: "POST",
            headers: opHeaders,
            body: { prompt: `SCRIPT_SANDBOX_BASH:echo ${sbxMarker}` },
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

          // Confirm a real workspace sandbox was materialized and bound to the session.
          const sessAfterTool = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}`, {
            headers: opHeaders,
          });
          assert.equal(sessAfterTool.status, 200);
          const sandboxId = sessAfterTool.json?.sandbox_id;
          assert.match(String(sandboxId || ""), /^[0-9a-f]{32}$/, `expected bound sandbox_id, got: ${sessAfterTool.text}`);

          // 3. Turn 3: real mid-session model switch (BUG-022 / #252 / #255 / #257).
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

          // 4. Suspend harness -> sandbox auto-suspends with zero orphans (P2-BUG-003).
          const suspendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/harness/suspend`, {
            method: "POST",
            headers: opHeaders,
            body: { reason: "e2e_suspend_wake_check" },
          });
          assert.equal(suspendRes.status, 200, `suspend (${cfg.harness}) failed: ${suspendRes.text}`);
          const suspendedSb = await pollBrokerSandbox(target, sandboxId, (s) => s.status === "suspended");
          assert.equal(suspendedSb.status, "suspended", "sandbox must auto-suspend when harness suspends (P2-BUG-003)");

          // 5. Wake after model switch + sandbox suspend (P2-BUG-006, P2-BUG-014).
          const resumeHarnessId = crypto.randomBytes(16).toString("hex");
          const resumeLaunch = signScratchLaunch(target, {
            sessionId,
            harnessId: resumeHarnessId,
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
              prompt: `SCRIPT_SANDBOX_BASH:echo ${wakeMarker}`,
              model: cfg.switchedModel,
              resume_launch: resumeLaunch,
            },
          });
          assert.equal(inv4Res.status, 201, `Turn 4 wake (${cfg.harness}) failed: ${inv4Res.text}`);
          const turn4 = await waitForInvocationComplete(target, sessionId, inv4Res.json.invocation_id, {
            after: cursor,
            timeoutMs: 240_000,
          });
          cursor = turn4.cursor;
          assert.ok(
            turn4.text.includes(wakeMarker),
            `Turn 4 wake (${cfg.harness}) expected ${wakeMarker}, got text=${JSON.stringify(turn4.text)} errors=${JSON.stringify(turn4.errors)}`
          );
        } finally {
          // Always suspend harness + workspace so subsequent harness tests have full KVM RAM headroom.
          await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/harness/suspend`, {
            method: "POST",
            headers: opHeaders,
            body: { reason: "e2e_cleanup" },
          });
        }
      }
    );
  }
});
