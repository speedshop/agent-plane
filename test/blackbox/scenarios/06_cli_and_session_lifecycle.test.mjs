import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, httpRequest, loadTarget, runAp } from "../lib/target.mjs";

const SCENARIO = "06_cli_and_session_lifecycle";

describe("06: Real ap CLI operations, encrypted transcripts, archive & re-invocation refusal, and session end cleanup", () => {
  const target = loadTarget();
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  test("ap doctor, ap credential plan, and ap proposals list work against the catalog and control plane", async () => {
    await verifyOaths(["CLI-COMMON-SESSION-OPS"], SCENARIO, async () => {
      const doctor = runAp(target, ["doctor", "--catalog", target.catalog_dir]);
      assert.equal(doctor.status, 0, `ap doctor failed: stdout=${doctor.stdout} stderr=${doctor.stderr}`);

      const plan = runAp(target, [
        "credential",
        "plan",
        "approvals-demo",
        "--catalog",
        target.catalog_dir,
        "--format",
        "json",
      ]);
      assert.equal(plan.status, 0, `ap credential plan failed: stdout=${plan.stdout} stderr=${plan.stderr}`);
      const planJson = JSON.parse(plan.stdout);
      assert.ok(planJson, "expected JSON credential plan");

      if (!target.isLive) {
        const proposals = runAp(target, ["proposals", "list"]);
        assert.equal(proposals.status, 0, `ap proposals list failed: stdout=${proposals.stdout} stderr=${proposals.stderr}`);
      }
    });
  });

  test("full session lifecycle: create, encrypted transcript, ap sessions/inspect/transcript, archive, re-invocation refusal, and ap end", async (t) => {
    if (target.isLive) {
      t.skip("mutating session lifecycle test runs on ephemeral target only");
      return;
    }

    await verifyOaths(
      [
        "CLI-COMMON-SESSION-OPS",
        "DISP-SESSION-API",
        "LIFECYCLE-ARCHIVE-AND-LRU-EVICTION",
        "LIFECYCLE-ARCHIVED-SESSION-REINVOCATION",
        "LIFECYCLE-SESSION-END-CLEANUP",
      ],
      SCENARIO,
      async () => {
        // 1. Create a session via Dispatcher API.
        const { res: createRes, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createRes.status, 200, `POST /v1/sessions failed: ${createRes.text}`);
        assert.ok(sessionId);

        // 2. Append an encrypted transcript entry and read it back via API + real `ap transcript`.
        const appendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
          method: "POST",
          headers: opHeaders,
          body: {
            kind: "user_message",
            payload: { role: "user", content: "Hello encrypted black-box transcript!" },
          },
        });
        assert.ok([200, 201].includes(appendRes.status), `POST transcript failed: ${appendRes.text}`);

        const listCli = runAp(target, ["sessions"]);
        assert.equal(listCli.status, 0, `ap sessions failed: ${listCli.stderr}`);
        assert.match(listCli.stdout, new RegExp(sessionId));

        const inspectCli = runAp(target, ["inspect", sessionId, "--json"]);
        assert.equal(inspectCli.status, 0, `ap inspect failed: ${inspectCli.stderr}`);
        const inspected = JSON.parse(inspectCli.stdout);
        assert.equal(inspected.session_id || inspected.id, sessionId);

        const transcriptCli = runAp(target, ["transcript", sessionId, "--json"]);
        assert.equal(transcriptCli.status, 0, `ap transcript failed: ${transcriptCli.stderr}`);
        assert.match(transcriptCli.stdout, /Hello encrypted black-box transcript!/);

        // 3. Archive session -> transcript remains readable, but re-invocation is refused!
        const archiveRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/archive`, {
          method: "POST",
          headers: opHeaders,
          body: {},
        });
        assert.equal(archiveRes.status, 200, `POST /v1/sessions/${sessionId}/archive failed: ${archiveRes.text}`);

        const reinvokeRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/invocations`, {
          method: "POST",
          headers: opHeaders,
          body: { prompt: "should be refused after archive" },
        });
        assert.ok(
          [409, 410, 422].includes(reinvokeRes.status),
          `expected archived session re-invocation refusal, got ${reinvokeRes.status}: ${reinvokeRes.text}`
        );

        const archivedTranscript = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
          headers: opHeaders,
        });
        assert.equal(archivedTranscript.status, 200, "archived transcript must remain readable");
        assert.match(archivedTranscript.text, /Hello encrypted black-box transcript!/);

        // 4. Create a second session and end it cleanly via real `ap end`.
        const { res: create2, sessionId: sessionId2 } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(create2.status, 200, `create session 2 failed: ${create2.text}`);

        const endCli = runAp(target, ["end", sessionId2, "--reason", "blackbox-done", "--json"]);
        assert.equal(endCli.status, 0, `ap end failed: stdout=${endCli.stdout} stderr=${endCli.stderr}`);
        const endJson = JSON.parse(endCli.stdout);
        assert.ok(["ended", "exited"].includes(endJson.status), `expected ended/exited status, got ${endCli.stdout}`);
        assert.ok(endJson.ended_at, `expected ended_at timestamp in ${endCli.stdout}`);
      }
    );
  });
});
