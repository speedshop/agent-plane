import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, httpRequest, loadTarget } from "../lib/target.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const COMPOSE_FILE = path.resolve(__dirname, "../docker-compose.yml");
const SCENARIO = "07_deploy_chaos";

describe("07: Deploy chaos — dispatcher restart recovery", () => {
  const target = loadTarget();

  test("restarting dispatcher container mid-poll preserves sessions and recovers cleanly", async (t) => {
    if (target.isLive || !target.isDocker) {
      t.skip("ephemeral Docker Compose mode only");
      return;
    }

    await verifyOaths(["OP-UPGRADE-COMPUTE-HOST"], SCENARIO, async () => {
      const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

      // 1. Create a session before the restart.
      const { res: before, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(before.status, 200, `create session before chaos failed: ${before.text}`);

      // 2. Restart the real dispatcher container via docker compose.
      const projectName = process.env.AP_BLACKBOX_COMPOSE_PROJECT || "ap-blackbox";
      const envFile = process.env.AP_BLACKBOX_COMPOSE_ENV || path.resolve(__dirname, "../.state/env");
      const restart = spawnSync(
        "docker",
        ["compose", "--project-name", projectName, "--env-file", envFile, "-f", COMPOSE_FILE, "restart", "dispatcher"],
        { encoding: "utf8", timeout: 60_000 }
      );
      assert.equal(restart.status, 0, `docker compose restart dispatcher failed: ${restart.stderr}`);

      // 3. Poll GET /v1/sessions until Dispatcher recovers and returns the pre-restart session.
      const deadline = Date.now() + 45_000;
      let recovered = false;
      while (Date.now() < deadline) {
        try {
          const res = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, { headers: opHeaders });
          if (res.status === 200) {
            const list = res.json?.sessions || res.json || [];
            if (Array.isArray(list) && list.some((s) => (s.session_id || s.id) === sessionId)) {
              recovered = true;
              break;
            }
          }
        } catch {
          // Connection refused while puma restarts — expected during rolling restart.
        }
        await new Promise((r) => setTimeout(r, 400));
      }
      assert.equal(recovered, true, `dispatcher did not recover session ${sessionId} after container restart`);
    });
  });
});
