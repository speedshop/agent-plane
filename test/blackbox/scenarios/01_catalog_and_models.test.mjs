import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { httpRequest, loadTarget, runAp } from "../lib/target.mjs";

const SCENARIO = "01_catalog_and_models";

describe("01: Catalog composition, Starlark rules, and models.dev enrichment", () => {
  const target = loadTarget();
  const authHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  test("ap catalog check validates $include composition and Starlark check_template rules", async () => {
    await verifyOaths(["CAP-TEMPLATE-COMPOSITION-AND-STARLARK-RULES"], SCENARIO, async () => {
      const res = runAp(target, ["catalog", "check", "--catalog", target.catalog_dir, "--json"]);
      assert.equal(res.status, 0, `ap catalog check failed: stdout=${res.stdout} stderr=${res.stderr}`);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.ok, true, `expected catalog check ok=true, got: ${res.stdout}`);
    });
  });

  test("GET /v1/models and GET /v1/models/preview enrich with models.dev, preserve day-0 models, and apply Starlark filter_models", async () => {
    await verifyOaths(
      ["CAP-TEMPLATE-COMPOSITION-AND-STARLARK-RULES", "CAP-DYNAMIC-MODEL-DISCOVERY"],
      SCENARIO,
      async () => {
        const modelsRes = await httpRequest(`${target.urls.dispatcher}/v1/models?project=strict-app`, {
          headers: authHeaders,
        });
        assert.equal(modelsRes.status, 200, `GET /v1/models failed: ${modelsRes.text}`);
        assert.ok(Array.isArray(modelsRes.json?.models), "expected models array");

        if (target.isLive) return;

        const previewRes = await httpRequest(
          `${target.urls.dispatcher}/v1/models/preview?template=client-strict&explain=true`,
          { headers: authHeaders }
        );
        assert.equal(previewRes.status, 200, `GET /v1/models/preview failed: ${previewRes.text}`);
        const body = previewRes.json;
        const ids = body.models.map((m) => m.id);

        // Starlark filter_models drops older claude-sonnet-4-0 in favor of claude-sonnet-4-5.
        assert.ok(ids.includes("claude-sonnet-4-5"), `expected claude-sonnet-4-5 in ${JSON.stringify(ids)}`);
        assert.ok(!ids.includes("claude-sonnet-4-0"), `expected Starlark filter_models to drop claude-sonnet-4-0: ${JSON.stringify(ids)}`);

        // Day-0 model absent from models.dev is NEVER hidden.
        assert.ok(ids.includes("claude-day0-preview"), `expected day-0 model claude-day0-preview preserved in ${JSON.stringify(ids)}`);

        // models.dev enrichment attached family, release_date, reasoning, limit, cost.
        const sonnet45 = body.models.find((m) => m.id === "claude-sonnet-4-5");
        assert.equal(sonnet45.family, "claude-sonnet");
        assert.equal(sonnet45.release_date, "2025-09-29");
        assert.equal(sonnet45.reasoning, true);
        // Template client-strict orders [baseten-zdr, anthropic-direct] so baseten-zdr wins.
        assert.equal(sonnet45.route, "baseten-zdr");

        // Real `ap models preview client-strict --explain` CLI works against Dispatcher.
        const cli = runAp(target, ["models", "preview", "client-strict", "--explain", "--json"]);
        assert.equal(cli.status, 0, `ap models preview failed: stdout=${cli.stdout} stderr=${cli.stderr}`);
        const cliJson = JSON.parse(cli.stdout);
        assert.ok(cliJson.models.some((m) => m.id === "claude-sonnet-4-5"));
      }
    );
  });
});
