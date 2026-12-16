import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

// Skipped-for-CI regression tests tracking direct spec contradictions in harness launchers.
// Each test is linked to its corresponding `:failing` Varar rule in test/varar/*.steps.rb.
// Remove `.skip` as each contradiction is fixed and flip the Varar rule back to `:implemented`.

// SEC-P17-MODEL-GATEWAY-PATH, HARNESS-MODEL-GATEWAY
test("agy harness launcher routes inference through model_url instead of ignoring it", async () => {
  const launchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/agy/launch.mjs"), "utf8");
  assert.match(
    launchSrc,
    /session\.modelUrl/,
    "harnesses/agy/launch.mjs reads model_url in readSession() but never references session.modelUrl when launching agy"
  );
});

// HARNESS-HOST-NO-EXECUTION
test("codex harness launcher does not run with --dangerously-bypass-approvals-and-sandbox without disabling local file tools", async () => {
  const launchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/codex/launch.mjs"), "utf8");
  assert.doesNotMatch(
    launchSrc,
    /--dangerously-bypass-approvals-and-sandbox/,
    "harnesses/codex/launch.mjs must not bypass approvals/sandbox while local non-shell tools remain enabled on the harness host"
  );
});

// P3-BUG-005: every harness in ap-pane-bridge must forward image attachments
test("P3-BUG-005: ap-pane-bridge forwards inline images for all 4 harnesses (pi, claude, codex, agy) and agy launcher handles image blocks", async () => {
  const bridgeSrc = fs.readFileSync(path.join(repoRoot, "apps/dispatcher/bin/ap-pane-bridge"), "utf8");
  for (const harness of ["pi", "claude", "codex", "agy"]) {
    const caseRe = new RegExp(`case '${harness}':[\\s\\S]*?(?=case '|default:)`);
    const match = bridgeSrc.match(caseRe);
    assert.ok(match, `missing case '${harness}' in ap-pane-bridge`);
    assert.match(match[0], /\bimages\b/, `ap-pane-bridge case '${harness}' must forward image attachments`);
  }

  const agyLaunchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/agy/launch.mjs"), "utf8");
  assert.match(agyLaunchSrc, /extractImages/, "harnesses/agy/launch.mjs must extract inline images");
  assert.match(agyLaunchSrc, /type:\s*'image'/, "harnesses/agy/launch.mjs must send ACP image content blocks");
});
