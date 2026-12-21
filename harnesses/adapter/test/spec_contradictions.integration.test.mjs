import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

test("agy harness launcher routes inference through model_url instead of ignoring it", async () => {
  const launchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/agy/launch.mjs"), "utf8");
  assert.match(
    launchSrc,
    /session\.modelUrl/,
    "harnesses/agy/launch.mjs reads model_url in readSession() but never references session.modelUrl when launching agy"
  );
});

test("codex harness launcher does not run with --dangerously-bypass-approvals-and-sandbox without disabling local file tools", async () => {
  const launchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/codex/launch.mjs"), "utf8");
  assert.doesNotMatch(
    launchSrc,
    /--dangerously-bypass-approvals-and-sandbox/,
    "harnesses/codex/launch.mjs must not bypass approvals/sandbox while local non-shell tools remain enabled on the harness host"
  );
});

test("P3-BUG-005: ap-pane-bridge forwards inline images for all 4 harnesses (pi, claude, codex, agy) and agy launcher handles image blocks", async () => {
  const bridgeSrc = fs.readFileSync(path.join(repoRoot, "apps/dispatcher/bin/ap-pane-bridge"), "utf8");
  for (const harness of ["pi", "claude", "codex", "agy"]) {
    const caseRe = new RegExp(`when "${harness}"[\\s\\S]*?(?=\\n    when "|\\n    else)`);
    const match = bridgeSrc.match(caseRe);
    assert.ok(match, `missing when "${harness}" in ap-pane-bridge`);
    assert.match(match[0], /\bimages\b/, `ap-pane-bridge when "${harness}" must forward image attachments`);
  }

  const agyLaunchSrc = fs.readFileSync(path.join(repoRoot, "harnesses/agy/launch.mjs"), "utf8");
  assert.match(agyLaunchSrc, /extractImages/, "harnesses/agy/launch.mjs must extract inline images");
  assert.match(agyLaunchSrc, /type:\s*'image'/, "harnesses/agy/launch.mjs must send ACP image content blocks");
});
