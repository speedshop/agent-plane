import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_OATHS_LOG = path.resolve(__dirname, "../.state/oaths.jsonl");
export const DEFAULT_OATHS_OUT = path.resolve(__dirname, "../oath-results.json");

export function recordOath(oathIds, { passed, scenario, detail = null }) {
  const ids = Array.isArray(oathIds) ? oathIds : [oathIds];
  const logPath = process.env.AP_BLACKBOX_OATHS_LOG || DEFAULT_OATHS_LOG;
  fs.mkdirSync(path.dirname(logPath), { recursive: true });
  const ts = new Date().toISOString();
  const lines = ids.map((id) =>
    JSON.stringify({ id, passed: Boolean(passed), scenario, detail, ts })
  );
  fs.appendFileSync(logPath, lines.join("\n") + "\n", "utf8");
}

export async function verifyOaths(oathIds, scenario, fn) {
  try {
    const result = await fn();
    recordOath(oathIds, { passed: true, scenario });
    return result;
  } catch (err) {
    recordOath(oathIds, { passed: false, scenario, detail: String(err?.message || err) });
    throw err;
  }
}

export function finalizeOathResults(logPath = DEFAULT_OATHS_LOG, outPath = DEFAULT_OATHS_OUT) {
  const oaths = {};
  if (fs.existsSync(logPath)) {
    const raw = fs.readFileSync(logPath, "utf8");
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let entry;
      try {
        entry = JSON.parse(trimmed);
      } catch {
        continue;
      }
      if (!entry.id) continue;
      if (!oaths[entry.id]) {
        oaths[entry.id] = {
          passed: true,
          scenarios: [],
          last_detail: null,
          verified_at: entry.ts,
        };
      }
      if (!entry.passed) {
        oaths[entry.id].passed = false;
        oaths[entry.id].last_detail = entry.detail || "failed";
      }
      if (entry.scenario && !oaths[entry.id].scenarios.includes(entry.scenario)) {
        oaths[entry.id].scenarios.push(entry.scenario);
      }
      oaths[entry.id].verified_at = entry.ts;
    }
  }

  const summary = {
    generated_at: new Date().toISOString(),
    target: process.env.AP_E2E_TARGET || "ephemeral",
    total_oaths: Object.keys(oaths).length,
    passed_oaths: Object.values(oaths).filter((o) => o.passed).length,
    failed_oaths: Object.values(oaths).filter((o) => !o.passed).length,
    oaths,
  };

  const tmp = `${outPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(summary, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, outPath);
  return summary;
}
