#!/usr/bin/env node
// Target-agnostic parallel black-box E2E test runner.
// Usage:
//   node test/blackbox/run.mjs
//   AP_E2E_TARGET=live AP_DISPATCHER_URL=https://... AP_OPERATOR_TOKEN=... node test/blackbox/run.mjs
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bootstrapState, DEFAULT_STATE_DIR } from "./bootstrap.mjs";
import { startKvmRuntime } from "./lib/kvm_runtime.mjs";
import { DEFAULT_OATHS_LOG, DEFAULT_OATHS_OUT, finalizeOathResults } from "./lib/oaths.mjs";
import { startLocalStack } from "./local_stack.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const COMPOSE_FILE = path.join(__dirname, "docker-compose.yml");
const COMPOSE_KVM_FILE = path.join(__dirname, "docker-compose.kvm.yml");
const SCENARIOS_DIR = path.join(__dirname, "scenarios");

function dockerAvailable() {
  const res = spawnSync("docker", ["info"], { stdio: "ignore" });
  return res.status === 0;
}

function ensureApBinary() {
  if (process.env.AP_BIN && fs.existsSync(process.env.AP_BIN)) return process.env.AP_BIN;
  const targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
  const debugBin = path.join(targetDir, "debug", "ap");
  if (fs.existsSync(debugBin)) return debugBin;
  console.log("[blackbox] building ap CLI binary...");
  const build = spawnSync("cargo", ["build", "-p", "ap"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  if (build.status !== 0) {
    throw new Error("failed to build ap CLI binary");
  }
  return debugBin;
}

function listScenarioFiles() {
  return fs
    .readdirSync(SCENARIOS_DIR)
    .filter((f) => f.endsWith(".test.mjs"))
    .sort()
    .map((f) => path.join(SCENARIOS_DIR, f));
}

function runAsync(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "inherit", ...options });
    child.on("error", reject);
    child.on("close", (code, signal) => {
      resolve({ status: code ?? (signal ? 1 : 0) });
    });
  });
}

async function waitForUrl(url, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  const targetMode = (process.env.AP_E2E_TARGET || (process.env.AP_DISPATCHER_URL ? "live" : "ephemeral")).toLowerCase();
  const stateDir = process.env.AP_BLACKBOX_STATE_DIR || DEFAULT_STATE_DIR;
  const oathsLog = process.env.AP_BLACKBOX_OATHS_LOG || DEFAULT_OATHS_LOG;
  const oathsOut = process.env.AP_BLACKBOX_OATHS_OUT || DEFAULT_OATHS_OUT;

  fs.mkdirSync(stateDir, { recursive: true });
  if (fs.existsSync(oathsLog)) fs.unlinkSync(oathsLog);

  const scenarios = listScenarioFiles();
  const kvmEnabled = process.env.AP_E2E_KVM === "1";
  const kvmOnly = process.env.AP_E2E_KVM_ONLY === "1";
  const skipTests = process.env.AP_BLACKBOX_SKIP_TESTS === "1";
  const concurrency = String(process.env.AP_E2E_CONCURRENCY || (kvmEnabled ? 4 : 8));

  if (targetMode === "live") {
    console.log(`[blackbox] running ${scenarios.length} scenarios in LIVE mode against ${process.env.AP_DISPATCHER_URL}`);
    const testRun = spawnSync(
      process.execPath,
      ["--test", `--test-concurrency=${concurrency}`, ...scenarios],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, AP_E2E_TARGET: "live", AP_BLACKBOX_OATHS_LOG: oathsLog },
        stdio: "inherit",
      }
    );
    const summary = finalizeOathResults(oathsLog, oathsOut);
    console.log(`[blackbox] recorded ${summary.passed_oaths}/${summary.total_oaths} oaths to ${oathsOut}`);
    process.exit(testRun.status ?? 1);
  }

  ensureApBinary();

  const supervisor = (process.env.AP_E2E_SUPERVISOR || (dockerAvailable() ? "docker" : "local")).toLowerCase();
  let cleanup = async () => {};
  let kvmRuntime = null;
  let composeArgs = null;
  let extraEnv = {
    AP_E2E_TARGET: "ephemeral",
    AP_BLACKBOX_OATHS_LOG: oathsLog,
    AP_BLACKBOX_DOCKER: supervisor === "docker" ? "1" : "0",
    ...(kvmEnabled ? { AP_E2E_KVM: "1" } : {}),
  };

  try {
    if (supervisor === "docker") {
      console.log(
        `[blackbox] bootstrapping ephemeral keys & config for Docker Compose stack${kvmEnabled ? " (KVM + smolvm)" : ""}...`
      );
      const stack = bootstrapState({ stateDir, mode: kvmEnabled ? "ephemeral-kvm" : "ephemeral-docker" });
      const envFile = path.join(stateDir, "env");
      const projectName = process.env.AP_BLACKBOX_COMPOSE_PROJECT || "ap-blackbox";
      extraEnv.AP_BLACKBOX_COMPOSE_PROJECT = projectName;
      extraEnv.AP_BLACKBOX_COMPOSE_ENV = envFile;

      if (kvmEnabled) {
        kvmRuntime = await startKvmRuntime({ stateDir, stack });
        const hostUid = typeof process.getuid === "function" ? process.getuid() : 1000;
        const hostGid = typeof process.getgid === "function" ? process.getgid() : 1000;
        fs.appendFileSync(
          envFile,
          [
            `AP_BLACKBOX_KVM_SOCKETS_DIR=${kvmRuntime.kvmSocketsDir}`,
            `AP_BLACKBOX_HOST_UID=${hostUid}`,
            `AP_BLACKBOX_HOST_GID=${hostGid}`,
          ].join("\n") + "\n",
          "utf8"
        );
        extraEnv.AP_BLACKBOX_RUNTIME_DIR = kvmRuntime.runtimeDir;
        if (kvmRuntime.stagedHarnesses.length > 0) {
          extraEnv.AP_E2E_REAL_HARNESS = "1";
          extraEnv.AP_E2E_STAGED_HARNESSES = kvmRuntime.stagedHarnesses.join(",");
        }
      }

      composeArgs = [
        "--project-name",
        projectName,
        "--env-file",
        envFile,
        "-f",
        COMPOSE_FILE,
        ...(kvmEnabled ? ["-f", COMPOSE_KVM_FILE] : []),
      ];
      cleanup = async () => {
        if (process.env.AP_BLACKBOX_KEEP_STACK === "1") {
          console.log("[blackbox] AP_BLACKBOX_KEEP_STACK=1 set; leaving Docker Compose stack running.");
          return;
        }
        console.log("[blackbox] tearing down Docker Compose stack...");
        spawnSync("docker", ["compose", ...composeArgs, "down", "-v", "--remove-orphans"], {
          cwd: REPO_ROOT,
          stdio: "inherit",
        });
        if (kvmRuntime) {
          console.log("[blackbox] stopping real ap-runtime...");
          await kvmRuntime.stop();
        }
        fs.rmSync(stateDir, { recursive: true, force: true });
      };

      const skipBuild = process.env.AP_BLACKBOX_SKIP_BUILD === "1";
      console.log(
        `[blackbox] ${skipBuild ? "booting prebuilt" : "building & booting"} Docker Compose stack (vcr, provisioner, broker, dispatcher, model-gateway, mcp-gateway)...`
      );
      const up = spawnSync(
        "docker",
        ["compose", ...composeArgs, "up", "-d", ...(skipBuild ? ["--no-build"] : ["--build"]), "--wait"],
        {
          cwd: REPO_ROOT,
          stdio: "inherit",
        }
      );
      if (up.status !== 0) {
        spawnSync("docker", ["compose", ...composeArgs, "logs", "--tail=80"], {
          cwd: REPO_ROOT,
          stdio: "inherit",
        });
        throw new Error("docker compose up failed");
      }

      await Promise.all([
        waitForUrl(`${stack.urls.vcr}/health`),
        waitForUrl(`${stack.urls.provisioner}/health`),
        waitForUrl(`${stack.urls.broker}/health`),
        waitForUrl(`${stack.urls.dispatcher}/health`),
      ]);
      console.log("[blackbox] all services healthy! Running parallel black-box scenarios...");
    } else {
      console.log("[blackbox] Docker unavailable or AP_E2E_SUPERVISOR=local; booting local process-supervisor stack...");
      const local = await startLocalStack({ stateDir });
      cleanup = async () => {
        console.log("[blackbox] stopping local process-supervisor stack...");
        await local.stop();
      };
      console.log("[blackbox] local stack healthy! Running parallel black-box scenarios...");
    }

    const execCmd = process.env.AP_BLACKBOX_EXEC?.trim();
    if (execCmd) {
      console.log("[blackbox] running AP_BLACKBOX_EXEC command against live stack...");
      const execRun = await runAsync("bash", ["-euo", "pipefail", "-c", execCmd], {
        cwd: process.env.AP_BLACKBOX_EXEC_CWD || REPO_ROOT,
        env: {
          ...process.env,
          ...extraEnv,
          AP_CLIENT_HOME: path.join(stateDir, "ap-home"),
          AP_BLACKBOX_STATE_DIR: stateDir,
        },
      });
      const execStatus = execRun.status ?? 1;
      if (execStatus !== 0) {
        if (supervisor === "docker" && composeArgs) {
          spawnSync("docker", ["compose", ...composeArgs, "logs", "--tail=60"], {
            cwd: REPO_ROOT,
            stdio: "inherit",
          });
        }
        if (kvmRuntime && fs.existsSync(kvmRuntime.logFile)) {
          console.log("[blackbox] ap-runtime.log tail:");
          console.log(fs.readFileSync(kvmRuntime.logFile, "utf8").slice(-8000));
        }
        process.exitCode = execStatus;
      }
      return;
    }

    if (skipTests) {
      console.log("[blackbox] AP_BLACKBOX_SKIP_TESTS=1 set; stack is booted and healthy.");
      return;
    }

    const isKvmScenario = (s) => path.basename(s).includes("_kvm_");
    const parallelScenarios = kvmOnly
      ? []
      : scenarios.filter((s) => !path.basename(s).startsWith("07_") && !isKvmScenario(s));
    const kvmScenarios = scenarios.filter(isKvmScenario);
    const chaosScenarios = kvmOnly ? [] : scenarios.filter((s) => path.basename(s).startsWith("07_"));

    let finalStatus = 0;
    if (parallelScenarios.length > 0) {
      const testRun = await runAsync(
        process.execPath,
        ["--test", `--test-concurrency=${concurrency}`, ...parallelScenarios],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, ...extraEnv },
        }
      );
      finalStatus = testRun.status ?? 1;
    }
    if (finalStatus === 0 && kvmScenarios.length > 0) {
      console.log(
        `[blackbox] running KVM/smolvm scenarios${kvmEnabled ? " (real microVMs + real harnesses)" : " (skipping - AP_E2E_KVM!=1)"}...`
      );
      const kvmRun = await runAsync(
        process.execPath,
        ["--test", "--test-concurrency=1", ...kvmScenarios],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, ...extraEnv },
        }
      );
      finalStatus = kvmRun.status ?? 1;
    }
    if (finalStatus === 0 && chaosScenarios.length > 0) {
      console.log("[blackbox] running deploy chaos scenario...");
      const chaosRun = await runAsync(
        process.execPath,
        ["--test", ...chaosScenarios],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, ...extraEnv },
        }
      );
      finalStatus = chaosRun.status ?? 1;
    }

    const summary = finalizeOathResults(oathsLog, oathsOut);
    console.log(
      `[blackbox] oath verification summary: ${summary.passed_oaths}/${summary.total_oaths} passed (${summary.failed_oaths} failed) -> ${oathsOut}`
    );

    if (finalStatus !== 0) {
      if (supervisor === "docker" && composeArgs) {
        spawnSync("docker", ["compose", ...composeArgs, "logs", "--tail=40"], {
          cwd: REPO_ROOT,
          stdio: "inherit",
        });
      }
      if (kvmRuntime && fs.existsSync(kvmRuntime.logFile)) {
        console.log("[blackbox] ap-runtime.log tail:");
        console.log(fs.readFileSync(kvmRuntime.logFile, "utf8").slice(-8000));
      }
      process.exitCode = finalStatus;
    }
  } finally {
    await cleanup();
  }
}

main().catch((err) => {
  console.error("[blackbox] fatal:", err);
  process.exit(1);
});
