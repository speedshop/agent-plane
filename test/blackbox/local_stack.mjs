#!/usr/bin/env node
// Fast local process-supervisor fallback when Docker is unavailable or AP_E2E_SUPERVISOR=local.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bootstrapState } from "./bootstrap.mjs";
import { createVcrServer } from "./vcr/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

async function waitForHealth(url, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return true;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function spawnRails(appRelDir, env, logFile) {
  const cwd = path.join(REPO_ROOT, appRelDir);
  const logFd = fs.openSync(logFile, "a");
  const cleanEnv = { ...process.env, ...env };
  delete cleanEnv.BUNDLE_GEMFILE;
  delete cleanEnv.BUNDLE_BIN_PATH;
  delete cleanEnv.RUBYOPT;

  const migrate = spawnSync("bundle", ["exec", "bin/rails", "db:migrate"], {
    cwd,
    env: cleanEnv,
    stdio: ["ignore", logFd, logFd],
  });
  if (migrate.status !== 0) {
    fs.closeSync(logFd);
    throw new Error(`db:migrate failed for ${appRelDir}; see ${logFile}`);
  }

  const child = spawn(
    "bundle",
    ["exec", "puma", "-C", "-", "-t", "4:8", "-b", `tcp://127.0.0.1:${env.PORT}`],
    { cwd, env: cleanEnv, stdio: ["ignore", logFd, logFd] }
  );
  fs.closeSync(logFd);
  return child;
}

export async function startLocalStack(options = {}) {
  const stack = bootstrapState({
    ...options,
    vcrPort: 8999,
    mode: "ephemeral-local",
  });

  const logsDir = path.join(stack.state_dir, "logs");
  const socketsDir = path.join(stack.state_dir, "sockets");
  fs.mkdirSync(logsDir, { recursive: true });
  fs.mkdirSync(socketsDir, { recursive: true });

  const runtimeSock = path.join(socketsDir, "runtime.sock");
  const vcr = createVcrServer({
    mode: process.env.VCR_MODE || "replay",
    cassettesDir: path.join(__dirname, "cassettes"),
    chunkDelayMs: Number(process.env.VCR_CHUNK_DELAY_MS ?? 1),
  });
  await new Promise((resolve) => vcr.server.listen(stack.ports.vcr, "127.0.0.1", resolve));
  const runtimeServer = vcr.startFakeRuntime(runtimeSock, stack.tokens.provisioner);

  const children = [];

  const provisionerData = path.join(stack.state_dir, "provisioner-data");
  fs.mkdirSync(provisionerData, { recursive: true });
  children.push(
    spawnRails(
      "apps/provisioner",
      {
        RAILS_ENV: "production",
        PORT: String(stack.ports.provisioner),
        SECRET_KEY_BASE: stack.tokens.secretKeyBaseProvisioner,
        PROVISIONER_SURFACE: "direct",
        PROVISIONER_DATA_DIR: provisionerData,
        PROVISIONER_RUNTIME_ID: stack.runtime_id,
        PROVISIONER_BROKER_TOKEN: stack.tokens.broker,
        PROVISIONER_RUNTIME_TOKEN: stack.tokens.provisioner,
        PROVISIONER_LEASE_PUBLIC_KEY_FILE: stack.keys.lease_public_pem,
        PROVISIONER_RUNTIME_SOCKET: runtimeSock,
      },
      path.join(logsDir, "provisioner.log")
    )
  );
  await waitForHealth(`${stack.urls.provisioner}/health`);

  const provisionerNomadData = path.join(stack.state_dir, "provisioner-nomad-data");
  fs.mkdirSync(provisionerNomadData, { recursive: true });
  children.push(
    spawnRails(
      "apps/provisioner",
      {
        RAILS_ENV: "production",
        PORT: String(stack.ports.provisionerNomad),
        SECRET_KEY_BASE: stack.tokens.secretKeyBaseProvisioner,
        PROVISIONER_SURFACE: "nomad",
        PROVISIONER_DATA_DIR: provisionerNomadData,
        PROVISIONER_RUNTIME_ID: stack.runtime_id,
        PROVISIONER_BROKER_TOKEN: stack.tokens.broker,
        PROVISIONER_RUNTIME_TOKEN: stack.tokens.provisioner,
        PROVISIONER_LEASE_PUBLIC_KEY_FILE: stack.keys.lease_public_pem,
        PROVISIONER_RUNTIME_SOCKET: runtimeSock,
      },
      path.join(logsDir, "provisioner-nomad.log")
    )
  );
  await waitForHealth(`${stack.urls.provisioner_nomad}/health`);

  const brokerData = path.join(stack.state_dir, "broker-data");
  fs.mkdirSync(brokerData, { recursive: true });
  children.push(
    spawnRails(
      "apps/broker",
      {
        RAILS_ENV: "production",
        PORT: String(stack.ports.broker),
        RAILS_MAX_THREADS: "8",
        SECRET_KEY_BASE: stack.tokens.secretKeyBaseBroker,
        BROKER_DB_PATH: path.join(brokerData, "broker.sqlite3"),
        BROKER_ID: stack.broker_id,
        BROKER_PROJECT: stack.project,
        BROKER_COMPARTMENT: stack.compartment,
        BROKER_REPOSITORY: stack.repository,
        BROKER_POLICY_REVISION: stack.policy_revision,
        BROKER_CATALOG_PATH: stack.catalog_dir,
        BROKER_OPERATOR_PUBLIC_KEY_FILE: stack.keys.operator_public_pem,
        BROKER_LEASE_PRIVATE_KEY_FILE: stack.keys.lease_private_pem,
        BROKER_HOST_KEY_FILE: stack.keys.host_key,
        BROKER_OPERATOR_TOKEN: stack.tokens.operator,
        BROKER_DISPATCHER_TOKEN: stack.tokens.dispatcher,
        BROKER_PROVISIONER_TOKEN: stack.tokens.broker,
        BROKER_GATEWAY_TOKEN: stack.tokens.gateway,
        BROKER_MCP_SERVICE_TOKEN: stack.tokens.mcpService,
        BROKER_RUNTIME_ID: stack.runtime_id,
        BROKER_PROVISIONER_URL: stack.urls.provisioner,
        BROKER_DISPATCHER_URL: stack.urls.dispatcher,
        BROKER_PUBLIC_ORIGIN: stack.urls.broker,
        BROKER_MAX_CPUS: "4",
        BROKER_MAX_MEMORY_MIB: "4096",
        BROKER_MAX_LEASE_SECONDS: "300",
        BROKER_SESSION_REQUEST_LIMIT: "100",
        BROKER_429_MAX_RETRIES: "3",
        BROKER_429_BASE_DELAY_SECONDS: "0.05",
        BROKER_429_MAX_DELAY_SECONDS: "0.2",
        BROKER_429_JITTER_RATIO: "0.0",
        BROKER_ROUTE_ANTHROPIC_DIRECT_API_KEY: "vcr-dummy-anthropic-api-key-000000",
        BROKER_ROUTE_OPENAI_DIRECT_API_KEY: "vcr-dummy-openai-api-key-00000000",
        BROKER_ROUTE_BASETEN_ZDR_API_KEY: "vcr-dummy-baseten-api-key-0000000",
        BROKER_ROUTE_VERTEX_PRIMARY_API_KEY: "vcr-dummy-vertex-api-key-00000000",
      },
      path.join(logsDir, "broker.log")
    )
  );
  await waitForHealth(`${stack.urls.broker}/health`);

  const dispatcherData = path.join(stack.state_dir, "dispatcher-data");
  fs.mkdirSync(dispatcherData, { recursive: true });
  children.push(
    spawnRails(
      "apps/dispatcher",
      {
        RAILS_ENV: "production",
        PORT: String(stack.ports.dispatcher),
        SECRET_KEY_BASE: stack.tokens.secretKeyBaseDispatcher,
        DISPATCHER_DATA_DIR: dispatcherData,
        DISPATCHER_OPERATOR_TOKEN: stack.tokens.operator,
        DISPATCHER_OPERATOR_PUBLIC_KEY_FILE: stack.keys.operator_public_pem,
        DISPATCHER_BROKER_TOKEN: stack.tokens.dispatcher,
        DISPATCHER_BROKER_ID: stack.broker_id,
        DISPATCHER_BROKER_URL: stack.urls.broker,
        DISPATCHER_PROJECT: stack.project,
        DISPATCHER_COMPARTMENT: stack.compartment,
        DISPATCHER_REPOSITORY: stack.repository,
        DISPATCHER_POLICY_REVISION: stack.policy_revision,
        DISPATCHER_CATALOG_PATH: stack.catalog_dir,
        MODELS_DEV_API_URL: `${stack.urls.vcr}/models.dev/api.json`,
      },
      path.join(logsDir, "dispatcher.log")
    )
  );
  await waitForHealth(`${stack.urls.dispatcher}/health`);

  return {
    stack,
    async stop() {
      for (const child of children) {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore
        }
      }
      if (runtimeServer) runtimeServer.close();
      vcr.server.close();
    },
  };
}
