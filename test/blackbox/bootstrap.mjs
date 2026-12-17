#!/usr/bin/env node
// Generates ephemeral Ed25519 keys, bearer tokens, ap-home config, and compose .env
// for the full-stack black-box E2E target. Zero external dependencies.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_STATE_DIR = path.join(__dirname, ".state");
export const CATALOG_DIR = path.join(__dirname, "fixtures", "catalog");

function generateEd25519PemPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return {
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function randomHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString("hex");
}

function writeFileMode(filePath, content, mode) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
  fs.chmodSync(filePath, mode);
}

export function bootstrapState(options = {}) {
  const stateDir = options.stateDir || process.env.AP_BLACKBOX_STATE_DIR || DEFAULT_STATE_DIR;
  const ports = {
    vcr: Number(options.vcrPort || process.env.AP_BLACKBOX_VCR_PORT || 18999),
    broker: Number(options.brokerPort || process.env.AP_BLACKBOX_BROKER_PORT || 14060),
    dispatcher: Number(options.dispatcherPort || process.env.AP_BLACKBOX_DISPATCHER_PORT || 13000),
    provisioner: Number(options.provisionerPort || process.env.AP_BLACKBOX_PROVISIONER_PORT || 13001),
    provisionerNomad: Number(options.provisionerNomadPort || process.env.AP_BLACKBOX_PROVISIONER_NOMAD_PORT || 13002),
    mcpGateway: Number(options.mcpGatewayPort || process.env.AP_BLACKBOX_MCP_PORT || 18082),
  };

  const keysDir = path.join(stateDir, "keys");
  const apHome = path.join(stateDir, "ap-home");
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(keysDir, { recursive: true });
  fs.mkdirSync(apHome, { recursive: true });
  fs.chmodSync(keysDir, 0o755);
  fs.chmodSync(apHome, 0o700);

  const operatorKey = generateEd25519PemPair();
  const leaseKey = generateEd25519PemPair();

  const brokerId = crypto.randomUUID();
  const runtimeId = crypto.randomUUID();
  const policyRevision = "blackbox-v1";
  const project = "demo-app";
  const compartment = "personal";
  const repository = "octocat/Hello-World";

  const tokens = {
    operator: randomHex(32),
    dispatcher: randomHex(32),
    broker: randomHex(32),
    provisioner: randomHex(32),
    gateway: randomHex(32),
    mcpService: `ap_svc_${randomHex(32)}`,
    hostKey: randomHex(32),
    secretKeyBaseBroker: randomHex(32),
    secretKeyBaseDispatcher: randomHex(32),
    secretKeyBaseProvisioner: randomHex(32),
  };

  // Container-readable key files (mounted :ro in Docker Compose).
  writeFileMode(path.join(keysDir, "operator.pem"), operatorKey.publicPem, 0o644);
  writeFileMode(path.join(keysDir, "operator-private.pem"), operatorKey.privatePem, 0o600);
  writeFileMode(path.join(keysDir, "broker.pem"), leaseKey.publicPem, 0o644);
  writeFileMode(path.join(keysDir, "signing.pem"), leaseKey.privatePem, 0o644);
  writeFileMode(path.join(keysDir, "host.key"), `${tokens.hostKey}\n`, 0o644);
  writeFileMode(path.join(keysDir, "gateway.token"), `${tokens.gateway}\n`, 0o644);

  const dispatcherUrl = `http://127.0.0.1:${ports.dispatcher}`;
  const brokerUrl = `http://127.0.0.1:${ports.broker}`;
  const provisionerUrl = `http://127.0.0.1:${ports.provisioner}`;
  const provisionerNomadUrl = `http://127.0.0.1:${ports.provisionerNomad}`;
  const vcrUrl = `http://127.0.0.1:${ports.vcr}`;
  const mcpGatewayUrl = `http://127.0.0.1:${ports.mcpGateway}`;

  // Private ap --home directory for the real Rust `ap` CLI binary.
  writeFileMode(path.join(apHome, "operator.token"), tokens.operator, 0o600);
  writeFileMode(path.join(apHome, "operator-private.pem"), operatorKey.privatePem, 0o600);
  writeFileMode(
    path.join(apHome, "client.json"),
    JSON.stringify(
      {
        dispatcher_url: dispatcherUrl,
        broker_url: brokerUrl,
        broker_id: brokerId,
        project,
        compartment,
        policy_revision: policyRevision,
        repository,
      },
      null,
      2
    ) + "\n",
    0o600
  );

  const envVars = {
    AP_BLACKBOX_STATE_DIR: stateDir,
    AP_BLACKBOX_KEYS_DIR: keysDir,
    AP_BLACKBOX_CATALOG_DIR: CATALOG_DIR,
    AP_BLACKBOX_VCR_PORT: String(ports.vcr),
    AP_BLACKBOX_BROKER_PORT: String(ports.broker),
    AP_BLACKBOX_DISPATCHER_PORT: String(ports.dispatcher),
    AP_BLACKBOX_PROVISIONER_PORT: String(ports.provisioner),
    AP_BLACKBOX_PROVISIONER_NOMAD_PORT: String(ports.provisionerNomad),
    AP_BLACKBOX_MCP_PORT: String(ports.mcpGateway),
    BROKER_ID: brokerId,
    BROKER_RUNTIME_ID: runtimeId,
    BROKER_POLICY_REVISION: policyRevision,
    BROKER_PROJECT: project,
    BROKER_COMPARTMENT: compartment,
    BROKER_REPOSITORY: repository,
    OPERATOR_TOKEN: tokens.operator,
    DISPATCHER_TOKEN: tokens.dispatcher,
    BROKER_PROVISIONER_TOKEN: tokens.broker,
    PROVISIONER_RUNTIME_TOKEN: tokens.provisioner,
    GATEWAY_TOKEN: tokens.gateway,
    MCP_SERVICE_TOKEN: tokens.mcpService,
    SECRET_KEY_BASE_BROKER: tokens.secretKeyBaseBroker,
    SECRET_KEY_BASE_DISPATCHER: tokens.secretKeyBaseDispatcher,
    SECRET_KEY_BASE_PROVISIONER: tokens.secretKeyBaseProvisioner,
    VCR_MODE: process.env.VCR_MODE || "replay",
    VCR_CHUNK_DELAY_MS: process.env.VCR_CHUNK_DELAY_MS || "1",
  };

  const envLines = Object.entries(envVars).map(([k, v]) => `${k}=${v}`);
  writeFileMode(path.join(stateDir, "env"), envLines.join("\n") + "\n", 0o600);

  const stack = {
    mode: options.mode || "ephemeral",
    state_dir: stateDir,
    keys_dir: keysDir,
    ap_home: apHome,
    catalog_dir: CATALOG_DIR,
    broker_id: brokerId,
    runtime_id: runtimeId,
    policy_revision: policyRevision,
    project,
    compartment,
    repository,
    urls: {
      vcr: vcrUrl,
      broker: brokerUrl,
      dispatcher: dispatcherUrl,
      provisioner: provisionerUrl,
      provisioner_nomad: provisionerNomadUrl,
      mcp_gateway: mcpGatewayUrl,
    },
    ports,
    tokens,
    keys: {
      operator_public_pem: path.join(keysDir, "operator.pem"),
      operator_private_pem: path.join(keysDir, "operator-private.pem"),
      lease_public_pem: path.join(keysDir, "broker.pem"),
      lease_private_pem: path.join(keysDir, "signing.pem"),
      host_key: path.join(keysDir, "host.key"),
      gateway_token_file: path.join(keysDir, "gateway.token"),
    },
  };

  writeFileMode(path.join(stateDir, "stack.json"), JSON.stringify(stack, null, 2) + "\n", 0o600);
  return stack;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const stack = bootstrapState();
  console.log(JSON.stringify({ ok: true, state_dir: stack.state_dir, urls: stack.urls }, null, 2));
}
