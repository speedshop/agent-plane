import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../../..");
const DEFAULT_STATE_FILE = path.resolve(__dirname, "../.state/stack.json");

export function loadTarget() {
  const mode = (process.env.AP_E2E_TARGET || (process.env.AP_DISPATCHER_URL ? "live" : "ephemeral")).toLowerCase();
  if (mode === "live") {
    return {
      mode: "live",
      isLive: true,
      isDocker: false,
      urls: {
        dispatcher: (process.env.AP_DISPATCHER_URL || "").replace(/\/$/, ""),
        broker: (process.env.AP_BROKER_URL || "").replace(/\/$/, ""),
        provisioner: (process.env.AP_PROVISIONER_URL || "").replace(/\/$/, ""),
        vcr: null,
        mcp_gateway: null,
      },
      tokens: {
        operator: process.env.AP_OPERATOR_TOKEN || "",
        dispatcher: process.env.AP_DISPATCHER_TOKEN || "",
        gateway: process.env.AP_GATEWAY_TOKEN || "",
        egress: process.env.AP_EGRESS_TOKEN || "",
      },
      ap_home: process.env.AP_HOME || null,
      catalog_dir: process.env.AP_CATALOG_DIR || path.resolve(__dirname, "../fixtures/catalog"),
      broker_id: process.env.AP_BROKER_ID || null,
      policy_revision: process.env.AP_POLICY_REVISION || null,
      project: process.env.AP_PROJECT || "demo-app",
      compartment: process.env.AP_COMPARTMENT || "personal",
      repository: process.env.AP_REPOSITORY || "octocat/Hello-World",
    };
  }

  const stateFile = process.env.AP_BLACKBOX_STACK_FILE || DEFAULT_STATE_FILE;
  if (!fs.existsSync(stateFile)) {
    throw new Error(`Black-box stack state not found at ${stateFile}. Run via 'node test/blackbox/run.mjs'.`);
  }
  const stack = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  return {
    ...stack,
    mode: stack.mode || "ephemeral",
    isLive: false,
    isDocker: process.env.AP_BLACKBOX_DOCKER === "1",
  };
}

export async function httpRequest(url, { method = "GET", headers = {}, body = undefined } = {}) {
  const reqHeaders = { ...headers };
  let payload = body;
  if (body !== undefined && typeof body === "object" && !(body instanceof Buffer) && !(body instanceof Uint8Array)) {
    payload = JSON.stringify(body);
    if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-type")) {
      reqHeaders["content-type"] = "application/json";
    }
  }
  const res = await fetch(url, { method, headers: reqHeaders, body: payload });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, ok: res.ok, headers: res.headers, text, json };
}

export function signEd25519Jws(privatePemPath, claims, typ = "JWT") {
  const privPem = fs.readFileSync(privatePemPath, "utf8");
  const privKey = crypto.createPrivateKey(privPem);
  const headerB64 = Buffer.from(JSON.stringify({ alg: "EdDSA", typ })).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const sig = crypto.sign(null, signingInput, privKey).toString("base64url");
  return `${headerB64}.${payloadB64}.${sig}`;
}

export function findApBinary() {
  if (process.env.AP_BIN && fs.existsSync(process.env.AP_BIN)) return process.env.AP_BIN;
  const targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
  const debugBin = path.join(targetDir, "debug", "ap");
  if (fs.existsSync(debugBin)) return debugBin;
  const releaseBin = path.join(targetDir, "release", "ap");
  if (fs.existsSync(releaseBin)) return releaseBin;
  throw new Error("ap binary not found; build with `cargo build -p ap`");
}

export function runAp(target, args, extraEnv = {}) {
  const bin = findApBinary();
  const fullArgs = target.ap_home ? ["--home", target.ap_home, ...args] : args;
  const res = spawnSync(bin, fullArgs, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...extraEnv },
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

export function generateP256Authenticator() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const credentialId = `cred_${crypto.randomBytes(12).toString("hex")}`;
  return { credentialId, publicPem, privateKey };
}

export async function createHostedSession(target, { template = "scratch", harness = "pi", model_id = "gpt-5.4" } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = crypto.randomBytes(16).toString("hex");
  const harnessId = crypto.randomBytes(16).toString("hex");
  const claims = {
    aud: target.broker_id,
    jti: harnessId,
    session_id: sessionId,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    template,
    policy_revision: target.policy_revision,
    harness,
    interface: "rpc",
    model_id,
    lease_seconds: 300,
    sandbox_id: null,
    resume_from: null,
    iat: now,
    exp: now + 120,
  };
  const launch = signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
  const res = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
    method: "POST",
    headers: { Authorization: `Bearer ${target.tokens.operator}` },
    body: { launch },
  });
  return { res, sessionId, harnessId };
}

export function signHostedResumeLaunch(
  target,
  { sessionId, resumeFrom, template = "scratch", harness = "pi", interfaceName = "rpc", model_id = "gpt-5.4", sandbox_id = null }
) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    aud: target.broker_id,
    jti: crypto.randomBytes(16).toString("hex"),
    session_id: sessionId,
    project: target.project,
    compartment: target.compartment,
    repository: target.repository,
    template,
    policy_revision: target.policy_revision,
    harness,
    interface: interfaceName,
    model_id,
    lease_seconds: 300,
    sandbox_id,
    resume_from: resumeFrom,
    iat: now,
    exp: now + 120,
  };
  return signEd25519Jws(target.keys.operator_private_pem, claims, "ap-host+jwt");
}

export function buildWebAuthnAssertion({ authenticator, challengeB64Url, origin, signCount = 1 }) {
  const clientDataJson = JSON.stringify({
    type: "webauthn.get",
    challenge: challengeB64Url,
    origin,
  });
  const clientDataBuf = Buffer.from(clientDataJson, "utf8");
  const rpId = new URL(origin).hostname;
  const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
  const flags = Buffer.from([0x05]); // PROTOCOL: WebAuthn UP (0x01) | UV (0x04)
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(signCount, 0);
  const authData = Buffer.concat([rpIdHash, flags, counter]);
  const clientDataHash = crypto.createHash("sha256").update(clientDataBuf).digest();
  const signedPayload = Buffer.concat([authData, clientDataHash]);
  const signature = crypto.sign("sha256", signedPayload, authenticator.privateKey);
  return {
    credential_id: authenticator.credentialId,
    client_data_json: clientDataBuf.toString("base64url"),
    authenticator_data: authData.toString("base64url"),
    signature: signature.toString("base64url"),
  };
}
