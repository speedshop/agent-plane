import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(1024 * 1024);
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function decodeJwtPayload(compact) {
  const parts = String(compact || "").split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function readStream(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(payload)),
    connection: "close",
  });
  res.end(payload);
}

export function ensureRuntimeBinary() {
  if (process.env.AP_RUNTIME_BIN && fs.existsSync(process.env.AP_RUNTIME_BIN)) {
    return path.resolve(process.env.AP_RUNTIME_BIN);
  }
  const releaseBin = path.join(REPO_ROOT, "runtime", "target", "release", "ap-runtime");
  if (fs.existsSync(releaseBin)) return releaseBin;
  const debugBin = path.join(REPO_ROOT, "runtime", "target", "debug", "ap-runtime");
  if (fs.existsSync(debugBin)) return debugBin;

  console.log("[blackbox-kvm] building ap-runtime binary...");
  const build = spawnSync("cargo", ["build", "--manifest-path", path.join(REPO_ROOT, "runtime", "Cargo.toml")], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  if (build.status !== 0) {
    throw new Error("failed to build ap-runtime binary");
  }
  return debugBin;
}

export function findSmolvmBinary() {
  if (process.env.AP_SMOLVM_BIN && fs.existsSync(process.env.AP_SMOLVM_BIN)) {
    return fs.realpathSync(process.env.AP_SMOLVM_BIN);
  }
  const which = spawnSync("which", ["smolvm"], { encoding: "utf8" });
  if (which.status === 0 && which.stdout.trim()) {
    return fs.realpathSync(which.stdout.trim());
  }
  if (fs.existsSync("/usr/local/bin/smolvm")) {
    return fs.realpathSync("/usr/local/bin/smolvm");
  }
  throw new Error("smolvm binary not found; set AP_SMOLVM_BIN or add smolvm to PATH");
}

function startSocketBridge({ bridgeSocket, realRuntimeSocket, provisionerToken }) {
  if (fs.existsSync(bridgeSocket)) fs.unlinkSync(bridgeSocket);
  const harnesses = new Map();
  const expectedAuth = `Bearer ${provisionerToken}`;

  const server = http.createServer(async (req, res) => {
    try {
      const urlPath = (req.url || "/").split("?")[0];

      // Forward all real sandbox and preview endpoints directly to ap-runtime!
      if (urlPath.startsWith("/v1/sandboxes") || urlPath.startsWith("/v1/previews")) {
        const body = await readStream(req);
        const headers = { ...req.headers };
        headers["content-length"] = String(body.length);
        delete headers["transfer-encoding"];

        const upstream = http.request(
          {
            socketPath: realRuntimeSocket,
            method: req.method,
            path: req.url,
            headers,
          },
          (upRes) => {
            res.writeHead(upRes.statusCode || 502, upRes.headers);
            upRes.pipe(res);
          }
        );
        upstream.on("error", (err) => {
          console.error(`[blackbox-kvm] bridge upstream error on ${req.method} ${req.url}: ${err.message}`);
          if (!res.headersSent) {
            sendJson(res, 502, { error: "runtime_unavailable" });
          } else {
            res.destroy();
          }
        });
        if (body.length > 0) upstream.write(body);
        upstream.end();
        return;
      }

      // Harness endpoints are stubbed in-memory so non-KVM scenarios (03/04/06/07)
      // can create hosted sessions without requiring harness guest images.
      if (req.headers.authorization !== expectedAuth) {
        return sendJson(res, 401, { error: "unauthorized" });
      }
      const body = await readStream(req);
      let parsed = {};
      if (body.length > 0) {
        try {
          parsed = JSON.parse(body.toString("utf8"));
        } catch {
          return sendJson(res, 400, { error: "invalid_json" });
        }
      }

      if (req.method === "POST" && urlPath === "/v1/harnesses") {
        const claims = decodeJwtPayload(parsed.lease);
        if (!claims || !claims.sub) return sendJson(res, 400, { error: "invalid_lease" });
        harnesses.set(claims.sub, { harness_id: claims.sub, status: "running" });
        return sendJson(res, 200, { harness_id: claims.sub, status: "running" });
      }

      const showMatch = urlPath.match(/^\/v1\/harnesses\/([0-9a-f]{32})$/);
      if (req.method === "GET" && showMatch) {
        const rec = harnesses.get(showMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_harness" });
        return sendJson(res, 200, rec);
      }

      const suspendMatch = urlPath.match(/^\/v1\/harnesses\/([0-9a-f]{32})\/suspend$/);
      if (req.method === "POST" && suspendMatch) {
        const rec = harnesses.get(suspendMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_harness" });
        rec.status = "suspended";
        return sendJson(res, 200, rec);
      }

      return sendJson(res, 404, { error: "unknown_route" });
    } catch (err) {
      console.error(`[blackbox-kvm] bridge handler error: ${err.message}`);
      if (!res.headersSent) sendJson(res, 500, { error: "bridge_error" });
    }
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(bridgeSocket, () => {
      fs.chmodSync(bridgeSocket, 0o666);
      resolve(server);
    });
  });
}

export async function startKvmRuntime({ stateDir, stack }) {
  const runtimeBin = ensureRuntimeBinary();
  const smolvmBin = findSmolvmBinary();

  // Keep runtimeDir under /tmp so <runtimeDir>/tools/<32-hex> stays well under Linux's 108-byte sun_path limit.
  const runtimeDir = path.join(os.tmpdir(), `ap-kvm-${process.pid}`);
  fs.rmSync(runtimeDir, { recursive: true, force: true });
  fs.mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(runtimeDir, 0o700);

  fs.copyFileSync(stack.keys.lease_public_pem, path.join(runtimeDir, "broker.pem"));
  fs.chmodSync(path.join(runtimeDir, "broker.pem"), 0o600);
  fs.writeFileSync(path.join(runtimeDir, "provisioner.token"), `${stack.tokens.provisioner}\n`, { mode: 0o600 });

  // Parallel blackbox scenarios (concurrency=4) launch multiple sandboxes concurrently,
  // and ap-runtime retains reservations until smolvm finishes VM shutdown/cleanup.
  // Give the test runtime headroom above 4 CPUs / 4 GiB so parallel scenarios don't
  // spuriously trip ap-runtime's 503 capacity guard (-> 502 provisioner_unconfirmed).
  const config = {
    host_id: stack.runtime_id,
    smolvm: smolvmBin,
    max_cpus: 16,
    max_memory_mib: 16384,
  };

  const sandboxTarSrc = process.env.AP_SANDBOX_TAR;
  if (sandboxTarSrc && fs.existsSync(sandboxTarSrc)) {
    const tarDest = path.join(runtimeDir, "sandbox.tar");
    fs.copyFileSync(sandboxTarSrc, tarDest);
    fs.chmodSync(tarDest, 0o400);
    const digest = sha256File(tarDest);
    config.sandbox_sha256 = digest;
    config.sandbox_base = true;
    fs.writeFileSync(path.join(runtimeDir, "runtime.json"), JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });

    const baseArchivePath = process.env.AP_SANDBOX_BASE_ARCHIVE;
    let sealedFromCache = false;
    if (baseArchivePath && fs.existsSync(baseArchivePath)) {
      console.log(
        `[blackbox-kvm] restoring cached sandbox base from ${baseArchivePath} (sha256=${digest.slice(0, 12)}...)...`
      );
      const imageCacheDir = path.join(runtimeDir, "public-images");
      const shareDir = path.join(imageCacheDir, digest);
      fs.mkdirSync(shareDir, { recursive: true, mode: 0o700 });
      fs.renameSync(tarDest, path.join(shareDir, "archive.tar"));
      fs.chmodSync(shareDir, 0o500);

      const extract = spawnSync("tar", ["--zstd", "-xSf", baseArchivePath, "-C", runtimeDir], {
        cwd: REPO_ROOT,
        stdio: "inherit",
      });
      const seal =
        extract.status === 0
          ? spawnSync(runtimeBin, [runtimeDir, "seal-sandbox-base"], {
              cwd: REPO_ROOT,
              stdio: "inherit",
              timeout: 60_000,
            })
          : { status: 1 };

      if (seal.status === 0) {
        sealedFromCache = true;
        console.log("[blackbox-kvm] cached sandbox base restored and sealed!");
      } else {
        console.warn("[blackbox-kvm] cached sandbox base restore/seal failed; falling back to full prepare-sandbox-base");
        fs.chmodSync(shareDir, 0o700);
        fs.rmSync(imageCacheDir, { recursive: true, force: true });
        fs.rmSync(path.join(runtimeDir, "sandbox-base"), { recursive: true, force: true });
        fs.copyFileSync(sandboxTarSrc, tarDest);
        fs.chmodSync(tarDest, 0o400);
      }
    }

    if (!sealedFromCache) {
      console.log(`[blackbox-kvm] preparing & sealing sandbox base from ${sandboxTarSrc} (sha256=${digest.slice(0, 12)}...)...`);
      const prep = spawnSync(runtimeBin, [runtimeDir, "prepare-sandbox-base"], {
        cwd: REPO_ROOT,
        stdio: "inherit",
        timeout: 180_000,
      });
      if (prep.status !== 0) {
        throw new Error(`ap-runtime prepare-sandbox-base failed with exit code ${prep.status}`);
      }
      console.log("[blackbox-kvm] sandbox base prepared and sealed!");

      if (baseArchivePath) {
        fs.mkdirSync(path.dirname(baseArchivePath), { recursive: true });
        const tmpArchive = `${baseArchivePath}.tmp.${process.pid}`;
        const pack = spawnSync(
          "tar",
          ["--zstd", "-cSf", tmpArchive, "-C", runtimeDir, "--exclude=sandbox-base/seal", "sandbox-base"],
          {
            cwd: REPO_ROOT,
            stdio: "inherit",
          }
        );
        if (pack.status === 0) {
          fs.renameSync(tmpArchive, baseArchivePath);
          console.log(`[blackbox-kvm] saved sparse sandbox base archive to ${baseArchivePath}`);
        } else {
          fs.rmSync(tmpArchive, { force: true });
          console.warn("[blackbox-kvm] failed to pack sandbox base cache archive (non-fatal)");
        }
      }
    }
  } else {
    fs.writeFileSync(path.join(runtimeDir, "runtime.json"), JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  }

  const logFile = path.join(stateDir, "ap-runtime.log");
  const logFd = fs.openSync(logFile, "a");
  console.log(`[blackbox-kvm] starting real ap-runtime (${runtimeBin}) with smolvm (${smolvmBin})...`);
  const child = spawn(runtimeBin, [runtimeDir], {
    cwd: REPO_ROOT,
    stdio: ["ignore", logFd, logFd],
  });
  fs.closeSync(logFd);

  const realRuntimeSocket = path.join(runtimeDir, "runtime.sock");
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      const log = fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf8") : "";
      throw new Error(`ap-runtime exited early (${child.exitCode}):\n${log}`);
    }
    if (fs.existsSync(realRuntimeSocket)) break;
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!fs.existsSync(realRuntimeSocket)) {
    child.kill("SIGTERM");
    const log = fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf8") : "";
    throw new Error(`Timed out waiting for ap-runtime socket at ${realRuntimeSocket}:\n${log}`);
  }

  const kvmSocketsDir = path.join(stateDir, "kvm-sockets");
  fs.mkdirSync(kvmSocketsDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(kvmSocketsDir, 0o755);
  const bridgeSocket = path.join(kvmSocketsDir, "runtime.sock");
  const bridge = await startSocketBridge({
    bridgeSocket,
    realRuntimeSocket,
    provisionerToken: stack.tokens.provisioner,
  });

  console.log(`[blackbox-kvm] ap-runtime ready at ${realRuntimeSocket} (bridged at ${bridgeSocket})`);

  return {
    runtimeDir,
    kvmSocketsDir,
    realRuntimeSocket,
    bridgeSocket,
    logFile,
    async stop() {
      await new Promise((resolve) => bridge.close(() => resolve()));
      if (child.exitCode === null) {
        child.kill("SIGTERM");
        const stopDeadline = Date.now() + 5_000;
        while (child.exitCode === null && Date.now() < stopDeadline) {
          await new Promise((r) => setTimeout(r, 100));
        }
        if (child.exitCode === null) child.kill("SIGKILL");
      }
      // Make read-only sealed/cleaned runtime dirs writable before rmSync in cleanup.
      const makeWritable = (dir) => {
        if (!fs.existsSync(dir)) return;
        try {
          const st = fs.lstatSync(dir);
          if (st.isSymbolicLink()) return;
          if (st.isDirectory()) {
            fs.chmodSync(dir, 0o700);
            for (const entry of fs.readdirSync(dir)) {
              makeWritable(path.join(dir, entry));
            }
          } else if (st.isFile()) {
            fs.chmodSync(dir, 0o600);
          }
        } catch {
          // ignore
        }
      };
      makeWritable(runtimeDir);
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    },
  };
}
