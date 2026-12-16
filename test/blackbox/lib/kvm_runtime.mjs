import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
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

function findHarnessGuestBinary() {
  const candidates = [
    process.env.AP_HARNESS_GUEST_BIN,
    path.join(REPO_ROOT, "harnesses", "guest", "target", "x86_64-unknown-linux-musl", "release", "ap-harness-guest"),
    path.join(REPO_ROOT, "harnesses", "guest", "target", "aarch64-unknown-linux-musl", "release", "ap-harness-guest"),
    path.join(REPO_ROOT, "harnesses", "guest", "target", "release", "ap-harness-guest"),
    path.join(REPO_ROOT, "harnesses", "guest", "target", "debug", "ap-harness-guest"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return fs.realpathSync(c);
  }
  return null;
}

/**
 * Pure raw Unix-socket byte-stream pass-through bridging container-readable
 * `bridgeSocket` (0666) to host-owned `realRuntimeSocket` inside 0700 `runtimeDir`.
 * Zero HTTP interception and zero in-memory stubs: every request (/v1/sandboxes,
 * /v1/harnesses, /v1/harnesses/:id/pane, /v1/previews) hits real ap-runtime.
 */
function startRawSocketProxy({ bridgeSocket, realRuntimeSocket }) {
  if (fs.existsSync(bridgeSocket)) fs.unlinkSync(bridgeSocket);

  const server = net.createServer((client) => {
    const upstream = net.connect(realRuntimeSocket);
    client.pipe(upstream);
    upstream.pipe(client);
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(bridgeSocket, () => {
      fs.chmodSync(bridgeSocket, 0o666);
      resolve(server);
    });
  });
}

function stageHarnessBundles(runtimeDir, stack) {
  const harnessesDir = path.join(runtimeDir, "harnesses");
  const bootDir = path.join(harnessesDir, "boot");
  fs.mkdirSync(bootDir, { recursive: true, mode: 0o700 });

  const hostKeySrc = path.join(stack.keys_dir, "host.key");
  if (!fs.existsSync(hostKeySrc)) {
    throw new Error(`Missing host.key for real ap-runtime harnesses: ${hostKeySrc}`);
  }
  const hostKeyDest = path.join(harnessesDir, "host.key");
  fs.copyFileSync(hostKeySrc, hostKeyDest);
  fs.chmodSync(hostKeyDest, 0o600);

  const guestBin = findHarnessGuestBinary();
  const stagedHarnesses = [];
  if (guestBin) {
    const guestDest = path.join(bootDir, "ap-harness-guest");
    fs.copyFileSync(guestBin, guestDest);
    fs.chmodSync(guestDest, 0o755);

    const tarsDir = process.env.AP_HARNESS_TARS_DIR?.trim();
    if (tarsDir && fs.existsSync(tarsDir)) {
      for (const name of ["pi", "claude", "codex"]) {
        const src = path.join(tarsDir, `${name}.tar`);
        if (fs.existsSync(src)) {
          const dest = path.join(harnessesDir, `${name}.tar`);
          fs.copyFileSync(src, dest);
          fs.chmodSync(dest, 0o444);
          stagedHarnesses.push(name);
        }
      }
    }
  }

  return { guestBin, stagedHarnesses };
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

  const kvmSocketsDir = path.join(stateDir, "kvm-sockets");
  fs.mkdirSync(kvmSocketsDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(kvmSocketsDir, 0o755);

  // Symlink runtimeDir/gateway.sock -> kvmSocketsDir/gateway.sock so real model-gateway
  // binds /run/ap-kvm/gateway.sock and ap-runtime relay::model connects directly to it.
  const sharedGatewaySock = path.join(kvmSocketsDir, "gateway.sock");
  if (fs.existsSync(sharedGatewaySock)) fs.unlinkSync(sharedGatewaySock);
  fs.symlinkSync(sharedGatewaySock, path.join(runtimeDir, "gateway.sock"));

  const { guestBin, stagedHarnesses } = stageHarnessBundles(runtimeDir, stack);
  if (stagedHarnesses.length > 0) {
    console.log(
      `[blackbox-kvm] staged real harness bundles (${stagedHarnesses.join(", ")}) with guest=${guestBin}`
    );
  }

  // Note: ap-runtime's `broker_url` serves POST /v1/harnesses/:id/workspace (WorkspaceDemandsController
  // on Dispatcher, which verifies the runtime's HMAC proof and forwards authenticated to Broker).
  const config = {
    host_id: stack.runtime_id,
    smolvm: smolvmBin,
    max_cpus: 16,
    max_memory_mib: 16384,
    broker_url: stack.urls.dispatcher,
    mcp_gateway_url: stack.urls.mcp_gateway,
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
      console.log(
        `[blackbox-kvm] preparing & sealing sandbox base from ${sandboxTarSrc} (sha256=${digest.slice(0, 12)}...)...`
      );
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

  const bridgeSocket = path.join(kvmSocketsDir, "runtime.sock");
  const bridge = await startRawSocketProxy({
    bridgeSocket,
    realRuntimeSocket,
  });

  console.log(
    `[blackbox-kvm] real ap-runtime ready at ${realRuntimeSocket} (raw socket pass-through at ${bridgeSocket}, zero stubs)`
  );

  return {
    runtimeDir,
    kvmSocketsDir,
    realRuntimeSocket,
    bridgeSocket,
    logFile,
    stagedHarnesses,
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
