import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

import { verifyOaths } from "../lib/oaths.mjs";
import { createHostedSession, findApBinary, httpRequest, loadTarget, REPO_ROOT } from "../lib/target.mjs";

const SCENARIO = "14_cli_and_operations";

function makeTempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function writeFileMode(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
  fs.chmodSync(filePath, mode);
}

function runApCustom(homeDir, args, { cwd = REPO_ROOT, input = undefined, env = {}, timeout = 30_000 } = {}) {
  const bin = findApBinary();
  const res = spawnSync(bin, ["--home", homeDir, ...args], {
    cwd,
    env: { ...process.env, ...env },
    input,
    encoding: "utf8",
    timeout,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
    error: res.error || null,
  };
}

// Runs `ap` attached to a real PTY (via Python stdlib pty.fork) asynchronously
// so in-process loopback HTTP servers continue serving requests without blocking.
async function runApInPty(homeDir, args, { cwd = REPO_ROOT, stdinText = "", env = {}, timeout = 25_000 } = {}) {
  const bin = findApBinary();
  const pyScript = `
import os, pty, select, sys, time, json

argv = json.loads(sys.argv[1])
stdin_data = sys.argv[2].encode("utf-8")
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)

out = bytearray()
sent = False
timed_out = False
start = time.monotonic()
deadline = start + 20.0
while True:
    if time.monotonic() >= deadline:
        timed_out = True
        break
    if not sent and stdin_data and (b"PANE_READY:" in out or time.monotonic() - start > 2.0):
        try:
            os.write(fd, stdin_data)
        except OSError:
            pass
        sent = True
    r, _, _ = select.select([fd], [], [], 0.05)
    if r:
        try:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            out.extend(chunk)
        except OSError:
            break
    wpid, status = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        for _ in range(10):
            r, _, _ = select.select([fd], [], [], 0.02)
            if not r:
                break
            try:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
        code = os.waitstatus_to_exitcode(status)
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
        sys.exit(code)

if timed_out:
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except OSError:
        pass
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    sys.exit(124)

_, status = os.waitpid(pid, 0)
code = os.waitstatus_to_exitcode(status)
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
sys.exit(code)
`;
  return new Promise((resolve) => {
    const child = spawn("python3", ["-c", pyScript, JSON.stringify([bin, "--home", homeDir, ...args]), stdinText], {
      cwd,
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks = [];
    const errChunks = [];
    child.stdout.on("data", (d) => outChunks.push(d));
    child.stderr.on("data", (d) => errChunks.push(d));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, timeout);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        status: code ?? 1,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}

function decodeAndVerifyJws(jws, publicPemPath) {
  const parts = jws.split(".");
  assert.equal(parts.length, 3, `expected 3-part JWS, got ${parts.length}`);
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  const sig = Buffer.from(parts[2], "base64url");
  const pubKey = crypto.createPublicKey(fs.readFileSync(publicPemPath, "utf8"));
  const valid = crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"), pubKey, sig);
  assert.equal(valid, true, "Ed25519 JWS signature verification failed");
  return { header, claims };
}

function createClientHome(target, { dispatcherUrl, includeBrokerUrl = false, models = null, token = null } = {}) {
  const dir = makeTempDir("ap-bb-client-");
  writeFileMode(path.join(dir, "operator.token"), token || target.tokens.operator, 0o600);
  if (target.keys?.operator_private_pem && fs.existsSync(target.keys.operator_private_pem)) {
    writeFileMode(
      path.join(dir, "operator-private.pem"),
      fs.readFileSync(target.keys.operator_private_pem, "utf8"),
      0o600
    );
  }
  const clientConfig = {
    dispatcher_url: dispatcherUrl || target.urls.dispatcher,
    broker_id: target.broker_id,
    project: target.project,
    compartment: target.compartment,
    policy_revision: target.policy_revision,
    repository: target.repository,
  };
  if (includeBrokerUrl && target.urls.broker) {
    clientConfig.broker_url = target.urls.broker;
  }
  if (models) {
    clientConfig.models = models;
  }
  writeFileMode(path.join(dir, "client.json"), JSON.stringify(clientConfig, null, 2) + "\n", 0o600);
  return dir;
}

async function reserveLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function pidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function walkContainsToken(rootDir, needle) {
  const stack = [rootDir];
  while (stack.length > 0) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        const content = fs.readFileSync(full, "utf8");
        if (content.includes(needle)) return full;
      }
    }
  }
  return null;
}

function walkContainsName(rootDir, substr) {
  const lower = substr.toLowerCase();
  const stack = [rootDir];
  while (stack.length > 0) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name.toLowerCase().includes(lower)) return path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(path.join(current, entry.name));
    }
  }
  return null;
}

// Starts a loopback Dispatcher proxy that:
// - Optionally forwards POST /v1/sessions to the real ephemeral Dispatcher (validating Ed25519 JWS + catalog + Broker)
// - Records all verified launch JWS claims
// - Serves POST /v1/sessions/:id/pane frames for real `ap` terminal pane attach testing
async function startDispatcherPaneProxy(target, { forwardToRealDispatcher = true, echoStdin = false } = {}) {
  const launches = [];
  const paneExchanges = [];
  const sessions = new Map();
  let lastCreatedSession = null;

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString("utf8");

    const urlPath = new URL(req.url, "http://127.0.0.1").pathname;

    // 1. POST /v1/sessions
    if (req.method === "POST" && urlPath === "/v1/sessions") {
      const parsed = JSON.parse(rawBody);
      const { header, claims } = decodeAndVerifyJws(parsed.launch, target.keys.operator_public_pem);
      assert.equal(header.typ, "ap-host+jwt");

      let sessionPayload;
      let statusCode = 200;

      if (forwardToRealDispatcher && !claims.args) {
        const upstream = await httpRequest(`${target.urls.dispatcher}/v1/sessions`, {
          method: "POST",
          headers: {
            Authorization: req.headers.authorization || `Bearer ${target.tokens.operator}`,
            "content-type": "application/json",
          },
          body: rawBody,
        });
        statusCode = upstream.status;
        if (upstream.status !== 200) {
          res.writeHead(upstream.status, { "content-type": "application/json" });
          res.end(upstream.text);
          return;
        }
        sessionPayload = { ...upstream.json, status: "running" };
      } else {
        const harnessId = crypto.randomBytes(16).toString("hex");
        sessionPayload = {
          session_id: claims.session_id,
          harness_id: harnessId,
          status: "running",
          harness: claims.harness,
          interface: claims.interface,
          model_id: claims.model_id,
          sandbox_id: claims.sandbox_id ?? null,
          resume_from: claims.resume_from ?? null,
          workspace_seconds: claims.workspace_seconds ?? null,
        };
      }

      launches.push({ claims, session: sessionPayload, upstreamStatus: statusCode });
      sessions.set(sessionPayload.session_id, sessionPayload);
      lastCreatedSession = sessionPayload;

      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(sessionPayload));
      return;
    }

    // 2. GET /v1/sessions (used by `ap <harness> --continue`)
    if (req.method === "GET" && urlPath === "/v1/sessions") {
      const list = Array.from(sessions.values());
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ sessions: list, next_after: null }));
      return;
    }

    // 3. GET /v1/sessions/:id
    const showMatch = urlPath.match(/^\/v1\/sessions\/([0-9a-f]{32})$/);
    if (req.method === "GET" && showMatch) {
      const rec = sessions.get(showMatch[1]);
      if (!rec) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "not_found" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(rec));
      return;
    }

    // 4. POST /v1/sessions/:id/pane
    const paneMatch = urlPath.match(/^\/v1\/sessions\/([0-9a-f]{32})\/pane$/);
    if (req.method === "POST" && paneMatch) {
      const body = JSON.parse(rawBody);
      const inputBuf = Buffer.from(body.input || "", "base64url");
      const sessId = paneMatch[1];
      paneExchanges.push({ sessionId: sessId, harnessId: body.harness_id, offset: body.offset, input: inputBuf.toString("utf8"), eof: body.eof });

      if (echoStdin) {
        const greeting = `PANE_READY:${sessId.slice(0, 8)}\n`;
        if (inputBuf.length === 0 && (body.offset === null || body.offset === 0)) {
          const dataBuf = Buffer.from(greeting, "utf8");
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ offset: dataBuf.length, data: dataBuf.toString("base64url"), closed: false }));
          return;
        }
        if (inputBuf.length > 0) {
          const echoStr = `ECHO:${inputBuf.toString("utf8").trim()}\n`;
          const echoBuf = Buffer.from(echoStr, "utf8");
          const prevOffset = typeof body.offset === "number" ? body.offset : Buffer.byteLength(greeting);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              offset: prevOffset + echoBuf.length,
              data: echoBuf.toString("base64url"),
              closed: true,
            })
          );
          return;
        }
        // Waiting for stdin from PTY
        await new Promise((r) => setTimeout(r, 80));
        const curOffset = typeof body.offset === "number" ? body.offset : Buffer.byteLength(greeting);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ offset: curOffset, data: "", closed: false }));
        return;
      }

      const outStr = `PANE_ATTACHED:${sessId.slice(0, 8)}\n`;
      const outBuf = Buffer.from(outStr, "utf8");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ offset: outBuf.length, data: outBuf.toString("base64url"), closed: true }));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    launches,
    paneExchanges,
    sessions,
    getLastSession: () => lastCreatedSession,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

describe("14: Real ap CLI ergonomics, trust, statelessness, and control-plane operations", () => {
  const target = loadTarget();
  const opHeaders = { Authorization: `Bearer ${target.tokens.operator}` };

  test("ap client owns no local session state and talks only to the dispatcher", async (t) => {
    if (target.isLive) {
      t.skip("mutating stateless CLI test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-STATELESS-DISPATCHER-ONLY"], SCENARIO, async () => {
      const homeA = createClientHome(target, { includeBrokerUrl: false });
      const homeB = createClientHome(target, { includeBrokerUrl: false });
      try {
        const { res: createRes, sessionId } = await createHostedSession(target, {
          template: "scratch",
          harness: "pi",
          model_id: "gpt-5.4",
        });
        assert.equal(createRes.status, 200, `POST /v1/sessions failed: ${createRes.text}`);

        const appendRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/transcript`, {
          method: "POST",
          headers: opHeaders,
          body: { kind: "user_message", payload: { role: "user", content: "stateless-client-check" } },
        });
        assert.ok([200, 201].includes(appendRes.status), `POST transcript failed: ${appendRes.text}`);

        // Client A (configured ONLY with dispatcher_url, no broker_url) lists, inspects, and reads transcript.
        const listA = runApCustom(homeA, ["sessions"]);
        assert.equal(listA.status, 0, `ap sessions failed: ${listA.stderr}`);
        assert.match(listA.stdout, new RegExp(sessionId));

        const inspectA = runApCustom(homeA, ["inspect", sessionId, "--json"]);
        assert.equal(inspectA.status, 0, `ap inspect failed: ${inspectA.stderr}`);
        assert.equal(JSON.parse(inspectA.stdout).session_id, sessionId);

        const transcriptA = runApCustom(homeA, ["transcript", sessionId, "--json"]);
        assert.equal(transcriptA.status, 0, `ap transcript failed: ${transcriptA.stderr}`);
        assert.match(transcriptA.stdout, /stateless-client-check/);

        // Independent fresh Client B sees the exact same session from Dispatcher and ends it cleanly.
        const inspectB = runApCustom(homeB, ["inspect", sessionId, "--json"]);
        assert.equal(inspectB.status, 0, `second client ap inspect failed: ${inspectB.stderr}`);
        assert.equal(JSON.parse(inspectB.stdout).session_id, sessionId);

        const endB = runApCustom(homeB, ["end", sessionId, "--reason", "stateless-done", "--json"]);
        assert.equal(endB.status, 0, `second client ap end failed: ${endB.stderr}`);
        assert.ok(["ended", "exited"].includes(JSON.parse(endB.stdout).status));

        // Verify neither client home persisted any local session state files.
        const expectedFiles = ["client.json", "operator-private.pem", "operator.token"];
        assert.deepEqual(fs.readdirSync(homeA).sort(), expectedFiles, "client A must not store local session state");
        assert.deepEqual(fs.readdirSync(homeB).sort(), expectedFiles, "client B must not store local session state");
      } finally {
        fs.rmSync(homeA, { recursive: true, force: true });
        fs.rmSync(homeB, { recursive: true, force: true });
      }
    });
  });

  test("Dispatcher exposes multi-project listing and resolves projects/templates by repository name", async (t) => {
    if (target.isLive) {
      t.skip("project resolution test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-LAUNCH-BY-REPO"], SCENARIO, async () => {
      // 1. Multi-project listing in native JSON format.
      const listRes = await httpRequest(`${target.urls.dispatcher}/v1/projects`, { headers: opHeaders });
      assert.equal(listRes.status, 200, `GET /v1/projects failed: ${listRes.text}`);
      const projectNames = (listRes.json?.projects || []).map((p) => p.name);
      assert.ok(projectNames.includes("demo-app"), `expected demo-app in ${projectNames}`);
      assert.ok(projectNames.includes("strict-app"), `expected strict-app in ${projectNames}`);
      assert.ok(projectNames.includes("scratch"), `expected scratch in ${projectNames}`);

      // 2. Resolve project by repository name without knowing the project name.
      const resolveDemo = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
        method: "POST",
        headers: opHeaders,
        body: { repository: "octocat/Hello-World" },
      });
      assert.equal(resolveDemo.status, 200, `resolve octocat/Hello-World failed: ${resolveDemo.text}`);
      assert.equal(resolveDemo.json?.project?.name, "demo-app");
      assert.equal(resolveDemo.json?.template, "scratch");
      assert.ok(resolveDemo.json?.policy_revision);

      const resolveStrict = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
        method: "POST",
        headers: opHeaders,
        body: { repository: "octocat/Strict-Repo" },
      });
      assert.equal(resolveStrict.status, 200, `resolve octocat/Strict-Repo failed: ${resolveStrict.text}`);
      assert.equal(resolveStrict.json?.project?.name, "strict-app");
      assert.equal(resolveStrict.json?.template, "client-strict");

      // 3. Disallowed or invalid repositories are cleanly rejected.
      const resolveUnknown = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
        method: "POST",
        headers: opHeaders,
        body: { repository: "unknown-org/unlisted-repo" },
      });
      assert.equal(resolveUnknown.status, 403, `expected 403 for unlisted repo, got ${resolveUnknown.status}`);

      const resolveInvalid = await httpRequest(`${target.urls.dispatcher}/v1/projects/resolve`, {
        method: "POST",
        headers: opHeaders,
        body: { repository: "not a valid repo" },
      });
      assert.equal(resolveInvalid.status, 422, `expected 422 for invalid repo, got ${resolveInvalid.status}`);

      // 4. Launch a session using the resolved project and template.
      const { res: launchRes, sessionId } = await createHostedSession(target, {
        template: resolveDemo.json.template,
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(launchRes.status, 200, `launch by resolved repo failed: ${launchRes.text}`);
      const endRes = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/end`, {
        method: "POST",
        headers: opHeaders,
        body: { reason: "launch-by-repo-done" },
      });
      assert.equal(endRes.status, 200);
    });
  });

  test("ap <harness> zero-flag launch infers git repo, falls back to scratch, accepts owner/repo, and attaches terminal pane", async (t) => {
    if (target.isLive) {
      t.skip("ergonomic launch & pane attach test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-AP-HARNESS-ZERO-FLAG", "CLI-TERMINAL-PANE-ATTACH"], SCENARIO, async () => {
      // A. Verify real Dispatcher pane endpoint enforces operator authentication.
      const { res: sessRes, sessionId } = await createHostedSession(target, {
        template: "scratch",
        harness: "pi",
        model_id: "gpt-5.4",
      });
      assert.equal(sessRes.status, 200, `create session failed: ${sessRes.text}`);
      const unauthPane = await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/pane`, {
        method: "POST",
        body: { harness_id: sessRes.json.harness_id, offset: null, input: "", eof: false },
      });
      assert.equal(unauthPane.status, 401, `expected 401 on unauthenticated pane attach, got ${unauthPane.status}`);
      await httpRequest(`${target.urls.dispatcher}/v1/sessions/${sessionId}/end`, {
        method: "POST",
        headers: opHeaders,
        body: { reason: "pane-auth-check-done" },
      });

      // B. Exercise real `ap` CLI zero-flag launches + real terminal pane attach.
      // Loopback proxy forwards POST /v1/sessions to the real Dispatcher & Broker,
      // and serves /v1/sessions/:id/pane frames for end-to-end terminal pane I/O.
      const proxy = await startDispatcherPaneProxy(target, { forwardToRealDispatcher: true, echoStdin: true });
      const homeDir = createClientHome(target, {
        dispatcherUrl: proxy.url,
        models: { pi: "gpt-5.4" },
      });
      const gitDir = makeTempDir("ap-bb-git-");
      const emptyDir = makeTempDir("ap-bb-empty-");

      try {
        // Initialize a real git checkout with a GitHub origin remote.
        const gitInit = spawnSync("git", ["init", "-q"], { cwd: gitDir, encoding: "utf8" });
        assert.equal(gitInit.status, 0, `git init failed: ${gitInit.stderr}`);
        const gitRemote = spawnSync("git", ["remote", "add", "origin", "git@github.com:octocat/Hello-World.git"], {
          cwd: gitDir,
          encoding: "utf8",
        });
        assert.equal(gitRemote.status, 0, `git remote add failed: ${gitRemote.stderr}`);

        // 1. Non-TTY invocation must be refused for TUI pane attach ("Only terminal clients attach to a hosted harness's pane").
        const nonTty = runApCustom(homeDir, ["pi"], { cwd: gitDir });
        assert.notEqual(nonTty.status, 0, "expected non-TTY `ap pi` to refuse TUI pane attach");

        // 2. Inside git checkout with real PTY: `ap pi` with zero flags infers octocat/Hello-World and echoes stdin over pane.
        const gitLaunch = await runApInPty(homeDir, ["pi"], { cwd: gitDir, stdinText: "hello-from-terminal\n" });
        assert.equal(gitLaunch.status, 0, `zero-flag git ap pi failed: stdout=${gitLaunch.stdout} stderr=${gitLaunch.stderr}`);
        assert.match(gitLaunch.stdout, /PANE_READY:/, `expected pane greeting in ${gitLaunch.stdout}`);
        assert.match(gitLaunch.stdout, /ECHO:hello-from-terminal/, `expected pane echo in ${gitLaunch.stdout}`);
        assert.equal(proxy.launches.length, 1);
        assert.equal(proxy.launches[0].claims.harness, "pi");
        assert.equal(proxy.launches[0].claims.interface, "tui");
        assert.equal(proxy.launches[0].claims.repository, "octocat/Hello-World");
        assert.equal(proxy.launches[0].claims.project, "demo-app");
        assert.equal(proxy.launches[0].upstreamStatus, 200);
        assert.ok(proxy.paneExchanges.some((p) => p.input.includes("hello-from-terminal")));

        // 3. Outside a git checkout: `ap pi` falls back to the declared `scratch` project & compartment.
        const scratchLaunch = await runApInPty(homeDir, ["pi"], { cwd: emptyDir, stdinText: "scratch-ping\n" });
        assert.equal(
          scratchLaunch.status,
          0,
          `zero-flag scratch ap pi failed: stdout=${scratchLaunch.stdout} stderr=${scratchLaunch.stderr}`
        );
        assert.equal(proxy.launches.length, 2);
        assert.equal(proxy.launches[1].claims.project, "scratch");
        assert.equal(proxy.launches[1].claims.repository, "scratch");
        assert.equal(proxy.launches[1].upstreamStatus, 200);

        // 4. Direct `ap pi owner/repo` without `--github` from outside a git checkout.
        const directRepoLaunch = await runApInPty(homeDir, ["pi", "octocat/Hello-World"], {
          cwd: emptyDir,
          stdinText: "direct-repo-ping\n",
        });
        assert.equal(
          directRepoLaunch.status,
          0,
          `direct repo ap pi failed: stdout=${directRepoLaunch.stdout} stderr=${directRepoLaunch.stderr}`
        );
        assert.equal(proxy.launches.length, 3);
        assert.equal(proxy.launches[2].claims.repository, "octocat/Hello-World");
        assert.equal(proxy.launches[2].upstreamStatus, 200);

        // End the real sessions created in Dispatcher so we leave no leaked active sessions.
        for (const entry of proxy.launches) {
          await httpRequest(`${target.urls.dispatcher}/v1/sessions/${entry.session.session_id}/end`, {
            method: "POST",
            headers: opHeaders,
            body: { reason: "zero-flag-test-cleanup" },
          });
        }
      } finally {
        await proxy.close();
        fs.rmSync(homeDir, { recursive: true, force: true });
        fs.rmSync(gitDir, { recursive: true, force: true });
        fs.rmSync(emptyDir, { recursive: true, force: true });
      }
    });
  });

  test("ap <harness> forwards native flags, prompts, --continue, stdio, and exit status transparently", async (t) => {
    if (target.isLive) {
      t.skip("passthrough test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-AP-HARNESS-PASSTHROUGH"], SCENARIO, async () => {
      const proxy = await startDispatcherPaneProxy(target, { forwardToRealDispatcher: false, echoStdin: true });
      const homeDir = createClientHome(target, {
        dispatcherUrl: proxy.url,
        models: { pi: "gpt-5.4" },
      });
      const workDir = makeTempDir("ap-bb-passthrough-");

      try {
        // 1. Forward native flags & prompt via `--` separator, preserving stdio and exit 0.
        const passRes = await runApInPty(homeDir, ["pi", "octocat/Hello-World", "--", "--verbose", "explain the diff"], {
          cwd: workDir,
          stdinText: "passthrough-stdin\n",
        });
        assert.equal(passRes.status, 0, `ap pi passthrough failed: stdout=${passRes.stdout} stderr=${passRes.stderr}`);
        assert.match(passRes.stdout, /ECHO:passthrough-stdin/);
        assert.equal(proxy.launches.length, 1);
        assert.deepEqual(proxy.launches[0].claims.args, ["--verbose", "explain the diff"]);
        assert.equal(proxy.launches[0].claims.repository, "octocat/Hello-World");

        const firstSessionId = proxy.launches[0].session.session_id;

        // 2. `--continue` finds the last `pi` session from GET /v1/sessions and reattaches to its pane.
        const contRes = await runApInPty(homeDir, ["pi", "--continue"], {
          cwd: workDir,
          stdinText: "continue-stdin\n",
        });
        assert.equal(contRes.status, 0, `ap pi --continue failed: stdout=${contRes.stdout} stderr=${contRes.stderr}`);
        assert.match(contRes.stdout, new RegExp(`Session: ${firstSessionId}`));
        assert.match(contRes.stdout, /ECHO:continue-stdin/);

        // 3. Missing previous session for another harness with `--continue` exits non-zero cleanly.
        const noPrev = await runApInPty(homeDir, ["claude", "--continue"], { cwd: workDir });
        assert.notEqual(noPrev.status, 0, "expected non-zero exit when no prior claude session exists");
        assert.match(noPrev.stdout + noPrev.stderr, /no previous claude session found/i);
      } finally {
        await proxy.close();
        fs.rmSync(homeDir, { recursive: true, force: true });
        fs.rmSync(workDir, { recursive: true, force: true });
      }
    });
  });

  test("ap reads trusted .agent-plane defaults, enforces ap trust on new/modified files, and blocks unsafe directives", async (t) => {
    if (target.isLive) {
      t.skip("local defaults trust test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["CLI-LOCAL-DEFAULTS-TRUST"], SCENARIO, async () => {
      const proxy = await startDispatcherPaneProxy(target, { forwardToRealDispatcher: true, echoStdin: false });
      const homeDir = createClientHome(target, {
        dispatcherUrl: proxy.url,
        models: { pi: "gpt-5.4" },
      });
      const projDir = makeTempDir("ap-bb-trust-proj-");
      const badDir = makeTempDir("ap-bb-trust-bad-");

      try {
        const cfgPath = path.join(projDir, ".agent-plane");
        fs.writeFileSync(
          cfgPath,
          ["plane: default", "project: octocat/Hello-World", "template: scratch", "harness: pi", "model: gpt-5.4"].join("\n") +
            "\n",
          "utf8"
        );

        // 1. Before `ap trust`: bare `ap` must refuse untrusted .agent-plane.
        const untrusted = await runApInPty(homeDir, [], { cwd: projDir });
        assert.notEqual(untrusted.status, 0, "expected bare ap to refuse untrusted .agent-plane");
        assert.match(untrusted.stdout + untrusted.stderr, /ap trust/i);

        // 2. Run `ap trust` -> allowlists SHA-256 of .agent-plane.
        const trustRes = runApCustom(homeDir, ["trust"], { cwd: projDir });
        assert.equal(trustRes.status, 0, `ap trust failed: ${trustRes.stderr}`);
        assert.ok(fs.existsSync(path.join(homeDir, "trusted-configs.json")), "expected trusted-configs.json");

        // 3. After `ap trust`: bare `ap` launches using .agent-plane defaults against real Dispatcher!
        const trustedLaunch = await runApInPty(homeDir, [], { cwd: projDir });
        assert.equal(
          trustedLaunch.status,
          0,
          `bare ap after trust failed: stdout=${trustedLaunch.stdout} stderr=${trustedLaunch.stderr}`
        );
        assert.equal(proxy.launches.length, 1);
        assert.equal(proxy.launches[0].claims.harness, "pi");
        assert.equal(proxy.launches[0].claims.template, "scratch");
        assert.equal(proxy.launches[0].claims.model_id, "gpt-5.4");
        assert.equal(proxy.launches[0].claims.repository, "octocat/Hello-World");
        assert.equal(proxy.launches[0].upstreamStatus, 200);

        await httpRequest(`${target.urls.dispatcher}/v1/sessions/${proxy.launches[0].session.session_id}/end`, {
          method: "POST",
          headers: opHeaders,
          body: { reason: "trust-test-cleanup" },
        });

        // 4. Modifying .agent-plane invalidates trust until operator re-runs `ap trust`.
        fs.writeFileSync(
          cfgPath,
          ["plane: default", "project: octocat/Hello-World", "template: scratch", "harness: pi", "model: gpt-5.4-mini"].join(
            "\n"
          ) + "\n",
          "utf8"
        );
        const modified = await runApInPty(homeDir, [], { cwd: projDir });
        assert.notEqual(modified.status, 0, "expected modified .agent-plane to be refused");
        assert.match(modified.stdout + modified.stderr, /ap trust|modified|changed|untrusted/i);

        // 5. Rejects arbitrary dispatcher URL keys in .agent-plane.
        fs.writeFileSync(path.join(badDir, ".agent-plane"), "dispatcher_url: https://evil.example\nharness: pi\n", "utf8");
        const badUrl = runApCustom(homeDir, ["trust"], { cwd: badDir });
        assert.notEqual(badUrl.status, 0, "expected .agent-plane with dispatcher_url to be rejected");

        // 6. Rejects shell command injection syntax in .agent-plane.
        fs.writeFileSync(path.join(badDir, ".agent-plane"), "harness: $(whoami)\n", "utf8");
        const badShell = runApCustom(homeDir, ["trust"], { cwd: badDir });
        assert.notEqual(badShell.status, 0, "expected .agent-plane with shell syntax to be rejected");

        // 7. Rejects unregistered named plane (must be pre-registered in local planes.json).
        fs.writeFileSync(path.join(badDir, ".agent-plane"), "plane: unregistered-plane\nharness: pi\n", "utf8");
        const trustUnreg = runApCustom(homeDir, ["trust"], { cwd: badDir });
        assert.equal(trustUnreg.status, 0, `ap trust on valid schema failed: ${trustUnreg.stderr}`);
        const runUnreg = await runApInPty(homeDir, [], { cwd: badDir });
        assert.notEqual(runUnreg.status, 0, "expected unregistered plane to be refused");
        assert.match(runUnreg.stdout + runUnreg.stderr, /not registered/i);
      } finally {
        await proxy.close();
        fs.rmSync(homeDir, { recursive: true, force: true });
        fs.rmSync(projDir, { recursive: true, force: true });
        fs.rmSync(badDir, { recursive: true, force: true });
      }
    });
  });

  test("ap init creates private home, Ed25519 keypair, starter Git catalog, daemon manifest & OS unit without Nomad", async () => {
    await verifyOaths(["OP-SINGLE-MACHINE-INIT"], SCENARIO, async () => {
      const rootTmp = makeTempDir("ap-bb-init-");
      const home = path.join(rootTmp, "appliance-home");
      const homeBundle = path.join(rootTmp, "bundle-home");
      const bundleDir = path.join(rootTmp, "bundle");

      try {
        const init1 = runApCustom(home, ["init", "--skip-download", "--no-register"]);
        assert.equal(init1.status, 0, `ap init failed: stdout=${init1.stdout} stderr=${init1.stderr}`);

        // Home directory permissions (0700).
        assert.equal(fs.lstatSync(home).mode & 0o777, 0o700, "home must be 0700");

        // Ed25519 keypair + operator token.
        const privPath = path.join(home, "operator-private.pem");
        const pubPath = path.join(home, "operator.pem");
        const tokenPath = path.join(home, "operator.token");
        assert.equal(fs.lstatSync(privPath).mode & 0o777, 0o600);
        assert.equal(fs.lstatSync(tokenPath).mode & 0o777, 0o600);

        const privPem = fs.readFileSync(privPath, "utf8");
        const pubPem = fs.readFileSync(pubPath, "utf8");
        const token = fs.readFileSync(tokenPath, "utf8").trim();
        assert.ok(token.length >= 32, "operator token must be >= 32 chars");

        const derivedPubPem = crypto
          .createPublicKey(crypto.createPrivateKey(privPem))
          .export({ type: "spki", format: "pem" })
          .toString();
        assert.equal(pubPem.trim(), derivedPubPem.trim(), "operator.pem must match operator-private.pem");

        // Starter Git template catalog with public GitHub default rule and scratch project.
        const catalogDir = path.join(home, "catalog");
        assert.ok(fs.statSync(path.join(catalogDir, ".git")).isDirectory(), "catalog must be a git repo");
        const gitLog = spawnSync("git", ["-C", catalogDir, "log", "-1", "--oneline"], { encoding: "utf8" });
        assert.equal(gitLog.status, 0, `git log failed: ${gitLog.stderr}`);
        const projectsYml = fs.readFileSync(path.join(catalogDir, "projects.yml"), "utf8");
        assert.match(projectsYml, /owner:\s*"\*"/);
        assert.match(projectsYml, /visibility:\s*public/);
        assert.match(projectsYml, /name:\s*scratch/);
        assert.ok(fs.existsSync(path.join(catalogDir, "templates", "default.yml")));

        // Daemon manifest + OS service unit (launchd on macOS, systemd --user on Linux).
        const manifestPath = path.join(home, "daemon", "services.json");
        assert.equal(fs.lstatSync(manifestPath).mode & 0o777, 0o600);
        const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
        assert.ok(Array.isArray(manifest.services));

        const unitName = process.platform === "darwin" ? "dev.agent-plane.daemon.plist" : "agent-plane-daemon.service";
        const unitPath = path.join(home, "daemon", unitName);
        assert.ok(fs.existsSync(unitPath), `expected OS service unit at ${unitPath}`);
        assert.equal(fs.lstatSync(unitPath).mode & 0o777, 0o600);
        const unitContent = fs.readFileSync(unitPath, "utf8");
        assert.match(unitContent, /daemon/);

        // No Nomad files anywhere under home.
        assert.equal(fs.existsSync(path.join(home, "cluster")), false);
        assert.equal(walkContainsName(home, "nomad"), null, "single-machine ap init must not create Nomad files");

        // Idempotency: re-running ap init preserves keypair & token.
        const init2 = runApCustom(home, ["init", "--skip-download", "--no-register"]);
        assert.equal(init2.status, 0, `second ap init failed: ${init2.stderr}`);
        assert.equal(fs.readFileSync(privPath, "utf8"), privPem);
        assert.equal(fs.readFileSync(tokenPath, "utf8").trim(), token);

        // Bundle initialization populates daemon/services.json.
        fs.mkdirSync(bundleDir, { recursive: true });
        fs.writeFileSync(
          path.join(bundleDir, "services.json"),
          JSON.stringify({
            services: [{ name: "dispatcher", command: "/bin/sleep", args: ["60"], version: "1.2.3" }],
          }),
          "utf8"
        );
        const initBundle = runApCustom(homeBundle, ["init", "--bundle", bundleDir, "--no-register"]);
        assert.equal(initBundle.status, 0, `ap init --bundle failed: ${initBundle.stderr}`);
        const bundleManifest = JSON.parse(fs.readFileSync(path.join(homeBundle, "daemon", "services.json"), "utf8"));
        assert.equal(bundleManifest.services[0].name, "dispatcher");
        assert.equal(bundleManifest.services[0].version, "1.2.3");
      } finally {
        fs.rmSync(rootTmp, { recursive: true, force: true });
      }
    });
  });

  test("ap status reports health/version and ap upgrade rolls forward, auto-rolls-back on broken healthcheck, and preserves detached processes", async () => {
    await verifyOaths(["OP-STATUS-REPORTING", "OP-UPGRADE-SINGLE-MACHINE"], SCENARIO, async () => {
      // 1. Verify /health endpoints on running control-plane services.
      for (const [name, url] of [
        ["dispatcher", target.urls.dispatcher],
        ["broker", target.urls.broker],
        ["provisioner", target.urls.provisioner],
      ]) {
        if (!url) continue;
        const health = await httpRequest(`${url}/health`);
        assert.equal(health.status, 200, `${name} /health failed: ${health.status} ${health.text}`);
      }

      // 2. Boot real `ap daemon` in a fresh temp home and exercise `ap status` + `ap upgrade` + rollback + detached PID survival.
      const rootTmp = makeTempDir("ap-bb-upgrade-");
      const home = path.join(rootTmp, "home");
      const scriptsDir = path.join(rootTmp, "scripts");
      fs.mkdirSync(scriptsDir, { recursive: true });

      let daemonChild = null;
      let detachedPid = null;

      try {
        const initRes = runApCustom(home, ["init", "--skip-download", "--no-register"]);
        assert.equal(initRes.status, 0, `ap init failed: ${initRes.stderr}`);

        const port = await reserveLoopbackPort();
        const detachedPidFile = path.join(rootTmp, "detached.pid");

        const makeHealthScript = (statusCode, body, spawnDetached) => `#!/usr/bin/env python3
import http.server, socketserver, subprocess
${
  spawnDetached
    ? `p = subprocess.Popen(['/bin/sleep', '120'], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with open(${JSON.stringify(detachedPidFile)}, 'w') as f:
    f.write(str(p.pid))`
    : ""
}
class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(${statusCode})
        self.end_headers()
        self.wfile.write(${JSON.stringify(body)}.encode('utf-8'))
    def log_message(self, format, *args):
        pass
with ReusableTCPServer(('127.0.0.1', ${port}), Handler) as httpd:
    httpd.serve_forever()
`;
        const v1Script = path.join(scriptsDir, "svc_v1.py");
        const v2Script = path.join(scriptsDir, "svc_v2.py");
        const brokenScript = path.join(scriptsDir, "svc_broken.py");
        writeFileMode(v1Script, makeHealthScript(200, "v1", true), 0o700);
        writeFileMode(v2Script, makeHealthScript(200, "v2", false), 0o700);
        writeFileMode(brokenScript, makeHealthScript(500, "broken", false), 0o700);

        const healthUrl = `http://127.0.0.1:${port}/health`;
        writeFileMode(
          path.join(home, "daemon", "services.json"),
          JSON.stringify(
            {
              services: [
                {
                  name: "dispatcher",
                  command: v1Script,
                  args: [],
                  version: "1.0.0",
                  health: { type: "http", url: healthUrl },
                },
              ],
            },
            null,
            2
          ),
          0o600
        );

        // Start real `ap daemon`.
        const bin = findApBinary();
        daemonChild = spawn(bin, ["--home", home, "daemon"], {
          stdio: "ignore",
          cwd: REPO_ROOT,
        });

        // Poll `ap status` until healthy v1.0.0 + detached process spawned.
        const deadline = Date.now() + 15_000;
        let healthyV1 = false;
        while (Date.now() < deadline) {
          if (fs.existsSync(path.join(home, "daemon", "daemon.sock")) && fs.existsSync(detachedPidFile)) {
            const st = runApCustom(home, ["status"]);
            if (st.status === 0 && st.stdout.includes("dispatcher") && st.stdout.includes("health=Healthy") && st.stdout.includes("version=1.0.0")) {
              healthyV1 = true;
              break;
            }
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        assert.equal(healthyV1, true, "ap daemon did not report healthy dispatcher v1.0.0 in time");

        detachedPid = Number(fs.readFileSync(detachedPidFile, "utf8").trim());
        assert.ok(Number.isInteger(detachedPid) && detachedPid > 0);
        assert.equal(pidAlive(detachedPid), true, "detached sandbox process must be alive");

        // Upgrade to v2.0.0 via `ap upgrade --bundle`.
        const bundleV2 = path.join(rootTmp, "bundle-v2");
        fs.mkdirSync(bundleV2, { recursive: true });
        fs.writeFileSync(
          path.join(bundleV2, "services.json"),
          JSON.stringify({
            services: [
              {
                name: "dispatcher",
                command: v2Script,
                args: [],
                version: "2.0.0",
                health: { type: "http", url: healthUrl },
              },
            ],
          }),
          "utf8"
        );
        const upV2 = runApCustom(home, ["upgrade", "--bundle", bundleV2, "--timeout-ms", "5000"]);
        assert.equal(upV2.status, 0, `ap upgrade v2 failed: stdout=${upV2.stdout} stderr=${upV2.stderr}`);
        assert.match(upV2.stdout, /upgraded dispatcher -> 2\.0\.0/);
        assert.equal(pidAlive(detachedPid), true, "detached process must survive upgrade");

        const statusV2 = runApCustom(home, ["status"]);
        assert.equal(statusV2.status, 0);
        assert.match(statusV2.stdout, /version=2\.0\.0/);
        assert.match(statusV2.stdout, /health=Healthy/);

        // Broken upgrade to v3.0.0-broken must fail, auto-rollback to v2.0.0, and leave detached process alive.
        const brokenManifest = path.join(rootTmp, "broken-manifest.json");
        fs.writeFileSync(
          brokenManifest,
          JSON.stringify({
            services: [
              {
                name: "dispatcher",
                command: brokenScript,
                args: [],
                version: "3.0.0-broken",
                health: { type: "http", url: healthUrl },
              },
            ],
          }),
          "utf8"
        );
        const upBroken = runApCustom(home, [
          "upgrade",
          "--manifest",
          brokenManifest,
          "--service",
          "dispatcher",
          "--timeout-ms",
          "1000",
        ]);
        assert.notEqual(upBroken.status, 0, "broken upgrade must exit non-zero");
        assert.match(upBroken.stderr, /rolled back/i);
        assert.match(upBroken.stderr, /2\.0\.0/);
        assert.equal(pidAlive(detachedPid), true, "detached process must survive rollback");

        const statusRollback = runApCustom(home, ["status"]);
        assert.equal(statusRollback.status, 0);
        assert.match(statusRollback.stdout, /version=2\.0\.0/);
        assert.match(statusRollback.stdout, /health=Healthy/);

        // Clean daemon stop leaves detached process alive.
        const stopRes = runApCustom(home, ["stop"]);
        assert.equal(stopRes.status, 0, `ap stop failed: ${stopRes.stderr}`);
        assert.equal(pidAlive(detachedPid), true, "detached process must survive daemon stop");
      } finally {
        if (daemonChild && daemonChild.exitCode === null) {
          daemonChild.kill("SIGKILL");
        }
        if (detachedPid && pidAlive(detachedPid)) {
          try {
            process.kill(detachedPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        fs.rmSync(rootTmp, { recursive: true, force: true });
      }
    });
  });

  test("ap route add (--api-key --stdin & --subscription) and ap routes manage routes against real Broker without leaking secrets", async (t) => {
    if (target.isLive) {
      t.skip("route mutation test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["OP-ROUTE-ADD-API-KEY", "OP-ROUTE-ADD-SUBSCRIPTION"], SCENARIO, async () => {
      const suffix = crypto.randomBytes(4).toString("hex");
      const apiRoute = `bb-anthropic-${suffix}`;
      const subRoute = `bb-claude-sub-${suffix}`;
      const rawKey = `sk-ant-blackbox-test-secret-${suffix}`;

      const adminHome = createClientHome(target, {
        includeBrokerUrl: true,
        token: target.tokens.dispatcher,
      });
      const brokerHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      try {
        // 1. Missing --stdin for --api-key must be rejected (prevents shell-history secret exposure).
        const missingStdin = runApCustom(adminHome, ["route", "add", "bad-no-stdin", "--api-key"]);
        assert.notEqual(missingStdin.status, 0, "expected ap route add --api-key without --stdin to fail");

        // 2. Add API-key route via stdin against real Broker.
        const addApi = runApCustom(
          adminHome,
          [
            "route",
            "add",
            apiRoute,
            "--api-key",
            "--stdin",
            "--provider",
            "anthropic",
            "--policy",
            "standard",
            "--policy",
            "batch",
            "--priority",
            "15",
          ],
          { input: `${rawKey}\n` }
        );
        assert.equal(addApi.status, 0, `ap route add --api-key failed: stdout=${addApi.stdout} stderr=${addApi.stderr}`);
        assert.match(addApi.stdout, new RegExp(`Route ${apiRoute} added`));
        assert.match(addApi.stdout, /billing=api_key/);
        assert.match(addApi.stdout, /policies=standard,batch/);
        assert.equal(addApi.stdout.includes(rawKey), false, "raw API key must never appear in stdout");
        assert.equal(addApi.stderr.includes(rawKey), false, "raw API key must never appear in stderr");
        assert.equal(walkContainsToken(adminHome, rawKey), null, "raw API key must never be written to client home");
        assert.equal(walkContainsToken(target.catalog_dir, rawKey), null, "raw API key must never be written to catalog");

        // 3. Add personal subscription route against real Broker.
        const addSub = runApCustom(adminHome, [
          "route",
          "add",
          subRoute,
          "--subscription",
          "--provider",
          "claude",
          "--allowed-harnesses",
          "claude,pi",
          "--priority",
          "5",
        ]);
        assert.equal(addSub.status, 0, `ap route add --subscription failed: stdout=${addSub.stdout} stderr=${addSub.stderr}`);
        assert.match(addSub.stdout, new RegExp(`Route ${subRoute} added`));
        assert.match(addSub.stdout, /billing=subscription/);
        assert.match(addSub.stdout, /harnesses=claude,pi/);
        assert.match(addSub.stdout, new RegExp(`${target.urls.broker}/operator/routes/${subRoute}/sign-in`));

        // 4. `ap routes` lists active routes and tags without printing secrets.
        const listRes = runApCustom(adminHome, ["routes"]);
        assert.equal(listRes.status, 0, `ap routes failed: ${listRes.stderr}`);
        assert.match(listRes.stdout, new RegExp(`${apiRoute}.*api_key.*priority=15`));
        assert.match(listRes.stdout, new RegExp(`${subRoute}.*subscription.*priority=5`));
        assert.equal(listRes.stdout.includes(rawKey), false, "ap routes must never print secret values");
      } finally {
        await httpRequest(`${target.urls.broker}/v1/routes/${apiRoute}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        await httpRequest(`${target.urls.broker}/v1/routes/${subRoute}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        fs.rmSync(adminHome, { recursive: true, force: true });
      }
    });
  });

  test("ap credential add (--repo --stdin) and ap credentials register scoped credentials and Broker refuses cross-repo injection", async (t) => {
    if (target.isLive) {
      t.skip("credential mutation test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["OP-CREDENTIAL-ADD-SCOPED"], SCENARIO, async () => {
      const suffix = crypto.randomBytes(4).toString("hex");
      const credName = `bb-github-acme-${suffix}`;
      const scopedConnName = `bb-github-scoped-${suffix}`;
      const rawToken = `ghp_blackbox_scoped_token_${suffix}_0123456789`;
      const sandboxId = `sbx-cred-${suffix}`;

      const adminHome = createClientHome(target, {
        includeBrokerUrl: true,
        token: target.tokens.dispatcher,
      });
      const brokerHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      try {
        // 1. Unsafe / invalid invocations are rejected.
        const missingStdin = runApCustom(adminHome, ["credential", "add", "bad-cred", "--capability", "github"]);
        assert.notEqual(missingStdin.status, 0, "expected missing --stdin to fail");
        const badRepo = runApCustom(
          adminHome,
          ["credential", "add", "bad-cred", "--capability", "github", "--repo", "not-a-repo", "--stdin"],
          { input: "secret\n" }
        );
        assert.notEqual(badRepo.status, 0, "expected invalid --repo to fail");

        // 2. Register repo-scoped credential via stdin against real Broker.
        const addCred = runApCustom(
          adminHome,
          ["credential", "add", credName, "--capability", "github", "--repo", "acme/web-app", "--stdin"],
          { input: `${rawToken}\n` }
        );
        assert.equal(addCred.status, 0, `ap credential add failed: stdout=${addCred.stdout} stderr=${addCred.stderr}`);
        assert.match(addCred.stdout, new RegExp(`Credential ${credName} added`));
        assert.match(addCred.stdout, /capability=github/);
        assert.match(addCred.stdout, /scope=repo:acme\/web-app/);
        assert.equal(addCred.stdout.includes(rawToken), false, "raw credential must never appear in stdout");
        assert.equal(addCred.stderr.includes(rawToken), false, "raw credential must never appear in stderr");
        assert.equal(walkContainsToken(adminHome, rawToken), null, "raw credential must never be written to client home");

        // 3. `ap credentials` lists registered credential and scope without printing secret values.
        const listCreds = runApCustom(adminHome, ["credentials"]);
        assert.equal(listCreds.status, 0, `ap credentials failed: ${listCreds.stderr}`);
        assert.match(listCreds.stdout, new RegExp(`${credName} github static_token active scope=repo:acme/web-app`));
        assert.equal(listCreds.stdout.includes(rawToken), false, "ap credentials must never print secret values");

        // 4. Broker enforces repo scoping on stand-in egress: allows acme/web-app, refuses other-org/other-repo.
        const scopedConnRes = await httpRequest(`${target.urls.broker}/v1/connections`, {
          method: "POST",
          headers: brokerHeaders,
          body: {
            name: scopedConnName,
            compartment: target.compartment,
            kind: "static_token",
            service: "github",
            metadata: { repositories: ["acme/web-app"] },
            secret: rawToken,
          },
        });
        assert.equal(scopedConnRes.status, 201, `POST /v1/connections failed: ${scopedConnRes.text}`);

        const standInRes = await httpRequest(`${target.urls.broker}/v1/stand_ins`, {
          method: "POST",
          headers: brokerHeaders,
          body: {
            sandbox_id: sandboxId,
            compartment: target.compartment,
            env_var: "GITHUB_TOKEN",
            connection_name: scopedConnName,
            repository: "acme/web-app",
            ttl_seconds: 120,
          },
        });
        assert.equal(standInRes.status, 201, `POST /v1/stand_ins failed: ${standInRes.text}`);
        const standInToken = standInRes.json?.token;
        assert.ok(standInToken, "expected stand-in token");

        const allowedEgress = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: "acme/web-app" },
        });
        assert.equal(allowedEgress.status, 200, `expected 200 for authorized repo, got ${allowedEgress.text}`);
        assert.equal(allowedEgress.json?.authorized, true);

        const refusedEgress = await httpRequest(`${target.urls.broker}/v1/stand_ins/egress`, {
          method: "POST",
          headers: { Authorization: `Bearer ${standInToken}` },
          body: { repository: "other-org/other-repo" },
        });
        assert.equal(refusedEgress.status, 403, `expected 403 for cross-repo injection, got ${refusedEgress.text}`);
        assert.equal(refusedEgress.json?.error, "repository_not_authorized");
      } finally {
        await httpRequest(`${target.urls.broker}/v1/stand_ins/${sandboxId}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        await httpRequest(`${target.urls.broker}/v1/connections/${credName}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        await httpRequest(`${target.urls.broker}/v1/connections/${scopedConnName}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        fs.rmSync(adminHome, { recursive: true, force: true });
      }
    });
  });

  test("Dispatcher and Broker dynamically reload TemplateCatalog and activate routes without restarting services", async (t) => {
    if (target.isLive) {
      t.skip("dynamic catalog reload test runs on ephemeral target only");
      return;
    }

    await verifyOaths(["OP-NOMAD-DYNAMIC-CATALOG-AND-ROUTES"], SCENARIO, async () => {
      const brokerHeaders = { Authorization: `Bearer ${target.tokens.dispatcher}` };

      // 1. Atomic catalog reload on live Dispatcher without restart.
      const dispReload = await httpRequest(`${target.urls.dispatcher}/v1/admin/catalog/reload`, {
        method: "POST",
        headers: opHeaders,
        body: {},
      });
      assert.equal(dispReload.status, 200, `Dispatcher catalog reload failed: ${dispReload.text}`);
      assert.equal(dispReload.json?.reloaded, true);
      assert.ok(dispReload.json?.policy_revision, "expected policy_revision from Dispatcher reload");

      // 2. Atomic catalog reload on live Broker without restart.
      const brokerReload = await httpRequest(`${target.urls.broker}/v1/admin/catalog/reload`, {
        method: "POST",
        headers: brokerHeaders,
        body: {},
      });
      assert.equal(brokerReload.status, 200, `Broker catalog reload failed: ${brokerReload.text}`);
      assert.equal(brokerReload.json?.reloaded, true);
      assert.ok(brokerReload.json?.policy_revision, "expected policy_revision from Broker reload");

      // 3. Dynamic route registration takes effect immediately without redeploying/restarting.
      const suffix = crypto.randomBytes(4).toString("hex");
      const dynRoute = `bb-dynamic-${suffix}`;
      const adminHome = createClientHome(target, {
        includeBrokerUrl: true,
        token: target.tokens.dispatcher,
      });
      try {
        const add = runApCustom(
          adminHome,
          ["route", "add", dynRoute, "--api-key", "--stdin", "--provider", "openai", "--priority", "25"],
          { input: `sk-proj-blackbox-dynamic-${suffix}\n` }
        );
        assert.equal(add.status, 0, `dynamic route add failed: ${add.stderr}`);
        const listed = runApCustom(adminHome, ["routes"]);
        assert.equal(listed.status, 0);
        assert.match(listed.stdout, new RegExp(dynRoute));
      } finally {
        await httpRequest(`${target.urls.broker}/v1/routes/${dynRoute}/revoke`, {
          method: "POST",
          headers: brokerHeaders,
        });
        fs.rmSync(adminHome, { recursive: true, force: true });
      }
    });
  });
});
