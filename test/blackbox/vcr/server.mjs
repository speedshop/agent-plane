#!/usr/bin/env node
// Roach-style zero-dependency recording/replaying VCR proxy + optional fake runtime socket.
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { hasScriptedDirective, writeScriptedInferenceResponse } from "./scripted.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PROXY_PREFIXES = [
  { prefix: "/anthropic", provider: "anthropic", envKey: "VCR_UPSTREAM_ANTHROPIC", defaultUpstream: "https://api.anthropic.com" },
  { prefix: "/openai", provider: "openai", envKey: "VCR_UPSTREAM_OPENAI", defaultUpstream: "https://api.openai.com" },
  { prefix: "/google-vertex", provider: "google-vertex", envKey: "VCR_UPSTREAM_GOOGLE_VERTEX", defaultUpstream: "https://us-central1-aiplatform.googleapis.com" },
  { prefix: "/baseten", provider: "baseten", envKey: "VCR_UPSTREAM_BASETEN", defaultUpstream: "https://inference.baseten.co" },
  { prefix: "/mcp", provider: "mcp", envKey: "VCR_UPSTREAM_MCP", defaultUpstream: "http://127.0.0.1:8082" },
  { prefix: "/models.dev", provider: "models.dev", envKey: "VCR_UPSTREAM_MODELS_DEV", defaultUpstream: "https://models.dev" },
];

const SCRUBBED_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "api-key",
  "x-goog-api-key",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-vcr-session",
  "x-vcr-cassette",
  "x-request-id",
  "request-id",
  "cf-ray",
  "anthropic-request-id",
  "openai-processing-ms",
  "x-amzn-requestid",
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
]);

function scrubHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lower = k.toLowerCase();
    if (SCRUBBED_HEADERS.has(lower)) continue;
    out[lower] = v;
  }
  return out;
}

function readBody(req, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(payload);
}

function parseJsonSafe(buf) {
  if (!buf || buf.length === 0) return null;
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    return null;
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

function extractRequestSignature(provider, method, subPath, bodyBuf) {
  const parsed = parseJsonSafe(bodyBuf);
  const model = parsed && typeof parsed.model === "string" ? parsed.model : null;
  const stream = parsed ? Boolean(parsed.stream) : false;
  let turnHint = null;
  if (parsed && Array.isArray(parsed.messages)) {
    const hasToolResult = parsed.messages.some(
      (m) =>
        m &&
        (m.role === "tool" ||
          (Array.isArray(m.content) && m.content.some((c) => c && c.type === "tool_result")))
    );
    const hasTools = Array.isArray(parsed.tools) && parsed.tools.length > 0;
    turnHint = hasToolResult ? "tool_followup" : hasTools ? "tool_call" : "chat";
  } else if (parsed && parsed.input !== undefined) {
    turnHint = "responses";
  }
  const normalizedBodyHash = parsed
    ? crypto.createHash("sha256").update(JSON.stringify(parsed)).digest("hex").slice(0, 16)
    : crypto.createHash("sha256").update(bodyBuf || Buffer.alloc(0)).digest("hex").slice(0, 16);
  return { provider, method: method.toUpperCase(), path: subPath, model, stream, turnHint, bodyHash: normalizedBodyHash };
}

function loadAllCassettes(cassettesDir) {
  const entries = [];
  if (!fs.existsSync(cassettesDir)) return entries;
  const files = fs.readdirSync(cassettesDir).filter((f) => f.endsWith(".json")).sort();
  for (const file of files) {
    const full = path.join(cassettesDir, file);
    try {
      const data = JSON.parse(fs.readFileSync(full, "utf8"));
      const cassetteName = file.replace(/\.json$/, "");
      const interactions = Array.isArray(data.interactions) ? data.interactions : [];
      for (const interaction of interactions) {
        entries.push({ cassette: cassetteName, ...interaction });
      }
    } catch {
      // Ignore malformed cassette files during scan; miss will surface loudly if needed.
    }
  }
  return entries;
}

function matchInteraction(candidates, sig, sessionCassette, usedKeys) {
  const scoped = sessionCassette
    ? candidates.filter((c) => c.cassette === sessionCassette)
    : candidates;

  const matches = (entry) => {
    const req = entry.request || {};
    if (req.provider && req.provider !== sig.provider) return false;
    if (req.method && req.method.toUpperCase() !== sig.method) return false;
    if (req.path && req.path !== sig.path) return false;
    if (req.model && req.model !== "*" && sig.model && req.model !== sig.model) return false;
    if (req.turn_hint && sig.turnHint && req.turn_hint !== sig.turnHint) return false;
    if (req.body_hash && req.body_hash !== sig.bodyHash) return false;
    return true;
  };

  // Prefer exact model + turn_hint match, then wildcard model match.
  const exact = scoped.filter((c) => matches(c) && c.request?.model && c.request.model !== "*");
  const wildcard = scoped.filter((c) => matches(c) && (!c.request?.model || c.request.model === "*"));
  const ordered = [...exact, ...wildcard];
  if (ordered.length === 0) return null;

  // If multiple turns match and we haven't used one yet, pick the next unused interaction for sequential multi-turn replay;
  // otherwise loop/reuse the last matching interaction so repeated calls stay deterministic.
  for (let i = 0; i < ordered.length; i++) {
    const key = `${ordered[i].cassette}:${ordered[i].id || i}`;
    if (!usedKeys.has(key)) {
      usedKeys.add(key);
      return ordered[i];
    }
  }
  return ordered[ordered.length - 1];
}

function forwardUpstream(upstreamBase, subPath, method, headers, bodyBuf) {
  return new Promise((resolve, reject) => {
    const targetUrl = new URL(subPath, upstreamBase.endsWith("/") ? upstreamBase : `${upstreamBase}/`);
    const lib = targetUrl.protocol === "https:" ? https : http;
    const reqHeaders = { ...headers };
    delete reqHeaders.host;
    delete reqHeaders["x-vcr-session"];
    delete reqHeaders["x-vcr-cassette"];
    const req = lib.request(
      targetUrl,
      { method, headers: reqHeaders },
      (upRes) => {
        const chunks = [];
        upRes.on("data", (c) => chunks.push(c));
        upRes.on("end", () => {
          resolve({
            status: upRes.statusCode || 502,
            headers: upRes.headers,
            chunks,
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on("error", reject);
    if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
    req.end();
  });
}

function recordInteraction(cassettesDir, cassetteName, sig, reqHeaders, bodyBuf, upstreamRes) {
  fs.mkdirSync(cassettesDir, { recursive: true });
  const filePath = path.join(cassettesDir, `${cassetteName}.json`);
  let doc = { name: cassetteName, interactions: [] };
  if (fs.existsSync(filePath)) {
    try {
      doc = JSON.parse(fs.readFileSync(filePath, "utf8"));
      if (!Array.isArray(doc.interactions)) doc.interactions = [];
    } catch {
      doc = { name: cassetteName, interactions: [] };
    }
  }

  const contentType = String(upstreamRes.headers["content-type"] || "");
  const isSse = contentType.includes("text/event-stream");
  const entry = {
    id: `${sig.provider}-${Date.now()}-${doc.interactions.length + 1}`,
    request: {
      provider: sig.provider,
      method: sig.method,
      path: sig.path,
      model: sig.model || "*",
      stream: sig.stream,
      ...(sig.turnHint ? { turn_hint: sig.turnHint } : {}),
      headers: scrubHeaders(reqHeaders),
      body_hash: sig.bodyHash,
    },
    response: {
      status: upstreamRes.status,
      headers: scrubHeaders(upstreamRes.headers),
      ...(isSse
        ? { sse_chunks: upstreamRes.chunks.map((c) => c.toString("utf8")) }
        : { body: upstreamRes.body.toString("utf8") }),
    },
  };

  doc.interactions.push(entry);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(doc, null, 2) + "\n", "utf8");
  fs.renameSync(tmpPath, filePath);
  return entry;
}

export function createVcrServer(options = {}) {
  const mode = (options.mode || process.env.VCR_MODE || "replay").toLowerCase();
  const cassettesDir = options.cassettesDir || process.env.VCR_CASSETTES_DIR || path.resolve(__dirname, "../cassettes");
  const chunkDelayMs = Number(options.chunkDelayMs ?? process.env.VCR_CHUNK_DELAY_MS ?? 1);
  const scriptedInference = Boolean(options.scriptedInference ?? process.env.VCR_SCRIPTED_INFERENCE === "1");
  const upstreamOverrides = options.upstreams || {};

  const sessions = new Map();
  const getOrCreateSession = (id) => {
    const sid = id || "default";
    if (!sessions.has(sid)) {
      sessions.set(sid, {
        id: sid,
        cassette: null,
        mode: null,
        faults: [],
        usedKeys: new Set(),
        hits: 0,
        misses: 0,
        faults_injected: 0,
      });
    }
    return sessions.get(sid);
  };

  const stats = {
    mode,
    hits: 0,
    misses: 0,
    recorded: 0,
    faults_injected: 0,
    requests: [],
    runtime_leases: [],
  };

  let cassetteCache = loadAllCassettes(cassettesDir);
  const reloadCassettes = () => {
    cassetteCache = loadAllCassettes(cassettesDir);
  };

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, "http://127.0.0.1");
      const pathname = urlObj.pathname;

      if (req.method === "GET" && pathname === "/health") {
        return sendJson(res, 200, {
          ok: true,
          mode,
          cassettes_dir: cassettesDir,
          cassette_interactions: cassetteCache.length,
          sessions: sessions.size,
        });
      }

      if (req.method === "GET" && pathname === "/__vcr/stats") {
        const sessionSummary = {};
        for (const [id, s] of sessions.entries()) {
          sessionSummary[id] = {
            id,
            cassette: s.cassette,
            mode: s.mode || mode,
            hits: s.hits,
            misses: s.misses,
            faults_injected: s.faults_injected,
            pending_faults: s.faults.reduce((acc, f) => acc + f.remaining, 0),
          };
        }
        return sendJson(res, 200, {
          mode,
          hits: stats.hits,
          misses: stats.misses,
          recorded: stats.recorded,
          faults_injected: stats.faults_injected,
          sessions: sessionSummary,
          requests: stats.requests.slice(-200),
          runtime_leases: stats.runtime_leases.slice(-100),
        });
      }

      if (req.method === "POST" && pathname === "/__vcr/sessions") {
        const body = parseJsonSafe(await readBody(req)) || {};
        const id = body.id || `vcr-${crypto.randomBytes(6).toString("hex")}`;
        const session = {
          id,
          cassette: body.cassette || null,
          mode: body.mode || null,
          faults: [],
          usedKeys: new Set(),
          hits: 0,
          misses: 0,
          faults_injected: 0,
        };
        if (Array.isArray(body.faults)) {
          for (const f of body.faults) {
            session.faults.push({
              route: f.route || null,
              status: Number(f.status || 503),
              retry_after: f.retry_after ?? null,
              body: f.body ?? { error: { message: "injected fault", type: "vcr_fault" } },
              remaining: Number(f.count ?? 1),
            });
          }
        }
        sessions.set(id, session);
        return sendJson(res, 201, { id, cassette: session.cassette, mode: session.mode || mode });
      }

      const deleteSessionMatch = pathname.match(/^\/__vcr\/sessions\/([^/]+)$/);
      if (req.method === "DELETE" && deleteSessionMatch) {
        const id = decodeURIComponent(deleteSessionMatch[1]);
        const deleted = sessions.delete(id);
        return sendJson(res, 200, { deleted, id });
      }

      const faultMatch = pathname.match(/^\/__vcr\/sessions\/([^/]+)\/faults$/);
      if (req.method === "POST" && faultMatch) {
        const id = decodeURIComponent(faultMatch[1]);
        const session = getOrCreateSession(id);
        const body = parseJsonSafe(await readBody(req)) || {};
        const list = Array.isArray(body.faults) ? body.faults : [body];
        for (const f of list) {
          session.faults.push({
            route: f.route || null,
            status: Number(f.status || 429),
            retry_after: f.retry_after ?? null,
            body: f.body ?? { error: { message: `vcr injected ${f.status || 429}`, type: "vcr_fault" } },
            remaining: Number(f.count ?? 1),
          });
        }
        return sendJson(res, 200, {
          session_id: id,
          pending_faults: session.faults.reduce((acc, f) => acc + f.remaining, 0),
        });
      }

      // Match proxy route prefixes.
      const route = PROXY_PREFIXES.find((p) => pathname === p.prefix || pathname.startsWith(`${p.prefix}/`));
      if (!route) {
        return sendJson(res, 404, { error: "vcr_unknown_route", path: pathname });
      }

      const subPath = pathname.slice(route.prefix.length) || "/";
      const sessionId =
        req.headers["x-vcr-session"] ||
        urlObj.searchParams.get("vcr_session") ||
        "default";
      const session = getOrCreateSession(String(sessionId));
      const sessionCassette = req.headers["x-vcr-cassette"] || session.cassette || null;
      const effectiveMode = (session.mode || mode).toLowerCase();

      const bodyBuf = await readBody(req);
      const sig = extractRequestSignature(route.provider, req.method, subPath, bodyBuf);
      stats.requests.push({
        ts: new Date().toISOString(),
        session_id: session.id,
        provider: route.provider,
        method: sig.method,
        path: subPath,
        model: sig.model,
      });

      // Deterministic fault injection check (scoped to this session).
      const faultIdx = session.faults.findIndex(
        (f) => f.remaining > 0 && (!f.route || f.route === route.provider || pathname.startsWith(f.route))
      );
      if (faultIdx !== -1) {
        const fault = session.faults[faultIdx];
        fault.remaining -= 1;
        if (fault.remaining <= 0) session.faults.splice(faultIdx, 1);
        stats.faults_injected += 1;
        session.faults_injected += 1;
        const extra = {};
        if (fault.retry_after !== null && fault.retry_after !== undefined) {
          extra["retry-after"] = String(fault.retry_after);
        }
        return sendJson(res, fault.status, fault.body, extra);
      }

      // Replay path.
      if (effectiveMode === "replay" || effectiveMode === "auto") {
        const isInferencePost =
          req.method === "POST" &&
          (subPath === "/v1/messages" || subPath === "/v1/chat/completions" || subPath === "/v1/responses");
        const parsedBody = isInferencePost ? parseJsonSafe(bodyBuf) : null;
        if (isInferencePost && parsedBody && (scriptedInference || hasScriptedDirective(parsedBody))) {
          stats.hits += 1;
          session.hits += 1;
          await writeScriptedInferenceResponse({
            res,
            provider: route.provider,
            subPath,
            parsed: parsedBody,
            chunkDelayMs,
          });
          return;
        }

        const matched = matchInteraction(cassetteCache, sig, sessionCassette, session.usedKeys);
        if (matched) {
          stats.hits += 1;
          session.hits += 1;
          const resp = matched.response || {};
          const status = Number(resp.status || 200);
          const respHeaders = { ...(resp.headers || {}) };
          if (Array.isArray(resp.sse_chunks)) {
            res.writeHead(status, {
              ...respHeaders,
              "content-type": "text/event-stream; charset=utf-8",
              "cache-control": "no-cache",
            });
            for (const chunk of resp.sse_chunks) {
              res.write(chunk);
              if (chunkDelayMs > 0) await sleep(chunkDelayMs);
            }
            res.end();
            return;
          }
          const bodyStr = typeof resp.body === "string" ? resp.body : JSON.stringify(resp.body ?? {});
          if (!respHeaders["content-type"]) respHeaders["content-type"] = "application/json; charset=utf-8";
          res.writeHead(status, respHeaders);
          res.end(bodyStr);
          return;
        }

        if (effectiveMode === "replay") {
          stats.misses += 1;
          session.misses += 1;
          return sendJson(res, 599, {
            error: "vcr_cassette_miss",
            provider: sig.provider,
            method: sig.method,
            path: sig.path,
            model: sig.model,
            turn_hint: sig.turnHint,
            session_id: session.id,
          });
        }
      }

      // Record or auto-miss -> forward upstream and persist cassette.
      const upstreamBase = upstreamOverrides[route.provider] || process.env[route.envKey] || route.defaultUpstream;
      const upstreamRes = await forwardUpstream(upstreamBase, subPath + urlObj.search, req.method, req.headers, bodyBuf);
      const cassetteName = sessionCassette || `${route.provider}_recorded`;
      recordInteraction(cassettesDir, cassetteName, sig, req.headers, bodyBuf, upstreamRes);
      reloadCassettes();
      stats.recorded += 1;

      res.writeHead(upstreamRes.status, scrubHeaders(upstreamRes.headers));
      res.end(upstreamRes.body);
    } catch (err) {
      sendJson(res, 500, { error: "vcr_internal_error", message: String(err?.message || err) });
    }
  });

  // Optional fake compute runtime over Unix socket so Provisioner can verify & forward real Broker leases.
  let runtimeServer = null;
  function startFakeRuntime(socketPath, expectedToken) {
    if (!socketPath) return null;
    fs.mkdirSync(path.dirname(socketPath), { recursive: true });
    try {
      fs.chmodSync(path.dirname(socketPath), 0o777);
    } catch {
      // ignore
    }
    if (fs.existsSync(socketPath)) fs.unlinkSync(socketPath);

    const sandboxes = new Map();
    const harnesses = new Map();
    runtimeServer = http.createServer(async (req, res) => {
      if (expectedToken && req.headers.authorization !== `Bearer ${expectedToken}`) {
        return sendJson(res, 401, { error: "unauthorized" });
      }
      const bodyBuf = await readBody(req);
      const parsed = parseJsonSafe(bodyBuf) || {};
      const urlObj = new URL(req.url, "http://localhost");
      const p = urlObj.pathname;

      if (req.method === "POST" && (p === "/v1/nomad/sandboxes" || p === "/v1/sandboxes")) {
        const claims = decodeJwtPayload(parsed.lease);
        if (!claims || !claims.sub) return sendJson(res, 400, { error: "invalid_lease" });
        const record = {
          sandbox_id: claims.sub,
          status: "completed",
          exit_code: 0,
          stdout: `fake-runtime ok cpus=${claims.cpus} memory_mib=${claims.memory_mib}\n`,
          stderr: "",
          cpus: claims.cpus,
          memory_mib: claims.memory_mib,
          repository: claims.repository,
          command: claims.command || null,
          surface: p.includes("/nomad/") ? "nomad" : "direct",
        };
        sandboxes.set(claims.sub, record);
        stats.runtime_leases.push({
          ts: new Date().toISOString(),
          kind: "sandbox",
          surface: record.surface,
          sub: claims.sub,
          cpus: claims.cpus,
          memory_mib: claims.memory_mib,
          repository: claims.repository,
        });
        return sendJson(res, 200, {
          sandbox_id: record.sandbox_id,
          status: "running",
        });
      }

      if (req.method === "POST" && (p === "/v1/nomad/harnesses" || p === "/v1/harnesses")) {
        const claims = decodeJwtPayload(parsed.lease);
        if (!claims || !claims.sub) return sendJson(res, 400, { error: "invalid_lease" });
        harnesses.set(claims.sub, { harness_id: claims.sub, status: "running" });
        stats.runtime_leases.push({
          ts: new Date().toISOString(),
          kind: "harness",
          surface: p.includes("/nomad/") ? "nomad" : "direct",
          sub: claims.sub,
          cpus: claims.cpus,
          memory_mib: claims.memory_mib,
          harness: claims.harness,
          model_id: claims.model_id,
        });
        return sendJson(res, 200, { harness_id: claims.sub, status: "running" });
      }

      const harnessShowMatch = p.match(/^\/v1\/harnesses\/([0-9a-f]{32})$/);
      if (req.method === "GET" && harnessShowMatch) {
        const rec = harnesses.get(harnessShowMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_harness" });
        return sendJson(res, 200, rec);
      }

      const harnessSuspendMatch = p.match(/^\/v1\/harnesses\/([0-9a-f]{32})\/suspend$/);
      if (req.method === "POST" && harnessSuspendMatch) {
        const rec = harnesses.get(harnessSuspendMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_harness" });
        rec.status = "suspended";
        return sendJson(res, 200, rec);
      }

      const showMatch = p.match(/^\/v1\/sandboxes\/([0-9a-f]{32})$/);
      if (req.method === "GET" && showMatch) {
        const rec = sandboxes.get(showMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_sandbox" });
        return sendJson(res, 200, {
          sandbox_id: rec.sandbox_id,
          status: rec.status,
          exit_code: rec.exit_code,
          stdout: rec.stdout,
          stderr: rec.stderr,
        });
      }

      const cancelMatch = p.match(/^\/v1\/sandboxes\/([0-9a-f]{32})\/cancel$/);
      if (req.method === "POST" && cancelMatch) {
        const rec = sandboxes.get(cancelMatch[1]);
        if (!rec) return sendJson(res, 404, { error: "unknown_sandbox" });
        rec.status = "cancelled";
        rec.exit_code = 143;
        return sendJson(res, 200, { sandbox_id: rec.sandbox_id, status: "cancelled" });
      }

      return sendJson(res, 404, { error: "unknown_runtime_route", path: p });
    });

    runtimeServer.listen(socketPath, () => {
      try {
        fs.chmodSync(socketPath, 0o666);
      } catch {
        // Ignore chmod errors in restricted containers.
      }
    });
    return runtimeServer;
  }

  return { server, startFakeRuntime, getStats: () => stats, reloadCassettes };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const host = process.env.VCR_HOST || "0.0.0.0";
  const port = Number(process.env.VCR_PORT || 8999);
  const { server, startFakeRuntime } = createVcrServer();

  const runtimeSock = process.env.VCR_FAKE_RUNTIME_SOCKET;
  const runtimeToken = process.env.VCR_FAKE_RUNTIME_TOKEN || null;
  let rt = null;
  if (runtimeSock) {
    rt = startFakeRuntime(runtimeSock, runtimeToken);
  }

  server.listen(port, host, () => {
    console.log(`[vcr] listening on http://${host}:${port} (mode=${process.env.VCR_MODE || "replay"})`);
    if (runtimeSock) console.log(`[vcr] fake runtime socket listening on ${runtimeSock}`);
  });

  const shutdown = () => {
    server.close();
    if (rt) rt.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
