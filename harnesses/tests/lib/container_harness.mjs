import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(__dirname, '../../..');
const mockServerScript = path.join(__dirname, 'mock_server.mjs');
const MOCK_BASE_IMAGE = process.env.AP_HARNESS_MOCK_IMAGE || 'mirror.gcr.io/library/node:24-bookworm-slim';

const builtImages = new Map();

export function ensureHarnessImage(name) {
  const envKey = `AP_HARNESS_IMAGE_${name.toUpperCase()}`;
  if (process.env[envKey]) {
    return process.env[envKey];
  }
  if (builtImages.has(name)) {
    return builtImages.get(name);
  }
  const tag = `ap-harness-integration-${name}:test`;
  const manifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'deploy', 'images.json'), 'utf8'));
  const entry = manifest.images?.[`harness-${name}`];
  if (!entry) {
    throw new Error(`Missing harness-${name} entry in deploy/images.json`);
  }
  const buildArgs = ['build', '-t', tag, '-f', path.join(repoRoot, entry.dockerfile)];
  if (entry.target) {
    buildArgs.push('--target', entry.target);
  }
  buildArgs.push(path.join(repoRoot, entry.context));
  execFileSync('docker', buildArgs, {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  builtImages.set(name, tag);
  return tag;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export async function withMockNetwork(
  fn,
  { replyText = 'HARNESS_INTEGRATION_OK', mcpDelayMs = 0 } = {},
) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-harness-mock-'));
  const stateDir = path.join(tmpDir, 'state');
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o777 });
  fs.chmodSync(stateDir, 0o777);

  const containerName = `ap-harness-mock-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const dockerArgs = [
    'run',
    '-d',
    '--rm',
    '--name',
    containerName,
    '--network=none',
    '-e',
    `MOCK_REPLY_TEXT=${replyText}`,
    '-e',
    `MOCK_MCP_DELAY_MS=${mcpDelayMs}`,
    '-v',
    `${mockServerScript}:/mock_server.mjs:ro`,
    '-v',
    `${stateDir}:/mock-state:rw`,
    MOCK_BASE_IMAGE,
    'node',
    '/mock_server.mjs',
  ];

  execFileSync('docker', dockerArgs, { stdio: ['ignore', 'pipe', 'inherit'] });

  try {
    const readyPath = path.join(stateDir, 'ready');
    const deadline = Date.now() + 15_000;
    while (!fs.existsSync(readyPath)) {
      if (Date.now() > deadline) {
        let logs = '';
        try {
          logs = execFileSync('docker', ['logs', containerName], { encoding: 'utf8' });
        } catch {
        }
        throw new Error(`Mock server container did not become ready in time.\n${logs}`);
      }
      await sleep(100);
    }

    const readRequests = () => {
      const reqPath = path.join(stateDir, 'requests.ndjson');
      if (!fs.existsSync(reqPath)) return [];
      return fs
        .readFileSync(reqPath, 'utf8')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => JSON.parse(line));
    };

    return await fn({
      networkContainer: containerName,
      modelUrl: 'http://127.0.0.1:18267/v1',
      modelRootUrl: 'http://127.0.0.1:18267',
      mcpUrl: 'http://127.0.0.1:18268/mcp',
      readRequests,
    });
  } finally {
    try {
      execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore' });
    } catch {
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function prepareConfigAndData({ session, agentsMd = null, skills = null, files = null } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-harness-run-'));
  const configDir = path.join(root, 'config');
  const dataDir = path.join(root, 'data');
  fs.mkdirSync(configDir, { recursive: true, mode: 0o755 });
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o777 });
  fs.chmodSync(dataDir, 0o777);

  fs.writeFileSync(path.join(configDir, 'session.json'), `${JSON.stringify(session, null, 2)}\n`, { mode: 0o644 });
  if (agentsMd) {
    fs.writeFileSync(path.join(configDir, 'AGENTS.md'), `${agentsMd}\n`, { mode: 0o644 });
  }
  if (skills && typeof skills === 'object') {
    const skillsRoot = path.join(configDir, 'skills');
    fs.mkdirSync(skillsRoot, { recursive: true, mode: 0o755 });
    for (const [skillName, content] of Object.entries(skills)) {
      const skillDir = path.join(skillsRoot, skillName);
      fs.mkdirSync(skillDir, { recursive: true, mode: 0o755 });
      fs.writeFileSync(path.join(skillDir, 'SKILL.md'), content, { mode: 0o644 });
    }
  }
  if (files && typeof files === 'object') {
    for (const [relPath, content] of Object.entries(files)) {
      const dest = path.join(configDir, relPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 });
      fs.writeFileSync(dest, content, { mode: 0o644 });
    }
  }

  return {
    root,
    configDir,
    dataDir,
    cleanup: () => {
      try {
        fs.rmSync(root, { recursive: true, force: true });
      } catch {
        // PLATFORM: Container uid (e.g. node=1000) may create 0700 subdirs under dataDir
        // that a different host uid (e.g. GitHub Actions runner=1001) cannot traverse.
        try {
          execFileSync(
            'docker',
            [
              'run',
              '--rm',
              '--network=none',
              '-v',
              `${root}:/cleanup:rw`,
              MOCK_BASE_IMAGE,
              'sh',
              '-c',
              'rm -rf /cleanup/data/* /cleanup/data/.[!.]* /cleanup/data/..?* 2>/dev/null || true',
            ],
            { stdio: 'ignore' },
          );
          fs.rmSync(root, { recursive: true, force: true });
        } catch {
        }
      }
    },
  };
}

export function startHarnessSession({
  image,
  networkContainer,
  mode,
  configDir,
  dataDir,
  dataTmpfs = null,
  extraDockerArgs = [],
}) {
  const containerName = `ap-harness-run-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const dataMountArgs = dataTmpfs
    ? ['--tmpfs', dataTmpfs]
    : ['-v', `${dataDir}:/data:rw`];
  const args = [
    'run',
    '--rm',
    '-i',
    '--name',
    containerName,
    `--network=container:${networkContainer}`,
    '-v',
    `${configDir}:/config:ro`,
    ...dataMountArgs,
    ...extraDockerArgs,
    image,
    mode,
  ];

  const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'] });
  const events = [];
  const rawStdoutLines = [];
  let stdoutBuf = '';
  let stderr = '';
  let closed = false;
  let exitInfo = null;
  const waiters = [];

  const notifyWaiters = () => {
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const w = waiters[i];
      if (w.predicate(events, exitInfo)) {
        clearTimeout(w.timer);
        waiters.splice(i, 1);
        w.resolve({ events: [...events], stderr, exitInfo });
      } else if (closed && !w.allowExit) {
        clearTimeout(w.timer);
        waiters.splice(i, 1);
        w.reject(
          new Error(
            `Harness exited early (code=${exitInfo?.code}, signal=${exitInfo?.signal}) before condition matched.\n` +
              `STDOUT:\n${rawStdoutLines.join('\n')}\nSTDERR:\n${stderr}`,
          ),
        );
      }
    }
  };

  child.stdout.on('data', chunk => {
    stdoutBuf += chunk.toString('utf8');
    let nl;
    while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (!line) continue;
      rawStdoutLines.push(line);
      try {
        events.push(JSON.parse(line));
      } catch {
        events.push({ _raw: line });
      }
    }
    notifyWaiters();
  });

  child.stderr.on('data', chunk => {
    stderr += chunk.toString('utf8');
  });

  const exitPromise = new Promise(resolve => {
    child.on('close', (code, signal) => {
      closed = true;
      exitInfo = { code, signal };
      notifyWaiters();
      resolve(exitInfo);
    });
  });

  return {
    containerName,
    events,
    get stderr() {
      return stderr;
    },
    get stdout() {
      return rawStdoutLines.join('\n');
    },
    sendLine(line) {
      const payload = typeof line === 'string' ? line : JSON.stringify(line);
      child.stdin.write(`${payload}\n`);
    },
    endInput() {
      child.stdin.end();
    },
    waitFor(predicate, { timeoutMs = 30_000, label = 'event', allowExit = false } = {}) {
      if (predicate(events, exitInfo)) {
        return Promise.resolve({ events: [...events], stderr, exitInfo });
      }
      if (closed && !allowExit) {
        return Promise.reject(
          new Error(
            `Harness already exited (code=${exitInfo?.code}, signal=${exitInfo?.signal}) before ${label}.\n` +
              `STDOUT:\n${rawStdoutLines.join('\n')}\nSTDERR:\n${stderr}`,
          ),
        );
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = waiters.findIndex(w => w.timer === timer);
          if (idx !== -1) waiters.splice(idx, 1);
          reject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for ${label}.\n` +
                `Events seen (${events.length}): ${JSON.stringify(events.slice(-5))}\n` +
                `STDERR:\n${stderr}`,
            ),
          );
        }, timeoutMs);
        waiters.push({ predicate, resolve, reject, timer, allowExit });
      });
    },
    waitForExit(timeoutMs = 15_000) {
      let timer;
      return Promise.race([
        exitPromise,
        new Promise((_, reject) => {
          timer = setTimeout(
            () => reject(new Error(`Timed out waiting for harness exit.\nSTDERR:\n${stderr}`)),
            timeoutMs,
          );
        }),
      ]).finally(() => clearTimeout(timer));
    },
    async close() {
      try {
        child.stdin.end();
      } catch {
      }
      if (!closed) {
        try {
          execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore' });
        } catch {
        }
        try {
          child.kill('SIGTERM');
        } catch {
        }
      }
      await exitPromise;
    },
  };
}
