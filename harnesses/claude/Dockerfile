FROM mirror.gcr.io/library/node:24-bookworm-slim AS vendor
ARG TARGETARCH
COPY claude/adapter.json /adapter.json
RUN node - <<'NODE'
const crypto = require('node:crypto');
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');

const version = require('/adapter.json').package_version;
const targets = {
  arm64: ['arm64', 'usyLSi9ubwuQgJJTG6yJ0jJZ4V6eGT/13gBTf+eSch45BN6FuF/WbFxr4ZKlT6YWFOctwAm7YApglGWXHuIheQ=='],
  amd64: ['x64', 'yTE0god52MSUmvLiIasNaY2H3ZRaeP5Utdke0WhmmrZA4QrekCh8ZvzYCDRaYSBNFCwbsAOtz4i7cWrbQH5EHw=='],
};
const entry = targets[process.env.TARGETARCH];
if (!entry) {
  throw new Error(`Unsupported TARGETARCH: ${process.env.TARGETARCH}`);
}
const [platform, checksum] = entry;
const pkg = `claude-code-linux-${platform}`;
const url = `https://registry.npmjs.org/@anthropic-ai/${pkg}/-/${pkg}-${version}.tgz`;

(async () => {
  const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const actual = crypto.createHash('sha512').update(buf).digest('base64');
  if (actual !== checksum) {
    throw new Error('Claude Code package checksum mismatch');
  }
  fs.writeFileSync('/tmp/claude.tgz', buf);
  fs.mkdirSync('/vendor', { recursive: true });
  execFileSync('tar', ['-xzf', '/tmp/claude.tgz', '-C', '/vendor', 'package/claude', 'package/LICENSE.md']);
  fs.chmodSync('/vendor/package/claude', 0o755);
  fs.unlinkSync('/tmp/claude.tgz');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
NODE

FROM mirror.gcr.io/library/node:24-bookworm-slim
COPY --from=vendor /vendor/package/ /opt/agent-plane/vendor/
COPY shared/launch.mjs /shared/launch.mjs
COPY claude/launch.mjs /app/launch.mjs
RUN mkdir -m 0555 /opt/agent-plane/work /config && mkdir -m 0700 /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
CMD ["tui"]
