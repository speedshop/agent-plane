FROM node:24-bookworm-slim
RUN mkdir -p /app /work /config /data /opt/agent-plane/codex-npm && \
    printf '{"dependencies":{"@openai/codex":"0.177.4"}}\n' > /opt/agent-plane/codex-npm/package.json && \
    npm --prefix /opt/agent-plane/codex-npm install --omit=dev --include=optional --no-audit --no-fund && \
    npm cache clean --force && \
    ln -sfn /opt/agent-plane/codex-npm/node_modules/.bin/codex /usr/local/bin/codex && \
    /usr/local/bin/codex --version && \
    chown node:node /data
COPY shared/launch.mjs /shared/launch.mjs
COPY codex/launch.mjs /app/launch.mjs
WORKDIR /work
USER node:node
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
