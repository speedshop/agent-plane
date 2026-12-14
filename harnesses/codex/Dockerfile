FROM node:24-bookworm-slim
RUN mkdir -p /app /work /config /data /opt/agent-plane/codex-npm && \
    printf '{"dependencies":{"@openai/codex":"latest"}}\n' > /opt/agent-plane/codex-npm/package.json && \
    npm --prefix /opt/agent-plane/codex-npm install --omit=dev --no-audit --no-fund && \
    npm cache clean --force && \
    ln -sfn /opt/agent-plane/codex-npm/node_modules/.bin/codex /usr/local/bin/codex && \
    chown node:node /data
COPY launch.mjs sandbox-mcp.mjs /app/
WORKDIR /work
USER node:node
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
