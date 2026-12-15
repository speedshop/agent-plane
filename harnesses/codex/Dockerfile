FROM node:24-bookworm-slim
RUN mkdir -p /app /work /config /data && \
    npm install -g --include=optional --no-audit --no-fund @openai/codex@latest && \
    npm cache clean --force && \
    /usr/local/bin/codex --version && \
    chown node:node /data
COPY launch.mjs /app/
WORKDIR /work
USER node:node
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
