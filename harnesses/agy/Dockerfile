FROM node:24-bookworm-slim
RUN apt-get update -qq && \
    apt-get install --no-install-recommends -y ca-certificates curl && \
    rm -rf /var/lib/apt/lists /var/cache/apt/archives && \
    mkdir -p /app /work /config /data /opt/agent-plane/bin && \
    curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- -d /opt/agent-plane/bin && \
    ln -sfn /opt/agent-plane/bin/agy /usr/local/bin/agy && \
    chown node:node /data
COPY shared/launch.mjs /shared/launch.mjs
COPY agy/launch.mjs /app/launch.mjs
WORKDIR /work
USER node:node
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
