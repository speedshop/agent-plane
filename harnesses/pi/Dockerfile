FROM mirror.gcr.io/library/node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM mirror.gcr.io/library/node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c
RUN mkdir /app /work /config /data && chown node:node /data
COPY --from=dependencies /app/node_modules /app/node_modules
COPY package.json launch.mjs run-pi.mjs hosted-extension.mjs model-profiles.mjs sandbox.mjs mcp.mjs /app/
WORKDIR /work
USER node:node
ENTRYPOINT ["/usr/bin/env", "-i", "/usr/local/bin/node", "/app/launch.mjs"]
