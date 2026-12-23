FROM mirror.gcr.io/library/golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN apk add --no-cache ca-certificates \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -o /ap-gateway ./cmd/ap-gateway \
    && mkdir -m 700 /sockets

FROM scratch AS scratch-base
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /ap-gateway /ap-gateway
COPY --from=build --chown=1000:1000 /sockets /tmp
USER 1000:1000
ENTRYPOINT ["/ap-gateway"]

FROM scratch-base AS mcp
ENTRYPOINT ["/ap-gateway", "mcp"]

FROM scratch-base AS egress
EXPOSE 8081
ENTRYPOINT ["/ap-gateway", "egress"]

FROM scratch-base AS preview
ENTRYPOINT ["/ap-gateway", "preview"]

FROM scratch-base AS openapi
ENTRYPOINT ["/ap-gateway", "openapi"]

FROM mirror.gcr.io/library/alpine:3.21@sha256:a8560b36e8b8210634f77d9f7f9efd7ffa463e380b75e2e74aff4511df3ef88c AS stdio
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /ap-gateway /ap-gateway
COPY --from=build --chown=1000:1000 /sockets /tmp
USER 1000:1000
ENTRYPOINT ["/ap-gateway", "stdio"]

FROM scratch-base AS graphql
ENTRYPOINT ["/ap-gateway", "graphql"]

FROM ghcr.io/agentgateway/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695 AS model
COPY --from=build /ap-gateway /ap-gateway
COPY model/config.yaml /app/ap/config.yaml
USER 1000:0
ENTRYPOINT ["/ap-gateway", "model"]

FROM ghcr.io/agentgateway/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695 AS ap-gateway
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /ap-gateway /ap-gateway
COPY --from=build --chown=1000:0 /sockets /tmp
COPY model/config.yaml /app/ap/config.yaml
USER 1000:0
ENTRYPOINT ["/ap-gateway"]
