FROM mirror.gcr.io/library/golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /build
COPY go.mod main.go stream.go ./
COPY routing ./routing
RUN CGO_ENABLED=0 go build -trimpath -o /gateway .

FROM ghcr.io/agentgateway/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695
COPY --from=build /gateway /app/gateway
COPY config.yaml /app/ap/config.yaml
USER 1000:0
ENTRYPOINT ["/app/gateway"]
