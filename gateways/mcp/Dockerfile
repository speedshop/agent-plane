FROM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /build
COPY go.mod go.sum ./
COPY internal ./internal
COPY mcp ./mcp
RUN apk add --no-cache ca-certificates && CGO_ENABLED=0 go build -trimpath -o /gateway ./mcp/cmd/mcp && mkdir -m 700 /sockets

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /gateway /gateway
COPY --from=build --chown=1000:1000 /sockets /tmp
USER 1000:1000
ENTRYPOINT ["/gateway"]
