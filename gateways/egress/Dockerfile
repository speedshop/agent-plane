FROM mirror.gcr.io/library/golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /build
COPY go.mod egress.go ./
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -o /egress ./cmd/egress

FROM mirror.gcr.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /egress /app/egress
USER 1000:0
EXPOSE 8081
ENTRYPOINT ["/app/egress"]
