FROM mirror.gcr.io/library/rust:1.89-slim-bookworm AS builder
WORKDIR /src/crates/ap-catalog
COPY harnesses /src/harnesses
COPY crates/ap-catalog .
RUN cargo build --release

FROM scratch
COPY --from=builder /src/crates/ap-catalog/target/release/ap-catalog /usr/local/bin/ap-catalog
