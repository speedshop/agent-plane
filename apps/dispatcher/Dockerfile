ARG RUBY_IMAGE=mirror.gcr.io/library/ruby:4.0.10-slim-bookworm
ARG AP_CATALOG_IMAGE=catalog-build

FROM mirror.gcr.io/library/rust:1.89-slim-bookworm AS catalog-build
WORKDIR /src/crates/ap-catalog
COPY harnesses /src/harnesses
COPY crates/ap-catalog .
RUN cargo build --release && install -Dm755 target/release/ap-catalog /usr/local/bin/ap-catalog

FROM ${AP_CATALOG_IMAGE} AS catalog

FROM ${RUBY_IMAGE} AS build
WORKDIR /app
ENV BUNDLE_FROZEN=true BUNDLE_WITHOUT=test
RUN apt-get update && apt-get install --no-install-recommends -y build-essential && rm -rf /var/lib/apt/lists/*
COPY apps/dispatcher/Gemfile apps/dispatcher/Gemfile.lock ./
RUN bundle install && rm -rf /usr/local/bundle/cache

FROM ${RUBY_IMAGE}
WORKDIR /app
ENV RAILS_ENV=production BUNDLE_FROZEN=true BUNDLE_WITHOUT=test DISPATCHER_DATA_DIR=/app/storage
RUN apt-get update && apt-get install --no-install-recommends -y libjemalloc2 git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "$(dpkg -L libjemalloc2 | grep '/libjemalloc\.so\.2$' | head -n1)" /usr/local/lib/libjemalloc.so.2 \
    && test -e /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
COPY --from=catalog /usr/local/bin/ap-catalog /usr/local/bin/ap-catalog
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY apps/dispatcher/ .
COPY lib/agent_plane_shared /app/lib/agent_plane_shared
RUN --mount=type=bind,source=harnesses,target=/adapters \
    mkdir /app/harnesses && cd /adapters && cp --parents profile.json */adapter.json /app/harnesses/
RUN groupadd --system --gid 10001 dispatcher && useradd --system --uid 10001 --gid dispatcher dispatcher && install -d -m 0700 -o dispatcher -g dispatcher /app/storage
USER 10001:10001
EXPOSE 3000
CMD ["sh", "-c", "bin/rails db:migrate && exec bundle exec puma -b tcp://0.0.0.0:${PORT:-3000}"]
