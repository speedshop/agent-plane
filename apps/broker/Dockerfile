ARG AP_CATALOG_IMAGE=catalog-build

FROM mirror.gcr.io/library/rust:1.89-slim-bookworm AS catalog-build
WORKDIR /src/crates/ap-catalog
COPY harnesses /src/harnesses
COPY crates/ap-catalog .
RUN cargo build --release && install -Dm755 target/release/ap-catalog /usr/local/bin/ap-catalog

FROM ${AP_CATALOG_IMAGE} AS catalog

FROM mirror.gcr.io/library/ruby:4.0.10-slim-bookworm AS base
WORKDIR /app
ENV RAILS_ENV=production BUNDLE_FROZEN=true BUNDLE_WITHOUT=test PORT=4060 \
    BROKER_BIND=0.0.0.0 BROKER_DB_PATH=/var/lib/broker/production.sqlite3

FROM base AS build
RUN apt-get update -qq && apt-get install -y --no-install-recommends build-essential libssl-dev libyaml-dev pkg-config && rm -rf /var/lib/apt/lists/*
COPY apps/broker/Gemfile apps/broker/Gemfile.lock ./
RUN bundle install && rm -rf /usr/local/bundle/ruby/*/cache

FROM base
RUN apt-get update -qq && apt-get install -y --no-install-recommends libjemalloc2 git openssh-client diffutils \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "$(dpkg -L libjemalloc2 | grep '/libjemalloc\.so\.2$' | head -n1)" /usr/local/lib/libjemalloc.so.2 \
    && test -e /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
RUN groupadd --system --gid 1000 broker && useradd --system --uid 1000 --gid 1000 broker && install -d -o broker -g broker /var/lib/broker /app/tmp
COPY --from=catalog /usr/local/bin/ap-catalog /usr/local/bin/ap-catalog
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY apps/broker/ .
COPY lib/agent_plane_shared /app/lib/agent_plane_shared
RUN --mount=type=bind,source=harnesses,target=/adapters \
    mkdir /app/harnesses && cd /adapters && cp --parents profile.json */adapter.json /app/harnesses/
USER broker
EXPOSE 4060
CMD ["bundle", "exec", "puma", "-C", "config/puma.rb"]
