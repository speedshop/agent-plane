ARG RUBY_IMAGE=mirror.gcr.io/library/ruby:4.0.10-slim-bookworm
FROM ${RUBY_IMAGE} AS build
WORKDIR /app
ENV BUNDLE_FROZEN=true BUNDLE_WITHOUT=test
RUN apt-get update && apt-get install --no-install-recommends -y build-essential && rm -rf /var/lib/apt/lists/*
COPY apps/provisioner/Gemfile apps/provisioner/Gemfile.lock ./
RUN bundle install && rm -rf /usr/local/bundle/cache

FROM ${RUBY_IMAGE}
WORKDIR /app
ENV RAILS_ENV=production BUNDLE_FROZEN=true BUNDLE_WITHOUT=test BIND_ADDRESS=0.0.0.0 PROVISIONER_DATA_DIR=/app/storage
RUN apt-get update && apt-get install --no-install-recommends -y libjemalloc2 git bubblewrap \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "$(dpkg -L libjemalloc2 | grep '/libjemalloc\.so\.2$' | head -n1)" /usr/local/lib/libjemalloc.so.2 \
    && test -e /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY apps/provisioner/ .
COPY lib/agent_plane_shared /app/lib/agent_plane_shared
RUN --mount=type=bind,source=harnesses,target=/adapters \
    mkdir /app/harnesses && cd /adapters && cp --parents profile.json */adapter.json /app/harnesses/
RUN groupadd --system --gid 10001 provisioner && useradd --system --uid 10001 --gid provisioner provisioner && install -d -m 0700 -o provisioner -g provisioner /app/storage
USER 10001:10001
EXPOSE 3000
CMD ["sh", "-c", "bin/rails db:migrate && exec bundle exec puma"]
