ARG RUBY_IMAGE=ruby:4.0.10-slim-bookworm
FROM ${RUBY_IMAGE} AS build
WORKDIR /app
ENV BUNDLE_FROZEN=true BUNDLE_WITHOUT=test
RUN apt-get update && apt-get install --no-install-recommends -y build-essential && rm -rf /var/lib/apt/lists/*
COPY Gemfile Gemfile.lock ./
RUN bundle install && rm -rf /usr/local/bundle/cache

FROM ${RUBY_IMAGE}
WORKDIR /app
ENV RAILS_ENV=production BUNDLE_FROZEN=true BUNDLE_WITHOUT=test DISPATCHER_DATA_DIR=/app/storage DISPATCHER_ADAPTER_BIN=/app/lib/adapter/bin/ap-adapter.mjs
RUN apt-get update && apt-get install --no-install-recommends -y nodejs libjemalloc2 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "$(dpkg -L libjemalloc2 | grep '/libjemalloc\.so\.2$' | head -n1)" /usr/local/lib/libjemalloc.so.2 \
    && test -e /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY . .
RUN groupadd --system --gid 10001 dispatcher && useradd --system --uid 10001 --gid dispatcher dispatcher && install -d -m 0700 -o dispatcher -g dispatcher /app/storage
USER 10001:10001
EXPOSE 3000
CMD ["sh", "-c", "bin/rails db:migrate && exec bundle exec puma -b tcp://0.0.0.0:${PORT:-3000}"]
