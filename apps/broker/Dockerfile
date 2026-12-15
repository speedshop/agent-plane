FROM ruby:4.0.10-slim-bookworm AS base
WORKDIR /app
ENV RAILS_ENV=production BUNDLE_FROZEN=true BUNDLE_WITHOUT=test PORT=4060 \
    BROKER_BIND=0.0.0.0 BROKER_DB_PATH=/var/lib/broker/production.sqlite3

FROM base AS build
RUN apt-get update -qq && apt-get install -y --no-install-recommends build-essential libssl-dev libyaml-dev pkg-config && rm -rf /var/lib/apt/lists/*
COPY Gemfile Gemfile.lock ./
RUN bundle install && rm -rf /usr/local/bundle/ruby/*/cache

FROM base
RUN apt-get update -qq && apt-get install -y --no-install-recommends libjemalloc2 git openssh-client diffutils \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "$(dpkg -L libjemalloc2 | grep '/libjemalloc\.so\.2$' | head -n1)" /usr/local/lib/libjemalloc.so.2 \
    && test -e /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
RUN groupadd --system --gid 1000 broker && useradd --system --uid 1000 --gid 1000 broker && install -d -o broker -g broker /var/lib/broker /app/tmp
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY . .
USER broker
EXPOSE 4060
CMD ["bundle", "exec", "puma", "-C", "config/puma.rb"]
