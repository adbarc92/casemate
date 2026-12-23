# syntax=docker/dockerfile:1.7
FROM rust:1.86-slim-bookworm AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin bulkhead --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin bulkhead \
    && mkdir -p /var/lib/bulkhead && chown 10001:10001 /var/lib/bulkhead && chmod 0700 /var/lib/bulkhead

COPY --from=builder /build/target/release/bulkhead /usr/local/bin/bulkhead
RUN chmod 0555 /usr/local/bin/bulkhead

USER 10001:10001
WORKDIR /var/lib/bulkhead
ENV BULKHEAD_DB_PATH=/var/lib/bulkhead/bulkhead.db
ENV BULKHEAD_BIND=0.0.0.0:8787
EXPOSE 8787

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/bulkhead"]
CMD ["serve"]
