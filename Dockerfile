# syntax=docker/dockerfile:1.7
FROM rust:1.89-slim-bookworm AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin casemate --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin casemate \
    && mkdir -p /var/lib/casemate && chown 10001:10001 /var/lib/casemate && chmod 0700 /var/lib/casemate

COPY --from=builder /build/target/release/casemate /usr/local/bin/casemate
RUN chmod 0555 /usr/local/bin/casemate

USER 10001:10001
WORKDIR /var/lib/casemate
ENV CASEMATE_DB_PATH=/var/lib/casemate/casemate.db
ENV CASEMATE_BIND=0.0.0.0:8787
EXPOSE 8787

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/casemate"]
CMD ["serve"]
