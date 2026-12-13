# Production multi-stage Rust Dockerfile for Vantage Egress Witness (`vantage witness`).
# Deploy one independent instance per target region (e.g., APAC-SG, EU-DE, LATAM-BR).
FROM rust:1.100-bookworm AS builder

WORKDIR /build/rust

# Cache Cargo dependency builds before copying crate sources.
COPY rust/Cargo.toml rust/Cargo.lock ./
COPY rust/crates/vantage-core/Cargo.toml crates/vantage-core/Cargo.toml
COPY rust/crates/vantage-services/Cargo.toml crates/vantage-services/Cargo.toml
COPY rust/crates/vantage-cli/Cargo.toml crates/vantage-cli/Cargo.toml
COPY rust/crates/vantage-sim/Cargo.toml crates/vantage-sim/Cargo.toml
COPY rust/crates/vantage-jsbox/Cargo.toml crates/vantage-jsbox/Cargo.toml
COPY rust/crates/vantage-svm/Cargo.toml crates/vantage-svm/Cargo.toml
COPY rust/crates/vantage-ml/Cargo.toml crates/vantage-ml/Cargo.toml
RUN mkdir -p crates/vantage-core/src crates/vantage-services/src crates/vantage-cli/src crates/vantage-sim/src crates/vantage-jsbox/src crates/vantage-svm/src crates/vantage-ml/src \
    && echo "pub fn _stub() {}" > crates/vantage-core/src/lib.rs \
    && echo "pub fn _stub() {}" > crates/vantage-services/src/lib.rs \
    && echo "pub fn _stub() {}" > crates/vantage-sim/src/lib.rs \
    && echo "pub fn _stub() {}" > crates/vantage-jsbox/src/lib.rs \
    && echo "pub fn _stub() {}" > crates/vantage-svm/src/lib.rs \
    && echo "pub fn _stub() {}" > crates/vantage-ml/src/lib.rs \
    && echo "fn main() {}" > crates/vantage-cli/src/main.rs \
    && cargo build --release --locked -p vantage-cli --bin vantage \
    && rm -rf crates/vantage-core/src crates/vantage-services/src crates/vantage-cli/src crates/vantage-sim/src crates/vantage-jsbox/src crates/vantage-svm/src crates/vantage-ml/src

COPY rust/crates ./crates
RUN find crates -name "*.rs" -exec touch {} + \
    && cargo build --release --locked -p vantage-cli --bin vantage

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin vantage

COPY --from=builder /build/rust/target/release/vantage /usr/local/bin/vantage

USER vantage
WORKDIR /home/vantage

ENV RUST_LOG=info \
    VANTAGE_WITNESS_HOST=0.0.0.0 \
    VANTAGE_WITNESS_PORT=8096 \
    VANTAGE_WITNESS_REGION=GLOBAL

EXPOSE 8096

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c 'curl -fsS "http://127.0.0.1:${PORT:-8096}/health" || exit 1'

CMD ["sh", "-c", "exec /usr/local/bin/vantage witness --host \"${VANTAGE_WITNESS_HOST:-0.0.0.0}\" --port \"${PORT:-8096}\""]
