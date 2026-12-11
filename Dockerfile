# Build from parent directory containing `common/` and `NyaRemoteControl-relay/` (or `relay/` in CI):
#   docker build -f NyaRemoteControl-relay/Dockerfile --build-arg RELAY_DIR=NyaRemoteControl-relay -t nya-relay:local ..
FROM rust:1-alpine3.21 AS builder

ARG RELAY_DIR=NyaRemoteControl-relay
RUN apk add --no-cache build-base

WORKDIR /build

# Copy only the minimal pure-Rust protocol crate (no FFmpeg, no GUI, no Node.js)
RUN mkdir -p common/crates/nya-relay-proto
COPY common/crates/nya-relay-proto ./common/crates/nya-relay-proto
# Synthesize a minimal standalone Cargo.toml for nya-relay-proto so we don't pull common's GUI/FFmpeg workspace members
RUN cat <<'EOF' > common/crates/nya-relay-proto/Cargo.toml
[package]
name = "nya-relay-proto"
version = "0.1.0"
edition = "2021"
license = "MIT"
publish = false

[dependencies]
hmac = "0.12"
rand = "0.8"
ring = "0.17"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.10"
thiserror = "2"
EOF

COPY ${RELAY_DIR}/Cargo.toml ./relay/Cargo.toml
RUN sed -i '/^\[dev-dependencies\]/,$d' ./relay/Cargo.toml
COPY ${RELAY_DIR}/src ./relay/src

WORKDIR /build/relay
RUN cargo build --release --bin nya-relay

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 nonroot
COPY --from=builder /build/relay/target/release/nya-relay /usr/local/bin/nya-relay

USER 65532:65532
EXPOSE 47110/udp 47110/tcp 47111/udp
ENTRYPOINT ["/usr/local/bin/nya-relay"]
