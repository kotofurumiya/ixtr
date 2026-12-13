# syntax=docker/dockerfile:1

FROM rust:1-slim-trixie AS builder
WORKDIR /build

# tikv-jemalloc-sys builds jemalloc from C source through its configure
# script and make. The slim image ships gcc but not make.
RUN apt-get update \
    && apt-get install -y --no-install-recommends make \
    && rm -rf /var/lib/apt/lists/*

# benches is required: Cargo.toml declares [[bench]] targets and cargo
# checks their paths even when only building the `ixtr` bin.
RUN --mount=type=bind,source=src,target=src \
    --mount=type=bind,source=benches,target=benches \
    --mount=type=bind,source=Cargo.toml,target=Cargo.toml \
    --mount=type=bind,source=Cargo.lock,target=Cargo.lock \
    --mount=type=cache,target=/build/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --bin ixtr \
    && cp target/release/ixtr /build/ixtr

# Same Debian release as the builder, so the glibc ABI matches.
# https://github.com/GoogleContainerTools/distroless
# For a shell to debug with, swap in gcr.io/distroless/cc-debian13:debug-nonroot.
FROM gcr.io/distroless/cc-debian13:nonroot AS runner
WORKDIR /app
COPY --from=builder /build/ixtr /app/ixtr

ENTRYPOINT ["/app/ixtr"]
