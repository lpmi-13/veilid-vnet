# syntax=docker/dockerfile:1.7
#
# veilid-server and veilid-cli, unmodified, at the pinned 0.6.0-pre commit. That commit is
# unreleased, so no packaged binaries exist for it: this compiles them, which takes about
# 14 minutes on 8 cores with upstream's release profile (full LTO, one codegen unit).
#
# The result is its own image, ghcr.io/lpmi-13/veilid-bin:<commit>, which holds only the two
# binaries. playground/publish.sh builds and pushes it only when the registry doesn't have
# that commit yet, and the rootfs build (playground/Dockerfile) copies the binaries from it.
# So a rootfs build never compiles Rust, even with an empty build cache.

ARG VEILID_COMMIT=a2da5d8221d7feaa0fea841aa42f464d77e7ec20

FROM rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS veilid-build
ARG VEILID_COMMIT
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates clang cmake git libdbus-1-dev libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/veilid
RUN git init -q . \
    && git remote add origin https://gitlab.com/veilid/veilid.git \
    && git fetch -q --depth 1 origin "$VEILID_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$VEILID_COMMIT"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/veilid/target \
    cargo build --release --locked -p veilid-server -p veilid-cli \
    && install -D -m 755 -s target/release/veilid-server /out/veilid-server \
    && install -D -m 755 -s target/release/veilid-cli /out/veilid-cli

FROM scratch
ARG VEILID_COMMIT
LABEL org.opencontainers.image.revision=$VEILID_COMMIT
COPY --from=veilid-build /out/ /
