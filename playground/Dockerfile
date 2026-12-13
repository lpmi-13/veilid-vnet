# syntax=docker/dockerfile:1.7
#
# The veilid-vnet playground image: one image for all five VMs. It holds stock veilid-server
# and veilid-cli, the vnet tools, tshark, VictoriaMetrics and Grafana, and no keys: the
# network key and every node key are made at run time (plan §4.6).
#
# Build from the repository root with playground/publish.sh.

ARG VEILID_COMMIT=a2da5d8221d7feaa0fea841aa42f464d77e7ec20
ARG ROOTFS=ghcr.io/iximiuz/labs/rootfs:ubuntu-26-04@sha256:d13157b7024a27ce1e54fab07c7a1e29c76975926fe371e54e2c4f7ec035cf8a

# --- veilid-server and veilid-cli, unmodified, at the pinned 0.6.0-pre commit ---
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

# --- vnet and vnet-exporter (static), after their tests pass ---
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS go-build
ARG VNET_VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY dissector/testdata ./dissector/testdata
RUN --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... \
    && go test ./... \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VNET_VERSION}" -o /out/ ./cmd/...

# --- VictoriaMetrics and a trimmed Grafana, checked against their published checksums ---
FROM ${ROOTFS} AS dashboard
USER root
ADD --checksum=sha256:e79ed8a7f4c83d5ec11f14e701120ed79d6724a8d613b82c3bcc1505edb0c311 \
    https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/v1.158.0/victoria-metrics-linux-amd64-v1.158.0.tar.gz \
    /tmp/victoria-metrics.tar.gz
ADD --checksum=sha256:536489fe267a1679697abd4b389223e0ed3a58a94837590ca4cf422ffe8c8d23 \
    https://dl.grafana.com/oss/release/grafana-13.4.0.linux-amd64.tar.gz \
    /tmp/grafana.tar.gz
COPY playground/trim-grafana.sh /tmp/
RUN mkdir -p /out/bin /out/opt/grafana \
    && tar -xzf /tmp/victoria-metrics.tar.gz -C /out/bin \
    && tar -xzf /tmp/grafana.tar.gz -C /out/opt/grafana --strip-components=1 \
    && /tmp/trim-grafana.sh /out/opt/grafana

# --- The image ---
FROM ${ROOTFS}
USER root
ENV HOME=/root
# tshark's debconf question about non-root capture is answered "no": vnet watch captures
# itself and hands tshark the packets as an unprivileged user.
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates curl iproute2 iputils-ping jq less nftables procps python3 tshark \
    && rm -rf /var/lib/apt/lists/*

COPY --from=veilid-build /out/ /tmp/stage/bin/
COPY --from=go-build /out/ /tmp/stage/bin/
COPY --from=dashboard /out/ /tmp/stage/
COPY playground/install.sh /tmp/stage/
COPY playground/units /tmp/stage/units
COPY playground/nftables /tmp/stage/nftables
COPY playground/files /tmp/stage/files
COPY playground/grafana /tmp/stage/share/grafana
COPY playground/victoriametrics /tmp/stage/share/victoriametrics
COPY dissector/veilid.lua docs/tour.md /tmp/stage/share/
COPY dissector /tmp/dissector
RUN /tmp/stage/install.sh /tmp/stage \
    && rm -rf /tmp/stage

# Self-checks. The dissector's golden test runs as nobody: tshark won't load Lua as root.
RUN veilid-server --version \
    && /usr/local/lib/vnet/veilid-cli --version \
    && vnet version \
    && vnet-exporter -h 2>&1 | grep -q -- -listen \
    && victoria-metrics --version \
    && /opt/grafana/bin/grafana --version \
    && chown -R nobody /tmp/dissector \
    && runuser -u nobody -- /tmp/dissector/test.sh \
    && rm -rf /tmp/dissector \
    && test ! -e /var/lib/vnet/netkey && test ! -e /var/lib/vnet/keys
