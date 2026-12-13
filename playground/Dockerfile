# syntax=docker/dockerfile:1.7
#
# The veilid-vnet playground image: one image for all five VMs. It holds stock veilid-server
# and veilid-cli, the vnet tools, tshark, VictoriaMetrics and Grafana, and no keys: the
# network key and every node key are made at run time (plan §4.6).
#
# Build from the repository root with playground/publish.sh. It passes VEILID_IMAGE, the
# image that playground/veilid.Dockerfile builds once per Veilid commit, so this build never
# compiles Rust.
#
# The layers go from the largest and least often changed (tshark, Grafana, VictoriaMetrics,
# Veilid) to the smallest and most often changed (vnet). A publish that changes only vnet then
# rebuilds and uploads a few MB, and a host that has the previous version's layers fetches
# only those. Nothing is copied into the image twice: the staging tree is bind-mounted.

ARG VEILID_IMAGE=ghcr.io/lpmi-13/veilid-bin:a2da5d8221d7
ARG ROOTFS=ghcr.io/iximiuz/labs/rootfs:ubuntu-26-04@sha256:d13157b7024a27ce1e54fab07c7a1e29c76975926fe371e54e2c4f7ec035cf8a
ARG GOLANG=golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb

FROM ${VEILID_IMAGE} AS veilid

# --- vnet and vnet-exporter (static), after their tests pass ---
FROM ${GOLANG} AS go-build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY dissector/testdata ./dissector/testdata
RUN --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... && go test ./...
# The version changes at every publish, so it comes after the tests, which stay cached.
ARG VNET_VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VNET_VERSION}" -o /out/ ./cmd/...

# --- VictoriaMetrics and a trimmed Grafana, checked against their published checksums ---
FROM ${GOLANG} AS dashboard
ADD --checksum=sha256:e79ed8a7f4c83d5ec11f14e701120ed79d6724a8d613b82c3bcc1505edb0c311 \
    https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/v1.158.0/victoria-metrics-linux-amd64-v1.158.0.tar.gz \
    /tmp/victoria-metrics.tar.gz
ADD --checksum=sha256:536489fe267a1679697abd4b389223e0ed3a58a94837590ca4cf422ffe8c8d23 \
    https://dl.grafana.com/oss/release/grafana-13.4.0.linux-amd64.tar.gz \
    /tmp/grafana.tar.gz
COPY playground/trim-grafana.sh /tmp/
RUN mkdir -p /out/bin /out/opt/grafana \
    && tar -xzf /tmp/victoria-metrics.tar.gz -C /out/bin \
    && strip /out/bin/victoria-metrics-prod \
    && tar -xzf /tmp/grafana.tar.gz -C /out/opt/grafana --strip-components=1 --no-same-owner \
    && /tmp/trim-grafana.sh /out/opt/grafana \
    && chmod -R go-w /out

# --- Grafana's data directory after a first start ---
# Grafana's first start runs about 830 database migrations: 4 s of the one vCPU on veilid-01,
# at the moment the node needs it. They run here instead, on a tmpfs, because sqlite's syncs
# make them take 25 s on a build machine's disk. The result holds what a first start makes:
# the provisioned datasource and dashboards, and the admin user with the documented password
# (admin). No session or key is made before someone signs in. This stage depends only on
# Grafana and its config, so a publish that changes vnet alone reuses it from the cache.
FROM ${ROOTFS} AS grafana-db
USER root
COPY --from=dashboard /out/opt/grafana /opt/grafana
COPY playground/grafana /usr/share/vnet/grafana
RUN --mount=type=tmpfs,target=/var/lib/grafana <<'EOF'
set -eu
mkdir -p /var/log/grafana /usr/share/vnet/grafana/provisioning/plugins /usr/share/vnet/grafana/provisioning/alerting
cd /opt/grafana
bin/grafana server --homepath=/opt/grafana --config=/usr/share/vnet/grafana/grafana.ini >/tmp/grafana.log 2>&1 &
pid=$!
ok=
for _ in $(seq 1 900); do
  n="$(curl -fsS 'http://127.0.0.1:3000/api/search?type=dash-db' 2>/dev/null | grep -o '"type":"dash-db"' | wc -l)" || n=0
  if [ "$n" -ge 3 ]; then ok=1; break; fi
  sleep 0.2
done
# Errors logged while it ran fail the build. Its shutdown logs some of its own.
cp /tmp/grafana.log /tmp/grafana-up.log
kill "$pid"
wait "$pid" || true
if [ -z "$ok" ] || grep -q 'level=error' /tmp/grafana-up.log; then cat /tmp/grafana.log >&2; exit 1; fi
test -s /var/lib/grafana/grafana.db
mkdir -p /out
cp -a /var/lib/grafana /out/grafana
EOF

# --- The staging tree for install.sh: everything of vnet's own ---
FROM scratch AS stage
COPY --from=go-build /out/ /bin/
COPY playground/install.sh /
COPY playground/units /units
COPY playground/nftables /nftables
COPY playground/files /files
COPY playground/grafana /share/grafana
COPY playground/victoriametrics /share/victoriametrics
COPY dissector/veilid.lua docs/tour.md /share/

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
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/lib/grafana --no-create-home --shell /usr/sbin/nologin grafana

COPY --link --chown=0:0 --from=dashboard /out/opt/grafana /opt/grafana
COPY --chown=grafana:grafana --from=grafana-db /out/grafana /var/lib/grafana
COPY --link --chown=0:0 --from=dashboard /out/bin/victoria-metrics-prod /usr/local/bin/victoria-metrics
COPY --link --chown=0:0 --from=veilid /veilid-server /usr/local/bin/veilid-server
COPY --link --chown=0:0 --from=veilid /veilid-cli /usr/local/lib/vnet/veilid-cli

RUN --mount=type=bind,from=stage,target=/tmp/stage /tmp/stage/install.sh /tmp/stage

# Self-checks. The dissector's golden test runs as nobody: tshark won't load Lua as root.
RUN --mount=type=bind,source=dissector,target=/tmp/dissector-src \
    veilid-server --version \
    && /usr/local/lib/vnet/veilid-cli --version \
    && vnet version \
    && vnet-exporter -h 2>&1 | grep -q -- -listen \
    && victoria-metrics --version \
    && /opt/grafana/bin/grafana --version \
    && cp -r /tmp/dissector-src /tmp/dissector \
    && chown -R nobody /tmp/dissector \
    && runuser -u nobody -- /tmp/dissector/test.sh \
    && rm -rf /tmp/dissector \
    && test "$(stat -c %U /var/lib/grafana/grafana.db)" = grafana \
    && test ! -e /var/lib/vnet/netkey && test ! -e /var/lib/vnet/keys
