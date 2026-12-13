#!/usr/bin/env bash
# Trim an unpacked Grafana release to what vnet uses: the server, its web assets, the bundled
# Prometheus datasource (VictoriaMetrics speaks its API) and the Canvas panel, which Grafana
# expects to find. It drops the other bundled plugins, source maps, docs and the API
# explorer: about 1.4 GB down to 0.6 GB.
# usage: trim-grafana.sh <grafana-dir>
set -euo pipefail
g=${1:?grafana dir}
[ -x "$g/bin/grafana" ] || { echo "no Grafana at $g" >&2; exit 1; }
find "$g/data/plugins-bundled" -mindepth 1 -maxdepth 1 ! -name prometheus ! -name canvas -exec rm -rf {} +
find "$g/public" -name '*.map' -delete
rm -rf "$g/docs" "$g/public/build-swagger"
du -sh "$g"
