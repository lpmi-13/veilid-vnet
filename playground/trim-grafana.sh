#!/usr/bin/env bash
# Trim an unpacked Grafana release to what vnet uses: the server, its web assets, the bundled
# Prometheus datasource (VictoriaMetrics speaks its API) and the Canvas panel, which Grafana
# expects to find. It drops the other bundled plugins, source maps, docs and the API
# explorer, and strips the server's debug info: about 1.4 GB down to 0.5 GB.
# usage: trim-grafana.sh <grafana-dir>
set -euo pipefail
g=${1:?grafana dir}
[ -x "$g/bin/grafana" ] || { echo "no Grafana at $g" >&2; exit 1; }
find "$g/data/plugins-bundled" -mindepth 1 -maxdepth 1 ! -name prometheus ! -name canvas -exec rm -rf {} +
# Only the web assets lose their source maps: a bundled plugin's files are listed in its
# signed MANIFEST.txt, and Grafana refuses a plugin with a file missing.
find "$g/public" -name '*.map' -delete
rm -rf "$g/docs" "$g/public/build-swagger"
# The release binary carries DWARF debug info (135 MB of its 481 MB). Go's stack traces use
# its own line table, which strip keeps, so nothing at run time needs the debug info.
strip "$g/bin/grafana"
du -sh "$g"
