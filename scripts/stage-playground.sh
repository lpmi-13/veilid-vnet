#!/usr/bin/env bash
# Install this working tree on a running five-VM playground through labctl cp, the way the
# image would have it, then reboot every VM so the units start as they would at boot.
# Nothing is published. Used for milestone testing on stock ubuntu-26-04 drives.
#
# usage: VEILID_BIN_DIR=<dir with veilid-server and veilid-cli> scripts/stage-playground.sh <play-id> [machine...]
# Set EXTRA_TGZ to a tarball holding bin/victoria-metrics-prod, bin/victoria-logs-prod,
# opt/grafana (trimmed with
# playground/trim-grafana.sh) and, optionally, var/lib/grafana (the image's prebuilt Grafana
# data) to install the dashboard on veilid-01 as well. The simplest source for all of these
# is a locally built image: docker cp them out of it.
set -euo pipefail
play=${1:?play id}; shift
machines=("$@")
[ ${#machines[@]} -gt 0 ] || machines=(veilid-01 veilid-02 veilid-03 veilid-04 veilid-05)
bin=${VEILID_BIN_DIR:?set VEILID_BIN_DIR to the directory holding veilid-server and veilid-cli}
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/vnet-stage/bin" "$stage/vnet-stage/share"
(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=stage-$(date -u +%Y%m%d%H%M)" \
  -o "$stage/vnet-stage/bin/" ./cmd/...)
cp "$bin/veilid-server" "$bin/veilid-cli" "$stage/vnet-stage/bin/"
cp -r "$root/playground/units" "$root/playground/nftables" "$root/playground/files" "$root/playground/install.sh" "$stage/vnet-stage/"
[ -f "$root/dissector/veilid.lua" ] && cp "$root/dissector/veilid.lua" "$stage/vnet-stage/share/"
[ -f "$root/docs/tour.md" ] && cp "$root/docs/tour.md" "$stage/vnet-stage/share/"
cp -r "$root/playground/grafana" "$root/playground/victoriametrics" "$stage/vnet-stage/share/"
chmod -R go-w "$stage/vnet-stage"
tar -C "$stage" -czf "$stage/vnet-stage.tgz" vnet-stage
echo "staged $(du -h "$stage/vnet-stage.tgz" | cut -f1)"

for m in "${machines[@]}"; do
  echo "== $m"
  labctl cp "$stage/vnet-stage.tgz" "$play:/root/vnet-stage.tgz" --machine "$m"
  if [ "$m" = veilid-01 ] && [ -n "${EXTRA_TGZ:-}" ]; then
    labctl cp "$EXTRA_TGZ" "$play:/root/vnet-extra.tgz" --machine "$m"
  fi
  # labctl ssh joins its arguments into one remote command line, so scripts go in on stdin.
  labctl ssh "$play" --machine "$m" -- bash -s <<'REMOTE'
set -e
rm -rf /root/vnet-stage
tar -C /root -xzf /root/vnet-stage.tgz
if [ -f /root/vnet-extra.tgz ]; then
  tar -C /root/vnet-stage -xzf /root/vnet-extra.tgz
  rm /root/vnet-extra.tgz
fi
/root/vnet-stage/install.sh /root/vnet-stage
REMOTE
done
if [ "${NO_REBOOT:-}" != 1 ]; then
  for m in "${machines[@]}"; do
    labctl ssh "$play" --machine "$m" -- systemctl reboot || true
  done
  echo "rebooting ${machines[*]}"
fi
