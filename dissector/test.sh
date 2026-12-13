#!/usr/bin/env bash
# Golden test for veilid.lua (spike P1). Needs tshark: the image has it, and the Dockerfile
# runs this as a self-check. The capture was taken on veilid-03 in milestone 1 with the
# session's network key on; nodes.tsv and netkey.xor came from vnet names --key there.
#
# Two checks:
#  1. the per-message output matches testdata/golden.tsv exactly;
#  2. the counts match what Go's independent decoder finds in the same capture
#     (internal/wire/capture_test.go), and every envelope names both ends.
#
# A second capture (ws-veilid-03.pcap, spike P4) holds two WebSocket connections, made by
# WS pings over IPv6: their envelopes must be named too.
#
# usage: dissector/test.sh [--update]
set -euo pipefail
if [ "$(id -u)" = 0 ]; then
  echo "tshark won't load Lua scripts as root: run this as another user (e.g. runuser -u nobody --)" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
td=$here/testdata
out=$(mktemp)
trap 'rm -f "$out"' EXIT

tshark -r "$td/m1-veilid-03.pcap" -X "lua_script:$here/veilid.lua" \
  -o "veilid.nodes_file:$td/nodes.tsv" -o "veilid.key_file:$td/netkey.xor" \
  -Y veilid -T fields -E separator=/t -E occurrence=a -E aggregator=, \
  -e frame.number -e veilid.transport -e veilid.kind -e veilid.src_name -e veilid.dst_name \
  -e veilid.msg_len -e veilid.frag 2>/dev/null >"$out"

if [ "${1:-}" = --update ]; then
  cp "$out" "$td/golden.tsv"
  echo "updated $td/golden.tsv ($(wc -l <"$td/golden.tsv") frames)"
  exit 0
fi

diff -u "$td/golden.tsv" "$out" >&2 || { echo "FAIL: output differs from golden.tsv" >&2; exit 1; }
echo "ok: output matches golden.tsv ($(wc -l <"$out") frames)"

# One row per message: a TCP frame can carry several, as comma-separated lists.
awk -F'\t' '
  { n = split($3, kind, ","); split($2, tr, ","); split($4, src, ","); split($5, dst, ",")
    for (i = 1; i <= n; i++) {
      t = (i in tr) ? tr[i] : tr[1]
      c[t " " kind[i]]++
      if (kind[i] == "ENV0") { env++; if (src[i] ~ /^veilid-0[1-5]$/ && dst[i] ~ /^veilid-0[1-5]$/) named++ }
    } }
  END {
    want["UDP ENV0"] = 757; want["UDP continuation"] = 405; want["TCP ENV0"] = 708; want["QUIC QUIC"] = 45
    bad = 0
    for (k in want) if (c[k] != want[k]) { printf "FAIL: %s = %d, want %d\n", k, c[k], want[k]; bad = 1 }
    if (named != env) { printf "FAIL: %d of %d envelopes named\n", named, env; bad = 1 }
    if (!bad) printf "ok: counts match the Go decoder, and all %d envelopes name both ends\n", env
    exit bad
  }' "$out"

# P4: WebSocket. Two upgrades, then one ping and its answer on each connection.
ws=$(tshark -r "$td/ws-veilid-03.pcap" -X "lua_script:$here/veilid.lua" \
  -o "veilid.nodes_file:$td/nodes.tsv" -o "veilid.key_file:$td/netkey.xor" \
  -Y 'veilid.transport == "WS" && veilid.kind == "ENV0"' -T fields -e veilid.src_name -e veilid.dst_name 2>/dev/null | sort | tr '\t\n' '> ')
want="veilid-01>veilid-03 veilid-03>veilid-01 veilid-03>veilid-04 veilid-04>veilid-03 "
if [ "$ws" != "$want" ]; then echo "FAIL: WS envelopes: got '$ws', want '$want'"; exit 1; fi
echo "ok: envelopes inside WebSocket frames are named (4 of 4)"

# Direct bootstrap: veilid-05 asks veilid-01 over UDP and TCP, and veilid-01 answers once over UDP.
boot=$(tshark -r "$td/boot-veilid-01.pcap" -X "lua_script:$here/veilid.lua" \
  -Y 'veilid.kind == "BOOT"' -T fields -e veilid.transport -e veilid.msg_len 2>/dev/null | sort | uniq -c | tr -s ' \t\n' ' ')
want=" 4 TCP 20 6 UDP 20 1 UDP 7417 "
if [ "$boot" != "$want" ]; then echo "FAIL: bootstrap: got '$boot', want '$want'"; exit 1; fi
echo "ok: bootstrap requests and the answer are labelled BOOT"
