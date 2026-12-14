# veilid-vnet

An iximiuz Labs playground with five VMs, `veilid-01` to `veilid-05`. Each VM runs one stock
`veilid-server` (0.6.0-pre at `a2da5d82`), and the five form a private Veilid network that
you can watch in four ways:

- **Veilid's own view:** `veilid-cli` and `vnet status` on every VM.
- **Packets:** `vnet watch` names every Veilid message on the wire, with a Wireshark dissector
  (`dissector/veilid.lua`).
- **A dashboard:** Grafana on `veilid-01`, with Network, Flows and Node dashboards, fed by
  `vnet-exporter` on each VM through VictoriaMetrics.
- **Logs:** Grafana's Logs dashboard shows each VM's journal with VM, service and level filters,
  recent warnings and errors, and their counts over time. VictoriaLogs on `veilid-01` receives
  journals from all five VMs. The dashboard refreshes every 5 seconds; Explore can live-tail.

The network can't reach the real Veilid network. Three layers keep it apart: a systemd IP
filter on the node, a VM-wide nftables egress policy, and a network key that `veilid-01`
makes at boot. The bootstrap record is unsigned, and no keys ship in the image.
`vnet fence-check` proves the layers at boot, and the exporter repeats the check every
5 minutes.

`docs/tour.md` holds experiments to try, and `docs/spike-results.md` holds what the build
found.

## Layout

| Path | What it holds |
| --- | --- |
| `cmd/vnet` | The `vnet` command: boot steps (key, config, bootstrap) and the tools for the terminal |
| `cmd/vnet-exporter` | Prometheus metrics and `/state` JSON for each node |
| `internal/` | Veilid's client API, config rendering, names, flows, fence checks, packet decoding |
| `dissector/` | `veilid.lua`, with golden tests (`dissector/test.sh`, run as a non-root user) |
| `playground/` | `Dockerfile`, `veilid.Dockerfile`, `manifest.yaml`, `publish.sh`, systemd units, nftables rules, Grafana, VictoriaMetrics and VictoriaLogs config |
| `scripts/` | A stock five-VM playground and a script that installs this tree on it, for testing without an image |
| `docs/` | The tour and the spike results |

## Test

```bash
go vet ./... && go test ./...
```

The dissector test needs `tshark`, and `tshark` won't load Lua as root:

```bash
dissector/test.sh
```

To try a change on real VMs without building the image, start the stock playground and
install this tree on it. Take `veilid-server` and `veilid-cli` from the `veilid-bin` image
(see Publish), or build them at the pinned commit.

```bash
labctl playground start flexbox -f scripts/five-vm-stock.yaml --quiet --skip-wait-init
VEILID_BIN_DIR=<dir> EXTRA_TGZ=<dashboard-binaries-and-assets.tgz> scripts/stage-playground.sh <play-id>
```

`EXTRA_TGZ` supplies VictoriaMetrics, VictoriaLogs and Grafana on `veilid-01`; see the
staging script for its directory layout. The image build installs these directly.

Destroy it afterwards with `labctl playground destroy <play-id>`.

## Publish

```bash
playground/publish.sh
```

The script builds the image, pushes a new `vN` tag to `ghcr.io/lpmi-13/veilid-vnet-rootfs`,
and pins that tag by digest in `playground/manifest.yaml`. The first run creates the
playground and records its registered name. Later runs update it. The image build runs the Go
tests and the dissector test.

Veilid's pinned commit is unreleased, so no packaged binaries exist for it, and the binaries
are compiled from source. That takes about 14 minutes, so it happens once per commit, in
`playground/veilid.Dockerfile`, which makes `ghcr.io/lpmi-13/veilid-bin:<commit>`. The script
builds and pushes that image only when the registry doesn't have it yet. The rootfs build
copies the binaries from it and compiles no Rust. A publish that changes only vnet takes
about 11 s to build and uploads about 20 MB.

A new ghcr package starts private. The script checks the image anonymously, and if that
fails it prints the package settings URL. Make the package public there, then run the script
again.
