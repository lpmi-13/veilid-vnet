# Spike results

These are the results of the plan's open spikes (P1 to P6), and what else the build found.
Everything except P2 ran on a stock five-VM flexbox playground on 2026-12-12 and
2026-12-13, with the same units, fences and network key as the image. P2 ran on the published
playground with the `v1` and `v2` images.

## P1 to P6

| # | Question | Result |
| --- | --- | --- |
| P1 | Does `veilid.lua` decode a real capture? | **Passed.** On a 1,915-frame capture from `veilid-03`, the output matches `dissector/testdata/golden.tsv`. The counts match Go's own decoder (`internal/wire`): 757 UDP envelopes, 405 continuation fragments, 708 TCP envelopes and 45 QUIC frames. All 1,465 envelopes name both ends. `dissector/test.sh` runs these checks, and the image build runs it too. |
| P2 | Cold start with the image, to `network_ready` | **Passed.** On the first start of the `v1` image, `network_ready` passed at most 64 s after `labctl playground start`. The platform took 46 s to boot the VMs. On the first start of `v2`, it passed 26.9 s after the start: the kernels started after 19.0 s, `network_ready` passed 7.2 s after that, and `labctl` noticed 0.7 s later. On a second start, the kernels started 1.4 s after the start, because the host had the image already. That start hit the D-Bus problem described under "Startup time". |
| P3 | A Grafana Node Graph from VictoriaMetrics series, with no plugin | **Passed.** The Network dashboard shows five nodes and ten edges, each with kB/s and latency. The recipe is below. |
| P4 | WS on port 5150 | **Passed.** Envelopes inside WebSocket frames are named (4 of 4 in `ws-veilid-03.pcap`). WS pings over IPv4 reused an existing flow, so no upgrade appeared. WS pings over IPv6 opened real WebSocket connections (`GET /ws`, then `101`). |
| P5 | When a node stops, how long until the others notice and recover? | **Measured.** The others counted it out after 20 to 70 s and lost readiness after 90 to 120 s (`NeedsBootstrap`). Once it started again, all five were ready within 8 to 13 s. Details are in `docs/tour.md`, section 8. |
| P6 | Memory on `veilid-01` with the dashboard, and `tshark`'s share | **Passed.** `veilid-01` fits in 512 MiB with everything but `vnet watch`. `veilid-01` keeps 1 GiB so that `vnet watch` fits there too. The numbers are below. |

## Memory (P6)

After 16 minutes at 512 MiB, `veilid-01` used 278 MiB and had 191 MiB available.

| Process | RSS | Peak (cgroup) |
| --- | --- | --- |
| Grafana | 182 MiB | 293 MB |
| Grafana's Prometheus plugin | 25 MiB | |
| VictoriaMetrics | 41 MiB | 58.5 MB |
| `veilid-server` | 18 MiB | |
| `vnet-exporter` | 8 MiB | |

`tshark` peaked at 193 MiB on a 19,000-frame capture, and at 187 MiB with `-M 2000`. So
`vnet watch` fits on the 512 MiB VMs, but not beside Grafana on a 512 MiB `veilid-01`.

## Five-VM log pipeline (2026-12-14)

The VictoriaLogs build was staged on a stock five-VM playground. Each VM had one vCPU and
512 MiB of RAM, including `veilid-01`; the published manifest gives `veilid-01` 1 GiB.
All five nodes reached `network ready` and passed the egress fence check. Each journal uploader
was active, and VictoriaLogs received 47 to 50 Veilid records from each VM shortly after boot.

Grafana's Logs dashboard loaded in a browser with VM, service and severity filters. Controlled
warning and error records appeared in both the count-over-time graph and recent-lines panel.
The Grafana Live WebSocket accepted a connection through `labctl port-forward`; the playground
web tab's WebSocket path was not separately tested. Veilid's own info-level messages included
syslog `notice`, so the severity menu includes both Notice and Info.

After opening the dashboard and querying the logs, `veilid-01` had 123 MiB available out of
469 MiB reported by `free -m`. Each of the other four VMs had about 380 MiB available.
Grafana, VictoriaLogs and VictoriaMetrics were active without restarts; their cgroup memory
peaks were 285 MB, 91 MB and 43 MB respectively. The stock VM's root filesystem used
3.7 GiB of 20 GiB, within the manifest's 12 GiB disk size. These are short-run measurements;
the log store is capped at 256 MiB and keeps at most two days of data. `vnet watch` was not
run concurrently with the dashboard on the 512 MiB stock `veilid-01`; the manifest's extra
512 MiB remains useful for captures there.

## The Node Graph recipe (P3)

These are facts about Grafana 13.4.0, checked in its code and in a browser:

- The panel type is `nodeGraph`.
- It finds fields by their real (lower-case) names: `id`, `title`, `mainstat`,
  `secondarystat`, `color`, `source`, `target`, `fixedx` and `fixedy`. Display names don't
  count.
- A numeric stat shows as `toFixed(decimals or 2)`, then a space and the unit taken
  literally. To get "4 peers", the dashboard builds a string field with a template-mode
  `calculateField` (`${__data.fields.peers} peers`).
- The node colour is the raw value of the `color` field. Field overrides and thresholds don't
  reach the node frame. So the query sets a CSS colour as a label with MetricsQL
  `label_map` (ready is green, attached but not ready is yellow, down is red, an unreachable
  exporter is grey).
- The layered layout hid some edges. Fixed positions (`fixedX` and `fixedY`, from constant
  queries) place the five nodes on a pentagon.
- With several instant table queries, the value columns are named `Value #<refId>`.
  `filter` by `byRefId` accepts `a|b` lists, and `merge` joins the frames on their shared
  labels.

VictoriaMetrics runs with `-search.latencyOffset=5s`, so the newest samples are hidden.
`or vector(0)` then wins at the last point and shows 0. The dashboards use `noValue` instead.

In a state timeline, the thresholds colour mode shows threshold ranges and ignores value
mappings. The Node dashboard uses the fixed colour mode with mappings.

## The packet view

- **Quinn greases QUIC's fixed bit** (RFC 9287), so short-header QUIC packets can start with
  any byte from `0x00` to `0x3f`, such as `0x1e`. The dissector and `internal/wire` treat
  anything on port 5150 that isn't a Veilid fragment header (`0x01` and at least 8 bytes) as
  QUIC.
- **`tshark` won't load Lua scripts as root.** `vnet watch` runs as root to capture, then runs
  `tshark` as `nobody` and feeds it the frames on stdin.
- **Bootstrap messages carry a readable magic and no network key.** A request is 20 bytes,
  starting `BOOT` then `B02T`. The answer starts `B02T`, and was 7.4 KB in seven UDP
  fragments. The dissector labels both `BOOT`. A node with the wrong key still gets the
  answer, which lists only the five nodes. Its envelopes then fail to decode.
- **The nodes sometimes use WebTransport on their own.** S11 saw no QUIC in 20 s, but this
  run saw QUIC between `veilid-02`, `veilid-03` and `veilid-05` with no ping running.
- **An app message is one envelope, one way** (229 bytes for "hello"). Nothing answers it.
- **DHT traffic went over TCP.** A 2,400-byte value made envelopes of 3 to 8 KB, so nothing
  fragmented. A forced get asked three nodes, which matches `get_value_count = 3`.
- **Background bursts** of 3.3 KB envelopes go over UDP (three fragments) and TCP at the same
  moment, about every 10 s. Their purpose isn't visible, because the bodies are encrypted.
- **The VM clocks differ by about 10 ms.** Compare timestamps across VMs with that in mind.

## Veilid's behaviour

- **A restart skips the bootstrap.** Each node saves its routing table and reloads it at
  start, so a restarted node contacts all four peers at once and is ready 3 s later. With
  `detach`, `purge buckets` and `attach`, it asks `veilid-01` first. `purge` works only on a
  detached node ("Must be detached to purge").
- **`transport disable udp` changes only the node's own sending.** Its UDP sending fell from
  11.7 to 0.8 kB/s, but the other four kept sending to it over UDP. `transport stats` shows
  the transport as `suppressed(canary due)`. `transport disable tcp` turns off WS too.
- **`chaos` loss makes a peer unreliable but keeps it live.** At 30% loss each way,
  `veilid-04` changed from `RELIBL` to `UNRLBL` in the others' tables within a minute, and
  their latency figures for it hardly moved.
- **A wrong key gets the node banned by the nodes that receive its envelopes.** In one run
  `veilid-01`, `veilid-03` and `veilid-04` banned `170.64.0.15` and `2a03:b0c0:0:500::/56`.
  `veilid-02` banned nothing, because `veilid-05` had only sent it QUIC.
- **A stopped node is noticed faster than a node with the wrong key.** After a stop, the others
  lost readiness in 90 to 120 s. With the wrong key, the others stayed ready for at least
  2.5 minutes, as in S15. The one exception came 30 s after `veilid-05` had rejoined, when
  three of them lost readiness after 75 to 80 s.
- **`record set` through `veilid-cli -e` rejects hex data.** Both `#68656c6c6f` and a
  2,400-character hex value failed with `MissingArgument` for `data`. Text works.
- **Veilid's per-peer transfer counters see less than the kernel.** `peer_stats.transfer`
  counts only direct RPC messages: the message length before the envelope on send, and the
  body length on receive. It leaves out the envelope's header and signature (about 170 bytes),
  receipts, private-route traffic and packet headers. Per pair, the kernel's counters read 1.2
  to 2.5 times higher. Node-wide `bps_up` counts whole envelopes and follows the kernel. The
  Flows dashboard shows both side by side.

## Startup time

The `v1` image reached `network_ready` 17.5 s after the kernel started on `veilid-01`. These
changes brought that down to 7.9 s. All five VMs were rebooted at the same moment on a stock
five-VM playground with this tree installed, and the times below are from kernel start.

| Step | `v1` | Now | What changed |
| --- | --- | --- | --- |
| Egress policy loaded | 1.8 s | 1.6 s | The nftables modules load earlier, from `/etc/modules-load.d/vnet.conf`. |
| `veilid-01`'s node starts | 3.4 s | 2.5 s | The early vnet units don't wait for `basic.target`. Grafana starts after the node, so it no longer slows the ceremony. |
| Nodes 2 to 5 start | 4.0 s | 3.8 s | `vnet getkey` retries every 200 ms, then waits until `veilid-01` answers a bootstrap request. |
| All five nodes ready | 8.6 s | 7.7 s | |
| `network_ready` | 17.5 s | 7.9 s | The fence check (4 s) runs while the nodes attach. Its two layers run in parallel. |

- **A node that asks for bootstrap too early loses 5 s.** `veilid-01` answers direct
  bootstrap requests only after its first tick, 1 s after it attaches. Until then it drops
  them without an answer, and the asking node waits out `rpc.timeout_ms` (5 s) before it asks
  again. With all five VMs booting together, nodes 2 to 5 asked too early and the network was
  ready at 12.7 s. `vnet getkey --wait-bootstrap` sends the same request (28 bytes over UDP)
  every 100 ms and starts the node at the first answer. It waits only once per boot, and at
  most 20 s.
- **The rest is Veilid's 1 s tick.** After attach, a node needs one tick each for the
  bootstrap, its published peer info, and its tested nodes and safety routes. So nodes 2 to 5
  are ready 3 s after they attach, and `veilid-01` sees that on its next tick. From
  `veilid-01`'s attach to all five ready takes 5 s, and stock `veilid-server` can't go
  faster.
- **Grafana's first start ran 832 database migrations** on `veilid-01`'s one vCPU, from 5 to
  9 s after boot. The image now holds Grafana's data directory after a first start, so it
  serves its first page 8 s after boot. The migrations ran at build time.
- **The fence check's layer-1 probe needs D-Bus.** It runs under `systemd-run --wait`, which
  talks to systemd over D-Bus and fails at once without it. The init task starts 1.0 s after
  the kernel, and D-Bus between 1.5 and 1.9 s. On one `v2` start, the first check ran in that
  gap. The check then waited 15 s for a probe unit that never started, and `network_ready`
  came 21 s after the kernel. `vnet ready --wait` now waits for `dbus.service`, and the check
  stops waiting as soon as `systemd-run` fails. With an early test unit in place of the init
  task, `network_ready` then came at 8.1 s.
- The platform adds its own share before the kernel starts. A stock five-VM playground booted
  its VMs 2.5 s after `labctl playground start`. A playground with a custom image is slower
  while the hosts fetch the image: the first `v1` start took 46 s. The `v2` image is about
  910 MB compressed (`v1`: 1,345 MB). Its own layers are 253 MB (`v1`: 689 MB), and a
  publish that changes only vnet uploads about 20 MB.

## Isolation

- **`vnet fence-check` tests layer 1 on its own.** It runs the probes in a transient unit with
  the node's IP properties, and lets that unit's cgroup past layer 2 with a temporary rule
  (`socket cgroupv2 level 2 "system.slice/<unit>.service" accept`). As a control, the same
  unit with that rule and no IP filter reached DNS, TCP and ICMP on the Internet. That shows
  the temporary rule does lift layer 2, so the blocked results come from layer 1. Without the
  rule, the probes were blocked as usual.
- The systemd IP filter also covers `ExecStartPre` and child processes.
- The exporter repeats the fence check every 5 minutes as `vnet_fence_ok`. Over about
  3 hours it stayed at 1 on every VM, except for one check on `veilid-05` during the
  wrong-key experiment. That check failed because the key `wrong` doesn't have the 40
  characters that layer 3 expects.

## Corrections to the plan

The plan's §4.5 table differed from what the playground showed in these rows. `docs/tour.md`
has the corrected text.

| Row | The plan said | The playground showed |
| --- | --- | --- |
| Restart `veilid-03` | It contacts the bootstrap first, then the others, and edges come back one by one. | It contacts all four at once from its saved table. Edges don't change, because they show a 1-minute rate. Purging the table shows the bootstrap step. |
| DHT set and get | Larger envelopes, sometimes fragmented | Envelopes of 3 to 8 KB, all over TCP, so none fragmented |
| `transport disable udp` | That node's pairs move from UDP to TCP | Only its own sending moves. The others still send to it over UDP. |
| `chaos` loss | Latency spread and reliability change | Reliability changes. Latency hardly moves, because loss adds no delay. |
| Stop `veilid-05` | The others stay ready for at least 2.5 minutes | They lose readiness after 90 to 120 s |
| Wrong key on `veilid-05` | The others ban it | Only the nodes that receive its envelopes ban it |
| `appmessage` | One small envelope each way | One envelope, one way |

The welcome text in the manifest now says the bootstrap record is unsigned. It said "signed"
before.
