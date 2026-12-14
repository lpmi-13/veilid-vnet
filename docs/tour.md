# Things to watch

Each experiment below says what to run, where to look, and what you should see. The numbers
come from a test run on 2026-12-13. Yours will differ a little.

| Do | Where | What to look for |
| --- | --- | --- |
| 1. `appmessage` from `veilid-03` to `veilid-04` | `vnet watch` on both | One small envelope, one way |
| 2. `ping` over WebTransport | `vnet watch` | A burst of QUIC packets on port 5150 |
| 3. `route allocate`, then `route test` | `vnet watch` on several VMs | The test passes through the route's hop |
| 4. A DHT value set on `veilid-02`, read on `veilid-05` | `vnet watch` on both | Envelopes of 3 to 8 KB, to and from three nodes |
| 5. Restart a node, then empty its routing table | `vnet watch` | A restart contacts all four peers at once. An empty table asks the bootstrap first. |
| 6. `transport disable udp` on `veilid-03` | Flows and Node dashboards | Its own sending moves from UDP to TCP |
| 7. `chaos` loss on `veilid-04` | `entries` on the others | That peer turns unreliable and stays live |
| 8. Stop `veilid-05` | `entries`, `dialinfo`, Network dashboard | The others notice in 20 to 70 s and lose readiness at 90 to 120 s |
| 9. The wrong network key on `veilid-05` | `vnet watch`, `punish list` | Its envelopes lose their names, and the others ban it |

## Before you start

- `veilid-cli -e <command>` runs one Veilid command and exits. With no arguments it opens the
  node's console.
- `vnet id veilid-04` (or `vnet id 4`) prints a node's ID for commands that need one.
- `vnet watch` prints one line per message on this VM. `vnet watch --peer veilid-01` shows one
  peer only, and `vnet pcap 60s` saves a capture for Wireshark.
- The nodes are never quiet. Each one moves 20 to 55 kB/s each way on its own, for pings,
  private routes and routing-table upkeep. Every 10 s or so, a node also sends 3.3 KB
  envelopes over UDP (in three fragments) and TCP at the same moment. Match the time of each
  command against the timestamps in `vnet watch`.
- Experiments 5 to 9 change a node. Each one ends with how to undo it.
- The **Network** tab is Grafana. You can view it without signing in. To edit, sign in as
  `admin` with the password `admin`.
- Open **Logs** from the dashboard links in the Network tab. Pick a VM, service and log level;
  the page refreshes every 5 seconds. The top graph counts warnings and errors over time, and
  the middle panel keeps the recent matching lines. In Grafana Explore, select VictoriaLogs
  and click **Live** for a continuous tail. The default Veilid log level is Info, so Debug and
  Trace entries appear only after you enable them on a node with
  `veilid-cli -e "log system debug"` (or `trace`). Set it back with
  `veilid-cli -e "log system info"` when done. Use `log file debug` and `log file info`
  separately if you also want the local `vnet logs` file at that level.

## 1. Send an app message

On `veilid-04`, start `vnet watch --peer veilid-03`. On `veilid-03`, start
`vnet watch --peer veilid-04` in a second terminal, then run:

```bash
veilid-cli -e "appmessage $(vnet id 4) hello"
```

It prints `Sent 5 bytes`. Both VMs show one UDP envelope of about 229 bytes from `veilid-03`
to `veilid-04`, and no reply. An app message is a statement, so nothing answers it.

## 2. Ping over WebTransport

On `veilid-03`, with `vnet watch --peer veilid-01` running:

```bash
veilid-cli -e "ping $(vnet id 1)/WTS/IPV4"
```

The answer shows `latency: 681` (microseconds) and the dial info it used, starting
`wts|170.64.0.11:5150`. The watch shows a burst of about 36 QUIC packets between the two
nodes. QUIC is encrypted end to end, so the Veilid envelopes inside it don't show.

Try `/UDP/IPV4`, `/TCP/IPV4` and `/WTD/IPV4` too. Some QUIC flows also appear without a ping,
because the nodes sometimes pick WebTransport on their own.

## 3. Send a test through a private route

On `veilid-03`:

```bash
veilid-cli -e "route allocate"                    # prints a route ID
veilid-cli -e "route print <route-id>"            # hops: the node the route goes through
veilid-cli -e "route test <route-id>"             # prints SUCCESS
```

Run `vnet watch` on `veilid-03` and on the hop VM. Find the hop's VM with `vnet status`, which
lists each peer's node ID. In the test run the hop was `veilid-02`. It received the test from
`veilid-03`, exchanged messages with the other three nodes, and replied to `veilid-03`.
`veilid-cli -e "route list"` also shows the automatic routes that each node keeps for itself.

## 4. Write a DHT value on one node and read it on another

On `veilid-02`, with `vnet watch` running on `veilid-02` and `veilid-05`:

```bash
key=$(veilid-cli -e "record create 1" | grep -oE 'VLD0:[A-Za-z0-9_-]{43}:[A-Za-z0-9_-]{43}' | head -1)
echo "$key"
veilid-cli -e "record set $key 0 $(head -c 1800 /dev/urandom | base64 -w0 | tr '+/=' 'xyz')"
```

The value is 2,400 characters of text. Hex data (`#68656c6c6f`) fails from `veilid-cli -e`
with `MissingArgument`, so use text.

The set took 15 ms. `veilid-02` sent envelopes of 6.2 to 7.5 KB to three peers (here
`veilid-01`, `veilid-03` and `veilid-05`), and got answers of 3 to 5.6 KB. They all went over
TCP, so there were no fragments.

Then, on `veilid-05` (paste the key that `echo` printed):

```bash
veilid-cli -e "record open <key>"
veilid-cli -e "record get <key> 0 force"
```

The get prints `ValueData { seq: 0, data: "...` and took 14 ms. `force` makes the node ask
the network even though it has a copy. `veilid-05` sent 3.5 to 4.7 KB to three peers and got
5.6 to 8.2 KB back from each. A get waits for three matching copies by default
(`get_value_count` is 3), which is why three nodes answer.

## 5. Restart a node

On `veilid-01`, run `vnet watch --peer veilid-03`. On `veilid-03`:

```bash
systemctl restart veilid
vnet status
```

About 1 s after the restart, `veilid-03` sent its first envelopes to all four peers within
5 ms. It was `AttachedFull` 1 s after starting and ready 3 s after starting. A node saves its
routing table to disk and reloads it at start, so it doesn't need the bootstrap. The Network
dashboard hardly changes, because its edges show a 1-minute rate.

To see a node start from an empty routing table, detach it, purge the table and attach it
again. Veilid only purges a detached node.

```bash
veilid-cli -e detach
veilid-cli -e "purge buckets"
veilid-cli -e attach
```

`vnet watch` on `veilid-03` then shows a 20-byte `BOOT` request to `veilid-01`, and a
7.4 KB `BOOT` answer in seven UDP fragments. That answer is the bootstrap record list. 3 ms
later, envelopes go to all four nodes. Bootstrap messages are not encrypted and don't use the
network key. The node was ready 2.6 s after `attach`.

## 6. Turn off UDP on one node

On `veilid-03`:

```bash
veilid-cli -e "transport disable udp"
```

Open the **Flows** dashboard and pick the pairs that include `veilid-03`, then open the
**Node** dashboard for `veilid-03`. Within 40 s, `veilid-03`'s own UDP sending fell from
11.7 to 0.8 kB/s and its TCP sending rose from 11.3 to 17.7 kB/s. The other four still
sent to it over UDP, so its pairs kept about 10 kB/s of UDP between them.

`veilid-cli -e "transport stats"` lists UDP as `suppressed(canary due)` with `sent:0`, and
ends with `disabled: UDP/IPV6, UDP/IPV4`. The Node dashboard shows UDP as suppressed under
Transport health, and 2 under Transports disabled.

Undo it with `veilid-cli -e "transport enable udp"`. `transport disable tcp` also turns off WS,
which runs over TCP.

## 7. Lose packets on one node

On `veilid-04`, drop 30% of the packets it sends and receives:

```bash
veilid-cli -e "chaos net.self.send.loss=30 net.self.recv.loss=30"
```

On `veilid-02`, run `veilid-cli -e entries` every 30 s and find `veilid-04`'s line
(`vnet id 4` prints its ID). After about a minute it changed from `[RELIBL]` (reliable) to
`[UNRLBL]` (unreliable). It stayed live, and no node's live peer count fell. Its latency
hardly moved, because this setting loses packets without delaying them.
`veilid-cli -e "help chaos"` lists the delay and rate settings.

Undo it with `veilid-cli -e "chaos net.self.send.loss=0 net.self.recv.loss=0"`. Other entries
can show `[UNRLBL]` too, for example a node that restarted a few minutes ago.

## 8. Stop a node

On `veilid-05`:

```bash
systemctl stop veilid
```

On `veilid-02`, check its view every 10 s:

```bash
veilid-cli -e entries | grep "$(vnet id 5)"
veilid-cli -e dialinfo | sed -n '/^PublicInternet:/,$p' | grep Stage
vnet status
```

What the test run showed:

| After the stop | What changed |
| --- | --- |
| 20 s | `veilid-05`'s entry on `veilid-02` changed to `[MLOSTQ]`, and `veilid-02` counted 3 live peers |
| 30 to 70 s | The other three also counted 3 live peers (`veilid-01` at 30 s, `veilid-04` at 45 s, `veilid-03` at 70 s) |
| 80 s | The entry was gone from `veilid-02`'s list, and its outbound stage was `NeedsBootstrap` |
| 90 to 120 s | All four lost readiness. They stayed `AttachedFull`. |

A node needs four live peers to be ready, so losing one of five is enough. On the Network
dashboard, `veilid-05` turns red (down), and the other four turn from green (ready) to yellow
(`full`, which means attached but not ready).

Undo it with `systemctl start veilid` on `veilid-05`. `veilid-02` listed it again within 3 s,
and all five were ready 8 to 13 s after the start.

## 9. Give one node the wrong network key

On `veilid-01` and on `veilid-05`, run `vnet watch`. On `veilid-05`:

```bash
echo wrong > /etc/vnet/netkey.override
systemctl restart veilid
```

`vnet config` uses `/etc/vnet/netkey.override` in place of the key from `veilid-01`.

- In its first second, `veilid-05` sent a `BOOT` request to `veilid-01` and got the full
  answer. Bootstrap doesn't use the network key.
- Its envelopes then show in `vnet watch` as short IDs, such as `uZr6aK → KO7Nrs`, in place of
  VM names. Their IDs are hidden with a different key, so they don't decode to known nodes.
- After about 5 s, `veilid-05` stopped sending envelopes. From then on it only sent a 20-byte
  `BOOT` request to `veilid-01` every 5 to 6 s, over UDP and TCP in turn, with no answer.
- It stayed in `Attaching` with 0 peers.

On `veilid-01`, run:

```bash
veilid-cli -e "punish list" | grep -E "170\.64|2a03|reason|duration"
```

The nodes that received its envelopes ban its IPv4 address `170.64.0.15` and its IPv6 /56,
for `FailedToDecodeEnvelope`, with `punishment_duration_min: 60`. The /56 shows as
`2a03:b0c0:0:5ff:ffff:ffff:ffff:ffff`, which is the prefix with its host bits set. In the test
run `veilid-01`, `veilid-03` and `veilid-04` banned it. `veilid-02` held no ban, because
`veilid-05` had only sent it QUIC.

The other four kept `veilid-05` as `[MLOSTQ]` and stayed ready for at least 2.5 minutes. In
one earlier run, which came 30 s after `veilid-05` had rejoined, three of them lost readiness
after 75 to 80 s.

To undo it, remove the file and restart on `veilid-05`:

```bash
rm /etc/vnet/netkey.override
systemctl restart veilid
```

It still sits at 0 peers, because of the bans. Run `veilid-cli -e "punish clear"` on the
other four, and `veilid-05` is ready with 4 peers within seconds.
