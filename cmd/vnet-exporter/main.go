// Command vnet-exporter reads this VM's node and kernel flow counters, and serves them as
// Prometheus metrics for VictoriaMetrics on veilid-01 (plan §4.4.3). It only reads:
// experiments are run with veilid-cli on the node's own VM.
//
//	/metrics  Prometheus text
//	/state    this node's GetState and name map, as JSON (vnet status --all)
//	/healthz  200 once the first collection ran
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/flows"
	"github.com/lpmi-13/veilid-vnet/internal/names"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
	"github.com/lpmi-13/veilid-vnet/internal/veilidapi"
)

func main() {
	listen := flag.String("listen", "", "address to listen on (default: this VM's platform address, port 9150)")
	interval := flag.Duration("interval", 5*time.Second, "how often to read the node")
	fenceEvery := flag.Duration("fence-interval", 5*time.Minute, "how often to repeat vnet fence-check (0: never)")
	socket := flag.String("socket", veilidapi.DefaultSocket, "the node's IPC socket")
	flag.Parse()

	self, err := netplan.Self()
	if err != nil {
		log.Fatal(err)
	}
	if *listen == "" {
		*listen = netip.AddrPortFrom(self.Platform, netplan.ExporterPort).String()
	}
	e := &exporter{self: self, socket: *socket}
	go e.loop(*interval)
	if *fenceEvery > 0 {
		go e.fenceLoop(*fenceEvery)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", e.serveMetrics)
	mux.HandleFunc("GET /state", e.serveState)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		ok := !e.at.IsZero()
		e.mu.Unlock()
		if !ok {
			http.Error(w, "not collected yet", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	var l net.Listener
	for {
		l, err = net.Listen("tcp", *listen)
		if err == nil {
			break
		}
		log.Printf("waiting to listen on %s: %v", *listen, err)
		time.Sleep(2 * time.Second)
	}
	log.Printf("vnet-exporter for %s on http://%s/metrics", self.Name, *listen)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.Serve(l))
}

type exporter struct {
	self   netplan.Node
	socket string

	mu       sync.Mutex
	at       time.Time
	metrics  string
	state    json.RawMessage
	stateErr string
	names    []names.Entry
	fenceOK  *bool
	fenceAt  time.Time
}

func (e *exporter) loop(every time.Duration) {
	for {
		e.collect()
		time.Sleep(every)
	}
}

// snapshot is one collection's raw material.
type snapshot struct {
	up        bool
	state     *veilidapi.State
	raw       json.RawMessage
	names     *names.Map
	entries   map[string]veilidapi.RoutingCounts
	transport []veilidapi.TransportHealth
	disabled  []string
	flows     []flows.Flow
	errs      []string
}

func (e *exporter) collect() {
	var s snapshot
	if c, err := veilidapi.Dial(e.socket, 10*time.Second); err != nil {
		s.errs = append(s.errs, err.Error())
	} else {
		s.raw, err = c.Call("GetState", nil)
		if err == nil {
			var st veilidapi.State
			if err = json.Unmarshal(s.raw, &st); err == nil {
				s.state, s.up = &st, true
				s.names = names.FromState(e.self, &st)
				if old, err := names.Read(config.NodesFile); err == nil {
					s.names.Merge(old)
				}
				_ = s.names.Write()
			}
		}
		if err != nil {
			s.errs = append(s.errs, err.Error())
		}
		if s.up {
			if t, err := c.Debug("entries"); err == nil {
				s.entries = veilidapi.ParseEntries(t)
			}
			if t, err := c.Debug("transport stats"); err == nil {
				s.transport, s.disabled = veilidapi.ParseTransportStats(t)
			}
		}
		c.Close()
	}
	fs, err := flows.Read()
	if err != nil {
		s.errs = append(s.errs, err.Error())
	}
	s.flows = fs

	e.mu.Lock()
	defer e.mu.Unlock()
	e.at = time.Now()
	e.metrics = render(e.self.Name, &s, e.fenceOK, e.fenceAt)
	e.state = s.raw
	e.stateErr = strings.Join(s.errs, "; ")
	if s.names != nil {
		e.names = s.names.Entries()
	}
}

// fenceLoop repeats the boot-time isolation check, so a fence changed after boot shows.
func (e *exporter) fenceLoop(every time.Duration) {
	time.Sleep(30 * time.Second)
	for {
		err := exec.Command("/usr/local/bin/vnet", "fence-check").Run()
		ok := err == nil
		e.mu.Lock()
		e.fenceOK, e.fenceAt = &ok, time.Now()
		e.mu.Unlock()
		if !ok {
			log.Printf("vnet fence-check failed: %v", err)
		}
		time.Sleep(every)
	}
}

func (e *exporter) serveMetrics(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	m := e.metrics
	e.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprint(w, m)
}

func (e *exporter) serveState(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	type entry struct{ NodeID, VM string }
	out := struct {
		Node  string          `json:"node"`
		At    time.Time       `json:"at"`
		State json.RawMessage `json:"state,omitempty"`
		Names []entry         `json:"names"`
		Error string          `json:"error,omitempty"`
	}{Node: e.self.Name, At: e.at, State: e.state, Error: e.stateErr}
	for _, n := range e.names {
		out.Names = append(out.Names, entry{n.NodeID, n.VM})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// attachmentStates numbers AttachmentState as Veilid does.
var attachmentStates = map[string]int{
	"Detached": 0, "Detaching": 1, "Attaching": 2, "AttachedWeak": 3, "AttachedFair": 4,
	"AttachedGood": 5, "AttachedStrong": 6, "AttachedFull": 7,
}

// nodeState sums up the node in one word and a number for colouring: 8 ready, 3-7 attached
// (weak ... full) but not ready, 2 attaching, 0-1 detached or detaching, 0 down.
func nodeState(s *snapshot) (string, int) {
	if s.state == nil {
		return "down", 0
	}
	a := s.state.Attachment
	n := attachmentStates[a.State]
	if a.PublicInternetReady && n >= 3 {
		return "ready", 8
	}
	word := strings.ToLower(strings.TrimPrefix(a.State, "Attached"))
	return word, n
}

// pair names an undirected edge, so the ten pairs of five nodes each get one series.
func pair(a, b string) string {
	if b < a {
		a, b = b, a
	}
	return a + "|" + b
}

func render(node string, s *snapshot, fenceOK *bool, fenceAt time.Time) string {
	w := newWriter(node)
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	w.help("veilid_up", "gauge", "1 if the node answered over its IPC socket.")
	w.add("veilid_up", nil, b(s.up))
	word, n := nodeState(s)
	w.help("veilid_state", "gauge", "The node's state in one word (label state) and as a number: 8 ready, 3-7 attached but not ready, 2 attaching, 0 down or detached.")
	w.add("veilid_state", labels{"state", word}, float64(n))
	if st := s.state; st != nil {
		a := st.Attachment
		w.help("veilid_attachment_state", "gauge", "Attachment state: 0 Detached, 2 Attaching, 3 AttachedWeak ... 7 AttachedFull.")
		w.add("veilid_attachment_state", nil, float64(attachmentStates[a.State]))
		w.help("veilid_public_internet_ready", "gauge", "1 if the PublicInternet routing domain is ready.")
		w.add("veilid_public_internet_ready", nil, b(a.PublicInternetReady))
		w.help("veilid_peers", "gauge", "Peers in the routing table, by kind (live, reliable).")
		w.add("veilid_peers", labels{"kind", "live"}, float64(a.LivePeerCount))
		w.add("veilid_peers", labels{"kind", "reliable"}, float64(a.ReliablePeerCount))
		w.help("veilid_estimated_network_size", "gauge", "The node's estimate of the network's size.")
		w.add("veilid_estimated_network_size", nil, float64(a.EstimatedNetworkSize))
		w.help("veilid_uptime_seconds", "gauge", "Node uptime.")
		w.add("veilid_uptime_seconds", nil, a.Uptime.Duration().Seconds())
		w.help("veilid_bytes_per_second", "gauge", "The node's own traffic rate, as Veilid measures it (dir: down, up).")
		w.add("veilid_bytes_per_second", labels{"dir", "down"}, float64(st.Network.BpsDown))
		w.add("veilid_bytes_per_second", labels{"dir", "up"}, float64(st.Network.BpsUp))

		w.help("veilid_peer_info", "gauge", "One series per peer: its node ID and the transport and address of its last connection.")
		w.help("veilid_peer_latency_seconds", "gauge", "Round-trip latency to a peer over its recent pings, by statistic.")
		w.help("veilid_peer_transfer_bytes_total", "counter", "Bytes exchanged with a peer, as Veilid counts them (dir: in from the peer, out to it).")
		for _, p := range st.Network.Peers {
			proto, host, _, err := veilidapi.PeerAddr(p.PeerAddress)
			peer := ""
			if err == nil {
				if n, ok := netplan.ByAddrString(host); ok {
					peer = n.Name
				}
			}
			if peer == "" && len(p.NodeIDs) > 0 && s.names != nil {
				peer = s.names.VM(p.NodeIDs[0])
			}
			if peer == "" {
				continue
			}
			pl := labels{"peer", peer, "pair", pair(node, peer)}
			id := ""
			if len(p.NodeIDs) > 0 {
				id = p.NodeIDs[0]
			}
			w.add("veilid_peer_info", append(pl.clone(), "peer_id", id, "transport", proto, "address", host), 1)
			if l := p.PeerStats.Latency; l != nil {
				for _, x := range []struct {
					stat string
					v    veilidapi.U64
				}{{"fastest", l.Fastest}, {"average", l.Average}, {"slowest", l.Slowest}, {"p75", l.P75}, {"p90", l.P90}} {
					w.add("veilid_peer_latency_seconds", append(pl.clone(), "stat", x.stat), x.v.Duration().Seconds())
				}
			}
			w.add("veilid_peer_transfer_bytes_total", append(pl.clone(), "dir", "in"), float64(p.PeerStats.Transfer.Down.Total))
			w.add("veilid_peer_transfer_bytes_total", append(pl.clone(), "dir", "out"), float64(p.PeerStats.Transfer.Up.Total))
		}
	}
	if len(s.entries) > 0 {
		w.help("veilid_routing_entries", "gauge", "Routing table entries per routing domain and state (total, maybe_live, live, live_external, responsive).")
		for _, domain := range sortedKeys(s.entries) {
			for _, state := range sortedKeys(s.entries[domain]) {
				w.add("veilid_routing_entries", labels{"domain", domain, "state", state}, float64(s.entries[domain][state]))
			}
		}
	}
	if len(s.transport) > 0 {
		w.help("veilid_transport_health", "gauge", "Each transport's verdict: 1 healthy, 0 unknown, -1 suppressed.")
		w.help("veilid_transport_sends", "gauge", "Sends in the transport's current health window, by result (sent, failed, timeout).")
		for _, t := range s.transport {
			l := labels{"domain", t.Domain, "transport", t.Transport}
			w.add("veilid_transport_health", l, t.Score())
			w.add("veilid_transport_sends", append(l.clone(), "result", "sent"), float64(t.Sent))
			w.add("veilid_transport_sends", append(l.clone(), "result", "failed"), float64(t.Failed))
			w.add("veilid_transport_sends", append(l.clone(), "result", "timeout"), float64(t.Timeout))
		}
	}
	w.help("veilid_transport_disabled", "gauge", "1 for each transport disabled with veilid-cli's transport disable.")
	for _, t := range s.disabled {
		w.add("veilid_transport_disabled", labels{"transport", t}, 1)
	}
	if len(s.flows) > 0 {
		w.help("vnet_flow_bytes_total", "counter", "Bytes the kernel counted to or from a sim peer, by protocol (nftables, independent of Veilid).")
		w.help("vnet_flow_packets_total", "counter", "Packets the kernel counted to or from a sim peer, by protocol.")
		fs := append([]flows.Flow(nil), s.flows...)
		sort.Slice(fs, func(i, j int) bool {
			return fs[i].Peer+fs[i].Proto+fs[i].Dir+fs[i].Addr < fs[j].Peer+fs[j].Proto+fs[j].Dir+fs[j].Addr
		})
		for _, f := range fs {
			family := "ipv4"
			if strings.Contains(f.Addr, ":") {
				family = "ipv6"
			}
			l := labels{"peer", f.Peer, "pair", pair(node, f.Peer), "proto", f.Proto, "family", family, "dir", f.Dir}
			w.add("vnet_flow_bytes_total", l, float64(f.Bytes))
			w.add("vnet_flow_packets_total", l, float64(f.Packets))
		}
	}
	if fenceOK != nil {
		w.help("vnet_fence_ok", "gauge", "1 if the last vnet fence-check passed: nothing on this VM reaches the Internet.")
		w.add("vnet_fence_ok", nil, b(*fenceOK))
		w.help("vnet_fence_check_timestamp_seconds", "gauge", "When the last fence check ran.")
		w.add("vnet_fence_check_timestamp_seconds", nil, float64(fenceAt.Unix()))
	}
	return w.String()
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
