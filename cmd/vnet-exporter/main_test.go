package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/flows"
	"github.com/lpmi-13/veilid-vnet/internal/names"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
	"github.com/lpmi-13/veilid-vnet/internal/veilidapi"
)

const state = `{"attachment":{"state":"AttachedFull","public_internet_ready":true,"uptime":"95000000",
"reliable_peer_count":"4","live_peer_count":"4","estimated_network_size":"5"},
"network":{"started":true,"bps_down":"15600","bps_up":"10700","node_ids":["VLD0:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"],
"peers":[{"node_ids":["VLD0:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"],"peer_address":"UDP:170.64.0.12:5150",
"peer_stats":{"latency":{"fastest":"300","average":"517","slowest":"900","p90":"800","p75":"600"},
"transfer":{"down":{"total":"51650"},"up":{"total":"30000"}}}}]}}`

func TestRender(t *testing.T) {
	var st veilidapi.State
	if err := json.Unmarshal([]byte(state), &st); err != nil {
		t.Fatal(err)
	}
	ok := true
	s := &snapshot{
		up: true, state: &st, names: names.FromState(netplan.MustNumber(3), &st),
		entries:   map[string]veilidapi.RoutingCounts{"PublicInternet": {"live": 4, "total": 4}},
		transport: []veilidapi.TransportHealth{{Domain: "PublicInternet", Transport: "UDP/IPV4", Verdict: "healthy", Sent: 28}},
		disabled:  []string{"tcp/ipv6"},
		flows:     []flows.Flow{{Peer: "veilid-02", Addr: "170.64.0.12", Proto: "udp", Dir: "in", Packets: 3, Bytes: 300}},
	}
	out := render("veilid-03", s, &ok, time.Unix(1700000000, 0))
	for _, want := range []string{
		`veilid_up{node="veilid-03"} 1`,
		`veilid_attachment_state{node="veilid-03"} 7`,
		`veilid_state{node="veilid-03",state="ready"} 8`,
		`veilid_public_internet_ready{node="veilid-03"} 1`,
		`veilid_peers{node="veilid-03",kind="live"} 4`,
		`veilid_bytes_per_second{node="veilid-03",dir="down"} 15600`,
		`veilid_peer_info{node="veilid-03",peer="veilid-02",pair="veilid-02|veilid-03",peer_id="VLD0:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",transport="UDP",address="170.64.0.12"} 1`,
		`veilid_peer_latency_seconds{node="veilid-03",peer="veilid-02",pair="veilid-02|veilid-03",stat="average"} 0.000517`,
		`veilid_peer_transfer_bytes_total{node="veilid-03",peer="veilid-02",pair="veilid-02|veilid-03",dir="in"} 51650`,
		`veilid_routing_entries{node="veilid-03",domain="PublicInternet",state="live"} 4`,
		`veilid_transport_health{node="veilid-03",domain="PublicInternet",transport="UDP/IPV4"} 1`,
		`veilid_transport_disabled{node="veilid-03",transport="tcp/ipv6"} 1`,
		`vnet_flow_bytes_total{node="veilid-03",peer="veilid-02",pair="veilid-02|veilid-03",proto="udp",family="ipv4",dir="in"} 300`,
		`vnet_fence_ok{node="veilid-03"} 1`,
		"# TYPE veilid_peer_transfer_bytes_total counter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

func TestRenderNodeDown(t *testing.T) {
	out := render("veilid-05", &snapshot{}, nil, time.Time{})
	if !strings.Contains(out, `veilid_up{node="veilid-05"} 0`) || !strings.Contains(out, `veilid_state{node="veilid-05",state="down"} 0`) || strings.Contains(out, "veilid_attachment_state") {
		t.Errorf("down node:\n%s", out)
	}
}

func TestNodeState(t *testing.T) {
	for _, c := range []struct {
		state string
		ready bool
		word  string
		n     int
	}{
		{"AttachedFull", true, "ready", 8},
		{"AttachedGood", false, "good", 5},
		{"Attaching", false, "attaching", 2},
		{"Detached", false, "detached", 0},
	} {
		st := &veilidapi.State{}
		st.Attachment.State, st.Attachment.PublicInternetReady = c.state, c.ready
		if w, n := nodeState(&snapshot{state: st}); w != c.word || n != c.n {
			t.Errorf("%s ready=%v: %s %d", c.state, c.ready, w, n)
		}
	}
}
