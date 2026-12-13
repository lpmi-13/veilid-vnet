package veilidapi

import (
	"bufio"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A GetState answer in the shape the 0.6.0 JSON API sends: 64-bit values are strings.
const stateJSON = `{"attachment":{"state":"AttachedFull","public_internet_ready":true,"local_network_ready":false,
"uptime":"95000000","attached_uptime":"90000000","reliable_peer_count":"4","live_peer_count":"4",
"estimated_network_size":"5","median_latency":"412","over_attached_nodes":"0"},
"network":{"started":true,"bps_down":"15600","bps_up":"10700","node_ids":["VLD0:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"],
"peers":[{"node_ids":["VLD0:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"],"peer_address":"UDP:170.64.0.12:5150",
"peer_stats":{"latency":{"fastest":"300","average":"517","slowest":"900","tm90":"500","tm75":"480","p90":"800","p75":"600"},
"transfer":{"down":{"total":"51650","maximum":"37000","average":"15600","minimum":"0"},"up":{"total":"30000","maximum":"43000","average":"10700","minimum":"0"}}}}]},
"config":{}}`

func TestStateDecode(t *testing.T) {
	var s State
	if err := json.Unmarshal([]byte(stateJSON), &s); err != nil {
		t.Fatal(err)
	}
	if ok, why := s.Ready(4); !ok {
		t.Fatalf("not ready: %s", why)
	}
	if ok, _ := s.Ready(5); ok {
		t.Fatal("ready with 5 wanted")
	}
	p := s.Network.Peers[0]
	if p.PeerStats.Latency.Average.Duration() != 517*time.Microsecond {
		t.Errorf("latency = %v", p.PeerStats.Latency.Average.Duration())
	}
	if p.PeerStats.Transfer.Down.Total != 51650 {
		t.Errorf("down total = %d", p.PeerStats.Transfer.Down.Total)
	}
	b, err := NodeIDBytes(s.Network.NodeIDs[0])
	if err != nil || len(b) != 32 || b[0] != 0 || b[31] != 31 {
		t.Errorf("NodeIDBytes = %x, %v", b, err)
	}
}

func TestPeerAddr(t *testing.T) {
	for in, want := range map[string][3]string{
		"UDP:170.64.0.12:5150":          {"UDP", "170.64.0.12", "5150"},
		"TCP:[2a03:b0c0:0:200::1]:5150": {"TCP", "2a03:b0c0:0:200::1", "5150"},
		"WS:170.64.0.13:41234":          {"WS", "170.64.0.13", "41234"},
	} {
		p, h, port, err := PeerAddr(in)
		if err != nil || p != want[0] || h != want[1] || port != want[2] {
			t.Errorf("PeerAddr(%q) = %s %s %s %v", in, p, h, port, err)
		}
	}
}

// A fake node: answers requests, with an Update line before each answer.
func TestClientSkipsUpdates(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "0")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return
			}
			var req map[string]any
			_ = json.Unmarshal(line, &req)
			c.Write([]byte(`{"type":"Update","kind":"Log","message":"noise"}` + "\n"))
			id, _ := json.Marshal(req["id"])
			switch req["op"] {
			case "GetState":
				c.Write([]byte(`{"type":"Response","id":` + string(id) + `,"op":"GetState","value":` + compact(stateJSON) + "}\n"))
			case "Debug":
				v, _ := json.Marshal("ran: " + req["command"].(string))
				c.Write([]byte(`{"type":"Response","id":` + string(id) + `,"op":"Debug","value":` + string(v) + "}\n"))
			}
		}
	}()
	c, err := Dial(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := c.GetState()
	if err != nil || s.Attachment.State != "AttachedFull" {
		t.Fatalf("GetState = %+v, %v", s, err)
	}
	out, err := c.Debug("entries")
	if err != nil || out != "ran: entries" {
		t.Fatalf("Debug = %q, %v", out, err)
	}
}

func compact(s string) string {
	var v any
	_ = json.Unmarshal([]byte(s), &v)
	b, _ := json.Marshal(v)
	return string(b)
}
