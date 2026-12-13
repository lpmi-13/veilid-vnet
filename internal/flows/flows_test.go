package flows

import "testing"

// From veilid-02 on the milestone-1 bench (trimmed).
const setJSON = `{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "peers_in4", "table": "vnet_flows", "type": ["ipv4_addr", "inet_proto"], "handle": 3, "size": 256, "flags": ["dynamic"], "elem": [{"elem": {"val": {"concat": ["170.64.0.11", "icmp"]}, "counter": {"packets": 6, "bytes": 504}}}, {"elem": {"val": {"concat": ["170.64.0.11", "tcp"]}, "counter": {"packets": 3291, "bytes": 2147031}}}, {"elem": {"val": {"concat": ["170.64.0.13", "udp"]}, "counter": {"packets": 590, "bytes": 1150873}}}]}}]}`

func TestParse(t *testing.T) {
	fs, err := Parse([]byte(setJSON), "in")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("flows = %+v", fs)
	}
	if f := fs[1]; f.Peer != "veilid-01" || f.Proto != "tcp" || f.Dir != "in" || f.Packets != 3291 || f.Bytes != 2147031 {
		t.Errorf("flow = %+v", f)
	}
	if f := fs[2]; f.Peer != "veilid-03" || f.Proto != "udp" {
		t.Errorf("flow = %+v", f)
	}
}

func TestParseEmptySet(t *testing.T) {
	fs, err := Parse([]byte(`{"nftables": [{"metainfo": {}}, {"set": {"name": "peers_in6"}}]}`), "in")
	if err != nil || len(fs) != 0 {
		t.Errorf("empty set = %v, %v", fs, err)
	}
}
