// Package flows reads the kernel's per-peer flow counters (plan §4.4.3): the nftables
// dynamic sets in table inet vnet_flows, keyed on the peer's sim address and the protocol.
package flows

import (
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

// Flow is one counter: traffic with one peer over one protocol, one way.
type Flow struct {
	Peer    string // VM name, or the address if it isn't one of the five
	Addr    string
	Proto   string // tcp, udp, icmp, ipv6-icmp...
	Dir     string // "in" (from the peer) or "out" (to it)
	Packets uint64
	Bytes   uint64
}

// Sets are the four counter sets and the direction each counts.
var Sets = map[string]string{
	"peers_in4": "in", "peers_in6": "in",
	"peers_out4": "out", "peers_out6": "out",
}

// Read lists every counter in the four sets.
func Read() ([]Flow, error) {
	var all []Flow
	for set, dir := range Sets {
		out, err := exec.Command("nft", "-j", "list", "set", "inet", "vnet_flows", set).Output()
		if err != nil {
			return all, fmt.Errorf("nft list set %s: %w", set, err)
		}
		fs, err := Parse(out, dir)
		if err != nil {
			return all, fmt.Errorf("set %s: %w", set, err)
		}
		all = append(all, fs...)
	}
	return all, nil
}

type nftJSON struct {
	Nftables []struct {
		Set *struct {
			Elem []struct {
				Elem struct {
					Val struct {
						Concat []any `json:"concat"`
					} `json:"val"`
					Counter struct {
						Packets uint64 `json:"packets"`
						Bytes   uint64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			} `json:"elem"`
		} `json:"set"`
	} `json:"nftables"`
}

// Parse reads one set's JSON listing.
func Parse(b []byte, dir string) ([]Flow, error) {
	var doc nftJSON
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var fs []Flow
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, e := range item.Set.Elem {
			c := e.Elem.Val.Concat
			if len(c) != 2 {
				continue
			}
			addr, _ := c[0].(string)
			proto := fmt.Sprint(c[1])
			peer := addr
			if n, ok := netplan.ByAddrString(addr); ok {
				peer = n.Name
			}
			fs = append(fs, Flow{Peer: peer, Addr: addr, Proto: proto, Dir: dir,
				Packets: e.Elem.Counter.Packets, Bytes: e.Elem.Counter.Bytes})
		}
	}
	return fs, nil
}
