// Package netplan holds the fixed address plan of the five-VM network (plan §4.1).
//
// Each VM is veilid-0N, N = 1..5. It keeps its platform address 172.16.0.(N+1) and gets
// two sim addresses on eth0: 170.64.0.1N/24 and 2a03:b0c0:0:N00::1/48. Each node sits in
// its own IPv6 /56, because Veilid bans and limits IPv6 by /56 (plan §3, S15 and S16).
package netplan

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	// Count is the number of VMs, and so of nodes. Five is also the smallest network
	// Veilid accepts as working (plan §3).
	Count = 5
	// VeilidPort is the port every transport listens on.
	VeilidPort = 5150
	// KeyServePort is where veilid-01 serves the network key on the playground network.
	KeyServePort = 9151
	// ExporterPort is where vnet-exporter listens on each VM's platform address.
	ExporterPort = 9150
	// Interface is the VM's only network interface.
	Interface = "eth0"
	// IPv6Gateway is the default route's next hop. Nothing holds it: Veilid only needs a
	// route to exist before it will treat IPv6 as usable (plan §3).
	IPv6Gateway = "2a03:b0c0::1"
	// UnusedSimIPv4 is an address in the sim range that no VM holds. Probes to it must fail.
	UnusedSimIPv4 = "170.64.0.50"
)

// PlatformSubnet is the playground network the five VMs share.
var PlatformSubnet = netip.MustParsePrefix("172.16.0.0/24")

// Node is one VM and the Veilid node on it.
type Node struct {
	N        int
	Name     string
	Platform netip.Addr
	SimIPv4  netip.Addr
	SimIPv6  netip.Addr
}

// ByNumber returns the node numbered n (1..5).
func ByNumber(n int) (Node, error) {
	if n < 1 || n > Count {
		return Node{}, fmt.Errorf("no node %d: the network has nodes 1 to %d", n, Count)
	}
	return Node{
		N:        n,
		Name:     fmt.Sprintf("veilid-%02d", n),
		Platform: netip.AddrFrom4([4]byte{172, 16, 0, byte(n + 1)}),
		SimIPv4:  netip.AddrFrom4([4]byte{170, 64, 0, byte(10 + n)}),
		SimIPv6:  netip.MustParseAddr(fmt.Sprintf("2a03:b0c0:0:%d00::1", n)),
	}, nil
}

// MustNumber is ByNumber for numbers known to be valid.
func MustNumber(n int) Node {
	node, err := ByNumber(n)
	if err != nil {
		panic(err)
	}
	return node
}

// All returns the five nodes in order.
func All() []Node {
	nodes := make([]Node, 0, Count)
	for n := 1; n <= Count; n++ {
		nodes = append(nodes, MustNumber(n))
	}
	return nodes
}

var hostnameRE = regexp.MustCompile(`^veilid-0([1-5])$`)

// FromHostname maps a VM's hostname (its machine name) to its node.
func FromHostname(h string) (Node, error) {
	h = strings.TrimSpace(strings.SplitN(h, ".", 2)[0])
	m := hostnameRE.FindStringSubmatch(h)
	if m == nil {
		return Node{}, fmt.Errorf("hostname %q is not veilid-01 to veilid-05", h)
	}
	n, _ := strconv.Atoi(m[1])
	return ByNumber(n)
}

// Self returns this VM's node, from its hostname. VNET_HOSTNAME overrides it for tests.
func Self() (Node, error) {
	if h := os.Getenv("VNET_HOSTNAME"); h != "" {
		return FromHostname(h)
	}
	h, err := os.Hostname()
	if err != nil {
		return Node{}, err
	}
	return FromHostname(h)
}

// IsBootstrap reports whether this node is the network's only bootstrap.
func (n Node) IsBootstrap() bool { return n.N == 1 }

// SimIPv4CIDR is the address and prefix added to eth0.
func (n Node) SimIPv4CIDR() string { return n.SimIPv4.String() + "/24" }

// SimIPv6CIDR is the address and prefix added to eth0. The /48 keeps all five on-link.
func (n Node) SimIPv6CIDR() string { return n.SimIPv6.String() + "/48" }

// SimIPv6Prefix is the node's own /56, the unit Veilid bans IPv6 by.
func (n Node) SimIPv6Prefix() netip.Prefix { return netip.PrefixFrom(n.SimIPv6, 56).Masked() }

// Bootstrap is the node every other node bootstraps from.
func Bootstrap() Node { return MustNumber(1) }

// ByAddr maps a sim or platform address to its node. A sim IPv6 address matches anywhere in
// the node's /56.
func ByAddr(a netip.Addr) (Node, bool) {
	a = a.Unmap()
	for _, n := range All() {
		if a == n.SimIPv4 || a == n.Platform || n.SimIPv6Prefix().Contains(a) {
			return n, true
		}
	}
	return Node{}, false
}

// ByAddrString is ByAddr for a textual address.
func ByAddrString(s string) (Node, bool) {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return Node{}, false
	}
	return ByAddr(a)
}

// FenceAllow is the layer-1 allow list: loopback plus exactly the five sim addresses
// (plan §4.2 step 4, §4.6). Every unit that runs veilid-server carries it.
func FenceAllow() []netip.Prefix {
	p := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
	for _, n := range All() {
		p = append(p, netip.PrefixFrom(n.SimIPv4, 32))
	}
	for _, n := range All() {
		p = append(p, netip.PrefixFrom(n.SimIPv6, 128))
	}
	return p
}

// FenceAllowString is FenceAllow as systemd's IPAddressAllow= value.
func FenceAllowString() string {
	var s []string
	for _, p := range FenceAllow() {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}
