package netplan

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPlan(t *testing.T) {
	want := []struct{ name, platform, v4, v6 string }{
		{"veilid-01", "172.16.0.2", "170.64.0.11", "2a03:b0c0:0:100::1"},
		{"veilid-02", "172.16.0.3", "170.64.0.12", "2a03:b0c0:0:200::1"},
		{"veilid-03", "172.16.0.4", "170.64.0.13", "2a03:b0c0:0:300::1"},
		{"veilid-04", "172.16.0.5", "170.64.0.14", "2a03:b0c0:0:400::1"},
		{"veilid-05", "172.16.0.6", "170.64.0.15", "2a03:b0c0:0:500::1"},
	}
	for i, n := range All() {
		w := want[i]
		if n.Name != w.name || n.Platform.String() != w.platform || n.SimIPv4.String() != w.v4 || n.SimIPv6.String() != w.v6 {
			t.Errorf("node %d = %s %s %s %s, want %v", n.N, n.Name, n.Platform, n.SimIPv4, n.SimIPv6, w)
		}
	}
	if got := MustNumber(3).SimIPv6Prefix().String(); got != "2a03:b0c0:0:300::/56" {
		t.Errorf("prefix = %s", got)
	}
}

func TestFromHostname(t *testing.T) {
	for _, h := range []string{"veilid-03", "veilid-03.local\n"} {
		n, err := FromHostname(h)
		if err != nil || n.N != 3 {
			t.Errorf("FromHostname(%q) = %v, %v", h, n.N, err)
		}
	}
	for _, h := range []string{"veilid-06", "veilid-3", "node-01", ""} {
		if _, err := FromHostname(h); err == nil {
			t.Errorf("FromHostname(%q) accepted", h)
		}
	}
}

func TestByAddr(t *testing.T) {
	cases := map[string]int{
		"170.64.0.12":           2,
		"172.16.0.6":            5,
		"[2a03:b0c0:0:400::1]":  4,
		"2a03:b0c0:0:4ff::9":    4, // anywhere in the /56
		"::ffff:170.64.0.11":    1,
		"170.64.0.50":           0,
		"2a03:b0c0:0:600::1":    0,
		"1.1.1.1":               0,
		"not an address at all": 0,
	}
	for s, want := range cases {
		n, ok := ByAddrString(s)
		if (want == 0) == ok || (ok && n.N != want) {
			t.Errorf("ByAddrString(%q) = %d %v, want %d", s, n.N, ok, want)
		}
	}
}

func TestFenceAllow(t *testing.T) {
	s := FenceAllowString()
	for _, want := range []string{"127.0.0.0/8", "::1/128", "170.64.0.11/32", "170.64.0.15/32", "2a03:b0c0:0:100::1/128", "2a03:b0c0:0:500::1/128"} {
		if !strings.Contains(s, want) {
			t.Errorf("allow list %q lacks %s", s, want)
		}
	}
	if n := len(FenceAllow()); n != 12 {
		t.Errorf("allow list has %d entries, want 12", n)
	}
	for _, p := range FenceAllow() {
		if p.Contains(netip.MustParseAddr("170.64.0.50")) {
			t.Errorf("allow list covers the unused address via %s", p)
		}
	}
}
