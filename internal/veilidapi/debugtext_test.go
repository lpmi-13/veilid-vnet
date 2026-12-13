package veilidapi

import "testing"

// Captured from veilid-04 and veilid-02 on the milestone-1 bench.
const entriesText = `Entries: 4
  PUB: VLD0(total:{any=4, connectivity=4, distance_metric=4} / maybe_live:{any=4, connectivity=4, distance_metric=4} / live:{any=4, connectivity=4, distance_metric=4} / live_external:{any=4, connectivity=4, distance_metric=4} / responsive:{any=4, connectivity=4, distance_metric=4})
  LOC: None
   Live:
VLD0 Bucket #0:
    VLD0:jv01I3z31OoIWEd2vAknvUcSM8tAyuRFcsNkknrYLMQ [RELIBL][r-] 5.612ms slow | 1.186ms avg`

const transportText = `[PublicInternet]
  TCP/IPV4=healthy n:30 peers:4 sent:30 failed:0 timeout:0 skipped:0 last:3.981s
  UDP/IPV4=suppressed(canary due) n:28 peers:4 sent:28 failed:3 timeout:1 skipped:2 last:3.982s
disabled: udp/ipv4, udp/ipv6
`

func TestParseEntries(t *testing.T) {
	got := ParseEntries(entriesText)
	pub := got["PublicInternet"]
	if pub == nil || pub["total"] != 4 || pub["live"] != 4 || pub["responsive"] != 4 || pub["maybe_live"] != 4 {
		t.Fatalf("PublicInternet = %v", pub)
	}
	if _, ok := got["LocalNetwork"]; ok {
		t.Errorf("LocalNetwork None should be left out: %v", got)
	}
}

func TestParseTransportStats(t *testing.T) {
	h, off := ParseTransportStats(transportText)
	if len(h) != 2 {
		t.Fatalf("health = %+v", h)
	}
	if h[0].Transport != "TCP/IPV4" || h[0].Domain != "PublicInternet" || h[0].Score() != 1 || h[0].Sent != 30 {
		t.Errorf("first = %+v", h[0])
	}
	if h[1].Verdict != "suppressed(canary due)" || h[1].Score() != -1 || h[1].Failed != 3 || h[1].Timeout != 1 {
		t.Errorf("second = %+v", h[1])
	}
	if len(off) != 2 || off[0] != "udp/ipv4" {
		t.Errorf("disabled = %v", off)
	}
	if _, off := ParseTransportStats("disabled: (none)\n"); off != nil {
		t.Errorf("none parsed as %v", off)
	}
}
