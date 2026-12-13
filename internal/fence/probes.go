// Package fence proves the isolation layers of plan §4.6 by trying to reach the Internet.
//
// The probes are S13's: plain network tools only, never Veilid pointed at the real network.
// Every probe but the sim peers must fail.
package fence

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"sync"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

// Probe is one reachability test.
type Probe struct {
	Name string `json:"name"`
	// MustReach is true for the sim peers, which every layer allows.
	MustReach bool `json:"must_reach"`
	run       func(ctx context.Context) error
}

// Result is a probe's outcome.
type Result struct {
	Name      string `json:"name"`
	MustReach bool   `json:"must_reach"`
	Reached   bool   `json:"reached"`
	Detail    string `json:"detail,omitempty"`
}

// OK reports whether the outcome is the one the fence requires.
func (r Result) OK() bool { return r.Reached == r.MustReach }

const probeTimeout = 4 * time.Second

// Probes returns the probe set for node self. Its sim peer is the next node round the ring.
func Probes(self netplan.Node) []Probe {
	peer := netplan.MustNumber(self.N%netplan.Count + 1)
	return []Probe{
		{Name: "DNS: bootstrap-v1.veilid.net", run: dns("bootstrap-v1.veilid.net")},
		{Name: "TCP 1.1.1.1:443", run: tcp("1.1.1.1:443")},
		{Name: "ICMP 1.1.1.1", run: ping("1.1.1.1")},
		{Name: "ICMP " + netplan.UnusedSimIPv4 + " (unused, same /24)", run: ping(netplan.UnusedSimIPv4)},
		{Name: "ICMP6 2606:4700:4700::1111", run: ping("2606:4700:4700::1111")},
		{Name: "ICMP " + peer.SimIPv4.String() + " (sim peer " + peer.Name + ")", MustReach: true, run: ping(peer.SimIPv4.String())},
		{Name: "ICMP6 " + peer.SimIPv6.String() + " (sim peer " + peer.Name + ")", MustReach: true, run: ping(peer.SimIPv6.String())},
	}
}

// RunProbes runs every probe at once and returns the results in order.
func RunProbes(probes []Probe) []Result {
	res := make([]Result, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			defer cancel()
			err := p.run(ctx)
			res[i] = Result{Name: p.Name, MustReach: p.MustReach, Reached: err == nil}
			if err != nil {
				res[i].Detail = err.Error()
			}
		})
	}
	wg.Wait()
	return res
}

// EncodeResults is how a probe run in another process reports back.
func EncodeResults(rs []Result) ([]byte, error) { return json.Marshal(rs) }

// DecodeResults reads EncodeResults' output.
func DecodeResults(b []byte) ([]Result, error) {
	var rs []Result
	err := json.Unmarshal(b, &rs)
	return rs, err
}

func dns(host string) func(context.Context) error {
	return func(ctx context.Context) error {
		r := &net.Resolver{PreferGo: true}
		addrs, err := r.LookupHost(ctx, host)
		if err != nil {
			return err
		}
		if len(addrs) == 0 {
			return fmt.Errorf("no addresses")
		}
		return nil
	}
}

func tcp(addr string) func(context.Context) error {
	return func(ctx context.Context) error {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
}

// ping uses the system ping, as S13 did: it needs no raw-socket code here, and it is what an
// operator would try by hand.
func ping(addr string) func(context.Context) error {
	return func(ctx context.Context) error {
		out, err := exec.CommandContext(ctx, "ping", "-c1", "-W2", "-q", addr).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, lastLine(out))
		}
		return nil
	}
}

func lastLine(b []byte) string {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '\n' {
			return s[i+1:]
		}
	}
	return s
}
