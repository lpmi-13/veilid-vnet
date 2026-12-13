package fence

import "testing"

func TestLeaked(t *testing.T) {
	blocked := Result{Name: "TCP 1.1.1.1:443"}
	peerUp := Result{Name: "ICMP sim peer", MustReach: true, Reached: true}
	peerDown := Result{Name: "ICMP sim peer", MustReach: true}
	leak := Result{Name: "TCP 1.1.1.1:443", Reached: true}

	for _, c := range []struct {
		name           string
		r              Report
		ok, wantLeaked bool
	}{
		{"holds", Report{Layer1: []Result{blocked, peerUp}, Layer2: []Result{blocked, peerUp}}, true, false},
		// Early boot: the sim peer isn't up yet. That fails the check but is no leak.
		{"peer not up", Report{Layer1: []Result{blocked, peerDown}, Layer2: []Result{blocked, peerUp}}, false, false},
		{"layer 2 leaks", Report{Layer1: []Result{blocked, peerUp}, Layer2: []Result{leak, peerUp}}, false, true},
		{"layer 1 leaks", Report{Layer1: []Result{leak, peerUp}, Layer2: []Result{blocked, peerUp}}, false, true},
	} {
		if got := c.r.OK(); got != c.ok {
			t.Errorf("%s: OK() = %v, want %v", c.name, got, c.ok)
		}
		if got := c.r.Leaked(); got != c.wantLeaked {
			t.Errorf("%s: Leaked() = %v, want %v", c.name, got, c.wantLeaked)
		}
	}
}
