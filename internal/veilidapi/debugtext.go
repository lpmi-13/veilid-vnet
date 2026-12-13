package veilidapi

import (
	"regexp"
	"strconv"
	"strings"
)

// RoutingCounts are the routing table's entry counts for one routing domain, by state, as
// the "entries" debug command prints them:
//
//	PUB: VLD0(total:{any=4, ...} / maybe_live:{any=4, ...} / live:{any=4, ...} / ...)
type RoutingCounts map[string]int

var (
	entriesDomainRE = regexp.MustCompile(`(?m)^\s*(PUB|LOC):\s*(.*)$`)
	entriesStateRE  = regexp.MustCompile(`(\w+):\{any=(\d+)`)
)

// ParseEntries reads the per-domain counts from the "entries" output. Domains with "None"
// are left out.
func ParseEntries(text string) map[string]RoutingCounts {
	out := map[string]RoutingCounts{}
	for _, m := range entriesDomainRE.FindAllStringSubmatch(text, -1) {
		domain := map[string]string{"PUB": "PublicInternet", "LOC": "LocalNetwork"}[m[1]]
		rc := RoutingCounts{}
		for _, s := range entriesStateRE.FindAllStringSubmatch(m[2], -1) {
			n, _ := strconv.Atoi(s[2])
			rc[s[1]] = n
		}
		if len(rc) > 0 {
			out[domain] = rc
		}
	}
	return out
}

// TransportHealth is one line of "transport stats":
//
//	TCP/IPV4=healthy n:30 peers:4 sent:30 failed:0 timeout:0 skipped:0 last:3.981s
type TransportHealth struct {
	Domain, Transport, Verdict   string
	Samples, Peers, Sent, Failed int
	Timeout, Skipped             int
}

// Score maps the verdict to a number for graphs: 1 healthy, 0 unknown, -1 suppressed.
func (t TransportHealth) Score() float64 {
	switch {
	case t.Verdict == "healthy":
		return 1
	case strings.HasPrefix(t.Verdict, "suppressed"):
		return -1
	}
	return 0
}

var (
	transportDomainRE = regexp.MustCompile(`^\[(\w+)\]`)
	transportLineRE   = regexp.MustCompile(`([A-Z]+/IPV[46])=([a-z]+(?:\([a-z ]+\))?) n:(\d+) peers:(\d+) sent:(\d+) failed:(\d+) timeout:(\d+) skipped:(\d+)`)
	transportOffRE    = regexp.MustCompile(`(?m)^disabled:\s*(.*)$`)
)

// ParseTransportStats reads "transport stats": each transport's verdict per routing domain,
// and the transports disabled with "transport disable".
func ParseTransportStats(text string) (health []TransportHealth, disabled []string) {
	domain := ""
	for line := range strings.SplitSeq(text, "\n") {
		if m := transportDomainRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			domain = m[1]
		}
		for _, m := range transportLineRE.FindAllStringSubmatch(line, -1) {
			n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
			health = append(health, TransportHealth{
				Domain: domain, Transport: m[1], Verdict: m[2],
				Samples: n(3), Peers: n(4), Sent: n(5), Failed: n(6), Timeout: n(7), Skipped: n(8),
			})
		}
	}
	if m := transportOffRE.FindStringSubmatch(text); m != nil && !strings.Contains(m[1], "(none)") {
		for _, f := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' }) {
			if f != "" {
				disabled = append(disabled, f)
			}
		}
	}
	return health, disabled
}
