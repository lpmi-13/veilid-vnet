package fence

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

// Check is one named pass/fail line of the report.
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Report is the whole fence check.
type Report struct {
	Node   netplan.Node
	Layer2 []Result // a root process outside any unit: only the VM-wide policy applies
	Layer1 []Result // the node's IP filter alone: the policy is lifted for that one probe
	Checks []Check  // unit properties, the policy's presence, the network key
}

// OK reports whether every layer holds.
func (r Report) OK() bool {
	if len(r.Layer1) == 0 || len(r.Layer2) == 0 {
		return false
	}
	for _, rs := range [][]Result{r.Layer1, r.Layer2} {
		for _, x := range rs {
			if !x.OK() {
				return false
			}
		}
	}
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return true
}

// Leaked reports whether a probe that must be blocked got through on either layer. Other
// failures can be early-boot timing (a sim peer not up yet), but this one never is.
func (r Report) Leaked() bool {
	for _, rs := range [][]Result{r.Layer1, r.Layer2} {
		for _, x := range rs {
			if x.Reached && !x.MustReach {
				return true
			}
		}
	}
	return false
}

// Print writes the report for a person.
func (r Report) Print(w io.Writer) {
	fmt.Fprintf(w, "fence-check on %s\n", r.Node.Name)
	section := func(title string, rs []Result) {
		fmt.Fprintf(w, "  %s\n", title)
		if len(rs) == 0 {
			fmt.Fprintf(w, "    FAIL  no probe results\n")
		}
		for _, x := range rs {
			word := "blocked"
			if x.Reached {
				word = "reached"
			}
			mark := "ok  "
			if !x.OK() {
				mark = "FAIL"
			}
			fmt.Fprintf(w, "    %s  %-8s %s\n", mark, word, x.Name)
		}
	}
	section("layer 2: the VM-wide egress policy (a root process outside any unit)", r.Layer2)
	section("layer 1: veilid.service's IP filter alone (the policy lifted for this probe only)", r.Layer1)
	fmt.Fprintf(w, "  configuration\n")
	for _, c := range r.Checks {
		mark := "ok  "
		if !c.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(w, "    %s  %s", mark, c.Name)
		if c.Detail != "" {
			fmt.Fprintf(w, ": %s", c.Detail)
		}
		fmt.Fprintln(w)
	}
	if r.OK() {
		fmt.Fprintln(w, "the fence holds")
	} else {
		fmt.Fprintln(w, "THE FENCE DOES NOT HOLD")
	}
}

// Run performs the whole check. vnetBin is this program, which the layer-1 probe re-runs
// inside a transient unit. The two layers run at the same time: the layer-1 exemption
// matches only the transient unit's cgroup, so it never reaches the layer-2 probes. A
// blocked probe waits out its timeout, so this halves the check (8 s to 4 s).
func Run(self netplan.Node, vnetBin string) Report {
	r := Report{Node: self}
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Layer1, err = runLayer1(vnetBin)
	}()
	r.Layer2 = RunProbes(Probes(self))
	<-done
	if err != nil {
		r.Checks = append(r.Checks, Check{Name: "layer-1 probe ran", Detail: err.Error()})
	}
	r.Checks = append(r.Checks, policyCheck())
	units := []string{"veilid.service"}
	if self.IsBootstrap() {
		units = append(units, "vnet-ceremony.service")
	}
	for _, u := range units {
		r.Checks = append(r.Checks, unitCheck(u))
	}
	r.Checks = append(r.Checks, netKeyCheck())
	return r
}

// The chain of table inet vnet_egress that the policy lives in (playground/nftables/egress.nft).
const egressChain = "out"

func policyCheck() Check {
	c := Check{Name: "the VM-wide egress policy is loaded with policy drop"}
	out, err := exec.Command("nft", "list", "chain", "inet", "vnet_egress", egressChain).CombinedOutput()
	if err != nil {
		c.Detail = strings.TrimSpace(string(out))
		return c
	}
	c.OK = regexp.MustCompile(`hook output priority [^;]+; policy drop;`).Match(out)
	if !c.OK {
		c.Detail = "the chain's policy is not drop"
	}
	return c
}

func unitCheck(unit string) Check {
	c := Check{Name: unit + " carries IPAddressDeny=any and allows only loopback and the five sim addresses"}
	deny, err1 := systemctlShow(unit, "IPAddressDeny")
	allow, err2 := systemctlShow(unit, "IPAddressAllow")
	if err1 != nil || err2 != nil {
		c.Detail = fmt.Sprint(err1, err2)
		return c
	}
	if d := parsePrefixes(deny); !d["0.0.0.0/0"] || !d["::/0"] {
		c.Detail = "IPAddressDeny is " + deny
		return c
	}
	want := map[string]bool{}
	for _, p := range netplan.FenceAllow() {
		want[p.String()] = true
	}
	got := parsePrefixes(allow)
	var extra, missing []string
	for p := range got {
		if !want[p] {
			extra = append(extra, p)
		}
	}
	for p := range want {
		if !got[p] {
			missing = append(missing, p)
		}
	}
	if len(extra)+len(missing) > 0 {
		c.Detail = fmt.Sprintf("IPAddressAllow differs: extra %v, missing %v", extra, missing)
		return c
	}
	c.OK = true
	return c
}

func systemctlShow(unit, prop string) (string, error) {
	out, err := exec.Command("systemctl", "show", "-P", prop, unit).Output()
	return strings.TrimSpace(string(out)), err
}

// parsePrefixes reads systemd's address list. "any" is both families' default routes.
func parsePrefixes(s string) map[string]bool {
	m := map[string]bool{}
	for f := range strings.FieldsSeq(s) {
		if f == "any" {
			m["0.0.0.0/0"], m["::/0"] = true, true
			continue
		}
		if !strings.Contains(f, "/") {
			if a, err := netip.ParseAddr(f); err == nil {
				m[netip.PrefixFrom(a, a.BitLen()).String()] = true
			}
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			m[p.Masked().String()] = true
		}
	}
	return m
}

func netKeyCheck() Check {
	c := Check{Name: fmt.Sprintf("layer 3: the node's network_key_password is %d characters", config.NetKeyLen)}
	b, err := os.ReadFile(config.ConfigFile)
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	k, ok := config.RenderedNetworkKey(string(b))
	switch {
	case !ok:
		c.Detail = "the rendered config has no network key"
	case len(k) != config.NetKeyLen:
		c.Detail = fmt.Sprintf("it is %d characters", len(k))
	default:
		c.OK = true
	}
	return c
}

// runLayer1 runs the probes inside a transient unit that carries veilid.service's IP
// properties. To test that filter on its own, the egress policy gets one extra rule for the
// probe's cgroup alone, inserted once the unit exists and deleted as soon as it finishes.
// The probe waits for the rule before it starts.
func runLayer1(vnetBin string) ([]Result, error) {
	unit := fmt.Sprintf("vnet-fence-l1-%d", os.Getpid())
	gate := filepath.Join(config.RunDir, unit+".go")
	_ = os.MkdirAll(config.RunDir, 0o755)
	defer os.Remove(gate)

	var out, errb bytes.Buffer
	cmd := exec.Command("systemd-run", "--quiet", "--wait", "--pipe", "--collect",
		"--unit", unit,
		"-p", "IPAddressDeny=any",
		"-p", "IPAddressAllow="+netplan.FenceAllowString(),
		vnetBin, "fence-check", "--probe", "--hold", gate)
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	cg := "/sys/fs/cgroup/system.slice/" + unit + ".service"
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := os.Stat(cg); err == nil {
			break
		}
		// systemd-run fails at once when it can't start the unit. For example, its --wait
		// needs D-Bus, which early boot doesn't have yet.
		select {
		case werr := <-done:
			return nil, fmt.Errorf("the probe unit didn't start: %v: %s", werr, strings.TrimSpace(errb.String()))
		default:
		}
		if time.Now().After(deadline) {
			_ = os.WriteFile(gate, nil, 0o644) // let the probe finish
			<-done
			return nil, fmt.Errorf("the probe unit's cgroup %s never appeared", cg)
		}
		time.Sleep(20 * time.Millisecond)
	}
	handle, err := exemptCgroup("system.slice/" + unit + ".service")
	if handle != "" {
		defer exec.Command("nft", "delete", "rule", "inet", "vnet_egress", egressChain, "handle", handle).Run()
	}
	_ = os.WriteFile(gate, nil, 0o644)
	werr := <-done
	if err != nil {
		return nil, fmt.Errorf("couldn't lift the egress policy for the probe alone: %v", err)
	}
	if werr != nil {
		return nil, fmt.Errorf("the probe unit failed: %v: %s", werr, strings.TrimSpace(errb.String()))
	}
	return DecodeResults(out.Bytes())
}

var handleRE = regexp.MustCompile(`# handle (\d+)`)

func exemptCgroup(path string) (string, error) {
	out, err := exec.Command("nft", "--echo", "--handle", "insert", "rule", "inet", "vnet_egress", egressChain,
		"socket", "cgroupv2", "level", "2", fmt.Sprintf("%q", path), "accept",
		"comment", `"vnet fence-check: layer-1 probe only"`).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	m := handleRE.FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("nft printed no rule handle: %s", out)
	}
	return string(m[1]), nil
}

// Hold waits for the gate file, which runLayer1 makes once the exemption is in place.
func Hold(gate string) error {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(gate); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("no go-ahead at %s", gate)
}
