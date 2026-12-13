package main

// Veilid's own view (plan §4.4.1): status, names, ready, fence-check, logs.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/fence"
	"github.com/lpmi-13/veilid-vnet/internal/names"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
	"github.com/lpmi-13/veilid-vnet/internal/veilidapi"
)

func dialNode() (*veilidapi.Client, error) {
	if _, err := os.Stat(veilidapi.DefaultSocket); err != nil {
		return nil, fmt.Errorf("%w: no socket at %s (systemctl status veilid)", veilidapi.ErrNotRunning, veilidapi.DefaultSocket)
	}
	return veilidapi.Dial(veilidapi.DefaultSocket, 30*time.Second)
}

func cmdStatus(args []string) error {
	fs := flags("status", "[--all] [--json]")
	all := fs.Bool("all", false, "ask every VM's exporter, not just this node (milestone 3)")
	asJSON := fs.Bool("json", false, "print this node's GetState as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if *all {
		return statusAll(os.Stdout)
	}
	c, err := dialNode()
	if err != nil {
		return err
	}
	defer c.Close()
	if *asJSON {
		v, err := c.Call("GetState", nil)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(append(v, '\n'))
		return err
	}
	m, s, err := names.Refresh(self, c)
	if err != nil {
		return err
	}
	printStatus(os.Stdout, self.Name, s, m)
	return nil
}

func printStatus(w io.Writer, vm string, s *veilidapi.State, m *names.Map) {
	a := s.Attachment
	ready := "not ready"
	if a.PublicInternetReady {
		ready = "ready"
	}
	uptime := a.Uptime.Duration().Round(time.Second)
	fmt.Fprintf(w, "%s  %s  public internet: %s  peers: %d live, %d reliable  ↓ %s/s ↑ %s/s  up %s\n",
		vm, a.State, ready, a.LivePeerCount, a.ReliablePeerCount,
		human(uint64(s.Network.BpsDown)), human(uint64(s.Network.BpsUp)), uptime)
	for _, id := range s.Network.NodeIDs {
		fmt.Fprintf(w, "node id  %s\n", id)
	}
	if len(s.Network.Peers) == 0 {
		fmt.Fprintln(w, "\nno peers yet")
		return
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tNODE ID\tTRANSPORT\tADDRESS\tLATENCY (avg)\t↓ TOTAL\t↑ TOTAL")
	peers := append([]veilidapi.Peer(nil), s.Network.Peers...)
	sort.Slice(peers, func(i, j int) bool { return peerName(m, peers[i]) < peerName(m, peers[j]) })
	for _, p := range peers {
		proto, host, port, err := veilidapi.PeerAddr(p.PeerAddress)
		addr := p.PeerAddress
		if err == nil {
			addr = netip.AddrPortFrom(netip.MustParseAddr(host), mustPort(port)).String()
		}
		lat := "-"
		if p.PeerStats.Latency != nil {
			lat = fmtLatency(p.PeerStats.Latency.Average.Duration())
		}
		id := ""
		if len(p.NodeIDs) > 0 {
			id = p.NodeIDs[0]
			if len(id) > 17 {
				id = id[:17] + "…"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", peerName(m, p), id, proto, addr, lat,
			human(uint64(p.PeerStats.Transfer.Down.Total)), human(uint64(p.PeerStats.Transfer.Up.Total)))
	}
	tw.Flush()
}

func mustPort(s string) uint16 {
	var p uint16
	fmt.Sscan(s, &p)
	return p
}

func peerName(m *names.Map, p veilidapi.Peer) string {
	if len(p.NodeIDs) > 0 && m.Known(p.NodeIDs[0]) {
		return m.VM(p.NodeIDs[0])
	}
	if _, host, _, err := veilidapi.PeerAddr(p.PeerAddress); err == nil {
		if n, ok := netplan.ByAddrString(host); ok {
			return n.Name
		}
	}
	if len(p.NodeIDs) > 0 {
		return "? " + names.Short(p.NodeIDs[0])
	}
	return "?"
}

func fmtLatency(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%d µs", d.Microseconds())
	}
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}

// statusAll asks each VM's exporter for its node's state (milestone 3).
func statusAll(w io.Writer) error {
	client := &http.Client{Timeout: 5 * time.Second}
	failed := 0
	for i, n := range netplan.All() {
		if i > 0 {
			fmt.Fprintln(w)
		}
		url := fmt.Sprintf("http://%s/state", netip.AddrPortFrom(n.Platform, netplan.ExporterPort))
		resp, err := client.Get(url)
		if err != nil {
			fmt.Fprintf(w, "%s  no answer from its exporter: %v\n", n.Name, err)
			failed++
			continue
		}
		var st struct {
			State *veilidapi.State              `json:"state"`
			Names []struct{ NodeID, VM string } `json:"names"`
			Error string                        `json:"error"`
		}
		err = json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if err != nil || st.State == nil {
			fmt.Fprintf(w, "%s  no state: %v %s\n", n.Name, err, st.Error)
			failed++
			continue
		}
		m, _ := names.Read(config.NodesFile)
		printStatus(w, n.Name, st.State, m)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d VMs didn't answer", failed, netplan.Count)
	}
	return nil
}

func cmdNames(args []string) error {
	fs := flags("names", "[--key] [--timeout 30s]")
	key := fs.Bool("key", false, "also recover the network key's XOR bytes from one captured envelope")
	timeout := fs.Duration("timeout", 30*time.Second, "how long --key listens for an envelope")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	c, err := dialNode()
	if err != nil {
		return err
	}
	defer c.Close()
	m, _, err := names.Refresh(self, c)
	if err != nil {
		return err
	}
	fmt.Printf("%s: %s\n", config.NodesFile, plural(m.Len(), "node", "nodes"))
	for _, e := range m.Entries() {
		fmt.Printf("  %-10s %s\n", e.VM, e.NodeID)
	}
	if *key {
		return recoverKey(self, m, *timeout)
	}
	return nil
}

// cmdID prints one VM's node ID from the name map, refreshing the map from this node when
// the VM isn't in it yet.
func cmdID(args []string) error {
	fs := flags("id", "<vm>")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitCode(2)
	}
	arg := fs.Arg(0)
	if n, err := strconv.Atoi(arg); err == nil {
		arg = fmt.Sprintf("veilid-%02d", n)
	}
	node, err := netplan.FromHostname(arg)
	if err != nil {
		return err
	}
	vm := node.Name
	if m, err := names.Read(config.NodesFile); err == nil {
		if e, ok := m.IDOf(vm); ok {
			fmt.Println(e.NodeID)
			return nil
		}
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	c, err := dialNode()
	if err != nil {
		return err
	}
	defer c.Close()
	m, _, err := names.Refresh(self, c)
	if err != nil {
		return err
	}
	e, ok := m.IDOf(vm)
	if !ok {
		return fmt.Errorf("this node doesn't know %s yet: it isn't among its peers", vm)
	}
	fmt.Println(e.NodeID)
	return nil
}

func cmdReady(args []string) error {
	fs := flags("ready", "[--peers 4] [--no-fence] [--wait 0]")
	want := fs.Int("peers", netplan.Count-1, "live peers needed")
	noFence := fs.Bool("no-fence", false, "skip the fence check")
	wait := fs.Duration("wait", 0, "keep checking for this long, until ready (0: check once)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(*wait)

	// The fence check takes about 4 s, most of it blocked probes waiting out their
	// timeouts. With --wait it starts as soon as the fence is in place and runs while the
	// node attaches, so it isn't added to the time the network takes to be ready. Every
	// exit below waits for it: its layer-1 probe holds a temporary nftables rule that only
	// the finished check removes.
	var fenceDone chan fence.Report
	if !*noFence && *wait > 0 {
		fenceDone = make(chan fence.Report, 1)
		go func() { fenceDone <- fenceOnceSetUp(self, deadline) }()
	}

	var line string
	for {
		var ok bool
		var why string
		line, ok, why = nodeReady(self, *want)
		if ok {
			break
		}
		if *wait <= 0 || time.Now().After(deadline) {
			if *wait > 0 {
				fmt.Printf("not ready after %s: %s\n", *wait, why)
				if fenceDone != nil {
					<-fenceDone
				}
			} else {
				fmt.Printf("not ready: %s\n", why)
			}
			return exitCode(1)
		}
		time.Sleep(200 * time.Millisecond)
	}
	fmt.Println(line)
	if *noFence {
		return nil
	}
	var r fence.Report
	if fenceDone != nil {
		r = <-fenceDone
	} else {
		r = fence.Run(self, selfExe())
	}
	r.Print(os.Stdout)
	if !r.OK() {
		return exitCode(1)
	}
	fmt.Println("network ready")
	return nil
}

// nodeReady asks this VM's node whether it is ready with want live peers. It returns the
// line to print when it is, and the reason when it isn't.
func nodeReady(self netplan.Node, want int) (line string, ok bool, why string) {
	if _, err := os.Stat(veilidapi.DefaultSocket); err != nil {
		return "", false, fmt.Sprintf("no socket at %s (systemctl status veilid)", veilidapi.DefaultSocket)
	}
	c, err := veilidapi.Dial(veilidapi.DefaultSocket, 5*time.Second)
	if err != nil {
		return "", false, err.Error()
	}
	m, s, err := names.Refresh(self, c)
	c.Close()
	if err != nil {
		return "", false, err.Error()
	}
	if ok, why := s.Ready(want); !ok {
		return "", false, why
	}
	var peers []string
	for _, p := range s.Network.Peers {
		peers = append(peers, peerName(m, p))
	}
	sort.Strings(peers)
	return fmt.Sprintf("%s is AttachedFull and publicly ready, with %d live peers (%s)",
		self.Name, s.Attachment.LivePeerCount, strings.Join(peers, ", ")), true, ""
}

// fenceOnceSetUp waits until this VM's fence is in place (vnet-net.service has loaded the
// egress policy and the sim addresses, and the node's config is rendered), then runs the
// fence check. A failed check is run again until the deadline, unless a probe that must be
// blocked got through: that is a leak, and it fails at once.
// active reports whether a unit is active. systemctl is-active with several units succeeds
// when any one of them is, so it takes one unit at a time.
func active(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func fenceOnceSetUp(self netplan.Node, deadline time.Time) fence.Report {
	// The layer-1 probe runs under systemd-run --wait, which talks to systemd over D-Bus. At
	// boot the init task starts before D-Bus does (1.2 s and 1.9 s after the kernel).
	for time.Now().Before(deadline) {
		_, err := os.Stat(config.ConfigFile)
		if err == nil && active("vnet-net.service") && active("dbus.service") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for {
		r := fence.Run(self, selfExe())
		if r.OK() || r.Leaked() || time.Now().After(deadline) {
			return r
		}
		time.Sleep(time.Second)
	}
}

func cmdFenceCheck(args []string) error {
	fs := flags("fence-check", "")
	probe := fs.Bool("probe", false, "internal: run the probes and print JSON (the layer-1 run)")
	hold := fs.String("hold", "", "internal: wait for this file before probing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if *probe {
		if *hold != "" {
			if err := fence.Hold(*hold); err != nil {
				return err
			}
		}
		b, err := fence.EncodeResults(fence.RunProbes(fence.Probes(self)))
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	r := fence.Run(self, selfExe())
	r.Print(os.Stdout)
	if !r.OK() {
		return exitCode(1)
	}
	return nil
}

func selfExe() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/local/bin/vnet"
}

func cmdLogs(args []string) error {
	fs := flags("logs", "[-f] [-n 100]")
	follow := fs.Bool("f", false, "follow")
	n := fs.Int("n", 100, "lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tail, err := exec.LookPath("tail")
	if err != nil {
		return err
	}
	argv := []string{"tail", "-n", fmt.Sprint(*n)}
	if *follow {
		argv = append(argv, "-F")
	}
	return syscall.Exec(tail, append(argv, config.LogFile), os.Environ())
}
