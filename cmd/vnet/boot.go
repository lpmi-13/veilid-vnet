package main

// The boot-time commands, one per systemd unit (plan §4.2).

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

// Files the image installs.
const (
	egressRuleset = "/usr/share/vnet/nftables/egress.nft"
	flowsRuleset  = "/usr/share/vnet/nftables/flows.nft"
)

// cmdNet sets the VM up for the sim (vnet-egress.service and vnet-net.service).
func cmdNet(args []string) error {
	fs := flags("net", "[--egress]")
	egressOnly := fs.Bool("egress", false, "load the VM-wide egress policy only (early boot)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := run("nft", "-f", egressRuleset); err != nil {
		return fmt.Errorf("loading the egress policy: %w", err)
	}
	fmt.Println("egress policy loaded: new outbound connections only to the playground network and the five sim addresses")
	if *egressOnly {
		return nil // early boot: the hostname may not be set yet, and isn't needed
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if err := waitInterface(netplan.Interface, time.Minute); err != nil {
		return err
	}
	steps := [][]string{
		{"ip", "addr", "replace", self.SimIPv4CIDR(), "dev", netplan.Interface},
		{"ip", "addr", "replace", self.SimIPv6CIDR(), "dev", netplan.Interface, "nodad"},
		// Veilid treats IPv6 as unusable without a default route (plan §3). Nothing holds
		// the gateway; the egress policy and the platform keep packets on the playground.
		{"ip", "-6", "route", "replace", "default", "via", netplan.IPv6Gateway, "dev", netplan.Interface, "onlink"},
	}
	for _, s := range steps {
		if err := run(s[0], s[1:]...); err != nil {
			return err
		}
	}
	fmt.Printf("%s: %s and %s on %s, IPv6 default route via %s\n",
		self.Name, self.SimIPv4CIDR(), self.SimIPv6CIDR(), netplan.Interface, netplan.IPv6Gateway)
	if _, err := os.Stat(flowsRuleset); err == nil {
		if err := run("nft", "-f", flowsRuleset); err != nil {
			return fmt.Errorf("loading the flow counters: %w", err)
		}
		fmt.Println("flow counters loaded")
	}
	return nil
}

func waitInterface(name string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		ifc, err := net.InterfaceByName(name)
		if err == nil && ifc.Flags&net.FlagUp != 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is not up after %s", name, d)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

var netKeyRE = regexp.MustCompile(`^[A-Za-z0-9]{40}$`)

// cmdNetKey makes veilid-01's network key the first time the VM boots, and keeps it for the
// VM's life, so a reboot never changes it under the other nodes (vnet-netkey.service).
func cmdNetKey(args []string) error {
	fs := flags("netkey", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if b, err := os.ReadFile(config.BootNetKeyFile); err == nil && netKeyRE.Match(bytes.TrimSpace(b)) {
		fmt.Printf("network key already made: %s\n", config.BootNetKeyFile)
		return nil
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	key := make([]byte, config.NetKeyLen)
	for i := range key {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return err
		}
		key[i] = alphabet[n.Int64()]
	}
	if err := os.MkdirAll(config.StateDir, 0o700); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(config.BootNetKeyFile, append(key, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("made a new %d-character network key in %s\n", config.NetKeyLen, config.BootNetKeyFile)
	return nil
}

// cmdKeyServe serves veilid-01's network key to the other VMs, on the playground network
// only (vnet-keyserve.service).
func cmdKeyServe(args []string) error {
	fs := flags("keyserve", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if !self.IsBootstrap() {
		return fmt.Errorf("only veilid-01 serves the network key")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /netkey", func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !netplan.PlatformSubnet.Contains(ap.Addr().Unmap()) {
			http.Error(w, "playground network only", http.StatusForbidden)
			return
		}
		b, err := os.ReadFile(config.BootNetKeyFile)
		if err != nil {
			http.Error(w, "no key yet", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bytes.TrimSpace(b))
		log.Printf("served the network key to %s", ap.Addr())
	})
	addr := netip.AddrPortFrom(self.Platform, netplan.KeyServePort).String()
	var l net.Listener
	for {
		l, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		log.Printf("waiting to listen on %s: %v", addr, err)
		time.Sleep(2 * time.Second)
	}
	log.Printf("serving the network key on http://%s/netkey to %s", addr, netplan.PlatformSubnet)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return srv.Serve(l)
}

// cmdGetKey fetches the network key from veilid-01 into /run/vnet/netkey, retrying until
// veilid-01 answers (vnet-getkey.service, before every start of veilid.service).
func cmdGetKey(args []string) error {
	fs := flags("getkey", "[--timeout 0]")
	timeout := fs.Duration("timeout", 0, "give up after this long (0: never)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(config.NetKeyOverride); err == nil {
		fmt.Printf("%s exists, so vnet config uses it; not fetching\n", config.NetKeyOverride)
		return nil
	}
	url := fmt.Sprintf("http://%s/netkey", netip.AddrPortFrom(netplan.Bootstrap().Platform, netplan.KeyServePort))
	client := &http.Client{Timeout: 3 * time.Second}
	start := time.Now()
	for try := 1; ; try++ {
		key, err := fetchKey(client, url)
		if err == nil {
			if err := os.MkdirAll(config.RunDir, 0o755); err != nil {
				return err
			}
			if err := config.WriteFileAtomic(config.FetchedNetKey, []byte(key+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Printf("fetched the network key from %s after %s (try %d)\n", url, time.Since(start).Round(time.Second), try)
			return nil
		}
		if try == 1 || try%15 == 0 {
			fmt.Printf("waiting for veilid-01's network key at %s: %v\n", url, err)
		}
		if *timeout > 0 && time.Since(start) > *timeout {
			return fmt.Errorf("no key from %s after %s: %w", url, *timeout, err)
		}
		time.Sleep(2 * time.Second)
	}
}

func fetchKey(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	key := strings.TrimSpace(string(b))
	if !netKeyRE.MatchString(key) {
		return "", fmt.Errorf("the answer is not a %d-character key", config.NetKeyLen)
	}
	return key, nil
}

var (
	nodeLineRE = regexp.MustCompile(`node\|[A-Za-z0-9_+/=-]+`)
	payloadRE  = regexp.MustCompile(`(?m)^2\|[A-Za-z0-9_+/=-]+`)
)

// cmdCeremony makes veilid-01's node keypair on first boot, then runs the 0.6.0 bootstrap
// ceremony unsigned (plan §4.3): dump the node line, turn it into a 2|... payload, and keep
// it for the config. It runs at every boot, because the node line carries dial info only
// known at run time. Its unit carries the node's IP filter, which covers both commands.
func cmdCeremony(args []string) error {
	fs := flags("ceremony", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if !self.IsBootstrap() {
		return fmt.Errorf("only veilid-01 runs the ceremony")
	}
	if _, err := os.Stat(config.NodeKeyFile); os.IsNotExist(err) {
		out, err := exec.Command(config.VeilidServerBin, "--generate-key-pairs=VLD0").CombinedOutput()
		if err != nil {
			return fmt.Errorf("generating the node keypair: %v: %s", err, out)
		}
		kp := config.KeyPairRE.Find(out)
		if kp == nil {
			return fmt.Errorf("veilid-server printed no VLD0 keypair: %s", out)
		}
		if err := os.MkdirAll(config.KeyDir, 0o700); err != nil {
			return err
		}
		if err := config.WriteFileAtomic(config.NodeKeyFile, append(kp, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Println("made veilid-01's node keypair")
	}
	p, err := config.Load(self, false)
	if err != nil {
		return err
	}
	if err := config.Write(self, p); err != nil {
		return err
	}

	// An empty line on stdin means no signing keypairs: the dump leaves out the signed legacy
	// line and the payload comes out unsigned (S12).
	boot := self.SimIPv4.String()
	t0 := time.Now()
	out, err := ceremonyStep(5*time.Minute, "--dump-bootstrap-records", "--bootstrap-hostname", boot)
	if err != nil {
		return fmt.Errorf("dumping the bootstrap records: %w", err)
	}
	line := nodeLineRE.FindString(out)
	if line == "" {
		return fmt.Errorf("the dump printed no node line:\n%s", out)
	}
	out, err = ceremonyStep(time.Minute, "--sign-bootstrap-payload", "--bootstrap-payload-lifetime", "none", line)
	if err != nil {
		return fmt.Errorf("making the payload: %w", err)
	}
	payload := payloadRE.FindString(out)
	if payload == "" {
		return fmt.Errorf("no 2|... payload in:\n%s", out)
	}
	if err := config.WriteFileAtomic(config.PayloadFile, []byte(payload+"\n"), 0o600); err != nil {
		return err
	}
	p.Payload = payload
	if err := config.Write(self, p); err != nil {
		return err
	}
	fmt.Printf("ceremony done in %s: unsigned payload of %d characters for %s\n", time.Since(t0).Round(100*time.Millisecond), len(payload), boot)
	return nil
}

func ceremonyStep(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, config.VeilidServerBin, append([]string{"-c", config.ConfigFile}, args...)...)
	cmd.Stdin = strings.NewReader("\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%v: %s", err, lastLines(stderr.String(), 10))
	}
	return stdout.String(), nil
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, "\n")
}

// cmdConfig renders this VM's veilid-server config (veilid.service's ExecStartPre).
func cmdConfig(args []string) error {
	fs := flags("config", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	p, err := config.Load(self, true)
	if err != nil {
		return err
	}
	if err := config.Write(self, p); err != nil {
		return err
	}
	_, src, _ := config.NetworkKeyFor(self)
	fmt.Printf("rendered %s for %s (network key from %s)\n", config.ConfigFile, self.Name, src)
	return nil
}
