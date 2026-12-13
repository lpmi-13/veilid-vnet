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
	"path/filepath"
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
		time.Sleep(50 * time.Millisecond)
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

// cmdNetKey makes veilid-01's network key and node keypair the first time the VM boots, and
// keeps them for the VM's life, so a reboot never changes them under the other nodes
// (vnet-netkey.service). It runs early, beside the egress policy: the keypair takes about
// 0.3 s, which would otherwise wait for the network and delay the ceremony.
func cmdNetKey(args []string) error {
	fs := flags("netkey", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := makeNetKey(); err != nil {
		return err
	}
	return makeNodeKey()
}

func makeNetKey() error {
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
// veilid-01 answers (vnet-getkey.service, before every start of veilid.service). At boot the
// five VMs come up together, and veilid-01's key server listens about 2 s after its kernel
// starts, so the retry is short: each try costs one TCP connect on the playground network.
func cmdGetKey(args []string) error {
	fs := flags("getkey", "[--timeout 0] [--wait-bootstrap 0]")
	timeout := fs.Duration("timeout", 0, "give up after this long (0: never)")
	bootWait := fs.Duration("wait-bootstrap", 0, "then, once per boot, wait up to this long for veilid-01's node to answer bootstrap requests")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := getKey(*timeout); err != nil {
		return err
	}
	if *bootWait > 0 {
		waitBootstrap(*bootWait)
	}
	return nil
}

func getKey(timeout time.Duration) error {
	if _, err := os.Stat(config.NetKeyOverride); err == nil {
		fmt.Printf("%s exists, so vnet config uses it; not fetching\n", config.NetKeyOverride)
		return nil
	}
	url := fmt.Sprintf("http://%s/netkey", netip.AddrPortFrom(netplan.Bootstrap().Platform, netplan.KeyServePort))
	client := &http.Client{Timeout: time.Second}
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
			fmt.Printf("fetched the network key from %s after %s (try %d)\n", url, time.Since(start).Round(10*time.Millisecond), try)
			return nil
		}
		if try == 1 || try%50 == 0 {
			fmt.Printf("waiting for veilid-01's network key at %s: %v\n", url, err)
		}
		if timeout > 0 && time.Since(start) > timeout {
			return fmt.Errorf("no key from %s after %s: %w", url, timeout, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// waitBootstrap waits until veilid-01's node answers a direct bootstrap request, once per
// boot. At boot, the five VMs come up together, and veilid-01's node answers bootstrap
// requests only about 1 s after it attaches. A node that asks before then gets no answer, and
// Veilid waits out its 5 s RPC timeout before it asks again, which delays the whole network
// by 5 s. So nodes 2 to 5 start their node only once veilid-01 answers. The request is the
// one veilid-server itself sends (bootstrapRequest). veilid-01 answers it as it answers its
// peers, and counts it against the same per-minute limit (128 by default). The wait gives up
// after d, and the node then starts anyway.
func waitBootstrap(d time.Duration) {
	marker := filepath.Join(config.RunDir, "bootstrap-answered")
	if _, err := os.Stat(marker); err == nil {
		return // later starts of the node in this boot don't wait
	}
	// The node starts right after this wait. Reading its 28 MB binary now, while nothing else
	// happens, gets it into the page cache: the node then attaches about 0.25 s sooner.
	go func() {
		if f, err := os.Open(config.VeilidServerBin); err == nil {
			_, _ = io.Copy(io.Discard, f)
			f.Close()
		}
	}()
	addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netplan.Bootstrap().SimIPv4, netplan.VeilidPort))
	start := time.Now()
	for try := 1; ; try++ {
		if err := bootstrapAnswers(addr, 100*time.Millisecond); err == nil {
			fmt.Printf("veilid-01's node answers bootstrap requests at %s (after %s, try %d)\n", addr, time.Since(start).Round(10*time.Millisecond), try)
			_ = config.WriteFileAtomic(marker, nil, 0o644)
			return
		} else if try == 1 || try%50 == 0 {
			fmt.Printf("waiting for veilid-01's node to answer bootstrap requests at %s: %v\n", addr, err)
		}
		if time.Since(start) > d {
			fmt.Printf("veilid-01's node hasn't answered bootstrap requests after %s; starting the node anyway\n", d)
			return
		}
	}
}

// bootstrapRequest is a direct bootstrap request, byte for byte as veilid-server 0.6.0-pre
// sends it over UDP (dissector/testdata/boot-veilid-01.pcap, frame 1). The first 8 bytes are
// Veilid's fragment header: the framing byte 0x01, a zero byte, then the sequence number 0,
// the offset 0 and the message length 20, each 16 bits big-endian. veilid-01 doesn't answer
// a datagram without that header. The 20 bytes after it are the legacy magic BOOT, the v2
// magic B02T, and the crypto kinds asked for (VLD0).
var bootstrapRequest = []byte{
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
	'B', 'O', 'O', 'T', 'B', '0', '2', 'T',
	0x10, 0x03, 0x40, 0x01, 0x11, 0x01, 0x0c, 0x0f, 0x30, 0x44, 0x4c, 0x56,
}

// bootstrapAnswers sends one bootstrap request to addr and waits up to d for any answer.
func bootstrapAnswers(addr *net.UDPAddr, d time.Duration) (err error) {
	deadline := time.Now().Add(d)
	defer func() {
		if err != nil {
			time.Sleep(time.Until(deadline)) // one try per period, even after a fast error
		}
	}()
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write(bootstrapRequest); err != nil {
		return err
	}
	if err := c.SetReadDeadline(deadline); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	if _, err := c.Read(buf); err != nil {
		return err
	}
	return nil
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

// cmdCeremony runs the 0.6.0 bootstrap ceremony unsigned on veilid-01 (plan §4.3): dump the
// node line, turn it into a 2|... payload, and keep it for the config. It runs at every boot,
// because the node line carries dial info only known at run time. Its unit carries the
// node's IP filter, which covers both commands.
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
	// vnet-netkey.service has made the keypair already, unless it was removed since.
	if err := makeNodeKey(); err != nil {
		return err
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

// makeNodeKey makes veilid-01's node keypair if it doesn't exist yet.
func makeNodeKey() error {
	if _, err := os.Stat(config.NodeKeyFile); !os.IsNotExist(err) {
		return err
	}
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
