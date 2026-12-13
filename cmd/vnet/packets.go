package main

// The packet view (plan §4.4.2): key-byte recovery, vnet pcap and vnet watch.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lpmi-13/veilid-vnet/internal/capture"
	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/names"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
	"github.com/lpmi-13/veilid-vnet/internal/wire"
)

// recoverKey listens for one envelope from a known peer and recovers the network key's XOR
// bytes: the sender field XOR that sender's node ID. The recipient field must then decode
// to this node, or the bytes are wrong (S15).
func recoverKey(self netplan.Node, m *names.Map, timeout time.Duration) error {
	me, ok := m.IDOf(self.Name)
	if !ok {
		return fmt.Errorf("this node's own ID isn't known yet")
	}
	s, err := capture.Open(netplan.Interface)
	if err != nil {
		return err
	}
	defer s.Close()
	deadline := time.Now().Add(timeout)
	seen := 0
	for time.Now().Before(deadline) {
		f, err := s.Read()
		if err == capture.ErrTimeout {
			continue
		}
		if err != nil {
			return err
		}
		p, ok := capture.Decode(f.Data)
		if !ok || f.Outgoing || p.DstPort != netplan.VeilidPort && p.SrcPort != netplan.VeilidPort {
			continue
		}
		msg, ok := wire.Message(p.Proto, p.Payload)
		if !ok {
			continue
		}
		env, err := wire.ParseEnvelope(msg)
		if err != nil {
			continue
		}
		seen++
		peer, ok := netplan.ByAddr(p.Src)
		if !ok {
			continue
		}
		pe, ok := m.IDOf(peer.Name)
		if !ok {
			continue
		}
		key := make([]byte, wire.IDLen)
		for i := range key {
			key[i] = env.Sender[i] ^ pe.Raw[i]
		}
		if rcpt := wire.XOR(env.Recipient, key); !bytes.Equal(rcpt[:], me.Raw) {
			continue // relayed, or for another of our IDs: try the next one
		}
		if err := config.WriteFileAtomic(config.NetKeyXORFile, []byte(hex.EncodeToString(key)+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s: the network key's XOR bytes, recovered from a %s envelope from %s (%s…)\n",
			config.NetKeyXORFile, p.Proto, peer.Name, hex.EncodeToString(key[:6]))
		return nil
	}
	return fmt.Errorf("no envelope from a known peer in %s (%d envelopes seen)", timeout, seen)
}

// ensureKeyXOR recovers the key bytes unless a file from this session already exists.
func ensureKeyXOR(self netplan.Node, m *names.Map) {
	if st, err := os.Stat(config.NetKeyXORFile); err == nil && st.Size() > 0 {
		if conf, err := os.Stat(config.ConfigFile); err == nil && !conf.ModTime().After(st.ModTime()) {
			return
		}
	}
	if err := recoverKey(self, m, 30*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "vnet: couldn't recover the network key's XOR bytes, so IDs stay scrambled: %v\n", err)
	}
}

func cmdPcap(args []string) error {
	fs := flags("pcap", "[duration, default 60s] [-o file] [--all]")
	out := fs.String("o", "", "output file (default /root/vnet-<vm>-<time>.pcap)")
	all := fs.Bool("all", false, "capture every frame on eth0, not just port 5150")
	dur := 60 * time.Second
	// The duration may come before or after the flags: vnet pcap 60s -o x.pcap.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		d, err := time.ParseDuration(args[0])
		if err != nil {
			return fmt.Errorf("duration %q: %w", args[0], err)
		}
		dur, args = d, args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		d, err := time.ParseDuration(fs.Arg(0))
		if err != nil {
			return fmt.Errorf("duration %q: %w", fs.Arg(0), err)
		}
		dur = d
	}
	self, err := netplan.Self()
	if err != nil {
		return err
	}
	if *out == "" {
		*out = fmt.Sprintf("/root/vnet-%s-%s.pcap", self.Name, time.Now().UTC().Format("20060102-150405"))
	}
	s, err := capture.Open(netplan.Interface)
	if err != nil {
		return err
	}
	defer s.Close()
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer f.Close()
	w, err := capture.NewPcapWriter(f)
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	fmt.Fprintf(os.Stderr, "capturing %s on %s for %s (Ctrl-C stops early)\n",
		map[bool]string{true: "everything", false: "port 5150"}[*all], netplan.Interface, dur)
	end := time.Now().Add(dur)
	n := 0
loop:
	for time.Now().Before(end) {
		select {
		case <-stop:
			break loop
		default:
		}
		fr, err := s.Read()
		if err == capture.ErrTimeout {
			continue
		}
		if err != nil {
			return err
		}
		if !*all {
			p, ok := capture.Decode(fr.Data)
			if !ok || !p.Port(netplan.VeilidPort) {
				continue
			}
		}
		if err := w.WriteFrame(fr.Time, fr.Data); err != nil {
			return err
		}
		n++
	}
	if err := w.Flush(); err != nil {
		return err
	}
	abs, _ := filepath.Abs(*out)
	fmt.Printf("%s: %d frames\n", abs, n)
	fmt.Printf("fetch it with: labctl cp <play-id>:%s .   (open with the dissector: wireshark -X lua_script:veilid.lua)\n", abs)
	return nil
}

// tshark field order for vnet watch; the dissector defines the veilid.* fields.
var watchFields = []string{
	"frame.time_epoch", "veilid.transport", "veilid.kind", "veilid.src_name", "veilid.dst_name",
	"veilid.msg_len", "veilid.frag", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
}

const dissectorPath = "/usr/share/vnet/veilid.lua"

func cmdWatch(args []string) error {
	fs := flags("watch", "[--peer veilid-03] [--proto udp|tcp|quic|ws] [-r capture.pcap] [--raw]")
	peer := fs.String("peer", "", "only messages to or from this VM")
	proto := fs.String("proto", "", "only this transport")
	read := fs.String("r", "", "read a capture file (from vnet pcap) instead of the live interface")
	raw := fs.Bool("raw", false, "print tshark's own one-line summaries instead")
	nodesFile := fs.String("nodes-file", config.NodesFile, "node ID to VM name map")
	keyFile := fs.String("key-file", config.NetKeyXORFile, "the network key's XOR bytes")
	lua := fs.String("dissector", dissectorPath, "the Veilid dissector")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := exec.LookPath("tshark"); err != nil {
		return fmt.Errorf("tshark is not installed: %w", err)
	}
	where := *read
	if *read == "" {
		self, err := netplan.Self()
		if err != nil {
			return err
		}
		where = self.Name + "'s " + netplan.Interface
		if c, err := dialNode(); err == nil {
			if m, _, err := names.Refresh(self, c); err == nil {
				ensureKeyXOR(self, m)
			}
			c.Close()
		}
		go func() { // keep the name map fresh; the dissector re-reads it every 30 s
			for range time.Tick(30 * time.Second) {
				if c, err := dialNode(); err == nil {
					_, _, _ = names.Refresh(self, c)
					c.Close()
				}
			}
		}()
	}

	filter := "veilid"
	if *proto != "" {
		filter += fmt.Sprintf(` && veilid.transport == "%s"`, strings.ToUpper(*proto))
	}
	if *peer != "" {
		filter += fmt.Sprintf(` && (veilid.src_name == "%s" || veilid.dst_name == "%s")`, *peer, *peer)
	}
	// Wireshark won't run Lua scripts as root, so tshark runs as nobody and reads a pcap
	// stream on stdin. vnet itself captures (it is root) or opens the file, and feeds it.
	argv := []string{"-n", "-l", "-r", "-", "-X", "lua_script:" + *lua,
		"-o", "veilid.nodes_file:" + *nodesFile,
		"-o", "veilid.key_file:" + *keyFile,
		"-Y", filter}
	if !*raw {
		argv = append(argv, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,")
		for _, f := range watchFields {
			argv = append(argv, "-e", f)
		}
	}
	cmd := exec.Command("tshark", argv...)
	cmd.Stderr = os.Stderr
	if err := dropToNobody(cmd); err != nil {
		return err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	var stdout io.ReadCloser
	if *raw {
		cmd.Stdout = os.Stdout
	} else if stdout, err = cmd.StdoutPipe(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	feedErr := make(chan error, 1)
	go func() {
		defer stdin.Close()
		if *read != "" {
			feedErr <- feedFile(*read, stdin)
		} else {
			feedErr <- feedLive(stdin)
		}
	}()
	fmt.Fprintf(os.Stderr, "watching Veilid traffic on %s (Ctrl-C stops)\n", where)
	if stdout != nil {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			for _, line := range formatWatch(sc.Text()) {
				fmt.Println(line)
			}
		}
	}
	werr := cmd.Wait()
	select {
	case err := <-feedErr:
		if err != nil && !errors.Is(err, syscall.EPIPE) && !errors.Is(err, os.ErrClosed) {
			return err
		}
	default:
	}
	return werr
}

// dropToNobody makes tshark run unprivileged, when vnet runs as root.
func dropToNobody(cmd *exec.Cmd) error {
	if os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup("nobody")
	if err != nil {
		return fmt.Errorf("tshark must not run as root, and there's no nobody user: %w", err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Env = append(os.Environ(), "HOME=/tmp")
	cmd.Dir = "/"
	return nil
}

// feedFile streams a capture file to tshark.
func feedFile(path string, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// feedLive captures port-5150 frames on eth0 and streams them to tshark as pcap, one frame
// at a time, until tshark goes away.
func feedLive(w io.Writer) error {
	s, err := capture.Open(netplan.Interface)
	if err != nil {
		return err
	}
	defer s.Close()
	pw, err := capture.NewPcapWriter(w)
	if err != nil {
		return err
	}
	if err := pw.Flush(); err != nil {
		return err
	}
	for {
		fr, err := s.Read()
		if err == capture.ErrTimeout {
			continue
		}
		if err != nil {
			return err
		}
		p, ok := capture.Decode(fr.Data)
		if !ok || !p.Port(netplan.VeilidPort) {
			continue
		}
		if err := pw.WriteFrame(fr.Time, fr.Data); err != nil {
			return err
		}
		if err := pw.Flush(); err != nil {
			return err
		}
	}
}

// formatWatch turns one tshark fields line into one line per Veilid message:
//
//	22:15:41.201  veilid-03 → veilid-01  UDP  ENV0  1,180 B  frag 1/2
//
// A frame can carry several TCP frames, so each veilid.* field may hold a list.
func formatWatch(line string) []string {
	f := strings.Split(line, "\t")
	for len(f) < len(watchFields) {
		f = append(f, "")
	}
	ts := f[0]
	when := ts
	if sec, frac, ok := strings.Cut(ts, "."); ok {
		var s int64
		fmt.Sscan(sec, &s)
		ms := (frac + "000")[:3]
		when = time.Unix(s, 0).Format("15:04:05") + "." + ms
	}
	split := func(s string) []string { return strings.Split(s, ",") }
	trans, kinds, srcs, dsts, lens, frags := split(f[1]), split(f[2]), split(f[3]), split(f[4]), split(f[5]), split(f[6])
	src := firstNonEmpty(f[7], f[8])
	dst := firstNonEmpty(f[9], f[10])
	at := func(xs []string, i int) string {
		if i < len(xs) {
			return xs[i]
		}
		if len(xs) > 0 {
			return xs[len(xs)-1]
		}
		return ""
	}
	var out []string
	for i := range kinds {
		s, d := at(srcs, i), at(dsts, i)
		if s == "" {
			s = addrName(src)
		}
		if d == "" {
			d = addrName(dst)
		}
		l := at(lens, i)
		size := ""
		if l != "" {
			var n int
			fmt.Sscan(l, &n)
			size = commas(n) + " B"
		}
		fr := at(frags, i)
		if fr != "" {
			fr = "frag " + fr
		}
		out = append(out, strings.TrimRight(fmt.Sprintf("%s  %-9s → %-9s  %-4s  %-12s  %9s  %s",
			when, s, d, at(trans, i), kinds[i], size, fr), " "))
	}
	return out
}

func addrName(a string) string {
	if n, ok := netplan.ByAddrString(a); ok {
		return n.Name
	}
	return a
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func commas(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
