package wire_test

import (
	"bufio"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/lpmi-13/veilid-vnet/internal/capture"
	"github.com/lpmi-13/veilid-vnet/internal/wire"
)

// The milestone-1 capture (dissector/testdata) was taken on veilid-03 with the session's
// network key on, during pings over every transport, an app message and a DHT write. Every
// envelope's sender and recipient must decode to one of the five nodes with the key bytes
// vnet names recovered (S15 did the same by hand: 371 of 371).
const testdata = "../../dissector/testdata/"

func loadNodes(t *testing.T) map[[wire.IDLen]byte]string {
	f, err := os.Open(testdata + "nodes.tsv")
	if err != nil {
		t.Skip("no capture in dissector/testdata")
	}
	defer f.Close()
	m := map[[wire.IDLen]byte]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}
		fs := strings.Split(sc.Text(), "\t")
		raw, err := hex.DecodeString(fs[2])
		if err != nil || len(raw) != wire.IDLen {
			t.Fatalf("bad line %q", sc.Text())
		}
		m[[wire.IDLen]byte(raw)] = fs[1]
	}
	return m
}

// Counts is what the capture holds, by framing; the Lua dissector's golden test compares
// its own counts against the numbers this test prints.
type Counts struct {
	UDPFirst, UDPCont, QUIC, TCPFrames, Envelopes, Receipts, Named int
}

func countCapture(t *testing.T, key []byte, nodes map[[wire.IDLen]byte]string) (Counts, map[string]int) {
	f, err := os.Open(testdata + "m1-veilid-03.pcap")
	if err != nil {
		t.Skip("no capture")
	}
	defer f.Close()
	r, err := capture.NewPcapReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var c Counts
	pairs := map[string]int{}
	// TCP: follow each direction's stream by sequence number to find frame starts.
	type flow struct {
		next uint32
		buf  []byte
		ok   bool
	}
	flows := map[string]*flow{}
	env := func(msg []byte) {
		e, err := wire.ParseEnvelope(msg)
		if err != nil {
			if len(msg) >= 4 && string(msg[:4]) == "RCP0" {
				c.Receipts++
			}
			return
		}
		c.Envelopes++
		s, r := wire.XOR(e.Sender, key), wire.XOR(e.Recipient, key)
		sn, ok1 := nodes[s]
		rn, ok2 := nodes[r]
		if ok1 && ok2 {
			c.Named++
			pairs[sn+" → "+rn]++
		}
	}
	for {
		fr, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		p, ok := capture.Decode(fr.Data)
		if !ok || !p.Port(5150) || len(p.Payload) == 0 {
			continue
		}
		switch p.Proto {
		case "UDP":
			if wire.IsQUIC(p.Payload) {
				c.QUIC++
				continue
			}
			fg, ok := wire.ParseUDP(p.Payload)
			if !ok {
				continue
			}
			if fg.Offset != 0 {
				c.UDPCont++
				continue
			}
			c.UDPFirst++
			env(fg.Chunk)
		case "TCP":
			k := p.Src.String() + ":" + string(rune(p.SrcPort)) + ">" + p.Dst.String()
			fl := flows[k]
			if fl == nil {
				fl = &flow{}
				flows[k] = fl
			}
			if !fl.ok || p.TCPSeq != fl.next {
				// join (or rejoin after a gap) only where a segment starts a frame
				if _, _, ok := wire.ParseTCPFrame(p.Payload); !ok {
					continue
				}
				fl.buf, fl.ok = nil, true
			}
			fl.next = p.TCPSeq + uint32(len(p.Payload))
			fl.buf = append(fl.buf, p.Payload...)
			for {
				msg, n, ok := wire.ParseTCPFrame(fl.buf)
				if !ok {
					if len(fl.buf) >= 2 {
						fl.ok = false // lost framing
					}
					break
				}
				if len(fl.buf) < n {
					break
				}
				c.TCPFrames++
				env(msg)
				fl.buf = fl.buf[n:]
			}
		}
	}
	return c, pairs
}

func TestCaptureNamesEveryEnvelope(t *testing.T) {
	nodes := loadNodes(t)
	kb, err := os.ReadFile(testdata + "netkey.xor")
	if err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(kb)))
	if err != nil || len(key) != wire.IDLen {
		t.Fatalf("key file: %v", err)
	}
	c, pairs := countCapture(t, key, nodes)
	t.Logf("counts: %+v", c)
	for _, p := range sortedKeys(pairs) {
		t.Logf("  %-24s %d", p, pairs[p])
	}
	if c.Envelopes < 100 {
		t.Fatalf("only %d envelopes", c.Envelopes)
	}
	if c.Named != c.Envelopes {
		t.Errorf("%d of %d envelopes named", c.Named, c.Envelopes)
	}
	if c.UDPCont == 0 {
		t.Error("no UDP continuation fragments: the DHT write should have made some")
	}
	// tshark with veilid.lua labels the same 45 frames QUIC; greased short headers (first
	// byte 0x1e and the like) are among them.
	if c.QUIC != 45 {
		t.Errorf("%d QUIC frames, want 45", c.QUIC)
	}
	// Without the key, the raw fields must not name nodes: the key hides them.
	zero := make([]byte, wire.IDLen)
	raw, _ := countCapture(t, zero, nodes)
	if raw.Named != 0 {
		t.Errorf("%d envelopes name nodes without the key", raw.Named)
	}
}

func sortedKeys(m map[string]int) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	for i := range ks {
		for j := i + 1; j < len(ks); j++ {
			if ks[j] < ks[i] {
				ks[i], ks[j] = ks[j], ks[i]
			}
		}
	}
	return ks
}
