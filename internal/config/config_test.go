package config

import (
	"strings"
	"testing"

	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

const key = "abcdefghijABCDEFGHIJ0123456789klmnopqrst"

func TestRenderBootstrap(t *testing.T) {
	s, err := Render(netplan.MustNumber(1), Params{
		NetworkKey: key, Bootstrap: true,
		PublicKey: "VLD0:pub-key_1", SecretKey: "VLD0:sec-key_1", Payload: "2|AbC+/=",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"network_key_password: '" + key + "'",
		"public_keys: ['VLD0:pub-key_1']",
		"secret_keys: ['VLD0:sec-key_1']",
		"bootstrap: ['170.64.0.11']",
		"bootstrap_protocols: ['UDP', 'TCP']",
		"bootstrap_keys: []",
		"bootstrap_records: ['2|AbC+/=']",
		"serve_direct_bootstrap: true",
		"wss: { connect: false, listen: false }",
		"ipc_directory: '/srv/vnet/ipc'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q:\n%s", want, s)
		}
	}
	if k, ok := RenderedNetworkKey(s); !ok || k != key {
		t.Errorf("RenderedNetworkKey = %q %v", k, ok)
	}
}

func TestRenderNode(t *testing.T) {
	s, err := Render(netplan.MustNumber(3), Params{NetworkKey: key})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"public_keys: []", "secret_keys: []", "bootstrap_records: []", "serve_direct_bootstrap: false", "bootstrap_keys: []"} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	if strings.Contains(s, "webtransport") && !strings.Contains(s, "# WebTransport") {
		t.Error("config must leave WebTransport at its default")
	}
}

func TestRenderRefuses(t *testing.T) {
	cases := []struct {
		n int
		p Params
	}{
		{3, Params{}}, // no key
		{3, Params{NetworkKey: key, Payload: "2|x"}},  // payload off the bootstrap
		{1, Params{NetworkKey: key, Bootstrap: true}}, // bootstrap without keys
		{2, Params{NetworkKey: "it's"}},               // a quote would break the YAML
		{2, Params{NetworkKey: "a\nb"}},               // so would a newline
		{1, Params{NetworkKey: key, Bootstrap: true, PublicKey: "VLD0:a", SecretKey: "VLD0:b", Payload: "2|x'"}},
	}
	for i, c := range cases {
		if _, err := Render(netplan.MustNumber(c.n), c.p); err == nil {
			t.Errorf("case %d rendered", i)
		}
	}
}

func TestSplitKeyPair(t *testing.T) {
	pub, sec, err := SplitKeyPair("VLD0:AbC_d-e:XyZ")
	if err != nil || pub != "VLD0:AbC_d-e" || sec != "VLD0:XyZ" {
		t.Errorf("SplitKeyPair = %s %s %v", pub, sec, err)
	}
	if _, _, err := SplitKeyPair("VLD0:only"); err == nil {
		t.Error("accepted a half pair")
	}
	if got := KeyPairRE.FindString("Generated: VLD0:aB-c_1:dE_f-2 (keep it)"); got != "VLD0:aB-c_1:dE_f-2" {
		t.Errorf("KeyPairRE found %q", got)
	}
}
