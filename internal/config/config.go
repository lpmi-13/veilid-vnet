// Package config renders veilid-server's configuration for one VM (plan §4.2) and holds the
// paths every vnet command shares.
package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"github.com/lpmi-13/veilid-vnet/internal/netplan"
)

// Paths on the VMs.
const (
	ConfigFile      = "/var/lib/vnet/veilid-server.conf"
	StateDir        = "/var/lib/vnet"
	KeyDir          = "/var/lib/vnet/keys"
	NodeKeyFile     = "/var/lib/vnet/keys/node"         // veilid-01's node keypair, VLD0:PUB:SECRET
	PayloadFile     = "/var/lib/vnet/bootstrap-payload" // veilid-01's unsigned 2|... payload
	BootNetKeyFile  = "/var/lib/vnet/netkey"            // veilid-01: the session's network key
	FetchedNetKey   = "/run/vnet/netkey"                // nodes 2-5: the key fetched from veilid-01
	NetKeyOverride  = "/etc/vnet/netkey.override"       // any node: use this key instead (tour, §4.5)
	RunDir          = "/run/vnet"
	NodesFile       = "/run/vnet/nodes.tsv"  // node ID -> VM name, made at run time
	NetKeyXORFile   = "/run/vnet/netkey.xor" // the key's XOR bytes, recovered from the wire
	StorageDir      = "/srv/vnet/storage"
	IPCDir          = "/srv/vnet/ipc"
	LogDir          = "/var/log/vnet"
	LogFile         = "/var/log/vnet/veilid-server.log"
	VeilidServerBin = "/usr/local/bin/veilid-server"
)

// NetKeyLen is the length of the network key veilid-01 makes.
const NetKeyLen = 40

// Params are what differs between the five configs.
type Params struct {
	NetworkKey string
	// Bootstrap is set on veilid-01 only, which carries its keys and the payload.
	Bootstrap bool
	PublicKey string // VLD0:<public>
	SecretKey string // VLD0:<secret>
	Payload   string // 2|..., empty during the ceremony itself
}

var tmpl = template.Must(template.New("conf").Parse(`# Rendered by "vnet config" for {{.Name}}. Edits are overwritten at every start.
daemon: { enabled: false }
client_api: { ipc_enabled: true, ipc_directory: '{{.IPCDir}}', network_enabled: false }
auto_attach: true
logging:
  # Journald carries structured severity, VM name and unit to VictoriaLogs.
  system: { enabled: true, level: info }
  terminal: { enabled: false }
  api: { enabled: false }
  file: { enabled: true, path: '{{.LogFile}}', append: true, level: info }
core:
  storage: { directory: '{{.StorageDir}}' }
  protected_store: { always_use_insecure_storage: true, allow_insecure_fallback: true }
  network:
    upnp: false
    detect_address_changes: false
    network_key_password: '{{.P.NetworkKey}}'
    routing_table:
      public_keys: [{{if .P.Bootstrap}}'{{.P.PublicKey}}'{{end}}]
      secret_keys: [{{if .P.Bootstrap}}'{{.P.SecretKey}}'{{end}}]
      bootstrap: ['{{.BootstrapAddr}}']
      bootstrap_protocols: ['UDP', 'TCP']
      bootstrap_keys: []
      bootstrap_records: [{{if .P.Payload}}'{{.P.Payload}}'{{end}}]
      serve_direct_bootstrap: {{.P.Bootstrap}}
    protocol:
      wss: { connect: false, listen: false }
      # WebTransport stays at its default (listening, self-signed): with it off, every node
      # needs relays for WTS and WTD, and a new network never starts (plan §4.3).
`))

// yamlSafe matches values that can sit inside single quotes unescaped.
var yamlSafe = regexp.MustCompile(`^[A-Za-z0-9_+/=|:.\-]*$`)

// Render returns the config file for node n.
func Render(n netplan.Node, p Params) (string, error) {
	if p.NetworkKey == "" {
		return "", fmt.Errorf("no network key")
	}
	if !n.IsBootstrap() && (p.Bootstrap || p.PublicKey != "" || p.SecretKey != "" || p.Payload != "") {
		return "", fmt.Errorf("only veilid-01 carries keys and the bootstrap payload")
	}
	if p.Bootstrap && (p.PublicKey == "" || p.SecretKey == "") {
		return "", fmt.Errorf("the bootstrap needs its keypair in the config")
	}
	for name, v := range map[string]string{"network key": p.NetworkKey, "public key": p.PublicKey, "secret key": p.SecretKey, "payload": p.Payload} {
		if !yamlSafe.MatchString(v) {
			return "", fmt.Errorf("the %s has characters the config can't hold", name)
		}
	}
	var b bytes.Buffer
	err := tmpl.Execute(&b, map[string]any{
		"Name":          n.Name,
		"IPCDir":        IPCDir,
		"LogFile":       LogFile,
		"StorageDir":    StorageDir,
		"BootstrapAddr": netplan.Bootstrap().SimIPv4.String(),
		"P":             p,
	})
	return b.String(), err
}

// NetworkKeyFor returns the key node n should use, and the file it came from: the override
// if one exists, else veilid-01's own key or the copy fetched from it.
func NetworkKeyFor(n netplan.Node) (key, source string, err error) {
	sources := []string{NetKeyOverride, FetchedNetKey}
	if n.IsBootstrap() {
		sources = []string{NetKeyOverride, BootNetKeyFile}
	}
	for _, f := range sources {
		b, err := os.ReadFile(f)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", f, err
		}
		k := strings.TrimSpace(string(b))
		if k == "" {
			return "", f, fmt.Errorf("%s is empty", f)
		}
		return k, f, nil
	}
	return "", "", fmt.Errorf("no network key yet: none of %s exists", strings.Join(sources, ", "))
}

// ReadNodeKey reads veilid-01's keypair file (VLD0:PUB:SECRET) as typed public and secret keys.
func ReadNodeKey() (pub, sec string, err error) {
	b, err := os.ReadFile(NodeKeyFile)
	if err != nil {
		return "", "", err
	}
	return SplitKeyPair(strings.TrimSpace(string(b)))
}

// KeyPairRE matches the keypair veilid-server --generate-key-pairs prints.
var KeyPairRE = regexp.MustCompile(`VLD0:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+`)

// SplitKeyPair turns VLD0:PUB:SECRET into VLD0:PUB and VLD0:SECRET.
func SplitKeyPair(kp string) (pub, sec string, err error) {
	f := strings.Split(kp, ":")
	if len(f) != 3 || f[0] != "VLD0" || f[1] == "" || f[2] == "" {
		return "", "", fmt.Errorf("not a VLD0 keypair")
	}
	return "VLD0:" + f[1], "VLD0:" + f[2], nil
}

// Load gathers node n's parameters from the files on this VM. With withPayload false, the
// bootstrap's config has no payload yet, which is how the ceremony runs.
func Load(n netplan.Node, withPayload bool) (Params, error) {
	key, _, err := NetworkKeyFor(n)
	if err != nil {
		return Params{}, err
	}
	p := Params{NetworkKey: key}
	if !n.IsBootstrap() {
		return p, nil
	}
	p.Bootstrap = true
	if p.PublicKey, p.SecretKey, err = ReadNodeKey(); err != nil {
		return p, fmt.Errorf("veilid-01's node keypair (made by vnet-ceremony): %w", err)
	}
	if withPayload {
		b, err := os.ReadFile(PayloadFile)
		if err != nil {
			return p, fmt.Errorf("the bootstrap payload (made by vnet-ceremony): %w", err)
		}
		p.Payload = strings.TrimSpace(string(b))
	}
	return p, nil
}

// Write renders node n's config and writes it, mode 600, with the directories the node needs.
func Write(n netplan.Node, p Params) error {
	s, err := Render(n, p)
	if err != nil {
		return err
	}
	for _, d := range []string{StateDir, StorageDir, IPCDir, LogDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return WriteFileAtomic(ConfigFile, []byte(s), 0o600)
}

// WriteFileAtomic writes a file through a temporary file and a rename.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var netKeyRE = regexp.MustCompile(`(?m)^\s*network_key_password:\s*'([^']*)'`)

// RenderedNetworkKey reads the network key back out of a rendered config.
func RenderedNetworkKey(conf string) (string, bool) {
	m := netKeyRE.FindStringSubmatch(conf)
	if m == nil {
		return "", false
	}
	return m[1], true
}
