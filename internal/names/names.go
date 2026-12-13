// Package names maps node IDs to VM names at run time (plan §4.4.1). Keys are made at run
// time, so the map is too: one node's peer table, where each peer's IDs sit beside its sim
// address, covers all five, and the address plan names the VM.
package names

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/lpmi-13/veilid-vnet/internal/config"
	"github.com/lpmi-13/veilid-vnet/internal/netplan"
	"github.com/lpmi-13/veilid-vnet/internal/veilidapi"
)

// Entry is one known node.
type Entry struct {
	NodeID string // VLD0:<base64url>
	VM     string // veilid-0N
	Raw    []byte // the ID's 32 bytes, as an envelope carries them
}

// Map is node ID to VM name, for the nodes this VM has seen.
type Map struct {
	byID map[string]Entry
}

// FromState builds the map from the local node's state: its own IDs plus every peer whose
// address is one of the five VMs'.
func FromState(self netplan.Node, s *veilidapi.State) *Map {
	m := &Map{byID: map[string]Entry{}}
	for _, id := range s.Network.NodeIDs {
		m.add(id, self.Name)
	}
	for _, p := range s.Network.Peers {
		_, host, _, err := veilidapi.PeerAddr(p.PeerAddress)
		if err != nil {
			continue
		}
		n, ok := netplan.ByAddrString(host)
		if !ok {
			continue
		}
		for _, id := range p.NodeIDs {
			m.add(id, n.Name)
		}
	}
	return m
}

func (m *Map) add(id, vm string) {
	raw, err := veilidapi.NodeIDBytes(id)
	if err != nil {
		return
	}
	m.byID[id] = Entry{NodeID: id, VM: vm, Raw: raw}
}

// Merge adds entries from another map (an older file, say) that this one lacks.
func (m *Map) Merge(o *Map) {
	for id, e := range o.byID {
		if _, ok := m.byID[id]; !ok {
			m.byID[id] = e
		}
	}
}

// VM names a node ID, or returns a short form of the ID.
func (m *Map) VM(id string) string {
	if e, ok := m.byID[id]; ok {
		return e.VM
	}
	return Short(id)
}

// Known reports whether the ID is in the map.
func (m *Map) Known(id string) bool { _, ok := m.byID[id]; return ok }

// IDOf returns a VM's node ID, if known.
func (m *Map) IDOf(vm string) (Entry, bool) {
	for _, e := range m.byID {
		if e.VM == vm {
			return e, true
		}
	}
	return Entry{}, false
}

// Entries returns the map sorted by VM name.
func (m *Map) Entries() []Entry {
	var es []Entry
	for _, e := range m.byID {
		es = append(es, e)
	}
	sort.Slice(es, func(i, j int) bool {
		if es[i].VM != es[j].VM {
			return es[i].VM < es[j].VM
		}
		return es[i].NodeID < es[j].NodeID
	})
	return es
}

// Len is the number of known IDs.
func (m *Map) Len() int { return len(m.byID) }

// Short shortens a node ID for display: VLD0:21TfFx… → 21TfFx.
func Short(id string) string {
	_, s, ok := strings.Cut(id, ":")
	if !ok {
		s = id
	}
	if len(s) > 6 {
		s = s[:6]
	}
	return s
}

// Format writes the map as the file the dissector and other tools read: node ID, VM name,
// and the ID's raw bytes in hex, tab separated.
func (m *Map) Format() string {
	var b strings.Builder
	b.WriteString("# node_id\tvm\traw_hex (written by vnet names)\n")
	for _, e := range m.Entries() {
		fmt.Fprintf(&b, "%s\t%s\t%s\n", e.NodeID, e.VM, hex.EncodeToString(e.Raw))
	}
	return b.String()
}

// Write saves the map to /run/vnet/nodes.tsv.
func (m *Map) Write() error {
	return config.WriteFileAtomic(config.NodesFile, []byte(m.Format()), 0o644)
}

// Read loads a map written by Write. A missing file gives an empty map.
func Read(path string) (*Map, error) {
	m := &Map{byID: map[string]Entry{}}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) >= 2 {
			m.add(f[0], f[1])
		}
	}
	return m, sc.Err()
}

// Refresh asks the local node for its state, merges it with the saved map and saves the
// result. It returns the map and the state it used.
func Refresh(self netplan.Node, c *veilidapi.Client) (*Map, *veilidapi.State, error) {
	s, err := c.GetState()
	if err != nil {
		return nil, nil, err
	}
	m := FromState(self, s)
	if old, err := Read(config.NodesFile); err == nil {
		m.Merge(old)
	}
	return m, s, m.Write()
}
