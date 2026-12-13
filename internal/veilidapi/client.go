// Package veilidapi talks to a veilid-server over its IPC socket, using the JSON client API:
// one JSON object per line each way. The server also sends unsolicited "Update" lines, which
// this client skips.
package veilidapi

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultSocket is the IPC socket of the node on this VM (plan §4.2).
const DefaultSocket = "/srv/vnet/ipc/0"

// Client is one connection to a node's client API. It is not safe for concurrent use.
type Client struct {
	conn    net.Conn
	r       *bufio.Reader
	timeout time.Duration
	next    atomic.Uint64
}

// Dial connects to the node's IPC socket.
func Dial(path string, timeout time.Duration) (*Client, error) {
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, fmt.Errorf("can't reach the node's IPC socket %s: %w", path, err)
	}
	return &Client{conn: conn, r: bufio.NewReaderSize(conn, 1<<20), timeout: timeout}, nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

type response struct {
	Type  string          `json:"type"`
	ID    uint64          `json:"id"`
	Op    string          `json:"op"`
	Value json.RawMessage `json:"value"`
	Error json.RawMessage `json:"error"`
}

// Call sends one request and returns the response's value.
func (c *Client) Call(op string, args map[string]any) (json.RawMessage, error) {
	id := c.next.Add(1)
	req := map[string]any{"id": id, "op": op}
	maps.Copy(req, args)
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	for {
		line, err := c.r.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("reading the node's answer to %s: %w", op, err)
		}
		var resp response
		if json.Unmarshal(line, &resp) != nil || resp.Type != "Response" || resp.ID != id {
			continue
		}
		if len(resp.Error) > 0 && string(resp.Error) != "null" {
			return nil, fmt.Errorf("%s: %s", op, resp.Error)
		}
		return resp.Value, nil
	}
}

// GetState returns the node's whole state.
func (c *Client) GetState() (*State, error) {
	v, err := c.Call("GetState", nil)
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(v, &s); err != nil {
		return nil, fmt.Errorf("decoding GetState: %w", err)
	}
	return &s, nil
}

// Debug runs one debug command (the ones veilid-cli passes through, such as "entries") and
// returns its text.
func (c *Client) Debug(command string) (string, error) {
	v, err := c.Call("Debug", map[string]any{"command": command})
	if err != nil {
		return "", err
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return string(v), nil
	}
	return s, nil
}

// U64 is a number Veilid sends as a JSON string (its 64-bit types) or a plain number.
type U64 uint64

// UnmarshalJSON accepts "123", 123 and null.
func (u *U64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" || s == "" {
		*u = 0
		return nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return fmt.Errorf("not a number: %s", b)
		}
		v = uint64(f)
	}
	*u = U64(v)
	return nil
}

// Duration reads a TimestampDuration, which counts microseconds.
func (u U64) Duration() time.Duration { return time.Duration(u) * time.Microsecond }

// State is the part of GetState vnet uses.
type State struct {
	Attachment Attachment `json:"attachment"`
	Network    Network    `json:"network"`
}

// Attachment is the node's attachment and readiness.
type Attachment struct {
	State                string `json:"state"`
	PublicInternetReady  bool   `json:"public_internet_ready"`
	LocalNetworkReady    bool   `json:"local_network_ready"`
	Uptime               U64    `json:"uptime"`
	AttachedUptime       *U64   `json:"attached_uptime"`
	ReliablePeerCount    U64    `json:"reliable_peer_count"`
	LivePeerCount        U64    `json:"live_peer_count"`
	EstimatedNetworkSize U64    `json:"estimated_network_size"`
	MedianLatency        *U64   `json:"median_latency"`
}

// Network is the node's network state and its recently used peers.
type Network struct {
	Started bool     `json:"started"`
	BpsDown U64      `json:"bps_down"`
	BpsUp   U64      `json:"bps_up"`
	Peers   []Peer   `json:"peers"`
	NodeIDs []string `json:"node_ids"`
}

// Peer is one entry of the node's peer table.
type Peer struct {
	NodeIDs     []string  `json:"node_ids"`
	PeerAddress string    `json:"peer_address"`
	PeerStats   PeerStats `json:"peer_stats"`
}

// PeerStats is what the node has measured about one peer.
type PeerStats struct {
	Latency  *Latency       `json:"latency"`
	Transfer TransferDownUp `json:"transfer"`
}

// Latency is a peer's recent round-trip times, in microseconds.
type Latency struct {
	Fastest U64 `json:"fastest"`
	Average U64 `json:"average"`
	Slowest U64 `json:"slowest"`
	TM90    U64 `json:"tm90"`
	TM75    U64 `json:"tm75"`
	P90     U64 `json:"p90"`
	P75     U64 `json:"p75"`
}

// TransferDownUp is the traffic each way with one peer. Down is from the peer to us.
type TransferDownUp struct {
	Down Transfer `json:"down"`
	Up   Transfer `json:"up"`
}

// Transfer is a byte total and recent rates.
type Transfer struct {
	Total   U64 `json:"total"`
	Maximum U64 `json:"maximum"`
	Average U64 `json:"average"`
	Minimum U64 `json:"minimum"`
}

// Ready reports whether the node meets milestone 1's bar: fully attached, publicly ready,
// and with at least want live peers. The reason says what is missing.
func (s *State) Ready(want int) (bool, string) {
	a := s.Attachment
	switch {
	case a.State != "AttachedFull":
		return false, fmt.Sprintf("attachment is %s, not AttachedFull", a.State)
	case !a.PublicInternetReady:
		return false, "the PublicInternet routing domain is not ready"
	case int(a.LivePeerCount) < want:
		return false, fmt.Sprintf("%d live peers, not %d", a.LivePeerCount, want)
	}
	return true, ""
}

// PeerAddr splits a peer address such as "UDP:170.64.0.12:5150" or
// "TCP:[2a03:b0c0:0:200::1]:5150" into its protocol, host and port.
func PeerAddr(s string) (proto, host, port string, err error) {
	proto, rest, ok := strings.Cut(s, ":")
	if !ok {
		return "", "", "", fmt.Errorf("peer address %q has no protocol", s)
	}
	host, port, err = net.SplitHostPort(rest)
	return proto, host, port, err
}

// NodeIDBytes decodes a typed node ID ("VLD0:<base64url>") to its raw bytes, as they appear
// in an envelope's sender and recipient fields.
func NodeIDBytes(id string) ([]byte, error) {
	_, enc, ok := strings.Cut(id, ":")
	if !ok {
		return nil, fmt.Errorf("node ID %q has no crypto kind", id)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(enc, "="))
	if err != nil {
		return nil, fmt.Errorf("node ID %q: %w", id, err)
	}
	return b, nil
}

// ErrNotRunning is returned when the node's socket is missing.
var ErrNotRunning = errors.New("the node is not running")
