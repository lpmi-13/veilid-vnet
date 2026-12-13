// Package wire decodes Veilid's framing on port 5150 (plan §4.4.2), as far as it is visible
// without the session's secrets: UDP fragment headers, TCP frames, and envelope headers.
package wire

import (
	"encoding/binary"
	"errors"
)

// Envelope field offsets (veilid-core/src/crypto/envelope/mod.rs).
const (
	EnvMagicOff     = 0x00 // "ENV0"
	EnvKindOff      = 0x04 // crypto kind, "VLD0"
	EnvSizeOff      = 0x08 // u16, the whole envelope's size
	EnvTimestampOff = 0x0A // u64 microseconds
	EnvNonceOff     = 0x12 // [24]
	EnvSenderOff    = 0x2A // [32]
	EnvRecipientOff = 0x4A // [32]
	EnvHeaderLen    = 0x6A
	IDLen           = 32
)

// UDP fragment header: 0x01, reserved, sequence u16 BE, offset u16 BE, total length u16 BE.
const (
	FragHeaderLen = 8
	fragVersion   = 0x01
)

// Fragment is one UDP datagram's assembly header.
type Fragment struct {
	Seq    uint16
	Offset uint16
	Total  uint16
	Chunk  []byte
}

// ParseUDP reads a Veilid UDP datagram. QUIC (WebTransport) shares port 5150; ok is false
// for it and anything else that doesn't start with the fragment header.
func ParseUDP(b []byte) (f Fragment, ok bool) {
	if len(b) < FragHeaderLen || b[0] != fragVersion {
		return f, false
	}
	f.Seq = binary.BigEndian.Uint16(b[2:4])
	f.Offset = binary.BigEndian.Uint16(b[4:6])
	f.Total = binary.BigEndian.Uint16(b[6:8])
	f.Chunk = b[FragHeaderLen:]
	return f, true
}

// IsQUIC reports whether a UDP payload on Veilid's port is QUIC (WebTransport) rather than
// a Veilid fragment. It can't test QUIC's own header bits: Quinn greases the fixed bit
// (RFC 9287), so short-header packets may start 0x00-0x3f. Anything that isn't a fragment
// header is QUIC. (QUIC's client side also uses an ephemeral port, unlike Veilid's UDP.)
func IsQUIC(b []byte) bool { return len(b) > 0 && !(b[0] == fragVersion && len(b) >= FragHeaderLen) }

// TCP frames: 'V' 'L', then the length as u16 little-endian, then the message.
const TCPHeaderLen = 4

// ParseTCPFrame reads one frame at the start of b. ok is false if b doesn't start a frame.
func ParseTCPFrame(b []byte) (msg []byte, frameLen int, ok bool) {
	if len(b) < TCPHeaderLen || b[0] != 'V' || b[1] != 'L' {
		return nil, 0, false
	}
	n := int(binary.LittleEndian.Uint16(b[2:4]))
	end := min(TCPHeaderLen+n, len(b))
	return b[TCPHeaderLen:end], TCPHeaderLen + n, true
}

// Envelope is an envelope's readable header. With a network key, the nonce and both IDs
// are XORed with the key's bytes.
type Envelope struct {
	Kind      string
	Size      uint16
	Timestamp uint64
	Sender    [IDLen]byte
	Recipient [IDLen]byte
}

// ErrNotEnvelope means the bytes don't start with ENV0.
var ErrNotEnvelope = errors.New("not an ENV0 envelope")

// ParseEnvelope reads an envelope header from the start of a message.
func ParseEnvelope(b []byte) (Envelope, error) {
	var e Envelope
	if len(b) < EnvHeaderLen || string(b[:4]) != "ENV0" {
		return e, ErrNotEnvelope
	}
	e.Kind = string(b[EnvKindOff : EnvKindOff+4])
	e.Size = binary.LittleEndian.Uint16(b[EnvSizeOff:])
	e.Timestamp = binary.LittleEndian.Uint64(b[EnvTimestampOff:])
	copy(e.Sender[:], b[EnvSenderOff:])
	copy(e.Recipient[:], b[EnvRecipientOff:])
	return e, nil
}

// XOR returns a XOR k.
func XOR(a [IDLen]byte, k []byte) [IDLen]byte {
	var out [IDLen]byte
	for i := range a {
		out[i] = a[i] ^ k[i%len(k)]
	}
	return out
}

// Message returns the Veilid message that starts in a port-5150 payload, if any: the first
// fragment of a UDP message, or a TCP segment that begins a frame.
func Message(proto string, payload []byte) ([]byte, bool) {
	switch proto {
	case "UDP":
		f, ok := ParseUDP(payload)
		if !ok || f.Offset != 0 {
			return nil, false
		}
		return f.Chunk, true
	case "TCP":
		m, _, ok := ParseTCPFrame(payload)
		return m, ok
	}
	return nil, false
}
