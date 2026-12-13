// Package capture reads frames from an interface with an AF_PACKET socket, decodes the
// IP and transport headers, and writes pcap files. It needs no libpcap and no tshark, so it
// works on a stock VM too.
package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Frame is one captured link-layer frame.
type Frame struct {
	Time time.Time
	Data []byte
	// Outgoing is true for frames this VM sent.
	Outgoing bool
}

// Socket is an open capture.
type Socket struct {
	fd int
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Open starts capturing every frame on the interface, both directions.
func Open(ifname string) (*Socket, error) {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("opening a packet socket (needs root): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	tv := syscall.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	return &Socket{fd: fd}, nil
}

// Close stops the capture.
func (s *Socket) Close() error { return syscall.Close(s.fd) }

// ErrTimeout means no frame arrived within the read timeout.
var ErrTimeout = errors.New("no frame")

const packetOutgoing = 4 // PACKET_OUTGOING

// Read returns the next frame, or ErrTimeout after 200 ms with none.
func (s *Socket) Read() (Frame, error) {
	buf := make([]byte, 1<<18)
	n, from, err := syscall.Recvfrom(s.fd, buf, 0)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			return Frame{}, ErrTimeout
		}
		return Frame{}, err
	}
	f := Frame{Time: time.Now(), Data: buf[:n]}
	if ll, ok := from.(*syscall.SockaddrLinklayer); ok {
		f.Outgoing = ll.Pkttype == packetOutgoing
	}
	return f, nil
}

// Packet is a decoded IP packet carrying UDP or TCP.
type Packet struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            string // "UDP" or "TCP"
	Payload          []byte
	// TCPSeq is the sequence number of a TCP segment.
	TCPSeq uint32
}

// Decode parses an Ethernet frame. ok is false for anything but IPv4 or IPv6 with UDP or TCP.
func Decode(frame []byte) (p Packet, ok bool) {
	if len(frame) < 14 {
		return p, false
	}
	et := binary.BigEndian.Uint16(frame[12:14])
	b := frame[14:]
	if et == 0x8100 && len(frame) >= 18 { // one VLAN tag
		et = binary.BigEndian.Uint16(frame[16:18])
		b = frame[18:]
	}
	var proto byte
	switch et {
	case 0x0800:
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || len(b) < ihl {
			return p, false
		}
		if total >= ihl && total <= len(b) && total != 0 {
			b = b[:total]
		}
		proto = b[9]
		p.Src = netip.AddrFrom4([4]byte(b[12:16]))
		p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		b = b[ihl:]
	case 0x86dd:
		if len(b) < 40 {
			return p, false
		}
		plen := int(binary.BigEndian.Uint16(b[4:6]))
		proto = b[6]
		p.Src = netip.AddrFrom16([16]byte(b[8:24]))
		p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		b = b[40:]
		if plen > 0 && plen <= len(b) {
			b = b[:plen]
		}
	default:
		return p, false
	}
	switch proto {
	case 17:
		if len(b) < 8 {
			return p, false
		}
		p.Proto = "UDP"
		p.SrcPort = binary.BigEndian.Uint16(b[0:2])
		p.DstPort = binary.BigEndian.Uint16(b[2:4])
		p.Payload = b[8:]
	case 6:
		if len(b) < 20 {
			return p, false
		}
		off := int(b[12]>>4) * 4
		if off < 20 || len(b) < off {
			return p, false
		}
		p.Proto = "TCP"
		p.SrcPort = binary.BigEndian.Uint16(b[0:2])
		p.DstPort = binary.BigEndian.Uint16(b[2:4])
		p.TCPSeq = binary.BigEndian.Uint32(b[4:8])
		p.Payload = b[off:]
	default:
		return p, false
	}
	return p, true
}

// Port reports whether either end of the packet uses the port.
func (p Packet) Port(port uint16) bool { return p.SrcPort == port || p.DstPort == port }
