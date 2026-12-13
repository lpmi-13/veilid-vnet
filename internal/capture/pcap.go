package capture

import (
	"bufio"
	"encoding/binary"
	"io"
	"time"
)

// PcapWriter writes the classic pcap format with nanosecond timestamps, which Wireshark,
// tshark and every pcap tool read.
type PcapWriter struct {
	w *bufio.Writer
}

const (
	pcapMagicNanos = 0xa1b23c4d
	linkEthernet   = 1
	snapLen        = 262144
)

// NewPcapWriter writes the file header.
func NewPcapWriter(w io.Writer) (*PcapWriter, error) {
	bw := bufio.NewWriter(w)
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], pcapMagicNanos)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], snapLen)
	binary.LittleEndian.PutUint32(h[20:], linkEthernet)
	if _, err := bw.Write(h); err != nil {
		return nil, err
	}
	return &PcapWriter{w: bw}, nil
}

// WriteFrame appends one frame.
func (p *PcapWriter) WriteFrame(t time.Time, data []byte) error {
	n := len(data)
	if n > snapLen {
		data = data[:snapLen]
	}
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h[0:], uint32(t.Unix()))
	binary.LittleEndian.PutUint32(h[4:], uint32(t.Nanosecond()))
	binary.LittleEndian.PutUint32(h[8:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[12:], uint32(n))
	if _, err := p.w.Write(h); err != nil {
		return err
	}
	_, err := p.w.Write(data)
	return err
}

// Flush writes buffered frames out.
func (p *PcapWriter) Flush() error { return p.w.Flush() }

// PcapReader reads files written by PcapWriter (and other little-endian classic pcaps).
type PcapReader struct {
	r     *bufio.Reader
	nanos bool
}

// NewPcapReader reads the file header.
func NewPcapReader(r io.Reader) (*PcapReader, error) {
	br := bufio.NewReader(r)
	h := make([]byte, 24)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, err
	}
	magic := binary.LittleEndian.Uint32(h)
	if magic != pcapMagicNanos && magic != 0xa1b2c3d4 {
		return nil, io.ErrUnexpectedEOF
	}
	return &PcapReader{r: br, nanos: magic == pcapMagicNanos}, nil
}

// Next returns the next frame, or io.EOF.
func (p *PcapReader) Next() (Frame, error) {
	h := make([]byte, 16)
	if _, err := io.ReadFull(p.r, h); err != nil {
		return Frame{}, err
	}
	sec := int64(binary.LittleEndian.Uint32(h[0:]))
	frac := int64(binary.LittleEndian.Uint32(h[4:]))
	if !p.nanos {
		frac *= 1000
	}
	data := make([]byte, binary.LittleEndian.Uint32(h[8:]))
	if _, err := io.ReadFull(p.r, data); err != nil {
		return Frame{}, err
	}
	return Frame{Time: time.Unix(sec, frac), Data: data}, nil
}
