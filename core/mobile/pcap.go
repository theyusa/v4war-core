package mobile

import (
	"bufio"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	tun "github.com/sagernet/sing-tun"
)

const (
	pcapMagicNumber  uint32 = 0xa1b2c3d4
	pcapVersionMajor uint16 = 2
	pcapVersionMinor uint16 = 4
	pcapSnapLen      uint32 = 65535
	pcapLinkTypeRaw  uint32 = 101 // LINKTYPE_RAW (raw IPv4/IPv6 packets)
)

var (
	pcapMu   sync.RWMutex
	pcapPath string
)

// SetPcapPath enables RFC PCAP capture for subsequent TUN opens when path is non-empty, or disables it when empty.
func SetPcapPath(path string) {
	pcapMu.Lock()
	pcapPath = strings.TrimSpace(path)
	pcapMu.Unlock()
}

// GetPcapPath returns the currently configured PCAP capture path, or "" if disabled.
func GetPcapPath() string {
	pcapMu.RLock()
	defer pcapMu.RUnlock()
	return pcapPath
}

func wrapTunWithPcap(inner tun.Tun) tun.Tun {
	path := GetPcapPath()
	if path == "" || inner == nil {
		return inner
	}
	writer, err := newPcapWriter(path)
	if err != nil {
		return inner
	}
	return &pcapTun{Tun: inner, writer: writer}
}

type pcapWriter struct {
	mu      sync.Mutex
	file    *os.File
	buf     *bufio.Writer
	closed  bool
	pending int
}

func newPcapWriter(path string) (*pcapWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(f, 32*1024)
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicNumber)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)
	// thiszone (8:12) = 0, sigfigs (12:16) = 0
	binary.LittleEndian.PutUint32(hdr[16:20], pcapSnapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], pcapLinkTypeRaw)
	if _, err = bw.Write(hdr[:]); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err = bw.Flush(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &pcapWriter{file: f, buf: bw}, nil
}

func (w *pcapWriter) writePacket(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	// Only record raw IPv4/IPv6 packets.
	ver := pkt[0] >> 4
	if ver != 4 && ver != 6 {
		return
	}
	origLen := uint32(len(pkt))
	incl := pkt
	if uint32(len(incl)) > pcapSnapLen {
		incl = incl[:pcapSnapLen]
	}
	now := time.Now()
	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[0:4], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(rec[4:8], uint32(now.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(incl)))
	binary.LittleEndian.PutUint32(rec[12:16], origLen)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	_, _ = w.buf.Write(rec[:])
	_, _ = w.buf.Write(incl)
	w.pending++
	if w.pending >= 32 {
		_ = w.buf.Flush()
		w.pending = 0
	}
}

func (w *pcapWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	_ = w.buf.Flush()
	return w.file.Close()
}

type pcapTun struct {
	tun.Tun
	writer *pcapWriter
}

func (p *pcapTun) Read(b []byte) (int, error) {
	n, err := p.Tun.Read(b)
	if n > 0 {
		p.writer.writePacket(b[:n])
	}
	return n, err
}

func (p *pcapTun) Write(b []byte) (int, error) {
	if len(b) > 0 {
		p.writer.writePacket(b)
	}
	return p.Tun.Write(b)
}

func (p *pcapTun) Close() error {
	_ = p.writer.Close()
	return p.Tun.Close()
}
