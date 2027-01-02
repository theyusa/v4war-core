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
	pcapMagicNumber   uint32 = 0xa1b2c3d4
	pcapVersionMajor  uint16 = 2
	pcapVersionMinor  uint16 = 4
	pcapSnapLen       uint32 = 65535
	pcapLinkTypeRaw   uint32 = 101 // LINKTYPE_RAW (raw IPv4/IPv6 packets)
	defaultPcapMaxMiB        = 100
	maxPcapMaxMiB            = 1024
	pcapMiB                  = 1024 * 1024
)

var (
	pcapMu     sync.RWMutex
	pcapConfig struct {
		path     string
		maxBytes int
	}
)

// SetPcapPath configures PCAP capture with the default 100 MiB limit.
func SetPcapPath(path string) {
	SetPcapCapture(path, defaultPcapMaxMiB)
}

// SetPcapCapture configures the path and file size limit for subsequent TUN opens.
// An empty path disables capture. Limits outside 1–1024 MiB use the default.
func SetPcapCapture(path string, maxMiB int32) {
	if maxMiB < 1 || maxMiB > maxPcapMaxMiB {
		maxMiB = defaultPcapMaxMiB
	}
	pcapMu.Lock()
	pcapConfig.path = strings.TrimSpace(path)
	pcapConfig.maxBytes = int(maxMiB) * pcapMiB
	pcapMu.Unlock()
}

// GetPcapPath returns the currently configured PCAP capture path, or "" if disabled.
func GetPcapPath() string {
	pcapMu.RLock()
	defer pcapMu.RUnlock()
	return pcapConfig.path
}

func wrapTunWithPcap(inner tun.Tun) tun.Tun {
	pcapMu.RLock()
	config := pcapConfig
	pcapMu.RUnlock()
	path := config.path
	if path == "" || inner == nil {
		return inner
	}
	writer, err := newPcapWriter(path, config.maxBytes)
	if err != nil {
		pump.push(LogLevelWarn, "PCAP capture could not start: "+err.Error())
		return inner
	}
	base := &pcapTun{Tun: inner, writer: writer}
	return wrapGVisorPcap(inner, base)
}

type pcapWriter struct {
	mu           sync.Mutex
	file         *os.File
	buf          *bufio.Writer
	closed       bool
	pending      int
	maxBytes     int
	writtenBytes int
	limitReached bool
	writeFailed  bool
}

func newPcapWriter(path string, maxBytes int) (*pcapWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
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
		_ = os.Remove(path)
		return nil, err
	}
	if err = bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return &pcapWriter{file: f, buf: bw, maxBytes: maxBytes, writtenBytes: len(hdr)}, nil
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
	if w.closed || w.limitReached || w.writeFailed {
		return
	}
	recordBytes := len(rec) + len(incl)
	if recordBytes > w.maxBytes-w.writtenBytes {
		w.limitReached = true
		w.recordFailure(w.buf.Flush())
		return
	}
	if _, err := w.buf.Write(rec[:]); err != nil {
		w.recordFailure(err)
		return
	}
	if _, err := w.buf.Write(incl); err != nil {
		w.recordFailure(err)
		return
	}
	w.writtenBytes += recordBytes
	w.pending++
	if w.writtenBytes == w.maxBytes {
		w.limitReached = true
	}
	if w.pending >= 32 || w.limitReached {
		w.recordFailure(w.buf.Flush())
		w.pending = 0
	}
}

// The capture is optional. Report failures once without interrupting packet I/O.
func (w *pcapWriter) recordFailure(err error) {
	if err != nil && !w.writeFailed {
		w.writeFailed = true
		pump.push(LogLevelWarn, "PCAP capture stopped: "+err.Error())
	}
}

func (w *pcapWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	flushErr := w.buf.Flush()
	w.recordFailure(flushErr)
	closeErr := w.file.Close()
	w.recordFailure(closeErr)
	if flushErr != nil {
		return flushErr
	}
	return closeErr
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
