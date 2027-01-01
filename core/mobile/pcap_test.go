package mobile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"testing"

	tun "github.com/sagernet/sing-tun"
)

func TestPcapWriterWritesValidWiresharkFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.pcap")
	w, err := newPcapWriter(path, 100*pcapMiB)
	if err != nil {
		t.Fatalf("newPcapWriter: %v", err)
	}
	// Minimal IPv4 header packet (version 4) + invalid non-IP packet (version 1, should be ignored).
	ipv4 := make([]byte, 20)
	ipv4[0] = 0x45
	ipv4[19] = 0xAB
	w.writePacket(ipv4)
	w.writePacket([]byte{0x10, 0x00, 0x00})
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	expectedLen := 24 + 16 + len(ipv4)
	if len(data) != expectedLen {
		t.Fatalf("expected %d bytes, got %d", expectedLen, len(data))
	}
	if magic := binary.LittleEndian.Uint32(data[0:4]); magic != pcapMagicNumber {
		t.Fatalf("unexpected magic: 0x%x", magic)
	}
	if linkType := binary.LittleEndian.Uint32(data[20:24]); linkType != pcapLinkTypeRaw {
		t.Fatalf("unexpected linktype: %d", linkType)
	}
	if inclLen := binary.LittleEndian.Uint32(data[32:36]); inclLen != uint32(len(ipv4)) {
		t.Fatalf("unexpected inclLen: %d", inclLen)
	}
	if data[len(data)-1] != 0xAB {
		t.Fatalf("payload mismatch")
	}
}

func TestPcapWriterLimit(t *testing.T) {
	for _, extra := range []int{0, -1} {
		path := filepath.Join(t.TempDir(), "capture.pcap")
		packet := make([]byte, 20)
		packet[0], packet[19] = 0x45, 0xab
		limit := 24 + 2*(16+len(packet)) + extra
		w, err := newPcapWriter(path, limit)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			w.writePacket(packet)
		}
		want := 24 + (2+extra)*(16+len(packet))
		data, err := os.ReadFile(path)
		if err != nil || len(data) != want || data[len(data)-1] != 0xab || !w.limitReached {
			t.Fatalf("limit=%d: capture size=%d, want=%d, error=%v", limit, len(data), want, err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w.writePacket(packet)
	}
}

func TestPcapWriterConcurrentLimitAndClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	const limit = 24 + 36*64
	w, err := newPcapWriter(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 32; j++ {
				w.writePacket(packet)
			}
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != limit {
		t.Fatalf("capture size=%d, want=%d, error=%v", len(data), limit, err)
	}
	for i := 24; i < len(data); i += 36 {
		if binary.LittleEndian.Uint32(data[i+8:i+12]) != 20 || data[i+16] != 0x45 {
			t.Fatalf("invalid packet at offset %d", i)
		}
	}
	if other, err := newPcapWriter(path, limit); err == nil {
		other.Close()
		t.Fatal("existing capture must not be overwritten")
	}
}

func TestPcapWriterCloseWhileWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	w, err := newPcapWriter(path, 24+36*64)
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	w.writePacket(packet)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 256; j++ {
			w.writePacket(packet)
		}
	}()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 60 || len(data) > 24+36*64 || (len(data)-24)%36 != 0 {
		t.Fatalf("invalid capture after concurrent close: size=%d, error=%v", len(data), err)
	}
}

type pcapTestTun struct{ tun.Tun }

func (*pcapTestTun) Close() error { return nil }

func TestPcapCaptureConfiguration(t *testing.T) {
	t.Cleanup(func() { SetPcapPath("") })
	inner := &pcapTestTun{}
	for _, tt := range []struct {
		name  string
		limit int32
		want  int
	}{
		{"minimum", 1, 1},
		{"maximum", 1024, 1024},
		{"below minimum", 0, 100},
		{"above maximum", 1025, 100},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capture.pcap")
			SetPcapCapture("  "+path+"  ", tt.limit)
			if got := GetPcapPath(); got != path {
				t.Fatalf("path = %q, want %q", got, path)
			}
			capture, ok := wrapTunWithPcap(inner).(*pcapTun)
			if !ok {
				t.Fatal("capture was not enabled")
			}
			t.Cleanup(func() { _ = capture.Close() })
			if got := capture.writer.maxBytes; got != tt.want*pcapMiB {
				t.Fatalf("limit = %d bytes, want %d MiB", got, tt.want)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "legacy.pcap")
	SetPcapCapture(path, 1)
	SetPcapPath(path)
	capture, ok := wrapTunWithPcap(inner).(*pcapTun)
	if !ok {
		t.Fatal("legacy capture was not enabled")
	}
	t.Cleanup(func() { _ = capture.Close() })
	if got := capture.writer.maxBytes; got != 100*pcapMiB {
		t.Fatalf("legacy limit = %d bytes, want 100 MiB", got)
	}
	SetPcapCapture(" ", 1)
	if got := wrapTunWithPcap(inner); got != inner {
		t.Fatal("empty path should disable capture")
	}
}
