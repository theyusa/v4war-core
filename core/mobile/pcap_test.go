package mobile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestPcapWriterWritesValidWiresharkFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.pcap")
	w, err := newPcapWriter(path)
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
