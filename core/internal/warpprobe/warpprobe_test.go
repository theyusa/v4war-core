package warpprobe

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestWireGuardHandshakeInitiationAndResponse(t *testing.T) {
	priv := make([]byte, 32)
	peerPub := make([]byte, 32)
	_, _ = rand.Read(priv)
	_, _ = rand.Read(peerPub)

	cfg := `{"type":"wireguard","private_key":"` + base64.StdEncoding.EncodeToString(priv) +
		`","peers":[{"public_key":"` + base64.StdEncoding.EncodeToString(peerPub) +
		`","reserved":[12,34,56]}]}`

	prober, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	if prober.DefaultPort() != 2408 {
		t.Fatalf("expected default port 2408, got %d", prober.DefaultPort())
	}

	// Spin up a local UDP responder that validates Type-1 initiation & replies with Type-2 response.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 256)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil || n != wgInitSize || buf[0] != wgTypeInit {
			return
		}
		if buf[1] != 12 || buf[2] != 34 || buf[3] != 56 {
			return
		}
		senderIdx := binary.LittleEndian.Uint32(buf[4:8])
		resp := make([]byte, wgResponseSize)
		resp[0] = wgTypeResponse
		binary.LittleEndian.PutUint32(resp[8:12], senderIdx)
		_, _ = pc.WriteTo(resp, addr)
	}()

	target := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	res := prober.Probe(context.Background(), target, nil, 1, 2*time.Second)
	if res.Err != nil || res.Sent != 1 || res.Answered != 1 {
		t.Fatalf("expected 1/1 handshake response, got sent=%d answered=%d err=%v", res.Sent, res.Answered, res.Err)
	}
}
