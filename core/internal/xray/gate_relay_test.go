package xray

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type failedReader struct{ net.Conn }

func (failedReader) Read([]byte) (int, error) { return 0, errors.New("reset") }

func TestRelayErrorUnblocksSilentPeer(t *testing.T) {
	a, b := net.Pipe()
	c, d := net.Pipe()
	defer b.Close()
	defer d.Close()
	done := make(chan struct{}, 2)
	go relay(a, c, done)
	go relay(c, failedReader{a}, done)
	for range 2 {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("relay still blocked after reset")
		}
	}
}

type halfCloser struct {
	net.Conn
	closedWrite bool
}

func (c *halfCloser) CloseWrite() error {
	c.closedWrite = true
	return nil
}

func TestRelayEOFKeepsReverseDirection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c, d := net.Pipe()
	defer c.Close()
	d.Close()
	dst := &halfCloser{Conn: a}
	relay(dst, c, make(chan struct{}, 1))
	if !dst.closedWrite {
		t.Fatal("EOF not forwarded")
	}
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	go b.Write([]byte("reply"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "reply" {
		t.Fatalf("reverse transfer: %s, %v", buf, err)
	}
}
