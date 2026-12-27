package probe

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type failingTunnelDialer struct {
	N.Dialer
	once     sync.Once
	first    chan struct{}
	attempts int
}

func (d *failingTunnelDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.attempts++
	d.once.Do(func() { close(d.first) })
	return nil, errors.New("test tunnel unavailable")
}

func TestTunnelLookupBacksOffAndRespondsToCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	dialer := &failingTunnelDialer{first: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := lookupThroughTunnel(ctx, dialer, "example.invalid")
		done <- err
	}()
	select {
	case <-dialer.first:
	case <-ctx.Done():
		t.Fatal("no initial DNS attempt")
	}
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || dialer.attempts > 2 {
			t.Fatalf("expected bounded failed attempts, got %d attempts and %v", dialer.attempts, err)
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("cancellation did not interrupt retry backoff")
	}
}
