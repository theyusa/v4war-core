package adblock

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func TestConnectionTrackerBlocksDirectDomainAndRecordsStats(t *testing.T) {
	dir := t.TempDir()
	adFile := filepath.Join(dir, "ad.txt")
	emptyFile := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(adFile, []byte("adblock.turtlecute.org\nads.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	engine := NewEngine()
	if err := engine.LoadLists(adFile, emptyFile, emptyFile, emptyFile, emptyFile); err != nil {
		t.Fatal(err)
	}
	engine.SetEnabled(true)

	tracker := NewConnectionTracker(engine)

	// 1. Blocked domain via Destination.Fqdn (simulates mixed-in CONNECT without local DNS).
	c1, c2 := net.Pipe()
	defer c2.Close()
	metaBlocked := adapter.InboundContext{
		Inbound:     "mixed-in",
		Destination: M.Socksaddr{Fqdn: "adblock.turtlecute.org", Port: 443},
	}
	wrapped := tracker.RoutedConnection(context.Background(), c1, metaBlocked, nil, nil)
	buf := make([]byte, 8)
	if _, err := wrapped.Read(buf); !errors.Is(err, errBlockedByAdBlock) {
		t.Fatalf("expected errBlockedByAdBlock on Read, got %v", err)
	}

	// 2. Allowed domain via sniffed metadata.Domain.
	a1, a2 := net.Pipe()
	defer a1.Close()
	defer a2.Close()
	metaAllowed := adapter.InboundContext{
		Inbound: "mixed-in",
		Domain:  "example.org",
	}
	if got := tracker.RoutedConnection(context.Background(), a1, metaAllowed, nil, nil); got != a1 {
		t.Fatalf("expected allowed connection to pass through unwrapped")
	}

	// 3. DNS protocol connections are skipped (handled by DNS AdblockHook).
	d1, d2 := net.Pipe()
	defer d1.Close()
	defer d2.Close()
	metaDNS := adapter.InboundContext{
		Protocol:    C.ProtocolDNS,
		Destination: M.Socksaddr{Fqdn: "adblock.turtlecute.org", Port: 53},
	}
	if got := tracker.RoutedConnection(context.Background(), d1, metaDNS, nil, nil); got != d1 {
		t.Fatalf("expected DNS protocol connection to be skipped by tracker")
	}

	if got := engine.totalQueries.Load(); got != 2 {
		t.Fatalf("expected totalQueries=2, got %d", got)
	}
	if got := engine.blockedQueries.Load(); got != 1 {
		t.Fatalf("expected blockedQueries=1, got %d", got)
	}
}
