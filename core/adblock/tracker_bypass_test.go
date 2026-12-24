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
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type bypassTestPacketConn struct {
	N.PacketConn
	closed bool
}

func (c *bypassTestPacketConn) Close() error {
	c.closed = true
	return nil
}

func TestConnectionTrackerPackageBypass(t *testing.T) {
	dir := t.TempDir()
	adFile := filepath.Join(dir, "ad.txt")
	emptyFile := filepath.Join(dir, "empty.txt")

	if err := os.WriteFile(adFile, []byte("ads.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
		t.Fatal(err)
	}

	engine := NewEngine()
	if err := engine.LoadLists(adFile, emptyFile, emptyFile, emptyFile, emptyFile); err != nil {
		t.Fatal(err)
	}

	tracker := NewConnectionTracker(engine)

	tests := []struct {
		name       string
		packages   []string
		enabled    bool
		exemptions []string
		domain     string
		protocol   string
		blocked    bool
	}{
		{"normal", []string{"normal"}, true, []string{"exempt"}, "ads.example.com", "", true},
		{"exempt", []string{"exempt"}, true, []string{"exempt"}, "ads.example.com", "", false},
		{"unknown", nil, true, []string{"exempt"}, "ads.example.com", "", true},
		{"shared-all", []string{"exempt", "shared"}, true, []string{"exempt", "shared"}, "ads.example.com", "", false},
		{"shared-partial", []string{"exempt", "normal"}, true, []string{"exempt"}, "ads.example.com", "", true},
		{"removed-exemption", []string{"exempt"}, true, nil, "ads.example.com", "", true},
		{"disabled", []string{"normal"}, false, nil, "ads.example.com", "", false},
		{"reenabled", []string{"normal"}, true, nil, "ads.example.com", "", true},
		{"clean-domain", []string{"normal"}, true, nil, "clean.example.com", "", false},
		{"dns-protocol", []string{"normal"}, true, nil, "ads.example.com", C.ProtocolDNS, false},
		{"unknown-domain", []string{"normal"}, true, nil, "", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			engine.SetBypassPackages(tc.exemptions)
			engine.SetEnabled(tc.enabled)

			metadata := adapter.InboundContext{
				Domain:   tc.domain,
				Protocol: tc.protocol,
			}

			if tc.packages != nil {
				metadata.ProcessInfo = &adapter.ConnectionOwner{
					PackageNames: tc.packages,
				}
			}

			t.Run("flow", func(t *testing.T) {
				for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
					t.Run(network, func(t *testing.T) {
						flowMetadata := metadata
						flowMetadata.Network = network

						if got := tracker.RejectFlow(flowMetadata); got != tc.blocked {
							t.Fatalf("RejectFlow = %v, want %v", got, tc.blocked)
						}
					})
				}

				icmpMetadata := metadata
				icmpMetadata.Network = N.NetworkICMP

				if tracker.RejectFlow(icmpMetadata) {
					t.Fatal("ICMP flow must not be rejected by AdBlock")
				}
			})

			t.Run("tcp", func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()

				got := tracker.RoutedConnection(
					context.Background(), conn, metadata, nil, nil,
				)

				if !tc.blocked {
					if got != conn {
						t.Fatal("allowed TCP connection was wrapped")
					}
					return
				}

				if got == conn {
					t.Fatal("blocked TCP connection was not wrapped")
				}

				if _, err := got.Read(make([]byte, 8)); !errors.Is(err, errBlockedByAdBlock) {
					t.Fatalf("unexpected TCP read error: %v", err)
				}

				if _, err := got.Write([]byte("test")); !errors.Is(err, errBlockedByAdBlock) {
					t.Fatalf("unexpected TCP write error: %v", err)
				}

				if _, err := peer.Write([]byte("test")); err == nil {
					t.Fatal("blocked TCP connection was not closed")
				}
			})

			t.Run("udp", func(t *testing.T) {
				conn := &bypassTestPacketConn{}

				got := tracker.RoutedPacketConnection(
					context.Background(), conn, metadata, nil, nil,
				)

				if !tc.blocked {
					if got != conn || conn.closed {
						t.Fatal("allowed UDP connection was modified or closed")
					}
					return
				}

				if got == conn || !conn.closed {
					t.Fatal("blocked UDP connection was not wrapped and closed")
				}

				packet := buf.New()
				defer packet.Release()

				if _, err := got.ReadPacket(packet); !errors.Is(err, errBlockedByAdBlock) {
					t.Fatalf("unexpected UDP read error: %v", err)
				}

				if err := got.WritePacket(packet, M.Socksaddr{}); !errors.Is(err, errBlockedByAdBlock) {
					t.Fatalf("unexpected UDP write error: %v", err)
				}
			})
		})
	}
}
