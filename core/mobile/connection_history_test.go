package mobile

import (
	"context"
	"net"
	"os"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
)

type historyTestOutbound struct{ adapter.Outbound }

func (historyTestOutbound) Tag() string  { return "out" }
func (historyTestOutbound) Type() string { return "direct" }

func TestHistoryTrafficAccounting(t *testing.T) {
	i := &Instance{traffic: trafficcontrol.NewManager()}
	i.setupHistory()
	if !i.historyAccounting {
		if os.Getenv("V4WAR_REQUIRE_HISTORY") == "1" {
			t.Fatal("the pinned sing-box core must support connection history")
		}
		t.Skip("core without history controls")
	}
	defer i.traffic.Clear()
	for _, limit := range []int32{0, 1, 500} {
		if !i.SetConnectionHistory(10, limit, true) {
			t.Fatal("configure")
		}
		client, server := net.Pipe()
		out := historyTestOutbound{}
		conn := i.traffic.RoutedConnection(context.Background(), client, adapter.InboundContext{Network: "tcp", OutboundChain: []adapter.Outbound{out}}, nil, out)
		meta := i.traffic.Connections()[0]
		meta.Upload.Store(100)
		if n := i.QueryOutboundStats("out", "up"); n != 100 {
			t.Fatalf("active %d", n)
		}
		meta.Upload.Store(150)
		meta.Download.Store(75)
		conn.Close()
		server.Close()
		if limit == 0 && len(i.traffic.ClosedConnections()) != 0 {
			t.Fatal("retained when disabled")
		}
		i.SetConnectionHistory(10, limit, true)
		if n := i.QueryOutboundStats("out", "up"); n != 50 {
			t.Fatalf("final %d", n)
		}
		if n := i.QueryOutboundStats("out", "down"); n != 75 {
			t.Fatalf("download %d", n)
		}
		if n := i.QueryOutboundStats("out", "up"); n != 0 {
			t.Fatalf("duplicate %d", n)
		}
		if len(i.seenConnTraffic) != 0 {
			t.Fatal("closed ID retained")
		}
	}
}
