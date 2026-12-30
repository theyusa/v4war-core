package adblock

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var errBlockedByAdBlock = errors.New("blocked by adblock")

// ConnectionTracker enforces AdBlock decisions on routed TCP/UDP connections
// whose destination domain arrives directly (e.g. mixed-in / SOCKS / HTTP CONNECT)
// or via protocol sniffing, bypassing local DNS.
type ConnectionTracker struct {
	policy *RoutingPolicy
}

var _ adapter.ConnectionTracker = (*ConnectionTracker)(nil)

// NewConnectionTracker creates a router ConnectionTracker backed by engine.
func NewConnectionTracker(engine *Engine) *ConnectionTracker {
	return NewConnectionTrackerWithPolicy(&RoutingPolicy{engine: engine})
}

func NewConnectionTrackerWithPolicy(policy *RoutingPolicy) *ConnectionTracker {
	return &ConnectionTracker{policy: policy}
}

func (t *ConnectionTracker) decide(metadata adapter.InboundContext, recordAllowed bool) bool {
	if t == nil || t.policy == nil || metadata.Protocol == C.ProtocolDNS {
		return false
	}
	domain := domainFromMetadata(metadata)
	if domain == "" {
		return false
	}
	decision := t.policy.Decide(domain, &metadata)
	if decision.Evaluated && (decision.Blocked || recordAllowed) {
		t.policy.engine.recordConnection(domain, decision.Blocked, t.policy.logReason(decision, &metadata, transportStage(metadata.Network)))
	}
	return decision.Blocked
}

func (t *ConnectionTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	if outbound != nil {
		metadata.OutboundChain = []adapter.Outbound{outbound}
	}
	metadata.Network = N.NetworkTCP
	if t.decide(metadata, true) {
		_ = conn.Close()
		return &blockedConn{Conn: conn}
	}
	return conn
}

func (t *ConnectionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	if outbound != nil {
		metadata.OutboundChain = []adapter.Outbound{outbound}
	}
	metadata.Network = N.NetworkUDP
	if t.decide(metadata, true) {
		_ = conn.Close()
		return &blockedPacketConn{PacketConn: conn}
	}
	return conn
}

func (t *ConnectionTracker) RoutedFlow(_ context.Context, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) tun.FlowTracker {
	if outbound != nil {
		metadata.OutboundChain = []adapter.Outbound{outbound}
	}
	// RejectFlow has already recorded rejected flows. Record once when an allowed
	// flow is actually routed by the offload path.
	if t != nil && t.policy != nil && metadata.Protocol != C.ProtocolDNS {
		domain := domainFromMetadata(metadata)
		decision := t.policy.Decide(domain, &metadata)
		if decision.Evaluated && !decision.Blocked {
			t.policy.engine.recordConnection(domain, false, t.policy.logReason(decision, &metadata, transportStage(metadata.Network)))
		}
	}
	return nil
}

func (t *ConnectionTracker) RejectFlow(metadata adapter.InboundContext) bool {
	if metadata.Network != N.NetworkTCP && metadata.Network != N.NetworkUDP {
		return false
	}
	return t.decide(metadata, false)
}

func transportStage(network string) string {
	if network == N.NetworkUDP {
		return "udp"
	}
	return "tcp"
}

func domainFromMetadata(metadata adapter.InboundContext) string {
	if metadata.Domain != "" {
		return metadata.Domain
	}
	if metadata.Destination.IsFqdn() {
		return metadata.Destination.Fqdn
	}
	return ""
}

type blockedConn struct {
	net.Conn
}

func (c *blockedConn) Read(_ []byte) (int, error) {
	return 0, errBlockedByAdBlock
}

func (c *blockedConn) Write(_ []byte) (int, error) {
	return 0, errBlockedByAdBlock
}

func (c *blockedConn) Close() error {
	return nil
}

func (c *blockedConn) HandshakeSuccess() error {
	return errBlockedByAdBlock
}

func (c *blockedConn) Upstream() any {
	return nil
}

type blockedPacketConn struct {
	N.PacketConn
}

func (c *blockedPacketConn) ReadPacket(_ *buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, errBlockedByAdBlock
}

func (c *blockedPacketConn) WritePacket(_ *buf.Buffer, _ M.Socksaddr) error {
	return errBlockedByAdBlock
}

func (c *blockedPacketConn) Close() error {
	return nil
}

func (c *blockedPacketConn) Upstream() any {
	return nil
}
