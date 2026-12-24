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
	engine *Engine
}

var _ adapter.ConnectionTracker = (*ConnectionTracker)(nil)

// NewConnectionTracker creates a router ConnectionTracker backed by engine.
func NewConnectionTracker(engine *Engine) *ConnectionTracker {
	return &ConnectionTracker{engine: engine}
}

func (t *ConnectionTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if t == nil || t.engine == nil || !t.engine.IsEnabled() {
		return conn
	}
	if metadata.ProcessInfo != nil && t.engine.IsPackageBypassed(metadata.ProcessInfo.PackageNames) {
		return conn
	}
	if metadata.Protocol == C.ProtocolDNS {
		return conn
	}
	domain := domainFromMetadata(metadata)
	if domain == "" {
		return conn
	}
	decision := t.engine.CheckDomain(domain)
	t.engine.RecordQuery(domain, decision.Blocked, decision.Reason, 0)
	if decision.Blocked {
		_ = conn.Close()
		return &blockedConn{Conn: conn}
	}
	return conn
}

func (t *ConnectionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if t == nil || t.engine == nil || !t.engine.IsEnabled() {
		return conn
	}
	if metadata.ProcessInfo != nil && t.engine.IsPackageBypassed(metadata.ProcessInfo.PackageNames) {
		return conn
	}
	if metadata.Protocol == C.ProtocolDNS {
		return conn
	}
	domain := domainFromMetadata(metadata)
	if domain == "" {
		return conn
	}
	decision := t.engine.CheckDomain(domain)
	t.engine.RecordQuery(domain, decision.Blocked, decision.Reason, 0)
	if decision.Blocked {
		_ = conn.Close()
		return &blockedPacketConn{PacketConn: conn}
	}
	return conn
}

func (t *ConnectionTracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

func (t *ConnectionTracker) RejectFlow(metadata adapter.InboundContext) bool {
	if t == nil || t.engine == nil || !t.engine.IsEnabled() {
		return false
	}
	if metadata.Network != N.NetworkTCP && metadata.Network != N.NetworkUDP {
		return false
	}
	if metadata.ProcessInfo != nil && t.engine.IsPackageBypassed(metadata.ProcessInfo.PackageNames) {
		return false
	}
	if metadata.Protocol == C.ProtocolDNS {
		return false
	}
	domain := domainFromMetadata(metadata)
	if domain == "" {
		return false
	}
	decision := t.engine.CheckDomain(domain)
	t.engine.RecordQuery(domain, decision.Blocked, decision.Reason, 0)
	return decision.Blocked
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
