//go:build with_gvisor

package mobile

import (
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

func wrapGVisorPcap(inner tun.Tun, base *pcapTun) tun.Tun {
	if gTun, ok := inner.(tun.GVisorTun); ok {
		return &pcapGVisorTun{pcapTun: base, gTun: gTun}
	}
	return base
}

type pcapGVisorTun struct {
	*pcapTun
	gTun tun.GVisorTun
}

var _ tun.GVisorTun = (*pcapGVisorTun)(nil)

func (p *pcapGVisorTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	if data := flattenPacketBuffer(pkt); len(data) > 0 {
		p.writer.writePacket(data)
	}
	return p.gTun.WritePacket(pkt)
}

func (p *pcapGVisorTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	ep, opts, err := p.gTun.NewEndpoint()
	if err != nil {
		return nil, stack.NICOptions{}, err
	}
	return &pcapLinkEndpoint{LinkEndpoint: ep, writer: p.writer}, opts, nil
}

type pcapLinkEndpoint struct {
	stack.LinkEndpoint
	writer *pcapWriter
}

func (e *pcapLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher != nil {
		e.LinkEndpoint.Attach(&pcapNetworkDispatcher{
			NetworkDispatcher: dispatcher,
			writer:            e.writer,
		})
		return
	}
	e.LinkEndpoint.Attach(nil)
}

func (e *pcapLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		if data := flattenPacketBuffer(pkt); len(data) > 0 {
			e.writer.writePacket(data)
		}
	}
	return e.LinkEndpoint.WritePackets(pkts)
}

type pcapNetworkDispatcher struct {
	stack.NetworkDispatcher
	writer *pcapWriter
}

func (d *pcapNetworkDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if data := flattenPacketBuffer(pkt); len(data) > 0 {
		d.writer.writePacket(data)
	}
	d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
}

func flattenPacketBuffer(pkt *stack.PacketBuffer) []byte {
	if pkt == nil {
		return nil
	}
	slices := pkt.AsSlices()
	if len(slices) == 0 {
		return nil
	}
	if len(slices) == 1 {
		return slices[0]
	}
	total := 0
	for _, s := range slices {
		total += len(s)
	}
	buf := make([]byte, 0, total)
	for _, s := range slices {
		buf = append(buf, s...)
	}
	return buf
}
