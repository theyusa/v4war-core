//go:build with_gvisor

package mobile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

type fakeGVisorTun struct {
	tun.Tun
	writtenPackets int
	endpoint       *fakeLinkEndpoint
}

func (f *fakeGVisorTun) Read([]byte) (int, error)  { return 0, nil }
func (f *fakeGVisorTun) Write(b []byte) (int, error) { return len(b), nil }
func (f *fakeGVisorTun) Close() error              { return nil }
func (f *fakeGVisorTun) WritePacket(*stack.PacketBuffer) (int, error) {
	f.writtenPackets++
	return 20, nil
}
func (f *fakeGVisorTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return f.endpoint, stack.NICOptions{}, nil
}

type fakeLinkEndpoint struct {
	stack.LinkEndpoint
	dispatcher   stack.NetworkDispatcher
	writtenCount int
}

func (e *fakeLinkEndpoint) Attach(d stack.NetworkDispatcher) { e.dispatcher = d }
func (e *fakeLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.writtenCount += pkts.Len()
	return pkts.Len(), nil
}

func TestWrapTunWithPcapGVisor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gvisor.pcap")
	SetPcapCapture(path, 10)
	defer SetPcapPath("")

	ep := &fakeLinkEndpoint{}
	inner := &fakeGVisorTun{endpoint: ep}
	wrapped := wrapTunWithPcap(inner)

	gTun, ok := wrapped.(tun.GVisorTun)
	if !ok {
		t.Fatalf("expected tun.GVisorTun, got %T", wrapped)
	}

	raw := make([]byte, 20)
	raw[0] = 0x45 // IPv4 header
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	defer pkt.DecRef()

	if _, err := gTun.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket failed: %v", err)
	}
	wrappedEP, _, err := gTun.NewEndpoint()
	if err != nil {
		t.Fatalf("NewEndpoint failed: %v", err)
	}
	var delivered int
	wrappedEP.Attach(&testDispatcher{onDeliver: func() { delivered++ }})
	ep.dispatcher.DeliverNetworkPacket(0x0800, pkt)
	if delivered != 1 {
		t.Fatalf("expected 1 delivered packet, got %d", delivered)
	}
	var list stack.PacketBufferList
	list.PushBack(pkt.IncRef())
	if _, tcpErr := wrappedEP.WritePackets(list); tcpErr != nil {
		t.Fatalf("WritePackets failed: %v", tcpErr)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	// 24-byte global header + 3 * (16-byte record header + 20-byte payload)
	want := 24 + 3*(16+20)
	if len(data) != want {
		t.Fatalf("pcap size = %d, want %d", len(data), want)
	}
}

type testDispatcher struct {
	stack.NetworkDispatcher
	onDeliver func()
}

func (d *testDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	d.onDeliver()
}
