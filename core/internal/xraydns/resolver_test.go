package xraydns

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	dnsfeature "github.com/xtls/xray-core/features/dns"
)

type testTransport struct{ adapter.DNSTransport }

type testManager struct {
	adapter.DNSTransportManager
	transport adapter.DNSTransport
}

func (m testManager) Transport(tag string) (adapter.DNSTransport, bool) {
	return m.transport, tag == directTransportTag
}

type testRouter struct {
	adapter.DNSRouter
	transport adapter.DNSTransport
	t         *testing.T
}

func (r testRouter) Lookup(_ context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if options.Transport != r.transport {
		r.t.Errorf("expected the registered direct transport, got %v", options.Transport)
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
}

func TestConcurrentLookupsUseDirectTransport(t *testing.T) {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	transport := new(testTransport)
	service.MustRegister[adapter.DNSTransportManager](ctx, testManager{transport: transport})
	service.MustRegister[adapter.DNSRouter](ctx, testRouter{transport: transport, t: t})
	resolver := New(func() context.Context { return ctx })
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() {
			<-start
			ips, _, err := resolver.LookupIP("example.invalid", dnsfeature.IPOption{IPv4Enable: true})
			if err != nil || len(ips) != 1 {
				t.Errorf("lookup: %v, %v", ips, err)
			}
		})
	}
	close(start)
	wg.Wait()
}
