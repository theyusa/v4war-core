package mobile

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/option"
)

func TestTunOptionsHTTPProxyNilSafe(t *testing.T) {
	opts := &tunOptions{TunPlatformOptions: option.TunPlatformOptions{}}
	if opts.IsHTTPProxyEnabled() {
		t.Fatal("expected HTTP proxy disabled when nil")
	}
	if got := opts.GetHTTPProxyServer(); got != "" {
		t.Fatalf("expected empty server, got %q", got)
	}
	if got := opts.GetHTTPProxyServerPort(); got != 0 {
		t.Fatalf("expected port 0, got %d", got)
	}
	if opts.GetHTTPProxyBypassDomain().HasNext() {
		t.Fatal("expected empty bypass domain iterator")
	}
	if opts.GetHTTPProxyMatchDomain().HasNext() {
		t.Fatal("expected empty match domain iterator")
	}
}

func TestMonitorMyInterfacesReturnsClone(t *testing.T) {
	m := &platformDefaultInterfaceMonitor{
		platformInterfaceWrapper: &platformInterfaceWrapper{},
		myInterfaces:             []string{"tun0"},
	}
	got := m.MyInterfaces()
	got[0] = "mutated"
	if m.MyInterfaces()[0] != "tun0" {
		t.Fatal("MyInterfaces returned an aliased slice")
	}
}

func TestExchangeRejectsEmptyQuestionAndNilCancelCallback(t *testing.T) {
	var set networkServerSet
	if _, err := set.exchange(context.Background(), &dns.Msg{}); err == nil {
		t.Fatal("expected error for empty DNS question")
	}
	p := &platformTransport{}
	if _, err := p.exchangePlatform(context.Background(), &dns.Msg{}); err == nil {
		t.Fatal("expected error for empty DNS question in exchangePlatform")
	}
	ctx := &ExchangeContext{context: context.Background()}
	ctx.OnCancel(nil)
}
