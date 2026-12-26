package mobile

import (
	"V4WarLiteCore/internal/xray"
	mdns "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
	_ "github.com/xtls/xray-core/main/distro/all"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestInterfaceNetworkKey(t *testing.T) {
	a := &control.Interface{Name: "wlan0", Index: 3, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")}}
	b := *a
	b.Addresses = []netip.Prefix{a.Addresses[1], a.Addresses[0]}
	if interfaceNetworkKey(a) != interfaceNetworkKey(&b) {
		t.Fatal("address order must not change network identity")
	}
	b.Addresses[1] = netip.MustParsePrefix("192.0.2.2/24")
	if interfaceNetworkKey(a) == interfaceNetworkKey(&b) {
		t.Fatal("same-interface address change must change network identity")
	}
	if interfaceNetworkKey(nil) != "" {
		t.Fatal("missing interface must have empty identity")
	}
}

func TestInterfaceNetworkKeyIPv6Privacy(t *testing.T) {
	a := &control.Interface{Name: "wlan0", Index: 3, Addresses: []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::1/64")}}
	b := *a
	b.Addresses = []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::2/64"), netip.MustParsePrefix("2001:db8:1:2::3/128")}
	if interfaceNetworkKey(a) != interfaceNetworkKey(&b) {
		t.Fatal("temporary IPv6 addresses in the same subnet must not change network identity")
	}
	b.Addresses = []netip.Prefix{netip.MustParsePrefix("2001:db8:1:3::2/64")}
	if interfaceNetworkKey(a) == interfaceNetworkKey(&b) {
		t.Fatal("IPv6 subnet change must change network identity")
	}
	b.Addresses = nil
	if interfaceNetworkKey(a) == interfaceNetworkKey(&b) {
		t.Fatal("loss of IPv6 must change network identity")
	}
	b.Addresses = a.Addresses
	b.Index++
	if interfaceNetworkKey(a) == interfaceNetworkKey(&b) {
		t.Fatal("interface change must change network identity")
	}
}

func TestInterfaceIdentityRecovery(t *testing.T) {
	i := &Instance{}
	a := &control.Interface{Name: "wlan0", Index: 3, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}
	steps := []struct {
		name  string
		iface *control.Interface
		want  bool
	}{
		{"initial offline", nil, false},
		{"initial connection", a, false},
		{"duplicate", a, false},
		{"network lost", nil, false},
		{"duplicate loss", nil, false},
		{"same network recovered", a, true},
		{"duplicate recovery", a, false},
		{"different network", &control.Interface{Name: "rmnet0", Index: 4}, true},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			if got, _ := i.updateInterfaceIdentityGeneration(step.iface); got != step.want {
				t.Fatalf("recycle = %v, want %v", got, step.want)
			}
		})
	}
}

func TestAddressChangeResetPolicy(t *testing.T) {
	key := func(v4, v6 string) string {
		return interfaceNetworkKey(&control.Interface{Name: "wlan0", Index: 12, Addresses: []netip.Prefix{netip.MustParsePrefix(v4), netip.MustParsePrefix(v6)}})
	}
	original := key("192.0.2.1/24", "2001:db8::1/64")
	rotated := key("192.0.2.1/24", "2001:db8::2/64")
	changed := key("192.0.2.2/24", "2001:db8::2/64")
	i := &Instance{resetNetworkKey: original}
	for n, step := range []struct {
		label  string
		reason resetReason
		key    string
		want   resetAction
	}{
		{"temporary IPv6 address", resetAddresses, rotated, skipReset},
		{"unavailable snapshot", resetAddresses, "", skipReset},
		{"same network IPv4 changed", resetAddresses, changed, resetFull},
		{"duplicate address callback", resetAddresses, changed, skipReset},
		{"wake", resetAutomatic, changed, resetFlows},
		{"manual after wake", resetManual, changed, resetFull},
	} {
		trigger := int64(2*n + 1)
		if got := i.recordNetworkReset(step.reason, step.key, trigger, trigger+1); got != step.want {
			t.Errorf("%s: got %v, want %v", step.label, got, step.want)
		}
	}
}

func TestManualResetClearsRouterReverseMapping(t *testing.T) {
	ctx := newBoxContext(nil, nil)
	options, err := parseConfig(ctx, `{"dns":{"reverse_mapping":true,"servers":[{"type":"hosts","tag":"local-hosts","predefined":{"reset.example":"192.0.2.8"}}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	i := &Instance{started: true, handle: &boxHandle{ctx: ctx, Box: b}, wrapper: &platformInterfaceWrapper{}}
	router := service.FromContext[adapter.DNSRouter](ctx)
	address := netip.MustParseAddr("192.0.2.8")
	query := func() {
		t.Helper()
		_, err := router.Exchange(ctx, new(mdns.Msg).SetQuestion("reset.example.", mdns.TypeA), adapter.DNSQueryOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if domain, ok := router.LookupReverseMapping(address); !ok || domain != "reset.example" {
			t.Fatalf("reverse lookup returned %q, %t", domain, ok)
		}
	}
	query()
	i.Wake()
	i.ResetNetworkManually()
	if domain, ok := router.LookupReverseMapping(address); ok {
		t.Fatalf("stale name after manual reset: %s", domain)
	}
	query()
}

// The queued automatic recycle must not retire live Xray sessions after network loss.
func TestAutomaticXrayRecycleDoesNotRunOffline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stack := new(xray.Stack)
		if err := stack.Start(xray.StackOptions{NeedXray: true, Config: `{"outbounds":[{"protocol":"freedom","settings":{}}]}`}); err != nil {
			t.Fatal(err)
		}
		defer stack.Close()
		platform := &recyclePolicyPlatform{}
		platform.enabled.Store(true)
		i := &Instance{xray: stack, wrapper: &platformInterfaceWrapper{iif: platform}}
		a := &control.Interface{Name: "wlan0", Index: 3}
		b := &control.Interface{Name: "rmnet0", Index: 4}
		i.defaultInterfaceUpdated(a, 0)
		stack.Recycle(xrayRecycleCooldown)
		original := stack.Instances()[0]
		i.defaultInterfaceUpdated(b, 0)
		synctest.Wait()
		i.defaultInterfaceUpdated(nil, 0)
		time.Sleep(2 * xrayRecycleCooldown)
		synctest.Wait()
		if stack.Instances()[0] != original {
			t.Fatal("queued automatic recycle ran while offline")
		}
		i.defaultInterfaceUpdated(b, 0)
		time.Sleep(2 * xrayRecycleCooldown)
		synctest.Wait()
		if stack.Instances()[0] == original {
			t.Fatal("recovery did not recycle Xray")
		}
	})
}

type recyclePolicyPlatform struct {
	PlatformInterface
	enabled atomic.Bool
}

func (p *recyclePolicyPlatform) ResetConnectionsOnNetworkChange() bool { return p.enabled.Load() }

func TestAutomaticXrayRecycleRejectsInitialOffline(t *testing.T) {
	platform := &recyclePolicyPlatform{}
	platform.enabled.Store(true)
	i := &Instance{wrapper: &platformInterfaceWrapper{iif: platform}}
	i.updateInterfaceIdentityGeneration(nil)
	if i.automaticXrayRecycleAllowedForGeneration(i.currentInterfaceGeneration()) {
		t.Fatal("automatic recycle allowed after explicit offline report")
	}
	if switched, _ := i.updateInterfaceIdentityGeneration(&control.Interface{Name: "wlan0", Index: 3}); switched {
		t.Fatal("first connection must not recycle")
	}
	if !i.automaticXrayRecycleAllowedForGeneration(i.currentInterfaceGeneration()) {
		t.Fatal("automatic recycle blocked after first connection")
	}
}

func TestAutomaticXrayRecycleRejectsStaleGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stack := new(xray.Stack)
		if err := stack.Start(xray.StackOptions{NeedXray: true, Config: `{"outbounds":[{"protocol":"freedom","settings":{}}]}`}); err != nil {
			t.Fatal(err)
		}
		defer stack.Close()
		platform := &recyclePolicyPlatform{}
		platform.enabled.Store(true)
		i := &Instance{xray: stack, wrapper: &platformInterfaceWrapper{iif: platform}}
		a := &control.Interface{Name: "wlan0", Index: 3}
		b := &control.Interface{Name: "rmnet0", Index: 4}
		i.defaultInterfaceUpdated(a, 0)
		stack.Recycle(xrayRecycleCooldown)
		original := stack.Instances()[0]
		i.defaultInterfaceUpdated(b, 0)
		synctest.Wait()
		platform.enabled.Store(false)
		i.defaultInterfaceUpdated(a, 0)
		platform.enabled.Store(true)
		time.Sleep(2 * xrayRecycleCooldown)
		synctest.Wait()
		if stack.Instances()[0] != original {
			t.Fatal("stale automatic recycle survived A-B-A transition")
		}
	})
}
