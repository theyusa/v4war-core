package mobile

import (
	"github.com/sagernet/sing/common/control"
	"net/netip"
	"testing"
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
			if got := i.updateInterfaceIdentity(step.iface); got != step.want {
				t.Fatalf("recycle = %v, want %v", got, step.want)
			}
		})
	}
}
