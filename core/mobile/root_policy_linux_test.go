package mobile

import (
	"testing"

	"golang.org/x/sys/unix"
)

// Only inspect generated policy. These tests never install rules on the host.
func TestRootRoutesAndHold(t *testing.T) {
	for _, port := range []uint16{0, 12345} {
		for _, ipv6 := range []bool{false, true} {
			c := &rootTunConfig{tproxyPort: port, ipv6: ipv6}
			for _, hold := range []bool{false, true} {
				routes := rootDesiredRoutes(c, hold)
				for _, table := range []int{rootTableTun, rootTableDNS} {
					for _, family := range rootFamilies {
						live, blocked := 0, 0
						for _, r := range routes {
							if r.table != table || r.family != family || r.dst.Bits() != 0 {
								continue
							}
							switch r.kind {
							case unix.RTN_UNREACHABLE:
								blocked++
							case unix.RTN_UNICAST, unix.RTN_LOCAL:
								live++
								if (r.kind == unix.RTN_LOCAL) != (port != 0) {
									t.Fatal("wrong route kind", r)
								}
							}
						}
						want := 0
						if !hold && (family == unix.AF_INET || ipv6 || table == rootTableDNS) {
							want = 1
						}
						if live != want || blocked != 1 {
							t.Fatalf("port=%d ipv6=%v hold=%v table=%d family=%d live=%d blocked=%d", port, ipv6, hold, table, family, live, blocked)
						}
					}
				}
			}
		}
	}
}

func TestRootDNSSelectionAndHotspotOnly(t *testing.T) {
	c := &rootTunConfig{netID: 123, captureUIDs: []rootUIDRange{{10000, 10002}}, excludeUIDs: []rootUIDRange{{10001, 10001}}}
	for _, all := range []bool{false, true} {
		c.dnsAllApps = all
		rules := rootDesiredRules(c, "tun0", true, false, false, nil)
		for _, uid := range []uint32{10000, 10001, 10002, 10003} {
			matches := 0
			for _, r := range rules {
				if r.action == rootActionDNS && r.dport == 53 && (!r.uidSet || (uid >= r.uid.Start && uid <= r.uid.End)) {
					if !r.markSet || r.mark != 123 {
						t.Fatal("missing network scope")
					}
					matches++
				}
			}
			want := 0
			if all || uid == 10000 || uid == 10002 {
				want = 4
			}
			if matches != want {
				t.Fatalf("all=%v uid=%d got %d DNS rules, want %d", all, uid, matches, want)
			}
		}
	}
	hotspot := &rootTunConfig{tether: true, tetherInterfaces: []string{"ap0"}}
	captures := 0
	for _, r := range rootDesiredRules(hotspot, "", true, false, false, nil) {
		if r.action == rootActionCapture {
			if r.iif != "ap0" || r.uidSet {
				t.Fatal("hotspot captured phone traffic", r)
			}
			captures++
		}
		if r.action == rootActionDNS && (!r.uidSet || r.uid.Start != rootAndroidDNSTetherUID || r.uid.End != r.uid.Start) {
			t.Fatal("unexpected phone DNS capture", r)
		}
	}
	if captures != 2 {
		t.Fatal("missing hotspot capture", captures)
	}
}
