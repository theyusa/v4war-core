package adblock

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	sbdns "github.com/sagernet/sing-box/dns"
	N "github.com/sagernet/sing/common/network"
	"net"
	"testing"
)

func TestRoutingPolicyScope(t *testing.T) {
	engine := NewEngine()
	engine.SetEnabled(true)
	engine.rules.Load().blocker.LoadDomains("ads.example.org\n")
	input := `{"selected_only":true,"rules":[
        {"id":"bank","mode":"bypass","package_name":["bank"],"domain_suffix":["example.org"]},
        {"id":"browser","mode":"apply","package_name":["browser"],"domain_suffix":["example.org"],"inbound":["tun-in"]}
    ]}`
	policy, err := NewRoutingPolicy(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		packages           []string
		inbound            string
		domain             string
		blocked, evaluated bool
	}{
		{"browser", []string{"browser"}, "tun-in", "ads.example.org", true, true},
		{"bank", []string{"bank"}, "tun-in", "ads.example.org", false, false},
		{"unknown", nil, "tun-in", "ads.example.org", false, false},
		{"shared", []string{"bank", "browser"}, "tun-in", "ads.example.org", true, true},
		{"other inbound", []string{"browser"}, "mixed-in", "ads.example.org", false, false},
		{"other domain", []string{"browser"}, "tun-in", "ads.example.net", false, false},
		{"clean", []string{"browser"}, "tun-in", "clean.example.org", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := &adapter.InboundContext{Domain: tc.domain, Inbound: tc.inbound}
			if tc.packages != nil {
				metadata.ProcessInfo = &adapter.ConnectionOwner{PackageNames: tc.packages}
			}
			decision, evaluated := policy.CheckDomainWithMetadata(tc.domain, metadata)
			if decision.Blocked != tc.blocked || evaluated != tc.evaluated {
				t.Fatalf("DNS: %+v %v", decision, evaluated)
			}
			tracker := NewConnectionTrackerWithPolicy(policy)
			metadata.Network = "tcp"
			if tracker.RejectFlow(*metadata) != tc.blocked {
				t.Fatal("flow decision differs from DNS")
			}
		})
	}
	engine.SetBypassPackages([]string{"browser"})
	got := policy.Decide("ads.example.org", &adapter.InboundContext{Inbound: "tun-in", ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"browser"}}})
	if got.Evaluated || got.Blocked || got.Mode != "app_exempt" {
		t.Fatalf("explicit app exemption lost: %+v", got)
	}
	engine.SetEnabled(false)
	if policy.Decide("ads.example.org", nil).Evaluated {
		t.Fatal("master disabled ignored")
	}
}

func TestRoutingPolicyFirstMatchAndUnknownGuard(t *testing.T) {
	engine := NewEngine()
	engine.SetEnabled(true)
	engine.rules.Load().blocker.LoadDomains("ads.example.org\n")
	policy, err := NewRoutingPolicy(engine, `{"rules":[
        {"id":"guard","mode":"inherit","package_name":["bank"]},
        {"id":"allow","mode":"bypass","domain_suffix":["example.org"]}
    ]}`)
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Decide("ads.example.org", nil)
	if !got.Blocked || got.RuleID != "guard" {
		t.Fatalf("uncertain earlier guard: %+v", got)
	}
	got = policy.Decide("ads.example.org", &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"browser"}}})
	if got.Evaluated || got.RuleID != "allow" {
		t.Fatalf("expected reachable bypass: %+v", got)
	}
	if _, err := NewRoutingPolicy(engine, `{"rules":[{"mode":"bypass","port":[443]}]}`); err == nil {
		t.Fatal("unsupported policy condition accepted")
	}
	var _ sbdns.AdblockHook = policy
}

func TestRoutingPolicyConnectionCallbacks(t *testing.T) {
	engine := NewEngine()
	engine.SetEnabled(true)
	engine.rules.Load().blocker.LoadDomains("ads.example.org\n")
	policy, err := NewRoutingPolicy(engine, `{"rules":[{"mode":"bypass","package_name":["bank"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	tracker := NewConnectionTrackerWithPolicy(policy)
	for _, app := range []string{"bank", "browser"} {
		t.Run(app, func(t *testing.T) {
			metadata := adapter.InboundContext{Domain: "ads.example.org", ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{app}}}
			blocked := app != "bank"
			stream, other := net.Pipe()
			defer stream.Close()
			defer other.Close()
			if got := tracker.RoutedConnection(context.Background(), stream, metadata, nil, nil); (got != stream) != blocked {
				t.Fatal("TCP decision differs from policy")
			}
			packet := &bypassTestPacketConn{}
			if got := tracker.RoutedPacketConnection(context.Background(), packet, metadata, nil, nil); (got != packet) != blocked || packet.closed != blocked {
				t.Fatal("UDP decision differs from policy")
			}
			for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
				metadata.Network = network
				if tracker.RejectFlow(metadata) != blocked {
					t.Fatalf("%s fast path differs", network)
				}
			}
		})
	}
}

func TestCNAMEKeepsUserExceptionsAndSecurityPriority(t *testing.T) {
	engine := NewEngine()
	engine.SetEnabled(true)
	blocker := engine.rules.Load().blocker
	blocker.LoadDomains("tracker.example")
	blocker.LoadSecurityDomains("malicious.example")
	blocker.LoadWhitelist("manual.example\n@@||source.example^")
	blocker.LoadCustomRules("custom.example", "")
	if engine.CheckCNAME("clean.example", "tracker.example").Blocked {
		t.Fatal("CNAME should be disabled by default")
	}
	engine.SetCNAMEEnabled(true)
	for _, original := range []string{"manual.example", "custom.example"} {
		if engine.CheckCNAME(original, "tracker.example").Blocked {
			t.Fatalf("explicit user allow of %s lost", original)
		}
	}
	if got := engine.CheckCNAME("source.example", "malicious.example"); !got.Blocked || got.Reason != "security" {
		t.Fatalf("remote exception masked security target: %+v", got)
	}
	if !engine.CheckCNAME("clean.example", "tracker.example").Blocked {
		t.Fatal("expected CNAME target to be blocked")
	}
}

func TestCNAMEFollowsOriginalRoutingScope(t *testing.T) {
	engine := NewEngine()
	engine.SetEnabled(true)
	engine.SetCNAMEEnabled(true)
	engine.rules.Load().blocker.LoadDomains("tracker.example")
	policy, err := NewRoutingPolicy(engine, `{"selected_only":true,"rules":[{"mode":"apply","domain":["site.example"],"package_name":["browser"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	metadata := &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"browser"}}}
	if _, evaluated := policy.CheckDomainWithMetadata("site.example", metadata); !evaluated {
		t.Fatal("original outside scope")
	}
	if !policy.CheckCNAME("site.example", "tracker.example").Blocked {
		t.Fatal("alias incorrectly evaluated as a separate route")
	}
}
