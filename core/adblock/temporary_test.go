package adblock

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestTemporaryAllowExpiresAndRemainsInScope(t *testing.T) {
	e := NewEngine()
	e.SetEnabled(true)
	b := e.rules.Load().blocker
	b.LoadDomains("ads.example\ntrack.example\n")
	b.LoadSecurityDomains("security.example")
	b.LoadCustomRules("", "custom.example")
	p, err := NewRoutingPolicy(e, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	p.temporary.clock = func() time.Time { return now }
	app := func(packages ...string) *adapter.InboundContext {
		return &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: packages}}
	}
	if err = p.AddTemporaryAllow("ADS.EXAMPLE.", "com.browser", 300); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		domain   string
		metadata *adapter.InboundContext
		blocked  bool
	}{
		{"ads.example", app("com.browser"), false},
		{"ads.example", app("com.other"), true},
		{"ads.example", app("com.browser", "com.other"), true},
		{"ads.example", nil, true},
		{"sub.ads.example", app("com.browser"), true},
	} {
		if got := p.Decide(tc.domain, tc.metadata); got.Blocked != tc.blocked {
			t.Fatalf("decision for %s: %+v", tc.domain, got)
		}
	}
	now = now.Add(299 * time.Second)
	if rows := p.TemporaryAllows(); len(rows) != 1 || rows[0].RemainingMillis != 1000 {
		t.Fatalf("remaining: %+v", rows)
	}
	now = now.Add(time.Second)
	if !p.Decide("ads.example", app("com.browser")).Blocked || len(p.TemporaryAllows()) != 0 {
		t.Fatal("expiry did not reapply filtering")
	}
	if err = p.AddTemporaryAllow("ads.example", "", 0); err != nil {
		t.Fatal(err)
	}
	if p.Decide("ads.example", nil).Blocked {
		t.Fatal("session grant did not apply")
	}
	next, _ := NewRoutingPolicy(e, "")
	if !next.Decide("ads.example", nil).Blocked {
		t.Fatal("grant survived reconnect")
	}
	p.RevokeTemporaryAllow("ads.example", "")
	if !p.Decide("ads.example", nil).Blocked {
		t.Fatal("revocation did not apply")
	}
	for _, domain := range []string{"security.example", "custom.example", "*.example.org", "192.0.2.1"} {
		if p.AddTemporaryAllow(domain, "", 300) == nil {
			t.Fatalf("accepted %s", domain)
		}
	}
}

func TestTemporaryAllowanceOnCNAMEKeepsSecurityAndAppScope(t *testing.T) {
	e := NewEngine()
	e.SetEnabled(true)
	e.SetCNAMEEnabled(true)
	b := e.rules.Load().blocker
	b.LoadDomains("ads.example")
	b.LoadSecurityDomains("security.example")
	p, _ := NewRoutingPolicy(e, "")
	metadata := &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.browser"}}}
	if err := p.AddTemporaryAllow("site.example", "com.browser", 1800); err != nil {
		t.Fatal(err)
	}
	if p.CheckCNAMEWithMetadata("site.example", "ads.example", metadata).Blocked {
		t.Fatal("CNAME grant ignored")
	}
	if !p.CheckCNAMEWithMetadata("site.example", "ads.example", nil).Blocked {
		t.Fatal("CNAME grant leaked to unknown app")
	}
	if !p.CheckCNAMEWithMetadata("site.example", "security.example", metadata).Blocked {
		t.Fatal("CNAME grant bypassed security")
	}
}

func TestRoutingLogDetailsAreOptIn(t *testing.T) {
	e := NewEngine()
	e.SetEnabled(true)
	e.rules.Load().generation = "gen-111"
	e.rules.Load().blocker.LoadDomains("example.org")
	p, _ := NewRoutingPolicy(e, `{"rules":[{"id":"policy-1","name":"Browser","mode":"apply","package_name":["com.browser"]}]}`)
	metadata := &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.browser"}}}
	const domain = "tracker.example.org"
	if answer, _ := p.CheckDomainWithMetadata(domain, metadata); answer.Reason != "ad" {
		t.Fatal(answer)
	}
	e.SetDetailedLogging(true)
	answer, _ := p.CheckDomainWithMetadata(domain, metadata)
	var event decisionLogDetails
	if err := json.Unmarshal([]byte(strings.TrimPrefix(answer.Reason, "detail:")), &event); err != nil {
		t.Fatal(err)
	}
	if event.Rule != "example.org" || event.Generation != "gen-111" || event.RoutePolicyID != "policy-1" ||
		event.Package != "com.browser" || event.Stage != "dns" {
		t.Fatalf("incorrect details: %+v", event)
	}
	e.SetDetailedLogging(false)
	if answer, _ := p.CheckDomainWithMetadata(domain, metadata); answer.Reason != "ad" {
		t.Fatal(answer)
	}
}
