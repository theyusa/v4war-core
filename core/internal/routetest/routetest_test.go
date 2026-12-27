package routetest

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type testBox struct {
	Box
	outbounds adapter.OutboundManager
}

func (b testBox) Context() context.Context          { return context.Background() }
func (b testBox) Outbound() adapter.OutboundManager { return b.outbounds }

type testOutboundManager struct {
	adapter.OutboundManager
	fallback adapter.Outbound
}

func (m testOutboundManager) Default() adapter.Outbound                { return m.fallback }
func (m testOutboundManager) Outbound(string) (adapter.Outbound, bool) { return nil, false }

type testOutbound struct{ adapter.Outbound }

func (testOutbound) Tag() string { return "test-default" }

func TestMissingDefaultOutboundReportsRouteError(t *testing.T) {
	for _, test := range []struct {
		name     string
		fallback adapter.Outbound
		want     string
	}{
		{"no default", nil, "default outbound"},
		{"unregistered default", testOutbound{}, "outbound not found"},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := Env{box: testBox{outbounds: testOutboundManager{fallback: test.fallback}}, stripped: true}
			query, err := Parse(Request{Domain: "example.invalid", Port: 443})
			if err != nil {
				t.Fatal(err)
			}
			result := env.Test(context.Background(), query)
			if result.Action != "error" || !strings.Contains(result.Error, test.want) || !result.IsFinal {
				t.Fatalf("unexpected route result: %+v", result)
			}
		})
	}
}
