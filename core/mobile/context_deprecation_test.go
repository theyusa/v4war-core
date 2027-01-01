package mobile

import (
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing/service"
	"testing"
)

func TestMobileDeprecationDoesNotExit(t *testing.T) {
	ctx := newBoxContext(nil, nil)
	reporter, ok := service.FromContext[deprecated.Manager](ctx).(*mobileDeprecations)
	if !ok {
		t.Fatal("mobile context must not use the CLI fatal reporter")
	}
	note := deprecated.OptionLegacyDNSRuleStrategy
	deprecated.Report(ctx, note)
	deprecated.Report(ctx, note)
	if _, ok := reporter.seen.Load(note.Name); !ok {
		t.Fatal("warning not recorded")
	}
}
