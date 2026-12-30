//go:build with_adblock_routing

package mobile

import (
	"V4WarLiteCore/adblock"
	sbdns "github.com/sagernet/sing-box/dns"
)

var _ sbdns.MetadataAdblockHook = (*adblock.RoutingPolicy)(nil)

const adblockRoutingSupported = true
