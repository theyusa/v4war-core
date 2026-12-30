//go:build with_adblock_routing

package mobile

import (
	"V4WarLiteCore/adblock"
	sbdns "github.com/sagernet/sing-box/dns"
)

var _ sbdns.MetadataAdblockHook = (*adblock.RoutingPolicy)(nil)

var _ sbdns.CNAMEAdblockHook = (*adblock.Engine)(nil)
var _ sbdns.CNAMEAdblockHook = (*adblock.RoutingPolicy)(nil)

const adblockRoutingSupported = true
