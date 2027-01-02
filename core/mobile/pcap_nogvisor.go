//go:build !with_gvisor

package mobile

import tun "github.com/sagernet/sing-tun"

func wrapGVisorPcap(_ tun.Tun, base *pcapTun) tun.Tun {
	return base
}
