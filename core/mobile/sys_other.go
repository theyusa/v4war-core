//go:build !linux

package mobile

import (
	"net"
	"os"

	tun "github.com/sagernet/sing-tun"
)

func getTunnelName(fd int32) (string, error) {
	return "", os.ErrInvalid
}

func newPlatformTun(int, tun.Options) (tun.Tun, error) {
	return nil, os.ErrInvalid
}

func linkFlags(rawFlags uint32) net.Flags {
	return 0
}
