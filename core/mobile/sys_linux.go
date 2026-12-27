package mobile

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"

	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

const ifReqSize = unix.IFNAMSIZ + 64

func getTunnelName(fd int32) (string, error) {
	var ifr [ifReqSize]byte
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNGETIFF),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return "", fmt.Errorf("failed to get name of TUN device: %w", errno)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

func newPlatformTun(fd int, options tun.Options) (tun.Tun, error) {
	// sing-tun treats descriptor 0 as a request to open a new TUN.
	dupFd, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 1)
	if err != nil {
		return nil, fmt.Errorf("dup tun file descriptor: %w", err)
	}
	options.FileDescriptor = dupFd
	tunInterface, err := tun.New(options)
	if err != nil {
		// sing-tun takes ownership of an existing descriptor only on success.
		_ = unix.Close(dupFd)
		return nil, err
	}
	return tunInterface, nil
}

// copied from net.linkFlags
func linkFlags(rawFlags uint32) net.Flags {
	var f net.Flags
	if rawFlags&syscall.IFF_UP != 0 {
		f |= net.FlagUp
	}
	if rawFlags&syscall.IFF_RUNNING != 0 {
		f |= net.FlagRunning
	}
	if rawFlags&syscall.IFF_BROADCAST != 0 {
		f |= net.FlagBroadcast
	}
	if rawFlags&syscall.IFF_LOOPBACK != 0 {
		f |= net.FlagLoopback
	}
	if rawFlags&syscall.IFF_POINTOPOINT != 0 {
		f |= net.FlagPointToPoint
	}
	if rawFlags&syscall.IFF_MULTICAST != 0 {
		f |= net.FlagMulticast
	}
	return f
}
