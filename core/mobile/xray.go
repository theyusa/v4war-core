package mobile

import (
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xinternet "github.com/xtls/xray-core/transport/internet"
)

type protectorState struct {
	platform PlatformInterface
	enabled  bool
	probe    bool
}

var (
	protector            atomic.Pointer[protectorState]
	protectorAccess      sync.Mutex
	protectorOwners      []*protectorState
	dialerControllerOnce sync.Once
)

// The controller is registered once per process and reads the live platform per dial, so every
// Xray socket (TCP, UDP, Happy-Eyeballs, DNS) gets VpnService.protect for whichever instance is up.
func acquireProtector(platform PlatformInterface, probe bool) *protectorState {
	if platform == nil {
		return nil
	}
	owner := &protectorState{platform: platform, enabled: platform.UsePlatformAutoDetectInterfaceControl(), probe: probe}
	protectorAccess.Lock()
	protectorOwners = append(protectorOwners, owner)
	selectProtectorLocked()
	protectorAccess.Unlock()
	dialerControllerOnce.Do(func() {
		_ = xinternet.RegisterDialerController(protectDial)
	})
	return owner
}

func releaseProtector(owner *protectorState) {
	if owner == nil {
		return
	}
	protectorAccess.Lock()
	defer protectorAccess.Unlock()
	protectorOwners = slices.DeleteFunc(protectorOwners, func(candidate *protectorState) bool { return candidate == owner })
	selectProtectorLocked()
}

// A short-lived diagnostics box must never replace the VPN's platform.
func selectProtectorLocked() {
	var current *protectorState
	for i := len(protectorOwners) - 1; i >= 0; i-- {
		owner := protectorOwners[i]
		if !owner.probe {
			current = owner
			break
		}
		if current == nil {
			current = owner
		}
	}
	protector.Store(current)
}

func protectDial(_, _ string, conn syscall.RawConn) error {
	state := protector.Load()
	if state == nil || !state.enabled {
		return nil
	}
	var protectErr error
	if err := conn.Control(func(fd uintptr) {
		protectErr = state.platform.AutoDetectInterfaceControl(int32(fd))
	}); err != nil {
		return err
	}
	return protectErr
}

// One network switch reaches Recycle twice: through the box's interface monitor, and through the app's
// reset-on-network-change calling ResetNetwork right after it reports the new interface.
const xrayRecycleCooldown = time.Second
