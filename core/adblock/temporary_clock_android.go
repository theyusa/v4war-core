//go:build android

package adblock

import (
	"golang.org/x/sys/unix"
	"time"
)

// BOOTTIME advances while the device sleeps and is independent of civil time.
func temporaryClock() time.Time {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) == nil {
		return time.Unix(int64(ts.Sec), int64(ts.Nsec))
	}
	return time.Now()
}
