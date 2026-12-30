//go:build !android

package adblock

import "time"

func temporaryClock() time.Time { return time.Now() }
