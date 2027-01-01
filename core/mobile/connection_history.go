package mobile

import (
	"time"

	"github.com/sagernet/sing-box/common/trafficcontrol"
)

type connectionHistory interface {
	ConfigureHistoryLx(int, time.Duration, bool, func(*trafficcontrol.TrackerMetadata))
}

func (i *Instance) setupHistory() {
	if i.traffic == nil {
		return
	}
	if h, ok := any(i.traffic).(connectionHistory); ok {
		i.historyAccounting = true
		// Leave removes the tracker before this callback. Only read active
		// trackers under outboundTrafficAccess, never the history lock.
		h.ConfigureHistoryLx(500, 10*time.Minute, false, func(row *trafficcontrol.TrackerMetadata) {
			i.outboundTrafficAccess.Lock()
			defer i.outboundTrafficAccess.Unlock()
			i.accountTrafficLocked(row)
			delete(i.seenConnTraffic, row.ID)
		})
	}
}

// SetConnectionHistory changes retention without disconnecting live traffic.
func (i *Instance) SetConnectionHistory(minutes, limit int32, clear bool) bool {
	if !i.historyAccounting || minutes < 1 || minutes > 1440 || limit < 0 || limit > 2000 {
		return false
	}
	any(i.traffic).(connectionHistory).ConfigureHistoryLx(int(limit), time.Duration(minutes)*time.Minute, clear, nil)
	return true
}
