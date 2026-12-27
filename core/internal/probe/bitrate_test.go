package probe

import (
	"math"
	"testing"
	"time"
)

func TestCalculateBRateHandlesZeroOrFutureStart(t *testing.T) {
	if got := CalculateBRate(1024, time.Now().Add(time.Minute)); got != 0 {
		t.Fatalf("expected 0 for future start time, got %v", got)
	}
	got := CalculateBRate(1024, time.Now())
	if math.IsNaN(got) || math.IsInf(got, 0) {
		t.Fatalf("expected finite bitrate for immediate elapsed, got %v", got)
	}
}
