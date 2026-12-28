package mobile

import (
	"testing"
)

func TestSetScreenOffStateTracking(t *testing.T) {
	SetScreenOff(false)
	if screenOffState.Load() {
		t.Fatal("expected screenOffState false initially")
	}
	if screenOffSinceMs.Load() != 0 {
		t.Fatal("expected screenOffSinceMs 0 initially")
	}

	SetScreenOff(true)
	if !screenOffState.Load() {
		t.Fatal("expected screenOffState true")
	}
	first := screenOffSinceMs.Load()
	if first <= 0 {
		t.Fatalf("expected positive screenOffSinceMs, got %d", first)
	}

	// Idempotent second SetScreenOff(true) must preserve original timestamp.
	SetScreenOff(true)
	if screenOffSinceMs.Load() != first {
		t.Fatalf("expected preserved timestamp %d, got %d", first, screenOffSinceMs.Load())
	}

	SetScreenOff(false)
	if screenOffState.Load() || screenOffSinceMs.Load() != 0 {
		t.Fatal("expected screenOffState reset on wake")
	}
}
