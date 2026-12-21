package mobile

import (
	"errors"
	"testing"
)

func TestClosedVPNAuthentication(t *testing.T) {
	var stopped Instance
	if err := stopped.CancelVPNChallenge("vpn", "id"); !errors.Is(err, errInstanceNotRunning) {
		t.Fatal(err)
	}
	if err := stopped.SubmitVPNChallenge("vpn", "id", "{}"); !errors.Is(err, errInstanceNotRunning) {
		t.Fatal(err)
	}
	if _, err := stopped.VPNStatus(0); !errors.Is(err, errInstanceNotRunning) {
		t.Fatal(err)
	}
}

func TestEmptyVPNStatus(t *testing.T) {
	if s, err := vpnStatusJSON(nil); s != "[]" || err != nil {
		t.Fatalf("status=%q err=%v", s, err)
	}
}
