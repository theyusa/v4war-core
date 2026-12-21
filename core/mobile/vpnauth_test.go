package mobile

import (
	"errors"
	"github.com/sagernet/sing-box/adapter"
	"testing"
)

type pendingChallenge struct {
	adapter.VPNAuthEndpoint
	challenge *adapter.VPNAuthChallenge
}

func (p pendingChallenge) VPNStatus() adapter.VPNStatus {
	return adapter.VPNStatus{AuthChallenge: p.challenge}
}

func TestChallengeIdentity(t *testing.T) {
	p := pendingChallenge{challenge: &adapter.VPNAuthChallenge{ID: "new"}}
	if _, err := currentChallenge(p, "new"); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []adapter.Endpoint{nil, pendingChallenge{}, p} {
		if _, err := currentChallenge(ep, "old"); !errors.Is(err, adapter.ErrNoPendingVPNAuthChallenge) {
			t.Fatal(err)
		}
	}
	var stopped Instance
	if err := stopped.CancelVPNAuth("tag", "new"); !errors.Is(err, errVPNStopped) {
		t.Fatal(err)
	}
}
