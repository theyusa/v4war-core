package mobile

import (
	"encoding/json"
	"errors"

	"github.com/sagernet/sing-box/adapter"
)

var errVPNStopped = errors.New("VPN instance is not running")

// VPNAuthState is private UI data. Never include challenges in diagnostics.
func (i *Instance) VPNAuthState() (string, error) {
	if !i.running() {
		return "", errVPNStopped
	}
	type status struct {
		Tag       string
		State     string
		Protocol  string
		Challenge *adapter.VPNAuthChallenge
		Error     string
	}
	states := make([]status, 0)
	for _, ep := range i.handle.Endpoint().Endpoints() {
		if vpn, ok := ep.(adapter.VPNEndpoint); ok {
			s := vpn.VPNStatus()
			states = append(states, status{vpn.Tag(), s.State(), s.ProtocolName, s.AuthChallenge, s.Error})
		}
	}
	b, err := json.Marshal(states)
	return string(b), err
}

func (i *Instance) authEndpoint(tag, id string) (adapter.VPNAuthEndpoint, error) {
	if !i.running() {
		return nil, errVPNStopped
	}
	ep, _ := i.handle.Endpoint().Get(tag)
	return currentChallenge(ep, id)
}

func currentChallenge(ep adapter.Endpoint, id string) (adapter.VPNAuthEndpoint, error) {
	if vpn, ok := ep.(adapter.VPNAuthEndpoint); ok && id != "" {
		if c := vpn.VPNStatus().AuthChallenge; c != nil && c.ID == id {
			return vpn, nil
		}
	}
	return nil, adapter.ErrNoPendingVPNAuthChallenge
}

func (i *Instance) CompleteVPNAuth(tag, id, responseJSON string) error {
	vpn, err := i.authEndpoint(tag, id)
	if err != nil {
		return err
	}
	var response adapter.VPNAuthResponse
	if json.Unmarshal([]byte(responseJSON), &response) != nil || (response.Form == nil) == (response.Browser == nil) {
		return errors.New("invalid VPN authentication response")
	}
	return vpn.CompleteAuthChallenge(id, response)
}

func (i *Instance) CancelVPNAuth(tag, id string) error {
	vpn, err := i.authEndpoint(tag, id)
	if err != nil {
		return err
	}
	return vpn.CancelAuthChallenge(id)
}
