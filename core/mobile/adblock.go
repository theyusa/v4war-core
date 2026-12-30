package mobile

import (
	"V4WarLiteCore/adblock"
	"encoding/json"
	"errors"
	"github.com/sagernet/sing-box/adapter"
)

// AdBlockLogCallback streams DNS query evaluations from Go to Kotlin/Android.
type AdBlockLogCallback interface {
	OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64)
}

// AdblockPolicyVersion reports support for the current compiled rule representation.
func AdblockPolicyVersion() int {
	if adblockRoutingSupported {
		return 7
	}
	return 4
}

// AdblockSetEnabled enables or disables in-process DNS adblocking without restarting VPN.
func AdblockSetEnabled(enabled bool) {
	adblock.Default().SetEnabled(enabled)
}

// AdblockSetCNAMEEnabled toggles inspection of DNS answers in capable builds.
func AdblockSetCNAMEEnabled(enabled bool) {
	adblock.Default().SetCNAMEEnabled(enabled && adblockRoutingSupported)
}

// AdblockLoadLists hot-reloads the compiled adblock rule files without restarting VPN.
func AdblockLoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile string) error {
	return adblock.Default().LoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile)
}

// AdblockSetLogCallback registers (or clears when nil) the live DNS query log callback.
func AdblockSetLogCallback(cb AdBlockLogCallback) {
	if cb == nil {
		adblock.Default().SetLogCallback(nil)
		return
	}
	adblock.Default().SetLogCallback(cb)
}

// AdblockStatsJson returns JSON statistics and active rule counts for the adblock engine.
func AdblockStatsJson() string {
	return adblock.Default().StatsJSON()
}

// AdblockClearStats resets the adblock query counters.
func AdblockClearStats() {
	adblock.Default().ClearStats()
}

// AdblockSetBypassPackages replaces the application exemption list.
func AdblockSetBypassPackages(packages StringIterator) {
	if packages == nil {
		adblock.Default().SetBypassPackages(nil)
		return
	}
	adblock.Default().SetBypassPackages(iteratorToArray[string](packages))
}

// AdblockRoutePreview uses a separate engine and therefore cannot change or log
// live traffic. The Android caller pins the compiled generation while it loads.
func AdblockRoutePreview(input string) (string, error) {
	var request struct {
		Policy          string   `json:"policy"`
		Enabled         bool     `json:"enabled"`
		Domain          string   `json:"domain"`
		PackageName     string   `json:"package_name"`
		Inbound         string   `json:"inbound"`
		BypassPackages  []string `json:"bypass_packages"`
		AdFile          string   `json:"ad_file"`
		SecurityFile    string   `json:"security_file"`
		WhitelistFile   string   `json:"whitelist_file"`
		CustomAllowFile string   `json:"custom_allow_file"`
		CustomBlockFile string   `json:"custom_block_file"`
	}
	if err := json.Unmarshal([]byte(input), &request); err != nil {
		return "", err
	}
	engine := adblock.NewEngine()
	engine.SetEnabled(request.Enabled)
	engine.SetBypassPackages(request.BypassPackages)
	policy, err := adblock.NewRoutingPolicy(engine, request.Policy)
	if err != nil {
		return "", err
	}
	metadata := previewMetadata(request.Domain, request.PackageName, request.Inbound)
	decision := policy.Decide(request.Domain, metadata)
	if decision.Evaluated {
		if err := engine.LoadLists(request.AdFile, request.SecurityFile, request.WhitelistFile, request.CustomAllowFile, request.CustomBlockFile); err != nil {
			return "", err
		}
		decision = policy.Decide(request.Domain, metadata)
	}
	data, err := json.Marshal(decision)
	return string(data), err
}

func previewMetadata(domain, packageName, inbound string) *adapter.InboundContext {
	metadata := &adapter.InboundContext{Domain: domain, Inbound: inbound}
	if packageName != "" {
		metadata.ProcessInfo = &adapter.ConnectionOwner{PackageNames: []string{packageName}}
	}
	return metadata
}

// AdblockSetDetailedLogging controls generation of contextual log fields.
func AdblockSetDetailedLogging(enabled bool) { adblock.Default().SetDetailedLogging(enabled) }

// AdblockTemporaryAllow is bound to this instance, so a new VPN session starts empty.
func (i *Instance) AdblockTemporaryAllow(input string) (string, error) {
	if !i.running() || i.adblockRoutingPolicy == nil {
		return "", errors.New("no active AdBlock session")
	}
	var request struct {
		Action  string `json:"action"`
		Domain  string `json:"domain"`
		Package string `json:"package"`
		Seconds int64  `json:"seconds"`
	}
	if err := json.Unmarshal([]byte(input), &request); err != nil {
		return "", err
	}
	switch request.Action {
	case "add":
		if err := i.adblockRoutingPolicy.AddTemporaryAllow(request.Domain, request.Package, request.Seconds); err != nil {
			return "", err
		}
	case "revoke":
		i.adblockRoutingPolicy.RevokeTemporaryAllow(request.Domain, request.Package)
	case "list":
	default:
		return "", errors.New("unknown temporary allow action")
	}
	result, err := json.Marshal(i.adblockRoutingPolicy.TemporaryAllows())
	return string(result), err
}
