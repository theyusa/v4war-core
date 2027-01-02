package adblock

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	sbdns "github.com/sagernet/sing-box/dns"
)

// LogCallback receives DNS query evaluations from the shared adblock engine.
type LogCallback interface {
	OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64)
}

type callbackBox struct {
	cb LogCallback
}

// Engine owns the live Blocker, atomic enabled flag, statistics, and log callback.
type ruleSnapshot struct {
	generation                                                             string
	blocker                                                                *Blocker
	adCount, securityCount, whitelistCount, customAllowCnt, customBlockCnt int64
}

type Engine struct {
	loadMu          sync.Mutex
	bypassPackages  atomic.Pointer[map[string]struct{}]
	enabled         atomic.Bool
	cnameEnabled    atomic.Bool
	detailedLogging atomic.Bool
	rules           atomic.Pointer[ruleSnapshot]
	callback        atomic.Pointer[callbackBox]

	totalQueries      atomic.Int64
	blockedQueries    atomic.Int64
	connectionQueries atomic.Int64
}

var defaultEngine = NewEngine()

// Default returns the process-wide shared AdBlock engine.
func Default() *Engine {
	return defaultEngine
}

// NewEngine creates an independent Engine instance.
func NewEngine() *Engine {
	e := &Engine{}
	e.rules.Store(&ruleSnapshot{blocker: NewBlocker()})
	return e
}

func (e *Engine) SetEnabled(enabled bool) {
	e.enabled.Store(enabled)
}

func (e *Engine) IsEnabled() bool {
	return e.enabled.Load()
}

func (e *Engine) SetLogCallback(cb LogCallback) {
	if cb == nil {
		e.callback.Store(nil)
		return
	}
	e.callback.Store(&callbackBox{cb: cb})
}

// LoadLists loads all compiled list files before publishing the new blocker
// so raw file contents are never copied into persistent Go heap strings.
func (e *Engine) LoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile string) error {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	next := NewBlocker()
	adCnt, err := next.LoadDomainsFromFile(adFile)
	if err != nil {
		return err
	}

	securityCnt, err := next.LoadSecurityDomainsFromFile(securityFile)
	if err != nil {
		return err
	}

	whitelistCnt, err := next.LoadWhitelistFromFile(whitelistFile)
	if err != nil {
		return err
	}

	allowCnt, blockCnt, err := next.LoadCustomRulesFromFiles(customAllowFile, customBlockFile)
	if err != nil {
		return err
	}
	e.rules.Store(&ruleSnapshot{
		blocker:        next,
		generation:     filepath.Base(filepath.Dir(adFile)),
		adCount:        int64(adCnt),
		securityCount:  int64(securityCnt),
		whitelistCount: int64(whitelistCnt),
		customAllowCnt: int64(allowCnt),
		customBlockCnt: int64(blockCnt),
	})
	return nil
}

// CheckDomain implements github.com/sagernet/sing-box/dns.AdblockHook.
func (e *Engine) CheckDomain(domain string) sbdns.AdblockDecision {
	if !e.enabled.Load() {
		return sbdns.AdblockDecision{}
	}
	res := e.rules.Load().blocker.IsBlocked(domain)
	return sbdns.AdblockDecision{
		Blocked: res.Blocked,
		Reason:  res.BlockedBy,
	}
}

func (e *Engine) SetCNAMEEnabled(enabled bool) {
	e.cnameEnabled.Store(enabled)
}

func (e *Engine) CNAMEEnabled() bool {
	return e.enabled.Load() && e.cnameEnabled.Load()
}

func (e *Engine) CheckCNAME(original, target string) sbdns.AdblockDecision {
	if !e.CNAMEEnabled() {
		return sbdns.AdblockDecision{}
	}
	blocker := e.rules.Load().blocker
	if blocker.IsBlocked(original).ExplicitAllow {
		return sbdns.AdblockDecision{}
	}
	result := blocker.IsBlocked(target)
	return sbdns.AdblockDecision{Blocked: result.Blocked, Reason: result.BlockedBy}
}

// RecordQuery implements github.com/sagernet/sing-box/dns.AdblockHook.
func (e *Engine) RecordQuery(domain string, blocked bool, reason string, timestampMs int64) {
	if timestampMs <= 0 {
		timestampMs = time.Now().UnixMilli()
	}
	e.totalQueries.Add(1)
	if blocked {
		e.blockedQueries.Add(1)
	}
	if box := e.callback.Load(); box != nil && box.cb != nil {
		box.cb.OnDnsQuery(domain, blocked, reason, timestampMs)
	}
}

func (e *Engine) recordConnection(domain string, blocked bool, reason string) {
	e.connectionQueries.Add(1)
	e.RecordQuery(domain, blocked, reason, 0)
}

// CheckAndRecord evaluates a domain and records the query event (used by Xray DNS pipeline).
func (e *Engine) CheckAndRecord(domain string) (blocked bool, reason string) {
	decision := e.CheckDomain(domain)
	e.RecordQuery(domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
	return decision.Blocked, decision.Reason
}

// StatsJSON returns a JSON snapshot of counters and active rule counts.
func (e *Engine) StatsJSON() string {
	rules := e.rules.Load()
	payload := struct {
		Enabled           bool  `json:"enabled"`
		TotalQueries      int64 `json:"total_queries"`
		ConnectionQueries int64 `json:"connection_queries"`
		BlockedQueries    int64 `json:"blocked_queries"`
		AdRules           int64 `json:"ad_rules"`
		SecurityRules     int64 `json:"security_rules"`
		WhitelistRules    int64 `json:"whitelist_rules"`
		CustomAllowRules  int64 `json:"custom_allow_rules"`
		CustomBlockRules  int64 `json:"custom_block_rules"`
		ActiveRules       int64 `json:"active_rules"`
	}{
		Enabled:           e.enabled.Load(),
		TotalQueries:      e.totalQueries.Load(),
		ConnectionQueries: e.connectionQueries.Load(),
		BlockedQueries:    e.blockedQueries.Load(),
		AdRules:           rules.adCount,
		SecurityRules:     rules.securityCount,
		WhitelistRules:    rules.whitelistCount,
		CustomAllowRules:  rules.customAllowCnt,
		CustomBlockRules:  rules.customBlockCnt,
	}
	payload.ActiveRules = payload.AdRules + payload.SecurityRules + payload.WhitelistRules + payload.CustomAllowRules + payload.CustomBlockRules
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// ClearStats resets query counters without clearing loaded rules.
func (e *Engine) ClearStats() {
	e.totalQueries.Store(0)
	e.connectionQueries.Store(0)
	e.blockedQueries.Store(0)
}

// SetBypassPackages atomically replaces the application exemption list.
func (e *Engine) SetBypassPackages(packages []string) {
	next := make(map[string]struct{}, len(packages))
	for _, pkg := range packages {
		if pkg != "" {
			next[pkg] = struct{}{}
		}
	}
	e.bypassPackages.Store(&next)
}

// IsPackageBypassed reports whether all identified packages are exempt.
func (e *Engine) IsPackageBypassed(packages []string) bool {
	current := e.bypassPackages.Load()
	if current == nil || len(packages) == 0 {
		return false
	}
	for _, pkg := range packages {
		if _, ok := (*current)[pkg]; !ok {
			return false
		}
	}
	return true
}
