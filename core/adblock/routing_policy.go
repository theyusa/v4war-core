package adblock

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	sbdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/route/rule"
)

// RoutingPolicy belongs to a single live box. It shares the current list engine,
// but never changes policy for a different box or a probe.
type RoutingPolicy struct {
	engine       *Engine
	selectedOnly bool
	rules        []routingRule
	temporary    temporaryAllows
}

type RoutingDecision struct {
	Evaluated   bool   `json:"evaluated"`
	Blocked     bool   `json:"blocked"`
	Reason      string `json:"reason,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	RuleName    string `json:"rule_name,omitempty"`
	Mode        string `json:"mode"`
	matchedRule string
	generation  string
}

type routingConfig struct {
	SelectedOnly bool                `json:"selected_only"`
	Rules        []routingRuleConfig `json:"rules"`
}

type routingRuleConfig struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Domain        []string `json:"domain"`
	DomainSuffix  []string `json:"domain_suffix"`
	DomainKeyword []string `json:"domain_keyword"`
	DomainRegex   []string `json:"domain_regex"`
	Packages      []string `json:"package_name"`
	PackageRegex  []string `json:"package_name_regex"`
	Inbound       []string `json:"inbound"`
	MatchAny      bool     `json:"match_any"`
}

type routingRule struct {
	config  routingRuleConfig
	domain  []rule.RuleItem
	apps    []rule.RuleItem
	inbound rule.RuleItem
}

// NewRoutingPolicy uses the exact sing-box domain and app rule items for shared
// DNS/flow conditions. Unsupported fields cannot be silently approximated.
func NewRoutingPolicy(engine *Engine, input string) (*RoutingPolicy, error) {
	p := &RoutingPolicy{engine: engine}
	if input == "" {
		return p, nil
	}
	var config routingConfig
	decoder := json.NewDecoder(strings.NewReader(input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("adblock routing policy: %w", err)
	}
	p.selectedOnly = config.SelectedOnly
	for _, cfg := range config.Rules {
		if cfg.Mode != "apply" && cfg.Mode != "bypass" && cfg.Mode != "inherit" {
			return nil, fmt.Errorf("unknown adblock routing mode %q", cfg.Mode)
		}
		compiled := routingRule{config: cfg}
		if len(cfg.Domain)+len(cfg.DomainSuffix) > 0 {
			item, err := rule.NewDomainItem(cfg.Domain, cfg.DomainSuffix)
			if err != nil {
				return nil, err
			}
			compiled.domain = append(compiled.domain, item)
		}
		if len(cfg.DomainKeyword) > 0 {
			compiled.domain = append(compiled.domain, rule.NewDomainKeywordItem(cfg.DomainKeyword))
		}
		if len(cfg.DomainRegex) > 0 {
			item, err := rule.NewDomainRegexItem(cfg.DomainRegex)
			if err != nil {
				return nil, err
			}
			compiled.domain = append(compiled.domain, item)
		}
		if len(cfg.Packages) > 0 {
			compiled.apps = append(compiled.apps, rule.NewPackageNameItem(cfg.Packages))
		}
		if len(cfg.PackageRegex) > 0 {
			item, err := rule.NewPackageNameRegexItem(cfg.PackageRegex)
			if err != nil {
				return nil, err
			}
			compiled.apps = append(compiled.apps, item)
		}
		if len(cfg.Inbound) > 0 {
			compiled.inbound = rule.NewInboundRule(cfg.Inbound)
		}
		p.rules = append(p.rules, compiled)
	}
	return p, nil
}

func matchesAny(items []rule.RuleItem, metadata *adapter.InboundContext) bool {
	for _, item := range items {
		if item.Match(metadata) {
			return true
		}
	}
	return false
}

func (r *routingRule) matches(metadata *adapter.InboundContext) bool {
	hasDomain, hasApps, hasInbound := len(r.domain) > 0, len(r.apps) > 0, r.inbound != nil
	domainMatch := hasDomain && matchesAny(r.domain, metadata)
	appMatch := hasApps && matchesAny(r.apps, metadata)
	// An inherited terminal guard with missing DNS metadata could still be the
	// route which is selected later. Conservatively retain the default policy.
	if r.config.Mode == "inherit" && hasApps && (metadata.ProcessInfo == nil || len(metadata.ProcessInfo.PackageNames) == 0) {
		appMatch = true
	}
	// A package-dependent exemption requires a known identity and all packages
	// of a shared UID to be covered. Partial identity must not disable protection.
	if hasApps && r.config.Mode == "bypass" {
		if metadata.ProcessInfo == nil || len(metadata.ProcessInfo.PackageNames) == 0 {
			if !r.config.MatchAny {
				return false
			}
			appMatch = false
		} else if len(metadata.ProcessInfo.PackageNames) == 1 {
			appMatch = metadata.ProcessInfo.PackageNames[0] != "" && matchesAny(r.apps, metadata)
			if !appMatch && !r.config.MatchAny {
				return false
			}
		} else {
			allMatched := true
			for _, pkg := range metadata.ProcessInfo.PackageNames {
				if pkg == "" {
					allMatched = false
					break
				}
				copyMetadata := *metadata
				owner := *metadata.ProcessInfo
				owner.PackageNames = []string{pkg}
				copyMetadata.ProcessInfo = &owner
				if !matchesAny(r.apps, &copyMetadata) {
					allMatched = false
					break
				}
			}
			appMatch = allMatched
			if !appMatch && !r.config.MatchAny {
				return false
			}
		}
	}
	inboundMatch := hasInbound && r.inbound.Match(metadata)
	if r.config.Mode == "inherit" && hasInbound && metadata.Inbound == "" {
		inboundMatch = true
	}
	if hasInbound && metadata.Inbound == "" && r.config.Mode == "bypass" {
		if !r.config.MatchAny {
			return false
		}
		inboundMatch = false
	}
	if r.config.MatchAny && (hasDomain || hasApps || hasInbound) {
		return domainMatch || appMatch || inboundMatch
	}
	return (!hasDomain || domainMatch) && (!hasApps || appMatch) && (!hasInbound || inboundMatch)
}

func (p *RoutingPolicy) Decide(domain string, metadata *adapter.InboundContext) RoutingDecision {
	result := RoutingDecision{Mode: "disabled"}
	if p == nil || p.engine == nil || !p.engine.IsEnabled() {
		return result
	}
	if domain == "" {
		result.Mode = "unknown_domain"
		return result
	}
	if metadata != nil && metadata.ProcessInfo != nil && p.engine.IsPackageBypassed(metadata.ProcessInfo.PackageNames) {
		result.Mode = "app_exempt"
		return result
	}
	normalized := strings.TrimSuffix(strings.ToLower(domain), ".")
	// Most DNS queries already carry the normalized question name. Avoid
	// escaping a large InboundContext copy for each lookup.
	matchMetadata := metadata
	if len(p.rules) > 0 && metadata == nil {
		matchMetadata = &adapter.InboundContext{Domain: normalized}
	} else if len(p.rules) > 0 && metadata.Domain != normalized {
		copyMetadata := *metadata
		copyMetadata.Domain = normalized
		matchMetadata = &copyMetadata
	}
	enabled := !p.selectedOnly
	result.Mode = "default"
	for _, r := range p.rules {
		if !r.matches(matchMetadata) {
			continue
		}
		result.RuleID, result.RuleName, result.Mode = r.config.ID, r.config.Name, r.config.Mode
		switch r.config.Mode {
		case "apply":
			enabled = true
		case "bypass":
			enabled = false
		}
		break
	}
	if !enabled {
		return result
	}
	snapshot := p.engine.rules.Load()
	decision := snapshot.blocker.IsBlocked(normalized)
	result.Evaluated, result.Blocked, result.Reason = true, decision.Blocked, decision.BlockedBy
	result.matchedRule, result.generation = decision.MatchedRule, snapshot.generation
	if result.Blocked && result.Reason == "ad" && p.temporary.allows(normalized, metadata) {
		result.Blocked, result.Reason = false, "temporary_allow"
	}
	return result
}

// Implements the optional contextual DNS hook on the routing-capable sing-box.
func (p *RoutingPolicy) CheckDomainWithMetadata(domain string, metadata *adapter.InboundContext) (sbdns.AdblockDecision, bool) {
	result := p.Decide(domain, metadata)
	return sbdns.AdblockDecision{Blocked: result.Blocked, Reason: p.logReason(result, metadata, "dns")}, result.Evaluated
}

func (p *RoutingPolicy) CheckDomain(domain string) sbdns.AdblockDecision {
	decision, _ := p.CheckDomainWithMetadata(domain, nil)
	return decision
}

func (p *RoutingPolicy) IsPackageBypassed(packages []string) bool {
	return p.engine.IsPackageBypassed(packages)
}
func (p *RoutingPolicy) RecordQuery(domain string, blocked bool, reason string, timestampMs int64) {
	p.engine.RecordQuery(domain, blocked, reason, timestampMs)
}

// An alias inherits the query's filtering scope. Its domain is not a new route.
func (p *RoutingPolicy) CNAMEEnabled() bool { return p.engine.CNAMEEnabled() }

func (p *RoutingPolicy) CheckCNAME(original, target string) sbdns.AdblockDecision {
	return p.engine.CheckCNAME(original, target)
}

// CheckCNAMEWithMetadata applies a temporary exception to the original name only.
func (p *RoutingPolicy) CheckCNAMEWithMetadata(original, target string, metadata *adapter.InboundContext) sbdns.AdblockDecision {
	if !p.CNAMEEnabled() {
		return sbdns.AdblockDecision{}
	}
	snapshot := p.engine.rules.Load()
	if snapshot.blocker.IsBlocked(original).ExplicitAllow {
		return sbdns.AdblockDecision{}
	}
	block := snapshot.blocker.IsBlocked(target)
	if !block.Blocked {
		return sbdns.AdblockDecision{}
	}
	scope := p.Decide(original, metadata)
	if !scope.Evaluated {
		return sbdns.AdblockDecision{}
	}
	scope.Blocked, scope.Reason = true, block.BlockedBy
	scope.matchedRule, scope.generation = block.MatchedRule, snapshot.generation
	normalizedOriginal := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(original)), ".")
	if block.BlockedBy == "ad" && p.temporary.allows(normalizedOriginal, metadata) {
		scope.Blocked, scope.Reason = false, "temporary_allow"
	}
	return sbdns.AdblockDecision{Blocked: scope.Blocked, Reason: p.logReason(scope, metadata, "dns")}
}

type decisionLogDetails struct {
	Reason        string `json:"reason,omitempty"`
	Stage         string `json:"stage"`
	Package       string `json:"package,omitempty"`
	Rule          string `json:"rule,omitempty"`
	Generation    string `json:"generation,omitempty"`
	RoutePolicy   string `json:"route_policy,omitempty"`
	RoutePolicyID string `json:"route_policy_id,omitempty"`
	Outbound      string `json:"outbound,omitempty"`
}

func (e *Engine) SetDetailedLogging(enabled bool) {
	e.detailedLogging.Store(enabled)
}

func (p *RoutingPolicy) logReason(decision RoutingDecision, metadata *adapter.InboundContext, stage string) string {
	if !p.engine.detailedLogging.Load() || !decision.Evaluated {
		return decision.Reason
	}
	details := decisionLogDetails{
		Reason: decision.Reason, Stage: stage, Rule: decision.matchedRule,
		Generation: decision.generation, RoutePolicy: decision.RuleName, RoutePolicyID: decision.RuleID,
	}
	if metadata != nil {
		if metadata.ProcessInfo != nil && len(metadata.ProcessInfo.PackageNames) == 1 {
			details.Package = metadata.ProcessInfo.PackageNames[0]
		}
		if stage != "dns" && len(metadata.OutboundChain) > 0 {
			details.Outbound = metadata.OutboundChain[0].Tag()
		}
	}
	data, err := json.Marshal(details)
	if err != nil {
		return decision.Reason
	}
	return "detail:" + string(data)
}
