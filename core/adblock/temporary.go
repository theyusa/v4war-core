package adblock

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

type TemporaryAllow struct {
	Domain          string `json:"domain"`
	Package         string `json:"package,omitempty"`
	RemainingMillis int64  `json:"remaining_ms"`
	Session         bool   `json:"session"`
}

type temporaryKey struct{ domain, pkg string }

type temporaryAllows struct {
	mu      sync.Mutex
	entries map[temporaryKey]time.Time
	clock   func() time.Time
}

func temporaryDomain(raw string) string {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(domain) > 253 || !strings.Contains(domain, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return ""
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return domain
}

func (t *temporaryAllows) now() time.Time {
	if t.clock != nil {
		return t.clock()
	}
	return temporaryClock()
}

func (t *temporaryAllows) prune(now time.Time) {
	for key, expiry := range t.entries {
		if !expiry.IsZero() && !now.Before(expiry) {
			delete(t.entries, key)
		}
	}
}

func (p *RoutingPolicy) AddTemporaryAllow(domain, pkg string, seconds int64) error {
	domain = temporaryDomain(domain)
	if domain == "" || len(pkg) > 255 || strings.ContainsAny(pkg, " ,\t\r\n") {
		return errors.New("invalid temporary exception scope")
	}
	if seconds != 0 && seconds != 300 && seconds != 1800 {
		return errors.New("invalid temporary exception duration")
	}
	if !p.engine.IsEnabled() {
		return errors.New("adblock is disabled")
	}
	// A temporary grant can never weaken a security or user-authored block.
	initial := p.engine.CheckDomain(domain)
	if initial.Blocked && initial.Reason != "ad" {
		return errors.New("temporary exceptions apply only to advertising filters")
	}
	t := &p.temporary
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.prune(now)
	key := temporaryKey{domain, pkg}
	if _, exists := t.entries[key]; !exists && len(t.entries) >= 256 {
		return errors.New("temporary exception limit reached")
	}
	if t.entries == nil {
		t.entries = make(map[temporaryKey]time.Time)
	}
	var expiry time.Time
	if seconds > 0 {
		expiry = now.Add(time.Duration(seconds) * time.Second)
	}
	t.entries[key] = expiry
	return nil
}

func (p *RoutingPolicy) RevokeTemporaryAllow(domain, pkg string) {
	t := &p.temporary
	t.mu.Lock()
	delete(t.entries, temporaryKey{temporaryDomain(domain), pkg})
	t.mu.Unlock()
}

func (p *RoutingPolicy) TemporaryAllows() []TemporaryAllow {
	t := &p.temporary
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.prune(now)
	result := make([]TemporaryAllow, 0, len(t.entries))
	for key, expiry := range t.entries {
		entry := TemporaryAllow{Domain: key.domain, Package: key.pkg, Session: expiry.IsZero()}
		if !entry.Session {
			entry.RemainingMillis = expiry.Sub(now).Milliseconds()
		}
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Domain == result[j].Domain {
			return result[i].Package < result[j].Package
		}
		return result[i].Domain < result[j].Domain
	})
	return result
}

func (t *temporaryAllows) allows(domain string, metadata *adapter.InboundContext) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	active := func(pkg string) bool {
		key := temporaryKey{domain, pkg}
		expiry, ok := t.entries[key]
		if !ok {
			return false
		}
		if !expiry.IsZero() && !t.now().Before(expiry) {
			delete(t.entries, key)
			return false
		}
		return true
	}
	if active("") {
		return true
	}
	if metadata == nil || metadata.ProcessInfo == nil || len(metadata.ProcessInfo.PackageNames) == 0 {
		return false
	}
	for _, pkg := range metadata.ProcessInfo.PackageNames {
		if pkg == "" || !active(pkg) {
			return false
		}
	}
	return true
}
