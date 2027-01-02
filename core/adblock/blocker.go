package adblock

import (
	"bufio"
	"bytes"
	"os"
	"sort"
	"strings"
	"sync"
)

// compactDomainSet stores sorted unique domains in a flat pointer-free byte arena
// so the Go GC does not scan hundreds of thousands of map entries or string headers.
type compactDomainSet struct {
	data    []byte
	offsets []uint32 // length = count + 1; entry i is data[offsets[i]:offsets[i+1]]
}

func (s *compactDomainSet) len() int {
	if s == nil || len(s.offsets) <= 1 {
		return 0
	}
	return len(s.offsets) - 1
}

func (s *compactDomainSet) contains(domain string) bool {
	n := s.len()
	if n == 0 {
		return false
	}
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		entry := s.data[s.offsets[mid]:s.offsets[mid+1]]
		if string(entry) < domain {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < n && string(s.data[s.offsets[lo]:s.offsets[lo+1]]) == domain
}

type domainSpan struct {
	start uint32
	end   uint32
}

func buildCompactDomainSet(raw []byte, spans []domainSpan) *compactDomainSet {
	if len(spans) == 0 {
		return &compactDomainSet{}
	}
	less := func(i, j int) bool {
		return bytes.Compare(raw[spans[i].start:spans[i].end], raw[spans[j].start:spans[j].end]) < 0
	}
	sorted := sort.SliceIsSorted(spans, less)
	// Kotlin's compiler emits lexically sorted domains. Keep their arena in
	// place: spans are appended in file order and duplicate removal only moves
	// bytes toward the beginning. Unsorted inputs still take the general path.
	if !sorted {
		sort.Slice(spans, less)
	}
	arena := raw[:0]
	if !sorted {
		arena = make([]byte, 0, len(raw))
	}
	offsets := make([]uint32, 1, len(spans)+1)
	var prev []byte
	for _, sp := range spans {
		cur := raw[sp.start:sp.end]
		if prev != nil && bytes.Equal(cur, prev) {
			continue
		}
		arena = append(arena, cur...)
		offsets = append(offsets, uint32(len(arena)))
		prev = arena[offsets[len(offsets)-2]:offsets[len(offsets)-1]]
	}
	return &compactDomainSet{data: arena, offsets: offsets}
}

func normalizeRuleDomainBytes(line []byte) []byte {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == '#' {
		return nil
	}
	for i, c := range line {
		if c >= 'A' && c <= 'Z' {
			line[i] = c + ('a' - 'A')
		}
	}
	return bytes.TrimSuffix(line, []byte{'.'})
}

// Blocker handles domain blocking with priority-based rules.
// Priority order: custom allow > custom block > whitelist > security > list exceptions > ad blocklist.
type Blocker struct {
	mu sync.RWMutex

	// Ad domains (main blocklist, pointer-free compact arena)
	adDomains *compactDomainSet
	// Security domains (malware/phishing, pointer-free compact arena)
	securityDomains    *compactDomainSet
	securityScopes     []securityScope
	securityScopedOnly map[string]struct{}
	// Whitelisted domains (always allowed)
	whitelistedDomains map[string]struct{}
	listExceptions     map[string]struct{}
	curatedExceptions  map[string]struct{}
	importantBlocks    map[string]struct{}
	importantAllows    map[string]struct{}
	// Custom allow rules (@@||example.com^)
	customAllowDomains map[string]struct{}
	// Custom block rules (||example.com^)
	customBlockDomains map[string]struct{}
	// Wildcard rules (e.g., *.ads.example.com)
	wildcardBlocks    []string
	wildcardAllows    []string
	wildcardWhitelist []string
}

// BlockResult holds the result of a domain check.
type BlockResult struct {
	Blocked       bool
	ExplicitAllow bool
	MatchedRule   string
	BlockedBy     string // "ad", "security", "custom", or ""
}

// NewBlocker creates a new Blocker instance.
func NewBlocker() *Blocker {
	return &Blocker{
		adDomains:          &compactDomainSet{},
		securityDomains:    &compactDomainSet{},
		whitelistedDomains: make(map[string]struct{}),
		customAllowDomains: make(map[string]struct{}),
		customBlockDomains: make(map[string]struct{}),
	}
}

// LoadDomains loads ad domains from newline-separated data.
func (b *Blocker) LoadDomains(data string) int {
	next := loadCompactDomainSetFromString(data)
	b.mu.Lock()
	b.adDomains = next
	count := next.len()
	b.mu.Unlock()
	return count
}

// LoadSecurityDomains loads security (malware/phishing) domains.
func (b *Blocker) LoadSecurityDomains(data string) int {
	count, _ := b.loadSecurity(func(consume func(string)) error {
		for _, line := range strings.Split(data, "\n") {
			consume(line)
		}
		return nil
	})
	return count
}

type securityScope struct {
	blocks, importantBlocks *compactDomainSet
	allows, importantAllows map[string]struct{}
}

type compactSetBuilder struct {
	raw   []byte
	spans []domainSpan
}

func (b *compactSetBuilder) add(domain string) {
	start := uint32(len(b.raw))
	b.raw = append(b.raw, domain...)
	b.spans = append(b.spans, domainSpan{start: start, end: uint32(len(b.raw))})
}

func (b *compactSetBuilder) build() *compactDomainSet {
	return buildCompactDomainSet(b.raw, b.spans)
}

func (b *Blocker) loadSecurity(scan func(func(string)) error) (int, error) {
	type scopeBuilder struct {
		blocks, importantBlocks compactSetBuilder
		allows, importantAllows map[string]struct{}
	}
	var regular compactSetBuilder
	scoped := make(map[string]*scopeBuilder)
	scopedOnly := make(map[string]struct{})
	err := scan(func(line string) {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			return
		}
		if strings.HasPrefix(domain, "@scoped-only:") {
			scopedOnly[strings.TrimPrefix(domain, "@scoped-only:")] = struct{}{}
			return
		}
		if !strings.HasPrefix(domain, "@scope:") {
			regular.add(domain)
			return
		}
		parts := strings.SplitN(domain, ":", 4)
		if len(parts) != 4 || parts[3] == "" {
			return
		}
		scope := scoped[parts[1]]
		if scope == nil {
			scope = &scopeBuilder{allows: make(map[string]struct{}), importantAllows: make(map[string]struct{})}
			scoped[parts[1]] = scope
		}
		switch parts[2] {
		case "block":
			scope.blocks.add(parts[3])
		case "important-block":
			scope.importantBlocks.add(parts[3])
		case "allow":
			scope.allows[parts[3]] = struct{}{}
		case "important-allow":
			scope.importantAllows[parts[3]] = struct{}{}
		}
	})
	if err != nil {
		return 0, err
	}
	next := regular.build()
	count := next.len()
	scopes := make([]securityScope, 0, len(scoped))
	for _, scope := range scoped {
		blocks, important := scope.blocks.build(), scope.importantBlocks.build()
		scopes = append(scopes, securityScope{blocks, important, scope.allows, scope.importantAllows})
	}
	b.mu.Lock()
	b.securityDomains = next
	b.securityScopes = scopes
	b.securityScopedOnly = scopedOnly
	b.mu.Unlock()
	return count, nil
}

func loadCompactDomainSetFromString(data string) *compactDomainSet {
	raw := make([]byte, 0, len(data))
	var spans []domainSpan
	for _, line := range strings.Split(data, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		start := uint32(len(raw))
		raw = append(raw, domain...)
		spans = append(spans, domainSpan{start: start, end: uint32(len(raw))})
	}
	return buildCompactDomainSet(raw, spans)
}

// LoadWhitelist loads whitelisted domains.
// Entries with a "*." prefix are treated as wildcard suffix patterns
// (e.g., "*.example.com" matches "x.example.com" but not "example.com").
func (b *Blocker) LoadWhitelist(data string) int {
	return b.loadWhitelist(strings.Split(data, "\n"))
}

func (b *Blocker) loadWhitelist(lines []string) int {
	next := make(map[string]struct{})
	exceptions := make(map[string]struct{})
	curated := make(map[string]struct{})
	importantBlocks := make(map[string]struct{})
	importantAllows := make(map[string]struct{})
	var wildcards []string
	for _, line := range lines {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "@curated:") {
			curated[strings.TrimPrefix(domain, "@curated:")] = struct{}{}
		} else if strings.HasPrefix(domain, "@@||") && strings.HasSuffix(domain, "^$important") {
			importantAllows[strings.TrimSuffix(strings.TrimPrefix(domain, "@@||"), "^$important")] = struct{}{}
		} else if strings.HasPrefix(domain, "||") && strings.HasSuffix(domain, "^$important") {
			importantBlocks[strings.TrimSuffix(strings.TrimPrefix(domain, "||"), "^$important")] = struct{}{}
		} else if strings.HasPrefix(domain, "@@||") && strings.HasSuffix(domain, "^") {
			exceptions[strings.TrimSuffix(strings.TrimPrefix(domain, "@@||"), "^")] = struct{}{}
		} else if strings.HasPrefix(domain, "*.") {
			wildcards = append(wildcards, domain[2:])
		} else {
			next[domain] = struct{}{}
		}
	}
	b.mu.Lock()
	b.whitelistedDomains = next
	b.listExceptions = exceptions
	b.curatedExceptions = curated
	b.importantBlocks = importantBlocks
	b.importantAllows = importantAllows
	b.wildcardWhitelist = wildcards
	b.mu.Unlock()
	return len(next) + len(wildcards) + len(exceptions) + len(curated) + len(importantAllows)
}

// LoadCustomRules loads custom allow and block rules.
func (b *Blocker) LoadCustomRules(allowData, blockData string) (int, int) {
	nextAllow := make(map[string]struct{})
	var wildAllows []string
	for _, line := range strings.Split(allowData, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			wildAllows = append(wildAllows, domain[2:])
		} else {
			nextAllow[domain] = struct{}{}
		}
	}

	nextBlock := make(map[string]struct{})
	var wildBlocks []string
	for _, line := range strings.Split(blockData, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			wildBlocks = append(wildBlocks, domain[2:])
		} else {
			nextBlock[domain] = struct{}{}
		}
	}

	b.mu.Lock()
	b.customAllowDomains = nextAllow
	b.wildcardAllows = wildAllows
	b.customBlockDomains = nextBlock
	b.wildcardBlocks = wildBlocks
	allowCount := len(nextAllow) + len(wildAllows)
	blockCount := len(nextBlock) + len(wildBlocks)
	b.mu.Unlock()
	return allowCount, blockCount
}

// IsBlocked checks if a domain should be blocked.
// Returns the block result with reason.
func (b *Blocker) IsBlocked(domain string) BlockResult {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return BlockResult{Blocked: false}
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	// Priority 1: Custom allow rules
	if match := mapOrWildcardMatch(domain, b.customAllowDomains, b.wildcardAllows); match != "" {
		return BlockResult{ExplicitAllow: true, MatchedRule: match}
	}

	// Priority 2: Custom block rules
	if match := mapOrWildcardMatch(domain, b.customBlockDomains, b.wildcardBlocks); match != "" {
		return BlockResult{Blocked: true, BlockedBy: "custom", MatchedRule: match}
	}

	// Priority 3: Whitelist
	if match := mapOrWildcardMatch(domain, b.whitelistedDomains, b.wildcardWhitelist); match != "" {
		return BlockResult{ExplicitAllow: true, MatchedRule: match}
	}

	// Priority 4: Security domains (malware/phishing)
	if len(b.securityScopedOnly) == 0 {
		if match := compactParentMatch(domain, b.securityDomains); match != "" {
			return BlockResult{Blocked: true, BlockedBy: "security", MatchedRule: match}
		}
	} else {
		for candidate := domain; ; {
			if _, scopedOnly := b.securityScopedOnly[candidate]; !scopedOnly && b.securityDomains.contains(candidate) {
				return BlockResult{Blocked: true, BlockedBy: "security", MatchedRule: candidate}
			}
			_, parent, found := strings.Cut(candidate, ".")
			if !found {
				break
			}
			candidate = parent
		}
	}
	for _, scope := range b.securityScopes {
		if checkDomainAndParents(domain, scope.importantAllows) {
			continue
		}
		match := compactParentMatch(domain, scope.importantBlocks)
		if match == "" && !checkDomainAndParents(domain, scope.allows) {
			match = compactParentMatch(domain, scope.blocks)
		}
		if match != "" {
			return BlockResult{Blocked: true, BlockedBy: "security", MatchedRule: match}
		}
	}

	if checkDomainAndParents(domain, b.curatedExceptions) || checkDomainAndParents(domain, b.importantAllows) {
		return BlockResult{Blocked: false}
	}
	if len(b.importantBlocks) > 0 {
		if match := matchedParent(domain, func(name string) bool { _, ok := b.importantBlocks[name]; return ok }); match != "" {
			return BlockResult{Blocked: true, BlockedBy: "ad", MatchedRule: match}
		}
	}
	if checkDomainAndParents(domain, b.listExceptions) {
		return BlockResult{Blocked: false}
	}

	// Priority 5: Ad domains
	if match := compactParentMatch(domain, b.adDomains); match != "" {
		return BlockResult{Blocked: true, BlockedBy: "ad", MatchedRule: match}
	}

	return BlockResult{Blocked: false}
}

// LoadDomainsFromFile streams ad domains from a file into the compact arena without
// copying the entire file into a Go string or allocating per-line strings.
func (b *Blocker) LoadDomainsFromFile(path string) (int, error) {
	next, err := loadCompactDomainSetFromFile(path)
	if err != nil {
		return 0, err
	}
	b.mu.Lock()
	b.adDomains = next
	count := next.len()
	b.mu.Unlock()
	return count, nil
}

// LoadSecurityDomainsFromFile streams malware/phishing domains from a file into the compact arena.
func (b *Blocker) LoadSecurityDomainsFromFile(path string) (int, error) {
	return b.loadSecurity(func(consume func(string)) error { return scanRuleFile(path, consume) })
}

// LoadWhitelistFromFile streams whitelist domains and wildcards from a file.
func (b *Blocker) LoadWhitelistFromFile(path string) (int, error) {
	var lines []string
	if err := scanRuleFile(path, func(line string) { lines = append(lines, line) }); err != nil {
		return 0, err
	}
	return b.loadWhitelist(lines), nil
}

// LoadCustomRulesFromFiles streams custom allow and block rules from files.
func (b *Blocker) LoadCustomRulesFromFiles(allowPath, blockPath string) (int, int, error) {
	nextAllow, wildAllows, err := loadDomainSetAndWildcardsFromFile(allowPath)
	if err != nil {
		return 0, 0, err
	}
	nextBlock, wildBlocks, err := loadDomainSetAndWildcardsFromFile(blockPath)
	if err != nil {
		return 0, 0, err
	}
	b.mu.Lock()
	b.customAllowDomains = nextAllow
	b.wildcardAllows = wildAllows
	b.customBlockDomains = nextBlock
	b.wildcardBlocks = wildBlocks
	allowCount := len(nextAllow) + len(wildAllows)
	blockCount := len(nextBlock) + len(wildBlocks)
	b.mu.Unlock()
	return allowCount, blockCount, nil
}

func scanRuleFile(path string, fn func(string)) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		fn(scanner.Text())
	}
	return scanner.Err()
}

func loadCompactDomainSetFromFile(path string) (*compactDomainSet, error) {
	if path == "" {
		return &compactDomainSet{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var capHint int64
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		capHint = info.Size()
	}
	raw := make([]byte, 0, capHint)
	var spans []domainSpan
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		domain := normalizeRuleDomainBytes(scanner.Bytes())
		if len(domain) == 0 {
			continue
		}
		start := uint32(len(raw))
		raw = append(raw, domain...)
		spans = append(spans, domainSpan{start: start, end: uint32(len(raw))})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return buildCompactDomainSet(raw, spans), nil
}

func checkCompactDomainAndParents(domain string, set *compactDomainSet) bool {
	if set == nil || set.len() == 0 {
		return false
	}
	d := domain
	for {
		if set.contains(d) {
			return true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 {
			break
		}
		d = d[idx+1:]
	}
	return false
}

func loadDomainSetAndWildcardsFromFile(path string) (map[string]struct{}, []string, error) {
	next := make(map[string]struct{})
	var wildcards []string
	err := scanRuleFile(path, func(line string) {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			return
		}
		if strings.HasPrefix(domain, "*.") {
			wildcards = append(wildcards, domain[2:])
		} else {
			next[domain] = struct{}{}
		}
	})
	if err != nil {
		return nil, nil, err
	}
	return next, wildcards, nil
}

func normalizeRuleDomain(line string) string {
	domain := strings.TrimSpace(strings.ToLower(line))
	if domain == "" || strings.HasPrefix(domain, "#") {
		return ""
	}
	return strings.TrimSuffix(domain, ".")
}

// checkDomainAndParents checks if a domain or any of its parent domains
// exists in the given set.
func checkDomainAndParents(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	d := domain
	for {
		if _, ok := set[d]; ok {
			return true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 {
			break
		}
		d = d[idx+1:]
	}
	return false
}

// matchesWildcard checks if domain matches any wildcard pattern.
// Wildcard patterns like "*.ads.example.com" match "x.ads.example.com"
// but NOT "ads.example.com" itself.
func matchesWildcard(domain string, patterns []string) bool {
	for _, suffix := range patterns {
		if strings.HasSuffix(domain, "."+suffix) && domain != suffix {
			return true
		}
	}
	return false
}

func matchedParent(domain string, contains func(string) bool) string {
	for {
		if contains(domain) {
			return domain
		}
		_, parent, found := strings.Cut(domain, ".")
		if !found {
			return ""
		}
		domain = parent
	}
}

func mapOrWildcardMatch(domain string, entries map[string]struct{}, patterns []string) string {
	if len(entries) > 0 {
		if match := matchedParent(domain, func(name string) bool { _, ok := entries[name]; return ok }); match != "" {
			return match
		}
	}
	for _, suffix := range patterns {
		if len(domain) > len(suffix)+1 && domain[len(domain)-len(suffix)-1] == '.' && strings.HasSuffix(domain, suffix) {
			return "*." + suffix
		}
	}
	return ""
}

func compactParentMatch(domain string, set *compactDomainSet) string {
	if set.len() == 0 {
		return ""
	}
	return matchedParent(domain, set.contains)
}
