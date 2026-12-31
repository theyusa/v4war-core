package adblock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type testCallback struct {
	mu     sync.Mutex
	events []struct {
		domain  string
		blocked bool
		reason  string
		ts      int64
	}
}

func (c *testCallback) OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, struct {
		domain  string
		blocked bool
		reason  string
		ts      int64
	}{domain, blocked, reason, timestampMs})
}

func TestBlockerPriorityAndWildcards(t *testing.T) {
	b := NewBlocker()
	b.LoadDomains("ads.example.com\ntracker.net\n")
	b.LoadSecurityDomains("malware.org\n")
	b.LoadWhitelist("safe.ads.example.com\n*.allowed.tracker.net\n")
	b.LoadCustomRules("override.malware.org\n*.vip.ads.example.com\n", "customblock.com\n*.bad.safe.ads.example.com\n")

	cases := []struct {
		domain  string
		blocked bool
		reason  string
	}{
		{"sub.ads.example.com", true, "ad"},
		{"safe.ads.example.com", false, ""},
		{"sub.safe.ads.example.com", false, ""},
		{"x.bad.safe.ads.example.com", true, "custom"},
		{"bad.safe.ads.example.com", false, ""},
		{"a.vip.ads.example.com", false, ""},
		{"malware.org", true, "security"},
		{"override.malware.org", false, ""},
		{"x.allowed.tracker.net", false, ""},
		{"allowed.tracker.net", true, "ad"},
		{"customblock.com", true, "custom"},
		{"clean.org", false, ""},
	}

	for _, tc := range cases {
		res := b.IsBlocked(tc.domain)
		if res.Blocked != tc.blocked || res.BlockedBy != tc.reason {
			t.Errorf("IsBlocked(%q) = %+v, want blocked=%v reason=%q", tc.domain, res, tc.blocked, tc.reason)
		}
	}
}

func TestMmapFdUnalignedAndEngineHotReload(t *testing.T) {
	dir := t.TempDir()
	adPath := filepath.Join(dir, "ad_domains.txt")
	secPath := filepath.Join(dir, "security_domains.txt")
	wlPath := filepath.Join(dir, "whitelist.txt")
	caPath := filepath.Join(dir, "custom_allow.txt")
	cbPath := filepath.Join(dir, "custom_block.txt")

	if err := os.WriteFile(adPath, []byte("ads.test\ndoubleclick.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secPath, []byte("evil.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("bank.gov.tr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cbPath, []byte("custom.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Test mmapFd with non-zero unaligned offset
	f, err := os.Open(adPath)
	if err != nil {
		t.Fatal(err)
	}
	slice, cleanup, err := mmapFd(int(f.Fd()), 3, 5)
	if err != nil {
		f.Close()
		t.Fatalf("mmapFd unaligned failed: %v", err)
	}
	if string(slice) != ".test" {
		cleanup()
		f.Close()
		t.Fatalf("mmapFd unaligned got %q, want %q", string(slice), ".test")
	}
	cleanup()
	f.Close()

	eng := NewEngine()
	cb := &testCallback{}
	eng.SetLogCallback(cb)
	eng.SetEnabled(true)

	if err := eng.LoadLists(adPath, secPath, wlPath, caPath, cbPath); err != nil {
		t.Fatalf("LoadLists failed: %v", err)
	}

	if blocked, reason := eng.CheckAndRecord("sub.doubleclick.net"); !blocked || reason != "ad" {
		t.Fatalf("expected ad block, got blocked=%v reason=%q", blocked, reason)
	}
	if blocked, reason := eng.CheckAndRecord("evil.test"); !blocked || reason != "security" {
		t.Fatalf("expected security block, got blocked=%v reason=%q", blocked, reason)
	}
	if blocked, _ := eng.CheckAndRecord("bank.gov.tr"); blocked {
		t.Fatal("expected whitelisted domain not to be blocked")
	}

	// Concurrent reads + hot reload under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				eng.CheckAndRecord("sub.doubleclick.net")
				_ = eng.StatsJSON()
			}
		}()
	}
	if err := os.WriteFile(caPath, []byte("doubleclick.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.LoadLists(adPath, secPath, wlPath, caPath, cbPath); err != nil {
		t.Fatal(err)
	}
	wg.Wait()

	if blocked, _ := eng.CheckAndRecord("sub.doubleclick.net"); blocked {
		t.Fatal("expected hot-reloaded custom allow to unblock domain")
	}

	var stats struct {
		Enabled        bool  `json:"enabled"`
		TotalQueries   int64 `json:"total_queries"`
		BlockedQueries int64 `json:"blocked_queries"`
		ActiveRules    int64 `json:"active_rules"`
	}
	if err := json.Unmarshal([]byte(eng.StatsJSON()), &stats); err != nil {
		t.Fatalf("StatsJSON invalid JSON: %v", err)
	}
	if !stats.Enabled || stats.TotalQueries == 0 || stats.ActiveRules != 6 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	eng.ClearStats()
	if err := json.Unmarshal([]byte(eng.StatsJSON()), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.TotalQueries != 0 || stats.BlockedQueries != 0 {
		t.Fatalf("expected ClearStats to reset counters, got %+v", stats)
	}
}

func TestLoadDomainsFromFileNormalization(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ad.txt")
	content := "# comment line\n\n  ADS.Example.COM.  \ntracker.net\n# another\nads.example.com\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	b := NewBlocker()
	count, err := b.LoadDomainsFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected 2 unique domains, got %d", count)
	}
	if res := b.IsBlocked("sub.ads.example.com"); !res.Blocked || res.BlockedBy != "ad" {
		t.Fatalf("expected ad block, got %+v", res)
	}
	if count, err := b.LoadDomainsFromFile(""); err != nil || count != 0 {
		t.Fatalf("expected empty path to load 0 without error, got count=%d err=%v", count, err)
	}
}

func BenchmarkLoadDomainsFromFile(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "bench_ad.txt")
	var buf bytes.Buffer
	for i := 0; i < 100_000; i++ {
		fmt.Fprintf(&buf, "ads-%d.example-domain-%d.com\n", i, i%500)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		b.Fatal(err)
	}
	blocker := NewBlocker()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := blocker.LoadDomainsFromFile(path); err != nil {
			b.Fatal(err)
		}
	}
}

func TestListExceptionCannotOverrideSecurity(t *testing.T) {
	b := NewBlocker()
	b.LoadDomains("tracker.example.org")
	b.LoadSecurityDomains("malware.example.org")
	b.LoadWhitelist("@@||example.org^")
	if b.IsBlocked("tracker.example.org").Blocked {
		t.Fatal("list exception should allow advertising domain")
	}
	if result := b.IsBlocked("malware.example.org"); !result.Blocked || result.BlockedBy != "security" {
		t.Fatalf("security decision: %+v", result)
	}
}

func TestFailedReloadRetainsPreviousRules(t *testing.T) {
	e := NewEngine()
	e.SetEnabled(true)
	dir := t.TempDir()
	path := filepath.Join(dir, "ads.txt")
	if err := os.WriteFile(path, []byte("old.example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadLists(path, "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new.example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadLists(path, filepath.Join(dir, "missing"), "", "", ""); err == nil {
		t.Fatal("expected error")
	}
	if !e.CheckDomain("old.example.org").Blocked || e.CheckDomain("new.example.org").Blocked {
		t.Fatal("failed reload changed live rules")
	}
}

func TestImportantRulesAndCuratedExceptions(t *testing.T) {
	b := NewBlocker()
	b.LoadDomains("ads.example.org")
	b.LoadSecurityDomains("bad.example.org")
	b.LoadWhitelist("@@||example.org^\n||example.org^$important\n@@||safe.example.org^$important\n@curated:bank.example.org")
	for _, domain := range []string{"ads.example.org", "bad.example.org"} {
		if !b.IsBlocked(domain).Blocked {
			t.Fatalf("%s should remain blocked", domain)
		}
	}
	for _, domain := range []string{"safe.example.org", "bank.example.org"} {
		if b.IsBlocked(domain).Blocked {
			t.Fatalf("%s should be allowed", domain)
		}
	}
}

func TestSecurityExceptionsAreScoped(t *testing.T) {
	b := NewBlocker()
	b.LoadSecurityDomains("example.org\n@scoped-only:example.org\n@scope:1:block:example.org\n@scope:1:allow:safe.example.org\n@scope:2:block:bad.safe.example.org\nbad.safe.example.org\n@scoped-only:bad.safe.example.org")
	if b.IsBlocked("safe.example.org").Blocked {
		t.Fatal("same source exception ignored")
	}
	if !b.IsBlocked("bad.safe.example.org").Blocked {
		t.Fatal("exception escaped source")
	}
	if !b.IsBlocked("other.example.org").Blocked {
		t.Fatal("other subdomain unexpectedly allowed")
	}
}

func TestCompactSortedAndUnsortedDuplicates(t *testing.T) {
	for _, data := range []string{
		"a.example.org\na.example.org\nfoo.example.org\nz.example.org\n",
		"z.example.org\nfoo.example.org\na.example.org\na.example.org\n",
	} {
		p := filepath.Join(t.TempDir(), "domains.txt")
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		b := NewBlocker()
		count, err := b.LoadDomainsFromFile(p)
		if err != nil || count != 3 {
			t.Fatalf("count=%d err=%v", count, err)
		}
		for _, name := range []string{"a.example.org", "foo.example.org", "z.example.org"} {
			if got := b.IsBlocked("sub." + name); !got.Blocked || got.MatchedRule != name {
				t.Fatalf("match %s: %+v", name, got)
			}
		}
		if b.IsBlocked("not.example.org").Blocked {
			t.Fatal("unexpected match")
		}
	}
}
