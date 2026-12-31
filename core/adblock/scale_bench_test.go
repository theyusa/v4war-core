package adblock

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func benchmarkRuleFile(b *testing.B, count int) string {
	b.Helper()
	path := filepath.Join(b.TempDir(), "ads.txt")
	file, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	writer := bufio.NewWriterSize(file, 128*1024)
	for i := 0; i < count; i++ {
		if _, err := fmt.Fprintf(writer, "ads-%07d.example.org\n", i); err != nil {
			b.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := file.Close(); err != nil {
		b.Fatal(err)
	}
	return path
}

func BenchmarkAdblockScale(b *testing.B) {
	for _, count := range []int{50_000, 250_000, 1_000_000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			file := benchmarkRuleFile(b, count)
			engine := NewEngine()
			engine.SetEnabled(true)
			if err := engine.LoadLists(file, "", "", "", ""); err != nil {
				b.Fatal(err)
			}
			policy, err := NewRoutingPolicy(engine, "")
			if err != nil {
				b.Fatal(err)
			}
			queries := make([]string, 1024)
			for i := range queries {
				if i%2 == 0 {
					queries[i] = fmt.Sprintf("sub.ads-%07d.example.org", (i*7919)%count)
				}
				if i%2 != 0 {
					queries[i] = fmt.Sprintf("clean-%07d.example.net", i)
				}
			}
			meta := &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.example.browser"}}}
			b.Run("decision", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					policy.Decide(queries[i%len(queries)], meta)
				}
			})
			scoped, err := NewRoutingPolicy(engine, `{"rules":[{"mode":"apply","domain_suffix":["example.org"],"package_name":["com.example.browser"]}]}`)
			if err != nil {
				b.Fatal(err)
			}
			b.Run("decisionScoped", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					meta.Domain = queries[i%len(queries)]
					scoped.Decide(meta.Domain, meta)
				}
			})
			b.Run("reload", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if err := engine.LoadLists(file, "", "", "", ""); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
