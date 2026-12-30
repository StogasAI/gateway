package stogas

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func BenchmarkOpenAIInputScan(b *testing.B) {
	for _, count := range []int{10_000, 3_000_000} {
		raw := json.RawMessage(`[` + strings.Repeat(`{"role":"user","content":"a"},`, count-1) + `{"role":"user","content":"a"}]`)
		for _, check := range []struct {
			name string
			run  func()
		}{
			{"cache_breakpoints", func() {
				if found := countPromptCacheBreakpoints(raw); found.total != 0 {
					b.Fatalf("found unexpected cache breakpoints: %d", found.total)
				}
			}},
		} {
			b.Run(fmt.Sprintf("%d/%s", count, check.name), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				for b.Loop() {
					check.run()
				}
			})
		}
	}
}
