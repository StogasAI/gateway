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
			run  func() error
		}{
			{"cache_breakpoints", func() error {
				found, err := readPromptCacheBreakpoints(raw)
				if found.total != 0 {
					b.Fatalf("found unexpected cache breakpoints: %d", found.total)
				}
				return err
			}},
		} {
			b.Run(fmt.Sprintf("%d/%s", count, check.name), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				for b.Loop() {
					if err := check.run(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
