package schemas

import "testing"

func TestClaudeSince(t *testing.T) {
	for _, test := range []struct {
		model, family string
		major, minor  int
		want          bool
	}{
		{"claude-opus-5-5", "opus", 5, 5, true},
		{"claude-opus-5-6", "opus", 5, 5, true},
		{"claude-opus-5.6", "opus", 5, 5, true},
		{"claude-opus-5-10", "opus", 5, 5, true},
		{"claude-opus-6", "opus", 5, 5, true},
		{"us.anthropic.claude-opus-5-5-v2:0", "opus", 5, 5, true},
		{"Claude-Opus-5-5@20260801", "opus", 5, 5, true},
		{"claude-opus-5", "opus", 5, 5, false},
		{"claude-opus-5-20260701", "opus", 5, 5, false},
		{"claude-opus-5@20260701", "opus", 5, 0, true},
		{"claude-opus-4-8", "opus", 5, 0, false},
		{"claude-opus-4-20250514", "opus", 4, 1, false},
		{"claude-3-opus-20240229", "opus", 3, 0, false},
		{"claude-3-5-haiku-20241022", "haiku", 5, 0, false},
		{"claude-sonnet-5-5", "opus", 5, 0, false},
		{"claude-sonnet", "sonnet", 1, 0, false},
		{"claude-sonnet-", "sonnet", 1, 0, false},
	} {
		if got := ClaudeSince(test.model, test.family, test.major, test.minor); got != test.want {
			t.Errorf("%s at %s %d.%d or later: %v", test.model, test.family, test.major, test.minor, got)
		}
	}
}

func TestGPTSince(t *testing.T) {
	for _, test := range []struct {
		model        string
		major, minor int
		want         bool
	}{
		{"gpt-5.4-2026-03-05", 5, 4, true},
		{"gpt-5.4-nano-2026-03-17", 5, 4, true},
		{"gpt-6-sol", 5, 4, true},
		{"gpt-6.2-sol", 6, 2, true},
		{"gpt-6.10-sol", 6, 2, true},
		{"gpt-7", 5, 4, true},
		{"gpt-daybreak-blue-5.6-sol", 5, 4, true},
		{"gpt-daybreak-blue-6-luna", 5, 4, true},
		{"global.openai.gpt-6-sol", 5, 4, true},
		{"us.openai.gpt-6-sol-v1:0", 5, 4, true},
		{"openai/gpt-5.5@20260423", 5, 4, true},
		{"GPT-6-Sol", 6, 0, true},
		{"gpt-5.3-codex", 5, 4, false},
		{"gpt-5-nano-2025-08-07", 5, 4, false},
		{"gpt-5-2025-08-07", 5, 1, false},
		{"gpt-4o-mini-search-preview-2025-03-11", 5, 0, false},
		{"gpt-35-turbo", 5, 0, false},
		{"gpt-oss-120b", 5, 0, false},
		{"gpt-oss-20b", 5, 0, false},
		{"gpt-", 1, 0, false},
		{"gpt-realtime", 1, 0, false},
		{"claude-opus-5-6", 5, 0, false},
	} {
		if got := GPTSince(test.model, test.major, test.minor); got != test.want {
			t.Errorf("%s at %d.%d or later: %v", test.model, test.major, test.minor, got)
		}
	}
}
