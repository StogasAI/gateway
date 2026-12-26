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
