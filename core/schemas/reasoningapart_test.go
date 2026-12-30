package schemas

import "testing"

// Chat Completions counts reasoning as completion, so a usage that states it apart, as Grok's does, gets it added
// once. The total says which of the two a usage is.
func TestReasoningCountsAsCompletion(t *testing.T) {
	for name, test := range map[string]struct {
		usage string
		want  int
	}{
		"counted apart":                 {`{"prompt_tokens":18,"completion_tokens":12,"total_tokens":3472,"completion_tokens_details":{"reasoning_tokens":3442}}`, 3454},
		"counted apart at the top":      {`{"prompt_tokens":18,"completion_tokens":12,"total_tokens":3472,"reasoning_tokens":3442}`, 3454},
		"a completion of thoughts only": {`{"prompt_tokens":18,"completion_tokens":0,"total_tokens":60,"completion_tokens_details":{"reasoning_tokens":42}}`, 42},
		"counted in the completion":     {`{"prompt_tokens":18,"completion_tokens":54,"total_tokens":72,"completion_tokens_details":{"reasoning_tokens":42}}`, 54},
		"no reasoning":                  {`{"prompt_tokens":18,"completion_tokens":12,"total_tokens":30,"completion_tokens_details":{"reasoning_tokens":0}}`, 12},
		"no details":                    {`{"prompt_tokens":18,"completion_tokens":12,"total_tokens":30}`, 12},
		"no total":                      {`{"prompt_tokens":18,"completion_tokens":12,"completion_tokens_details":{"reasoning_tokens":42}}`, 12},
		"a total of something else":     {`{"prompt_tokens":18,"completion_tokens":12,"total_tokens":31,"completion_tokens_details":{"reasoning_tokens":42}}`, 12},
	} {
		t.Run(name, func(t *testing.T) {
			var usage BifrostLLMUsage
			if err := Unmarshal([]byte(test.usage), &usage); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if usage.NormalizeReasoningTokens(); usage.CompletionTokens != test.want {
					t.Fatalf("%d completion tokens, want %d", usage.CompletionTokens, test.want)
				}
			}
		})
	}
}
