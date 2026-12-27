package catalog

import (
	"slices"
	"testing"
)

// Each deployment takes back at most one format of reasoning, the one that it returns.
func TestEachDeploymentReadsTheReasoningThatItReturns(t *testing.T) {
	useFallback(t)
	formats := []ReasoningFormat{ClaudeReasoning, EncryptedReasoning, PlainReasoning, GeminiReasoning, ModelReasoning}
	for deployment, want := range map[string][]ReasoningFormat{
		"anthropic-claude-opus-5-5":            {ClaudeReasoning},
		"aws-claude-opus-5-5":                  {ClaudeReasoning},
		"aws-claude-opus-5-5-us-east-1":        {ClaudeReasoning},
		"aws-claude-opus-5-5-anthropic-hosted": {ClaudeReasoning},
		"google-cloud-claude-opus-5-5":         {ClaudeReasoning},
		"openai-gpt-5.6-sol":                   {EncryptedReasoning},
		"azure-gpt-5.6-sol":                    {EncryptedReasoning},
		"google-cloud-gpt-6.3-astra":           {EncryptedReasoning},
		"google-cloud-gemini-3.8-flash":        {GeminiReasoning},
		"google-cloud-muse-spark-1.3":          {ModelReasoning},
		"aws-grok-4.7":                         {ModelReasoning},
		"aws-grok-4.6-us-west-2":               {ModelReasoning},
		"aws-gemma-4-31b-us":                   nil,
		"aws-kimi-k3":                          {PlainReasoning},
		"aws-glm-5-us":                         {PlainReasoning},
		"azure-deepseek-v4-pro-0423":           {PlainReasoning},
		"azure-mistral-large-4-v1":             {PlainReasoning},
		"azure-mistral-large-2512-v1":          nil,
	} {
		request, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"deployment:` + deployment + `","input":"hi"}`)})
		if err != nil {
			t.Errorf("%s: %v", deployment, err)
			continue
		}
		var reads []ReasoningFormat
		for _, format := range formats {
			if request.ReadsReasoning(format) {
				reads = append(reads, format)
			}
		}
		if !slices.Equal(reads, want) {
			t.Errorf("%s reads the formats %v, want %v", deployment, reads, want)
		}
	}
}
