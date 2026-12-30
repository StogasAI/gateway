package schemas

// countReasoningInCompletion gives completion_tokens the meaning that Chat Completions defines, with the
// reasoning tokens among them, for a provider that counts those apart, as xAI, Azure and Google Cloud do for
// Grok. A total of the prompt, the completion and the reasoning together shows such a report, so any other one
// stays as it is, and so does one that already went through here.
func (u *BifrostLLMUsage) countReasoningInCompletion() {
	if u == nil || u.CompletionTokensDetails == nil {
		return
	}
	reasoning := u.CompletionTokensDetails.ReasoningTokens
	if reasoning > 0 && u.TotalTokens == u.PromptTokens+u.CompletionTokens+reasoning {
		u.CompletionTokens += reasoning
	}
}
