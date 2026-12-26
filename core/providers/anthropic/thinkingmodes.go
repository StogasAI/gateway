package anthropic

import "github.com/maximhq/bifrost/core/schemas"

// offThinking turns thinking off in the form that the model takes. Claude Sonnet 5.5 refuses
// "disabled" and has "between_tools" as its lowest setting.
func offThinking(caps schemas.ModelCaps) *AnthropicThinking {
	if caps.SupportsBetweenToolsThinking(DefaultSupportsBetweenToolsThinking(caps.Model())) {
		return &AnthropicThinking{Type: "between_tools"}
	}
	return &AnthropicThinking{Type: "disabled"}
}

// ownThinking is thinking at the model's own depth, for reasoning settings that name neither an effort
// nor a budget and do not turn it off, such as adaptive thinking or a display alone. A model from
// before adaptive thinking gets the budget of Anthropic's default effort, or none where the output
// limit leaves no room for one.
func ownThinking(caps schemas.ModelCaps, maxTokens int) *AnthropicThinking {
	if caps.SupportsAdaptiveThinking(DefaultSupportsAdaptiveThinking(caps.Model())) {
		return &AnthropicThinking{Type: "adaptive"}
	}
	budget, fits := fitThinkingBudget(nil, nil, maxTokens)
	if !fits {
		return nil
	}
	return &AnthropicThinking{Type: "enabled", BudgetTokens: &budget}
}

// refusalBlock is an earlier refusal as the text that the assistant wrote, because Claude's messages
// have no refusals. It is nil for a refusal without text.
func refusalBlock(refusal string) *AnthropicContentBlock {
	if refusal == "" {
		return nil
	}
	return &AnthropicContentBlock{Type: AnthropicContentBlockTypeText, Text: &refusal}
}
