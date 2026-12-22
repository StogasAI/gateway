package catalog

// ClaudeFeatures are the parts of Anthropic's API that Claude's models gained over time.
type ClaudeFeatures struct {
	// Effort is output_config.effort, and AdaptiveThinking the thinking that it steers, which
	// replaced the thinking budget on an AdaptiveOnly model.
	Effort, AdaptiveThinking, AdaptiveOnly bool
	// OffBetweenTools says that the model's thinking turns off by the type between_tools, under which
	// it still writes short updates between its tool calls, and not by disabled, which it refuses.
	OffBetweenTools bool
	// LaterSystem keeps a system message in place after the conversation starts, and MessageEffort
	// takes the effort that such a message sets for the turns after it.
	LaterSystem, MessageEffort bool
	// TrimsUserTurns says that the model drops the whitespace at the end of a user turn.
	TrimsUserTurns bool
}

// olderClaudeModels lists the models from before one of the other features. Anthropic gives each to
// every model that it releases since, on every hosting, so the list never grows, and a model that
// this build does not know has them all: core knows a model by its name, and would send a newer one
// a thinking budget that it refuses.
// https://platform.claude.com/docs/en/build-with-claude/thinking/reference/configuration
// https://platform.claude.com/docs/en/build-with-claude/effort
// https://platform.claude.com/docs/en/build-with-claude/mid-conversation-system-messages
// https://platform.claude.com/docs/en/build-with-claude/effort-per-message
var olderClaudeModels = map[string]ClaudeFeatures{
	"claude-opus-4-1":   {},
	"claude-sonnet-4-5": {},
	"claude-haiku-4-5":  {},
	"claude-opus-4-5":   {Effort: true},
	"claude-opus-4-6":   {Effort: true, AdaptiveThinking: true},
	"claude-sonnet-4-6": {Effort: true, AdaptiveThinking: true},
	"claude-opus-4-7":   {Effort: true, AdaptiveThinking: true, AdaptiveOnly: true},
	"claude-opus-4-8":   {Effort: true, AdaptiveThinking: true, AdaptiveOnly: true, LaterSystem: true},
	"claude-sonnet-5":   {Effort: true, AdaptiveThinking: true, AdaptiveOnly: true, TrimsUserTurns: true},
	"claude-fable-5":    {Effort: true, AdaptiveThinking: true, AdaptiveOnly: true, LaterSystem: true, TrimsUserTurns: true},
	"claude-mythos-5":   {Effort: true, AdaptiveThinking: true, AdaptiveOnly: true, LaterSystem: true, TrimsUserTurns: true},
}

// ClaudeFeaturesOf returns the features of a Claude model by its catalog ID.
func ClaudeFeaturesOf(modelID string) ClaudeFeatures {
	if features, older := olderClaudeModels[modelID]; older {
		return features
	}
	return ClaudeFeatures{
		Effort: true, AdaptiveThinking: true, AdaptiveOnly: true, LaterSystem: true, MessageEffort: true, TrimsUserTurns: true,
		// Anthropic gave between_tools to this model alone, and none after it.
		OffBetweenTools: modelID == "claude-sonnet-5-5",
	}
}

// takesMessageEffort reports whether a Claude deployment takes the effort that a system message sets
// for the turns after it. Where Amazon runs Claude, fewer models take one.
func (d Deployment) takesMessageEffort() bool {
	if d.Hosting == CompanyAmazon {
		switch d.ModelID {
		case "claude-opus-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-mythos-5-1":
			return false
		}
	}
	return ClaudeFeaturesOf(d.ModelID).MessageEffort
}
