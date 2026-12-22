package policy

import "slices"

// Prompt caching modes, from the weakest to the strongest. A deployment that caches only the
// prefixes that a request marks, as Claude does, caches nothing for a client that marks none,
// which no client of OpenAI's interfaces does. Any mode but off has the gateway mark such a
// request, and the mode is the longest lifetime that it asks a provider for: a deployment gets
// the longest of its own lifetimes that the mode reaches, which is an hour for Claude under 12h,
// and 12 hours for the OpenAI deployments that write them. Off has the gateway ask for no cache
// write, which a deployment that caches on its own otherwise makes and can bill above its input
// price. Where no policy sets a mode, the gateway changes no request.
const (
	PromptCachingOff = "off"
	PromptCaching5m  = "5m"
	PromptCaching1h  = "1h"
	PromptCaching12h = "12h"
)

var promptCachingModes = []string{PromptCachingOff, PromptCaching5m, PromptCaching1h, PromptCaching12h}

// PromptCaching returns the strongest mode that the policy's plugins set, or "" where none sets
// one. A longer lifetime only costs more to write, so a policy that requires one gets it.
func (c *Config) PromptCaching() string {
	if c == nil {
		return ""
	}
	parts := c.PluginSources
	if len(parts) == 0 && c.Plugins != nil {
		parts = []*Plugins{c.Plugins}
	}
	return combinePromptCaching(parts)
}

// combinePromptCaching returns the strongest mode that the parts set, or "" where none sets one.
func combinePromptCaching(parts []*Plugins) string {
	mode := ""
	for _, part := range parts {
		if part != nil && slices.Index(promptCachingModes, part.PromptCaching) > slices.Index(promptCachingModes, mode) {
			mode = part.PromptCaching
		}
	}
	return mode
}

func validatePromptCaching(mode string) error {
	if !slices.Contains(promptCachingModes, mode) {
		return configError("plugins.promptCaching must be off, 5m, 1h or 12h")
	}
	return nil
}
