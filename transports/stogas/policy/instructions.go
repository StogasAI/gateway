package policy

import (
	"slices"
	"strings"
)

// Instructions is text that a policy puts in front of the system prompt of each request.
type Instructions struct {
	// Text is empty in a policy that adds none and replaces the defaults' text.
	Text string `json:"text,omitempty"`
}

// Instructions returns the text that the policies add to a request, or "" where none adds any. The texts stand in
// the chain's order, so the organization's comes first.
func (c *Config) Instructions() string {
	parts := c.pluginParts()
	// The sections of rules and of opened plugins follow those of every policy.
	if c != nil && len(c.pluginOrigins) == len(parts) {
		places := make([]int, len(parts))
		for i := range places {
			places[i] = i
		}
		slices.SortStableFunc(places, func(a, b int) int { return c.pluginOrigins[a].compare(c.pluginOrigins[b]) })
		ordered := make([]*Plugins, len(parts))
		for i, place := range places {
			ordered[i] = parts[place]
		}
		parts = ordered
	}
	if instructions := combineInstructions(parts); instructions != nil {
		return instructions.Text
	}
	return ""
}

// InstructionsOrigin locates the first policy that adds a text.
func (c *Config) InstructionsOrigin() (Origin, bool) {
	return c.firstPlugins(func(plugins *Plugins) bool { return plugins.Instructions != nil && plugins.Instructions.Text != "" })
}

// combineInstructions joins the texts of the parts with an empty line between them, or returns nil where none sets
// the plugin. A text that several parts share stands once.
func combineInstructions(parts []*Plugins) *Instructions {
	var texts []string
	set := false
	for _, part := range parts {
		if part == nil || part.Instructions == nil {
			continue
		}
		set = true
		if text := part.Instructions.Text; text != "" && !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	if !set {
		return nil
	}
	return &Instructions{Text: strings.Join(texts, "\n\n")}
}

func (i *Instructions) validate() error {
	if i != nil && i.Text != "" && strings.TrimSpace(i.Text) == "" {
		return configError("plugins.instructions.text must hold more than spaces")
	}
	return nil
}
