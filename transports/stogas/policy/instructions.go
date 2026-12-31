package policy

import (
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Instructions is text that a policy puts in front of the system prompt of each request.
type Instructions struct {
	// Text is empty in a policy that adds none and replaces the defaults' text.
	Text string `json:"text,omitempty"`
}

// Instructions returns the text that the policies add to a request, or "" where none adds any. The texts stand in
// the chain's order, so the organization's comes first.
func (c *Config) Instructions() string {
	parts := c.processingParts()
	// What rules set and what encryption keys open follows the sections of every policy.
	if c != nil && len(c.processingOrigins) == len(parts) {
		places := make([]int, len(parts))
		for i := range places {
			places[i] = i
		}
		slices.SortStableFunc(places, func(a, b int) int { return c.processingOrigins[a].compare(c.processingOrigins[b]) })
		ordered := make([]*Processing, len(parts))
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

// combineInstructions joins the texts of the parts with an empty line between them, or returns nil where none sets
// the section. A text that several parts share stands once.
func combineInstructions(parts []*Processing) *Instructions {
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
		return setting.At("text", "Write text, not only spaces")
	}
	return nil
}
