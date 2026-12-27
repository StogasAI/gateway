package catalog

import (
	"strconv"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
)

// toolChanges holds where the system messages of a Messages request first offer or withdraw a tool, and where
// they first define one. Claude reads each change in its place, which keeps the prompt cache of the
// conversation before it, and core leaves the changes out for a model that knows none.
type toolChanges struct{ first, definition string }

type toolChangesKey struct{}

func messagesToolChanges(messages []anthropicprovider.AnthropicMessage) toolChanges {
	var changes toolChanges
	for index, message := range messages {
		if message.Role != anthropicprovider.AnthropicMessageRoleSystem {
			continue
		}
		for position, block := range message.Content.ContentBlocks {
			if block.Tool == nil {
				continue
			}
			place := "messages." + strconv.Itoa(index) + ".content." + strconv.Itoa(position) + "." + string(block.Type)
			if changes.first == "" {
				changes.first = place
			}
			if block.Tool.Definition != nil {
				changes.definition = place + ".tool." + block.Tool.Type
				return changes
			}
		}
	}
	return changes
}

// filter keeps the deployments that read the request's tool changes.
func (c toolChanges) filter(selections []routingSelection) ([]routingSelection, []ruledOut, error) {
	if c.first == "" {
		return selections, nil, nil
	}
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		deployment := selection.deployment
		switch {
		case !anthropicprovider.DefaultSupportsMidConversationSystem(schemas.Anthropic, deployment.ModelID):
			removed = append(removed, ruledOut{selection, deployment.NoPlace(c.first)})
		case c.definition != "" && !deployment.takesToolDefinitions():
			removed = append(removed, ruledOut{selection, deployment.NoPlace(c.definition)})
		default:
			kept = append(kept, selection)
		}
	}
	if len(kept) == 0 {
		return nil, removed, removed[0].err
	}
	return kept, removed, nil
}

// takesToolDefinitions reports whether a Claude deployment reads a tool that a message defines, which Anthropic
// serves wherever it runs Claude itself, and neither Amazon nor Google where they do
// (https://platform.claude.com/docs/en/build-with-claude/mid-conversation-system-messages#mid-conversation-tool-changes).
func (d Deployment) takesToolDefinitions() bool {
	return d.Hosting != CompanyAmazon && d.Hosting != CompanyGoogle
}
