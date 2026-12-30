package catalog

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
)

// toolChanges is what a Messages request says about when the model may call its tools. Claude reads each change in its
// place, which keeps the prompt cache of the conversation before it. Another model gets the tools that hold at the end
// (bridge.ApplyToolChanges).
type toolChanges struct {
	// first is where a system message first offers or withdraws a tool, and definition where one first defines a tool.
	first, definition string
	// withdrawn holds what the end of the conversation takes away from the model.
	withdrawn map[toolName]bool
	// searched says that the request has a search for the tools that it holds back (defer_loading), the client's own or
	// Claude's.
	searched bool
}

type toolChangesKey struct{}

// toolName names a tool, an MCP server, or one tool of an MCP server. A server and a tool can have the same name.
type toolName struct{ server, name string }

func messagesToolChanges(messages []anthropicprovider.AnthropicMessage, converted *schemas.BifrostResponsesRequest) toolChanges {
	changes := toolChanges{withdrawn: map[toolName]bool{}}
	if params := converted.Params; params != nil {
		changes.searched = schemas.ClientToolSearchFunctionName(params.Tools, converted.Input) != "" ||
			slices.ContainsFunc(params.Tools, func(tool schemas.ResponsesTool) bool { return tool.Type == schemas.ResponsesToolTypeToolSearch })
	}
	for index, message := range messages {
		if message.Role != anthropicprovider.AnthropicMessageRoleSystem {
			continue
		}
		for position, block := range message.Content.ContentBlocks {
			if block.Tool == nil {
				continue
			}
			place := "messages." + strconv.Itoa(index) + ".content." + strconv.Itoa(position) + "." + string(block.Type)
			changes.first = cmp.Or(changes.first, place)
			if block.Tool.Definition != nil {
				changes.definition = cmp.Or(changes.definition, place+".tool."+block.Tool.Type)
			}
			var changed toolName
			if block.Tool.ServerName != nil {
				changed.server = *block.Tool.ServerName
			}
			if block.Tool.Name != nil {
				changed.name = *block.Tool.Name
			}
			if delete(changes.withdrawn, changed); block.Type == anthropicprovider.AnthropicContentBlockTypeToolRemoval {
				changes.withdrawn[changed] = true
			}
		}
	}
	return changes
}

// withdraws reports whether the conversation ends without a tool that a provider runs, or without a tool of an MCP server.
func (c toolChanges) withdraws(tool map[string]json.RawMessage) bool {
	server, name := rawStringValue(tool["server_label"]), rawStringValue(tool["name"])
	for withdrawn := range c.withdrawn {
		if withdrawn.server == server && (server != "" || withdrawn.name == name) {
			return true
		}
	}
	return false
}

// filter keeps the deployments that can follow the request's tool changes. A Claude model gets the request as the client
// wrote it, and an older one refuses the changes.
func (c toolChanges) filter(selections []routingSelection) ([]routingSelection, []ruledOut, error) {
	if c.first == "" {
		return selections, nil, nil
	}
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		deployment := selection.deployment
		switch {
		case deployment.toolWire() != toolWireClaude:
			kept = append(kept, selection)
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
