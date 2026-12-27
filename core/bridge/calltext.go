package bridge

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// CallAsText is a finished run of code or call of a remote MCP server as a message of the model, which holds what ran
// and what came back in blocks of Markdown, for a model that does not take the call back. It is false for a call that
// did not finish, for one of which the client kept nothing, and for any other item. Unlike a search, whose answer says
// what it found, such a call can hold what nothing else in the conversation says. A model reads a run from text with a
// tool of its own for code and without one (capture google-cloud/generate-content-code-sent-back). As the call of a
// function, it would have the model call a tool that nobody declares.
func CallAsText(item *schemas.ResponsesMessage) (schemas.ResponsesMessage, bool) {
	var blocks []string
	block := func(name string, text *string) {
		if text == nil || strings.TrimSpace(*text) == "" {
			return
		}
		fence := "```"
		for strings.Contains(*text, fence) {
			fence += "`"
		}
		blocks = append(blocks, fence+name+"\n"+strings.TrimSuffix(*text, "\n")+"\n"+fence)
	}
	call := item.ResponsesToolMessage
	switch {
	case call == nil || item.Type == nil:
	case *item.Type == schemas.ResponsesMessageTypeCodeInterpreterCall && call.ResponsesCodeInterpreterToolCall != nil:
		block("python", call.ResponsesCodeInterpreterToolCall.Code)
		for _, output := range call.ResponsesCodeInterpreterToolCall.Outputs {
			if output.ResponsesCodeInterpreterOutputLogs != nil {
				block("output", &output.Logs)
			}
		}
	case *item.Type == schemas.ResponsesMessageTypeMCPCall && (call.Output != nil || call.Error != nil):
		var names []string
		for _, name := range []*string{call.ServerLabel, call.Name} {
			if name != nil {
				names = append(names, *name)
			}
		}
		block(strings.Join(names, "."), call.Arguments)
		if output := call.Output; output != nil {
			block("output", output.ResponsesToolCallOutputStr)
			for _, part := range output.ResponsesFunctionToolCallOutputBlocks {
				block("output", part.Text)
			}
		}
		failure := call.Error.Text()
		block("error", &failure)
	}
	return schemas.ResponsesMessage{
		Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
		Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant),
		Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr(strings.Join(blocks, "\n\n"))},
	}, len(blocks) > 0
}
