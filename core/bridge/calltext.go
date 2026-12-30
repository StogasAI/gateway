package bridge

import (
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// CallAsText is a finished run of code, command of a hosted shell or call of a remote MCP server as a note of what ran
// and what came back, for a model that does not take the call back. It is false for a call that did not finish, for one
// of which the client kept nothing, and for any other item. Unlike a search, whose answer says what it found, such a
// call can hold what nothing else in the conversation says. A program that calls the request's tools reads so too, and
// so does what it wrote. The calls that it made stand beside it, so a program that waits for one goes as well.
//
// The images that an MCP server returned stand behind the note.
//
// The note stands on the user's side and names an earlier model, and callable says whether the request gives the next
// one the tool (capture anthropic/calls-of-an-earlier-model). From a text of the assistant, a model takes the output for
// its own invention, or invents the next one. From the call of a function, it answers nothing or calls a tool that
// nobody declares.
func CallAsText(item *schemas.ResponsesMessage, callable bool) (schemas.ResponsesMessage, bool) {
	call := item.ResponsesToolMessage
	if call == nil || item.Type == nil {
		return schemas.ResponsesMessage{}, false
	}
	var made, note string
	var media []schemas.ResponsesMessageContentBlock
	switch code := call.ResponsesCodeInterpreterToolCall; *item.Type {
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		if code == nil {
			break
		}
		language, ran, failure := "python", code.Code, ""
		var logs string
		for _, output := range code.Outputs {
			if output.ResponsesCodeInterpreterOutputLogs != nil {
				logs += fenced("", &output.Logs)
			}
		}
		// Claude runs shell commands and works on files too.
		if claude := call.ResponsesCodeExecutionCall; claude != nil {
			switch claude.ToolName {
			case "bash_code_execution":
				language = "shell"
			case "text_editor_code_execution":
				language, ran = "json", claude.Input
			}
			logs += fenced("", claude.FileContent)
			failure = fenced("", claude.Stderr) + fenced("", claude.ErrorCode) + fenced("", claude.ErrorMessage)
		}
		made, note = "ran this with code_interpreter", fenced(language, ran)+labeled("Output", logs)+labeled("Error", failure)
	case schemas.ResponsesMessageTypeProgram:
		if code != nil {
			made, note = "ran this with programmatic_tool_calling", fenced("javascript", code.Code)
		}
	case schemas.ResponsesMessageTypeProgramOutput:
		output := outputText(call.Output)
		note = labeled("Output of programmatic_tool_calling", fenced("", &output))
	case schemas.ResponsesMessageTypeShellCall:
		if call.Action != nil && call.Action.ResponsesShellToolCallAction != nil {
			commands := strings.Join(call.Action.ResponsesShellToolCallAction.Commands, "\n")
			made, note = "ran this with shell", fenced("shell", &commands)
		}
	case schemas.ResponsesMessageTypeShellCallOutput:
		output := outputText(call.Output)
		note = labeled("Output of shell", fenced("", &output))
	case schemas.ResponsesMessageTypeMCPCall:
		if call.Output == nil && call.Error == nil {
			break
		}
		made = "an MCP server"
		if call.ServerLabel != nil {
			made = "the MCP server " + *call.ServerLabel
		}
		if call.Name != nil { // Claude's result of a call that it deferred has none.
			made = *call.Name + " of " + made
		}
		var output string
		if call.Output != nil {
			output = fenced("", call.Output.ResponsesToolCallOutputStr)
			for _, part := range call.Output.ResponsesFunctionToolCallOutputBlocks {
				output += fenced("", part.Text)
				if kind, _ := mediaPart(part); kind != "" {
					media = append(media, part)
					output += "\n\n[" + kind + " " + strconv.Itoa(len(media)) + " follows this note]"
				}
			}
		}
		failure := call.Error.Text()
		made, note = "called "+made, fenced("", call.Arguments)+labeled("Output", output)+labeled("Error", fenced("", &failure))
	}
	if note == "" {
		return schemas.ResponsesMessage{}, false
	}
	if made != "" {
		if !callable {
			made += ", which you cannot call"
		}
		note = "An earlier model " + made + ":" + note
	}
	message := textMessage(schemas.ResponsesInputMessageRoleUser, note)
	if len(media) > 0 {
		text := schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: message.Content.ContentStr}
		message.Content = &schemas.ResponsesMessageContent{ContentBlocks: append([]schemas.ResponsesMessageContentBlock{text}, media...)}
	}
	return message, true
}

// OwnCodeAsText is a finished run of code as a text of the turn of the model that ran it, for an interface that has no
// place for the run. It is false for a run of which the client kept nothing.
func OwnCodeAsText(run *schemas.ResponsesCodeInterpreterToolCall) (schemas.ResponsesMessage, bool) {
	text := fenced("python", run.Code)
	for _, output := range run.Outputs {
		if output.ResponsesCodeInterpreterOutputLogs != nil {
			text += fenced("output", &output.Logs)
		}
	}
	return textMessage(schemas.ResponsesInputMessageRoleAssistant, text), text != ""
}

func textMessage(role schemas.ResponsesMessageRoleType, text string) schemas.ResponsesMessage {
	text = strings.TrimPrefix(text, "\n\n")
	return schemas.ResponsesMessage{
		Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: &role,
		Content: &schemas.ResponsesMessageContent{ContentStr: &text},
	}
}

// labeled is blocks of Markdown behind their label, or nothing without a block.
func labeled(label, blocks string) string {
	if blocks == "" {
		return ""
	}
	return "\n\n" + label + ":" + blocks
}

// fenced is a text as a block of Markdown, or nothing for a blank text.
func fenced(kind string, text *string) string {
	if text == nil || strings.TrimSpace(*text) == "" {
		return ""
	}
	fence := "```"
	for strings.Contains(*text, fence) {
		fence += "`"
	}
	return "\n\n" + fence + kind + "\n" + strings.TrimSuffix(*text, "\n") + "\n" + fence
}
