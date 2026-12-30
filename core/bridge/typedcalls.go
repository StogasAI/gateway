package bridge

import (
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// CallAsFunction is a call of the shell, apply_patch or computer tool, which OpenAI's models call by its type and the
// client runs, or the result of one, as that of a function with the tool's name, for a model that has no such tool. The
// arguments hold what the model asked for, as OpenAI writes it. It is false for any other item.
func CallAsFunction(item *schemas.ResponsesMessage) (schemas.ResponsesMessage, bool) {
	call := item.ResponsesToolMessage
	if item.Type == nil || call == nil {
		return schemas.ResponsesMessage{}, false
	}
	function := schemas.ResponsesToolMessage{CallID: call.CallID}
	kind := schemas.ResponsesMessageTypeFunctionCall
	asks := func(name string, action any) {
		arguments, err := schemas.MarshalSorted(action)
		if err != nil {
			arguments = []byte("{}")
		}
		function.Name, function.Arguments = &name, schemas.Ptr(string(arguments))
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeShellCall:
		asks("shell", call.Action)
	case schemas.ResponsesMessageTypeApplyPatchCall:
		asks("apply_patch", call.ResponsesApplyPatchCall)
	case schemas.ResponsesMessageTypeComputerCall:
		var actions []any
		if call.ResponsesComputerToolCall != nil {
			for _, action := range call.Actions {
				actions = append(actions, action)
			}
		}
		if len(actions) == 0 && call.Action != nil { // The retired preview's call has a single action.
			actions = append(actions, call.Action)
		}
		asks("computer", map[string]any{"actions": actions})
	case schemas.ResponsesMessageTypeShellCallOutput, schemas.ResponsesMessageTypeApplyPatchCallOutput, schemas.ResponsesMessageTypeComputerCallOutput:
		kind, function.Output = schemas.ResponsesMessageTypeFunctionCallOutput, functionOutput(item)
	default:
		return schemas.ResponsesMessage{}, false
	}
	return schemas.ResponsesMessage{Type: &kind, ResponsesToolMessage: &function}, true
}

// ToolsetCallsAsFunctions returns input with each call of a tool of Anthropic's computer or browser toolset, and its
// result, as those of a function with the tool's name, for a model that has no such toolset. The state of a browser in a
// result, which no other API has a part for, becomes the text of its JSON.
func ToolsetCallsAsFunctions(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	state := func(block schemas.ResponsesMessageContentBlock) bool { return block.AsWritten != nil }
	shared := true
	for index, item := range input {
		call := item.ResponsesToolMessage
		if call == nil || call.ToolsetName == nil && (call.Output == nil || !slices.ContainsFunc(call.Output.ResponsesFunctionToolCallOutputBlocks, state)) {
			continue
		}
		if shared {
			input, shared = slices.Clone(input), false
		}
		function := *call
		function.ToolsetName = nil
		if call.Output != nil {
			output := *call.Output
			output.ResponsesFunctionToolCallOutputBlocks = slices.Clone(output.ResponsesFunctionToolCallOutputBlocks)
			for at, block := range output.ResponsesFunctionToolCallOutputBlocks {
				if state(block) {
					output.ResponsesFunctionToolCallOutputBlocks[at] = schemas.ResponsesMessageContentBlock{
						Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: schemas.Ptr(string(block.AsWritten)), CacheControl: block.CacheControl,
					}
				}
			}
			function.Output = &output
		}
		input[index].ResponsesToolMessage = &function
	}
	return input
}

// functionOutput is the result of such a call as a function's, which is a text or parts. A screenshot becomes an image,
// and a patch's status leads its text. OpenAI alone knows which form a result must have, so any other goes as it is.
func functionOutput(item *schemas.ResponsesMessage) *schemas.ResponsesToolMessageOutputStruct {
	output := item.Output
	if output != nil && output.ResponsesComputerToolCallOutput != nil {
		screenshot := output.ResponsesComputerToolCallOutput
		return &schemas.ResponsesToolMessageOutputStruct{ResponsesFunctionToolCallOutputBlocks: []schemas.ResponsesMessageContentBlock{{
			Type: schemas.ResponsesInputMessageContentBlockTypeImage, FileID: screenshot.FileID,
			ResponsesInputMessageContentBlockImage: &schemas.ResponsesInputMessageContentBlockImage{ImageURL: screenshot.ImageURL, Detail: screenshot.Detail},
		}}}
	}
	if output != nil && len(output.ResponsesFunctionToolCallOutputBlocks) > 0 {
		return output
	}
	text := outputText(output)
	if *item.Type == schemas.ResponsesMessageTypeApplyPatchCallOutput && item.Status != nil {
		text = strings.TrimSuffix(*item.Status+"\n"+text, "\n")
	}
	return &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: &text}
}

// outputText is a result's text, or what commands wrote, with the end of each behind it, which also shows that a command
// without output ran.
func outputText(output *schemas.ResponsesToolMessageOutputStruct) string {
	if output == nil {
		return ""
	}
	if output.ResponsesToolCallOutputStr != nil {
		return *output.ResponsesToolCallOutputStr
	}
	var said []string
	for _, command := range output.ResponsesShellCallOutput {
		end := command.Outcome.Type
		if code := command.Outcome.ExitCode; code != nil {
			end = "exit code " + strconv.Itoa(*code)
		}
		if end != "" {
			end = "[" + end + "]"
		}
		for _, text := range []string{command.Stdout, command.Stderr, end} {
			if text != "" {
				said = append(said, strings.TrimSuffix(text, "\n"))
			}
		}
	}
	return strings.Join(said, "\n")
}
