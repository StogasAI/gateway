package bridge

import (
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
)

// ResultsBehindCalls is the input with the result of each client tool call right behind the turn that made the
// call, as every interface but Responses wants it (capture anthropic/tool-result-order). On Responses a message
// can stand between the two, and a result before its call (capture openai/messages-before-call-outputs): a user
// writes while a tool runs, or a client adds an image to each of several results. Such a message goes behind the
// results. A result that no call takes stays in its place, for the provider to refuse.
func ResultsBehindCalls(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	// results are the places of the results for each call ID. The calls with an ID take them in turn, because a
	// later call can have the ID of one that has its result.
	results := map[string][]int{}
	for index := range input {
		if id := ClientCallID(&input[index]); id != "" && ClientTurnItem(&input[index]) {
			results[id] = append(results[id], index)
		}
	}
	taken, resultOf := map[int]bool{}, map[int]int{}
	for index := range input {
		if id := ClientCallID(&input[index]); len(results[id]) > 0 && !ClientTurnItem(&input[index]) {
			result := results[id][0]
			taken[result], resultOf[index], results[id] = true, result, results[id][1:]
		}
	}
	if len(taken) == 0 {
		return input
	}
	written := make([]schemas.ResponsesMessage, 0, len(input))
	var due []int     // The places of the open turn's results that are still to write.
	var answered bool // Whether one of the turn's results stands behind it.
	writeResults := func(last int) {
		slices.Sort(due)
		for len(due) > 0 && due[0] <= last {
			written, due = append(written, input[due[0]]), due[1:]
		}
	}
	for index, item := range input {
		switch {
		case item.IsEffortOnlySystemItem(): // Claude takes one anywhere (capture anthropic/message-effort).
		case slices.Contains(due, index):
			writeResults(index)
			answered = true
			continue
		case answered || ClientTurnItem(&item):
			writeResults(len(input))
			answered = false
		}
		if taken[index] {
			continue
		}
		written = append(written, item)
		if result, ok := resultOf[index]; ok {
			due = append(due, result)
		}
	}
	writeResults(len(input))
	return written
}

// CallsForOutputs puts a call without arguments before each function output that answers none, such as a
// message that Codex passes on from another of its threads, and moves the function's name and namespace from
// the output to the call. The text so stays the result of a tool, which models trust less than a message of
// the user. The caller's items stay as they were, for the next deployment that it tries.
func CallsForOutputs(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	var written []schemas.ResponsesMessage
	var taken map[string]bool
	made := 0
	for index, item := range input {
		if !unaskedOutput(&item) {
			if written != nil {
				written = append(written, item)
			}
			continue
		}
		if written == nil {
			written = append(make([]schemas.ResponsesMessage, 0, len(input)+1), input[:index]...)
			taken = map[string]bool{}
			for other := range input {
				taken[ClientCallID(&input[other])] = true
			}
		}
		// The same history gets the same IDs in each request, which keeps the prompt cache.
		made++
		for taken["output_"+strconv.Itoa(made)] {
			made++
		}
		id := "output_" + strconv.Itoa(made)
		output := *item.ResponsesToolMessage
		call := schemas.ResponsesToolMessage{CallID: &id, Name: output.Name, Namespace: output.Namespace, Arguments: new("{}")}
		output.CallID, output.Name, output.Namespace = &id, nil, nil
		item.ResponsesToolMessage = &output
		written = append(written, schemas.ResponsesMessage{
			Type: new(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &call,
		}, item)
	}
	if written == nil {
		return input
	}
	return written
}

func unaskedOutput(item *schemas.ResponsesMessage) bool {
	return item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCallOutput &&
		item.ResponsesToolMessage != nil && item.ResponsesToolMessage.CallID == nil
}

// ClientCallID is the ID of the client tool call that an item makes or answers, or "" for any other item.
func ClientCallID(item *schemas.ResponsesMessage) string {
	if item.Type == nil || item.ResponsesToolMessage == nil || item.ResponsesToolMessage.CallID == nil {
		return ""
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeFunctionCallOutput, schemas.ResponsesMessageTypeCustomToolCallOutput:
		return *item.ResponsesToolMessage.CallID
	}
	return ""
}

// ClientTurnItem reports whether an input item is on the client's side of the conversation: a
// message of another role than the assistant's or of another agent, or a client tool's result, which
// ends the assistant's turn.
func ClientTurnItem(item *schemas.ResponsesMessage) bool {
	if item.Role != nil && *item.Role != schemas.ResponsesInputMessageRoleAssistant {
		return true
	}
	if item.Type == nil {
		return false
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeAgentMessage,
		schemas.ResponsesMessageTypeFunctionCallOutput, schemas.ResponsesMessageTypeCustomToolCallOutput,
		schemas.ResponsesMessageTypeComputerCallOutput, schemas.ResponsesMessageTypeLocalShellCallOutput,
		schemas.ResponsesMessageTypeApplyPatchCallOutput, schemas.ResponsesMessageTypeToolSearchOutput,
		schemas.ResponsesMessageTypeMCPApprovalResponses:
		return true
	}
	return false
}
