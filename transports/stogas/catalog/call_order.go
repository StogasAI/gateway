package catalog

import (
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/bridge"
)

// callOrder writes the items of a Responses input with the result of each client tool call right behind the
// turn that made the call, as every interface but Responses wants it (capture anthropic/tool-result-order).
// On Responses a message can stand between the two, and a result before its call (capture
// openai/messages-before-call-outputs): a user writes while a tool runs, or a client adds an image to each of
// several results. Such a message goes behind the results.
type callOrder struct {
	written []schemas.ResponsesMessage
	// calls are the IDs of the calls in the open turn, and waiting those of the calls without a result.
	calls   []string
	waiting map[string]bool
	// ended reports that the turn of the waiting calls has ended.
	ended bool
	// early holds the results that came before their call, and later the items behind the waiting results.
	early map[string]schemas.ResponsesMessage
	later []schemas.ResponsesMessage
	// open are the IDs of the calls in later whose result has not come.
	open map[string]bool
}

// resultsBehindCalls is the input in that order. The request's checks have matched each call with one result.
// Other requests share the items of the input, so it never changes them.
func resultsBehindCalls(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	if !slices.ContainsFunc(input, func(item schemas.ResponsesMessage) bool { return clientCallID(&item) != "" }) {
		return input
	}
	order := callOrder{
		written: make([]schemas.ResponsesMessage, 0, len(input)),
		waiting: map[string]bool{},
		early:   map[string]schemas.ResponsesMessage{},
		open:    map[string]bool{},
	}
	for _, item := range input {
		order.add(item)
	}
	order.endTurn()
	return order.written
}

func (o *callOrder) add(item schemas.ResponsesMessage) {
	if item.IsEffortOnlySystemItem() && len(o.later) == 0 {
		// Claude takes a change of the effort anywhere (capture anthropic/message-effort).
		o.written = append(o.written, item)
		return
	}
	id := clientCallID(&item)
	result := id != "" && clientTurnItem(&item)
	switch {
	case result && o.open[id]:
		// The result stays behind its call, so that a call behind it stays a step of its own.
		delete(o.open, id)
		o.later = append(o.later, item)
		return
	case result && !o.waiting[id]:
		o.early[id] = item
		return
	case clientTurnItem(&item):
		o.endTurn()
	}
	if o.ended && len(o.waiting) > 0 && !result {
		if o.later = append(o.later, item); id != "" {
			o.open[id] = true
		}
		return
	}
	o.written = append(o.written, item)
	switch {
	case result:
		delete(o.waiting, id)
		if len(o.waiting) == 0 {
			later := o.later
			o.later = nil
			clear(o.open)
			for _, item := range later {
				o.add(item)
			}
		}
	case id != "":
		o.calls, o.waiting[id], o.ended = append(o.calls, id), true, false
	}
}

// endTurn writes the results of the turn's calls that came before them.
func (o *callOrder) endTurn() {
	for _, id := range o.calls {
		if result, ok := o.early[id]; ok {
			o.written = append(o.written, result)
			delete(o.waiting, id)
		}
	}
	o.calls, o.ended = nil, true
}

// takesUnaskedOutputs reports whether the deployment takes the output of a function that no call asked for
// (capture openai/outputs-without-calls).
func (r *ResolvedRequest) takesUnaskedOutputs() bool {
	return r.WireRoute() == RouteResponses && (r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && r.RunsOpenAIModel())
}

// callsForOutputs puts a call without arguments before each function output that answers none, such as a
// message that Codex passes on from another of its threads, and takes the function's name off the output. The
// text so stays the result of a tool, which models trust less than a message of the user. Other requests
// share the items of the input, so it never changes them.
func callsForOutputs(input []schemas.ResponsesMessage, tools []schemas.ResponsesTool) []schemas.ResponsesMessage {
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
				taken[clientCallID(&input[other])] = true
			}
		}
		// The same history gets the same IDs in each request, which keeps the prompt cache.
		made++
		for taken["output_"+strconv.Itoa(made)] {
			made++
		}
		id := "output_" + strconv.Itoa(made)
		output := *item.ResponsesToolMessage
		call := schemas.ResponsesToolMessage{CallID: &id, Name: output.Name, Arguments: new("{}")}
		if output.Namespace != nil && bridge.NamespacedCallDeclared(tools, *output.Namespace, output.Name) {
			call.Namespace = output.Namespace
		}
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

// clientCallID is the ID of the client tool call that an item makes or answers, or "" for any other item.
func clientCallID(item *schemas.ResponsesMessage) string {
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
