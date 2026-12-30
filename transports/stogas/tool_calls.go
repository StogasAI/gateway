package stogas

import (
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// The request log times each tool call of the response on the gateway's clock and links a call
// that the client runs to the later request that sends its result: both log the call's ID, so the
// time between them is the client's. Calls run by the provider take the time between
// their stream events. A response that arrives whole has no times.

// observedToolCall is a tool call of the response. name is the tool that a function, custom tool
// or MCP call names, namespace the namespace of a function or custom tool in one, and server the
// label of an MCP item's server. callID is the ID that the client's result names, which is empty
// for a call that the provider runs.
type observedToolCall struct {
	itemType  string
	name      string
	namespace string
	server    string
	callID    string
	startedAt time.Time
	doneAt    time.Time
}

// toolCallLog holds a reply's first tool calls in the order of its output items, and finds one by its key.
type toolCallLog struct {
	calls     []observedToolCall
	positions map[string]int
}

// add records the call of an output item, which its key names, when a stream starts it, or untimed
// in a whole reply. Calls past the log's limit are left out.
func (l *toolCallLog) add(key string, call observedToolCall) {
	if len(l.calls) >= billing.MaxLoggedToolCalls {
		return
	}
	if l.positions == nil {
		l.positions = make(map[string]int)
	}
	l.positions[key] = len(l.calls)
	l.calls = append(l.calls, call)
}

// end ends a streamed call when the stream marks its item done.
func (l *toolCallLog) end(key string, at time.Time) {
	if position, ok := l.positions[key]; ok && !l.calls[position].startedAt.IsZero() {
		l.calls[position].doneAt = at
	}
}

// loggedToolCalls are the calls of a Chat or a Responses response, in output order. Gemini's reply to a
// Responses client has both kinds, and its function calls come last there.
func (r *replyReader) loggedToolCalls() []billing.ToolCallInput {
	var calls []billing.ToolCallInput
	for _, call := range r.log.calls {
		calls = append(calls, billing.ToolCallInput{
			Type: call.itemType, Name: call.name, Namespace: call.namespace, Server: call.server,
			CallID: call.callID, StartedAt: call.startedAt, DoneAt: call.doneAt,
		})
	}
	// The log names a call of a translated request as the client sees it.
	made := r.chat.calls[:min(len(r.chat.calls), billing.MaxLoggedToolCalls-len(calls))]
	items := make([]schemas.ResponsesMessage, len(made))
	for i, call := range made {
		kind := schemas.ResponsesMessageTypeFunctionCall
		if call.custom {
			kind = schemas.ResponsesMessageTypeCustomToolCall
		}
		items[i] = schemas.ResponsesMessage{Type: &kind, ResponsesToolMessage: &schemas.ResponsesToolMessage{Name: &call.name}}
	}
	providerutils.RestoreResponsesToolCalls(r.resolution.ClientTools(), &schemas.BifrostResponsesResponse{Output: items})
	for i, call := range made {
		calls = append(calls, billing.ToolCallInput{
			Type: string(*items[i].Type), Name: stringValue(items[i].Name), Namespace: callNamespace(items[i].ResponsesToolMessage),
			CallID: call.id, StartedAt: call.startedAt, DoneAt: call.doneAt,
		})
	}
	return calls
}

// inputTurn finds the results that answer the latest model turn of an input. Results follow the
// calls they answer, so a later model output starts a new turn, and messages after results end
// theirs: a call or result after such a message starts a new turn too. Results that a client
// interleaves with the calls of one turn stay together.
type inputTurn struct {
	answered []string
	closed   bool
}

// output is a model output other than a call, such as an assistant message or reasoning.
func (t *inputTurn) output() {
	t.answered, t.closed = t.answered[:0], false
}

// message is a message that the client added, such as a user message.
func (t *inputTurn) message() {
	t.closed = len(t.answered) > 0
}

// call is a call of the model or the provider.
func (t *inputTurn) call() {
	if t.closed {
		t.output()
	}
}

// result is the client's result for the call with this ID.
func (t *inputTurn) result(callID string) {
	t.call()
	t.answered = append(t.answered, callID)
}
