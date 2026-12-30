package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// bindEvent binds what the provider encrypted in an event of a Responses stream (bindItem).
func (r *replyReader) bindEvent(event *schemas.BifrostResponsesStreamResponse) {
	if event.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone && event.Arguments != nil && event.OutputIndex != nil {
		arguments, _ := r.resolution.BindArguments(*event.Arguments, r.encryptedParameters(r.responses.functions[*event.OutputIndex]))
		event.Arguments = &arguments
	}
	event.Item = r.bindItem(event.Item)
	if event.Response != nil {
		r.bindOutput(event.Response.Output)
	}
}

// bindItem returns an output item with what its provider encrypted bound to the account of the
// pair that returned it, before the client, an export or a translation to Chat Completions reads it:
// its reasoning (catalog.ResolvedRequest.BindEncryptedReasoning), a compaction (BindCiphertext), the state of a
// program (BindProgram) or the arguments of a call.
func (r *replyReader) bindItem(item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item != nil && item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
		bound := r.resolution.BindEncryptedReasoning(*item.ResponsesReasoning.EncryptedContent)
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeCompaction {
			bound = r.resolution.BindCiphertext(*item.ResponsesReasoning.EncryptedContent)
		}
		item.ResponsesReasoning.EncryptedContent = &bound
	}
	if item != nil && item.ProgramFingerprint() != "" {
		bound := r.resolution.BindProgram(*item)
		return &bound
	}
	return r.bindArguments(item)
}

// bindOutput is bindItem for each item of a whole reply.
func (r *replyReader) bindOutput(output []schemas.ResponsesMessage) {
	for index := range output {
		output[index] = *r.bindItem(&output[index])
	}
}

// bindArguments returns a call of a function that asks for encrypted arguments as the client
// gets it: with its ciphertext bound to the account (catalog.ResolvedRequest.BindArguments), and with
// the names of the arguments that are ciphertext in encrypted_function_args. Codex needs an empty list
// there to give an agent the message as text, as a model that does not encrypt wrote it. It returns any
// other item itself, and changes none, because the response that ends a stream can share the item and
// is compared with it.
func (r *replyReader) bindArguments(item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeFunctionCall ||
		item.ResponsesToolMessage == nil || item.ResponsesToolMessage.Name == nil || item.ResponsesToolMessage.Arguments == nil {
		return item
	}
	call := *item.ResponsesToolMessage
	parameters := r.encryptedParameters(toolName{callNamespace(&call), *call.Name})
	// A call that only starts in a stream has no arguments yet.
	if parameters == nil || *call.Arguments == "" {
		return item
	}
	arguments, encrypted := r.resolution.BindArguments(*call.Arguments, parameters)
	call.Arguments, call.EncryptedFunctionArgs = &arguments, &encrypted
	bound := *item
	bound.ResponsesToolMessage = &call
	return &bound
}

// encryptedParameters names the parameters that a declared function asks to have encrypted.
func (r *replyReader) encryptedParameters(name toolName) []string {
	if r.encryptedTools == nil {
		r.encryptedTools = map[toolName][]string{}
		for _, entry := range r.resolution.WireView().CallableTools() {
			if parameters := catalog.EncryptedParameters(entry.Tool); parameters != nil {
				r.encryptedTools[toolName{entry.Namespace, rawString(entry.Tool["name"])}] = parameters
			}
		}
	}
	return r.encryptedTools[name]
}
