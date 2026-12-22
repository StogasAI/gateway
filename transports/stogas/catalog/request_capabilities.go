package catalog

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/maximhq/bifrost/core/schemas"
)

// Read only feature selectors. Large prompt strings and tool schemas are skipped
// by the JSON decoder, rather than decoded into provider request types here.
func requestCapabilities(raw map[string]json.RawMessage, route Route, shared Capabilities) (Capabilities, error) {
	// Neither a prompt cache setting nor parallel_tool_calls needs a capability. A cache setting
	// only tunes how a provider caches the prompt, and a deployment that does not take one never
	// receives it (ResolvedRequest.KeepCarriedPreferences, ResolvedRequest.ToBifrost).
	// parallel_tool_calls either allows parallel calls, the default that
	// dropNoOpCompatibilityFields drops, or asks for one call per turn, which the gateway delivers
	// itself from any deployment by keeping the first call of each reply (keepFirstToolCall).
	var required Capabilities
	if value, ok := raw["stream"]; ok && !shared.Streaming {
		if err := json.Unmarshal(value, &required.Streaming); err != nil {
			return required, invalidField("stream")
		}
	}
	// A custom tool, on its own or in a namespace, needs a deployment that takes custom tools: one
	// without them can only describe the tool's grammar to its model. The checks of each deployment
	// refuse a custom call that a conversation sends back to one without them. JSON spells the type
	// only plainly or with \u escapes, so tools without either declare no custom tool.
	value, ok := raw["tools"]
	customs := !shared.CustomTools && (bytes.Contains(value, []byte("custom")) || bytes.Contains(value, []byte(`\u`)))
	if ok && (!shared.FunctionCalling || customs) {
		var tools []struct {
			Type  string
			Tools []struct{ Type string }
		}
		if err := json.Unmarshal(value, &tools); err != nil {
			return required, invalidField("tools")
		}
		for _, tool := range tools {
			// A namespace holds function and custom tools, and the model calls shell, apply_patch
			// and computer as it calls a function.
			switch CanonicalResponsesToolType(tool.Type) {
			case schemas.ResponsesToolTypeCustom:
				required.FunctionCalling, required.CustomTools = true, true
			case schemas.ResponsesToolTypeNamespace:
				required.FunctionCalling = true
				for _, member := range tool.Tools {
					required.CustomTools = required.CustomTools || member.Type == string(schemas.ResponsesToolTypeCustom)
				}
			case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeApplyPatch,
				schemas.ResponsesToolTypeComputer:
				required.FunctionCalling = true
			}
		}
	}
	if value, ok := raw["functions"]; ok && route == RouteChat && !shared.FunctionCalling {
		var functions []struct{}
		if err := json.Unmarshal(value, &functions); err != nil {
			return required, invalidField("functions")
		}
		required.FunctionCalling = required.FunctionCalling || len(functions) != 0
	}
	// auto works wherever function calling does. Many providers parse no call under none but leave
	// the model free to write one, and many models do after an earlier call, so none with tools
	// needs a deployment that holds its model to it.
	listed := func(name string) bool {
		value := bytes.TrimSpace(raw[name])
		return len(value) > 0 && !rawJSONNullOrEmptyArray(value)
	}
	for _, name := range []string{"tool_choice", "function_call"} {
		value := bytes.TrimSpace(raw[name])
		if len(value) == 0 || bytes.Equal(value, []byte("null")) {
			continue
		}
		switch choice := rawStringValue(value); {
		case value[0] == '"' && choice == "auto":
		case value[0] == '"' && choice == "none":
			required.ToolChoiceNone = !shared.ToolChoiceNone && (listed("tools") || listed("functions"))
		default:
			required.ToolChoice = !shared.ToolChoice
		}
	}
	var format struct{ Type string }
	if value, ok := raw["response_format"]; ok && route == RouteChat && !shared.StructuredOutputs {
		if err := json.Unmarshal(value, &format); err != nil {
			return required, invalidField("response_format")
		}
	}
	if value, ok := raw["text"]; ok && route == RouteResponses && !shared.StructuredOutputs {
		var text struct{ Format struct{ Type string } }
		if err := json.Unmarshal(value, &text); err != nil {
			return required, invalidField("text")
		}
		format = text.Format
	}
	required.StructuredOutputs = format.Type == "json_schema"
	if shared.SystemMessages {
		return required, nil
	}
	var err error
	required.SystemMessages, err = requestSendsSystemMessages(route, raw)
	return required, err
}

// Features supported by every candidate cannot narrow the selection. Avoid
// traversing prompt containers merely to rediscover that they are acceptable.
func sharedRequestCapabilities(selections []routingSelection) Capabilities {
	shared := Capabilities{Streaming: true, FunctionCalling: true, CustomTools: true, ToolChoice: true, ToolChoiceNone: true, StructuredOutputs: true, SystemMessages: true}
	for _, selection := range selections {
		c := selection.deployment.Capabilities
		shared.Streaming = shared.Streaming && c.Streaming
		shared.FunctionCalling = shared.FunctionCalling && c.FunctionCalling
		shared.CustomTools = shared.CustomTools && c.CustomTools
		shared.ToolChoice = shared.ToolChoice && c.ToolChoice
		shared.ToolChoiceNone = shared.ToolChoiceNone && c.ToolChoiceNone
		shared.StructuredOutputs = shared.StructuredOutputs && c.StructuredOutputs
		shared.SystemMessages = shared.SystemMessages && c.SystemMessages
	}
	return shared
}

// capabilityRefusal refuses the first feature that a request requires and the deployment lacks, or
// returns nil. It names the request's field and what the client can do without the feature. A
// Messages client gets Anthropic's own words for a forced tool, which Claude's newer models refuse:
// https://platform.claude.com/docs/en/api/errors#forced-tool-use-not-supported
func capabilityRefusal(raw map[string]json.RawMessage, messages bool, required Capabilities, deployment Deployment) error {
	refusal := func(message string, fields ...string) error {
		param := fields[0]
		for _, field := range fields {
			if _, sent := raw[field]; sent {
				param = field
				break
			}
		}
		return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: message, Param: param}
	}
	lacks := func(what, instead string, fields ...string) error {
		return refusal("Deployment "+deployment.ID+" "+what+". "+instead+", or choose another model.", fields...)
	}
	switch supported := deployment.Capabilities; {
	case required.Streaming && !supported.Streaming:
		return lacks("does not stream", "Leave out `stream`", "stream")
	case required.FunctionCalling && !supported.FunctionCalling:
		return lacks("does not take tools", "Leave out the tools", "tools", "functions")
	case required.CustomTools && !supported.CustomTools:
		return lacks("does not take custom tools", "Declare each one as a function", "tools")
	case required.ToolChoice && !supported.ToolChoice && messages:
		return refusal(`tool_choice: type "tool" and "any" are not supported for this model.`, "tool_choice")
	case required.ToolChoice && !supported.ToolChoice:
		return lacks("cannot be forced to call a tool", "Set `tool_choice` to `auto` and ask for the tool in the prompt", "tool_choice", "function_call")
	case required.ToolChoiceNone && !supported.ToolChoiceNone:
		return lacks("can call a tool even when `tool_choice` is `none`", "Leave out the tools", "tool_choice", "function_call")
	case required.StructuredOutputs && !supported.StructuredOutputs:
		return lacks("does not hold its output to a JSON schema", "Describe the format in the prompt", "response_format", "text")
	case required.SystemMessages && !supported.SystemMessages:
		return lacks("does not take system messages", "Put the instructions in a user message", "messages", "instructions", "input")
	}
	return nil
}
