package catalog

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Read only feature selectors. Large prompt strings and tool schemas are skipped
// by the JSON decoder, rather than decoded into provider request types here.
func requestCapabilities(raw map[string]json.RawMessage, route Route, shared Capabilities) (Capabilities, error) {
	// Neither a prompt cache setting nor parallel_tool_calls needs a capability. A cache setting
	// only tunes how a provider caches the prompt, and a deployment that does not take one never
	// receives it (ResolvedRequest.KeepCarriedPreferences).
	// parallel_tool_calls either allows parallel calls, the default that
	// dropNoOpCompatibilityFields drops, or asks for one call per turn, which no model promises.
	var required Capabilities
	if value, ok := raw["stream"]; ok && !shared.Streaming {
		if err := json.Unmarshal(value, &required.Streaming); err != nil {
			return required, invalidField("stream", value, "a boolean")
		}
	}
	if value, ok := raw["tools"]; ok && !shared.FunctionCalling {
		var tools []struct{ Type string }
		if err := json.Unmarshal(value, &tools); err != nil {
			return required, invalidRequestField(route, map[string]json.RawMessage{"tools": value})
		}
		for _, tool := range tools {
			// A namespace holds function and custom tools, and a model without custom tools gets them as functions
			// (custom_calls.go). The deployment takes every other tool that is still in the request (takesTool).
			switch CanonicalResponsesToolType(tool.Type) {
			case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom, schemas.ResponsesToolTypeNamespace:
				required.FunctionCalling = true
			}
		}
	}
	// auto works wherever function calling does. Many providers parse no call under none but leave
	// the model free to write one, and many models do after an earlier call, so none with tools
	// prefers a deployment that holds its model to it.
	if choice := bytes.TrimSpace(raw["tool_choice"]); len(choice) > 0 && !bytes.Equal(choice, []byte("null")) {
		switch rawStringValue(choice) {
		case "auto":
		case "none":
			tools := bytes.TrimSpace(raw["tools"])
			required.ToolChoiceNone = !shared.ToolChoiceNone && len(tools) > 0 && !rawJSONNullOrEmptyArray(tools)
		default:
			required.ToolChoice = !shared.ToolChoice && ForcesToolCall(choice)
		}
	}
	var format struct{ Type string }
	if value, ok := raw["response_format"]; ok && route == RouteChat && !shared.StructuredOutputs {
		if err := json.Unmarshal(value, &format); err != nil {
			return required, invalidRequestField(route, map[string]json.RawMessage{"response_format": value})
		}
	}
	if value, ok := raw["text"]; ok && route == RouteResponses && !shared.StructuredOutputs {
		var text struct{ Format struct{ Type string } }
		if err := json.Unmarshal(value, &text); err != nil {
			return required, invalidRequestField(route, map[string]json.RawMessage{"text": value})
		}
		format = text.Format
	}
	required.StructuredOutputs = format.Type == "json_schema"
	return required, nil
}

// jsonModeField returns the field that asks for a reply of any valid JSON object, or "".
func jsonModeField(raw map[string]json.RawMessage, route Route) string {
	path, format := "response_format", gjson.ParseBytes(raw["response_format"])
	if route == RouteResponses {
		path, format = "text.format", gjson.GetBytes(raw["text"], "format")
	}
	if format.Get("type").Str != "json_object" {
		return ""
	}
	return path + ".type"
}

func noJSONMode(field string, deployment Deployment) error {
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: field,
		Message: "Deployment " + deployment.ID + " does not support JSON mode. Use the type 'json_schema' with a schema, or choose another model."}
}

// sharedRequestCapabilities returns the features that every candidate has, which cannot narrow the selection, so
// requestCapabilities does not look for them in the request.
func sharedRequestCapabilities(selections []routingSelection) Capabilities {
	shared := Capabilities{Streaming: true, FunctionCalling: true, ToolChoice: true, ToolChoiceNone: true, StructuredOutputs: true}
	for _, selection := range selections {
		c := selection.deployment.Capabilities
		shared.Streaming = shared.Streaming && c.Streaming
		shared.FunctionCalling = shared.FunctionCalling && c.FunctionCalling
		shared.ToolChoice = shared.ToolChoice && c.ToolChoice
		shared.ToolChoiceNone = shared.ToolChoiceNone && c.ToolChoiceNone
		shared.StructuredOutputs = shared.StructuredOutputs && c.StructuredOutputs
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
		return lacks("does not support streaming", "Remove 'stream'", "stream")
	case required.FunctionCalling && !supported.FunctionCalling:
		return lacks("does not support tools", "Remove the tools", "tools")
	case required.ToolChoice && !supported.ToolChoice && messages:
		return refusal(`tool_choice: type "tool" and "any" are not supported for this model.`, "tool_choice")
	case required.ToolChoice && !supported.ToolChoice:
		return lacks("does not support forced tool calls", "Set 'tool_choice' to 'auto' and ask for the tool in the prompt", "tool_choice")
	case required.ToolChoiceNone && !supported.ToolChoiceNone:
		return lacks("does not support 'tool_choice' 'none'", "Remove the tools", "tool_choice")
	case required.StructuredOutputs && !supported.StructuredOutputs:
		return lacks("does not support structured outputs", "Describe the format in the prompt", "response_format", "text")
	}
	return nil
}
