package stogas

import (
	"encoding/json"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// chutesAllowedChatFields is the closed field list of Chutes chat requests. Routing has matched
// service_tier to the deployment's Standard tier, and Chutes receives no tier.
var chutesAllowedChatFields = map[string]bool{
	"frequency_penalty":     true,
	"labels":                true,
	"max_completion_tokens": true,
	"max_tokens":            true,
	"messages":              true,
	"metadata":              true,
	"model":                 true,
	"parallel_tool_calls":   true,
	"presence_penalty":      true,
	"prompt_cache_key":      true,
	"provider":              true,
	"repetition_penalty":    true,
	"reasoning":             true,
	"reasoning_display":     true,
	"reasoning_effort":      true,
	"reasoning_max_tokens":  true,
	"response_format":       true,
	"safety_identifier":     true,
	"seed":                  true,
	"service_tier":          true,
	"session_id":            true,
	"stop":                  true,
	"stream":                true,
	"stream_options":        true,
	"store":                 true,
	"temperature":           true,
	"tool_choice":           true,
	"tools":                 true,
	"top_k":                 true,
	"top_p":                 true,
	"user":                  true,
}

func (a ChutesAdapter) ValidateRequest(state *State) error {
	if err := a.DefaultAdapter.ValidateRequest(state); err != nil {
		return err
	}
	if state == nil || state.Resolution == nil || state.Resolution.WireRoute() != catalog.RouteChat {
		return catalog.ErrUnsupportedRequest
	}
	return validateChutesChatPolicy(wireState(state))
}

func (a ChutesAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	control := chutesReasoningControl{}
	if requested, ok := state.Resolution.ReasoningEffort(); ok {
		mapped, ok := chutesReasoningWireControl(state.Resolution.Deployment.ID, requested)
		if !ok {
			return invalidRequest("reasoning effort is not supported for the selected Chutes deployment")
		}
		control = mapped
	} else if enabled, ok := state.Resolution.ReasoningEnabled(); ok {
		mapped, ok := chutesReasoningEnabledWireControl(state.Resolution.Deployment.ID, enabled)
		if !ok {
			return invalidRequest("binary reasoning control is not supported for the selected Chutes deployment")
		}
		control = mapped
	}
	state.Resolution.PrepareChutesChatWire(control.Effort, control.Thinking)
	return nil
}

type chutesReasoningControl struct {
	Effort   string
	Thinking *bool
}

func chutesReasoningWireControl(deploymentID string, requested string) (chutesReasoningControl, bool) {
	switch deploymentID {
	case "chutes-qwen3.8-27b", "chutes-qwen3.8-27b-uncensored":
		if requested == "none" {
			thinking := false
			return chutesReasoningControl{Thinking: &thinking}, true
		}
		if requested != "low" && requested != "medium" && requested != "xhigh" {
			return chutesReasoningControl{}, false
		}
		thinking := true
		return chutesReasoningControl{Effort: requested, Thinking: &thinking}, true
	case "chutes-qwen4-35b-a3b":
		// Qwen4's encoder knows only low, high and xhigh with the switch on, and the switch off
		// without an effort (encoding_qwen4.py and capture chutes/tee-reasoning-controls).
		if requested == "none" {
			thinking := false
			return chutesReasoningControl{Thinking: &thinking}, true
		}
		if requested != "low" && requested != "high" && requested != "xhigh" {
			return chutesReasoningControl{}, false
		}
		thinking := true
		return chutesReasoningControl{Effort: requested, Thinking: &thinking}, true
	case "chutes-inkling-2-mini":
		// Inkling's chat template reads only the effort and always reasons, less at a lower effort
		// (capture chutes/tee-reasoning-controls).
		switch requested {
		case "minimal", "low", "medium", "high", "max":
			return chutesReasoningControl{Effort: requested}, true
		}
		return chutesReasoningControl{}, false
	case "chutes-kimi-k3", "chutes-glm-5.3-flash-uncensored":
		if requested != "low" && requested != "high" && requested != "max" {
			return chutesReasoningControl{}, false
		}
		thinking := true
		return chutesReasoningControl{Effort: requested, Thinking: &thinking}, true
	case "chutes-deepseek-v4-flash-0731", "chutes-glm-5.2":
		if requested != "none" && requested != "high" && requested != "max" {
			return chutesReasoningControl{}, false
		}
		thinking := requested != "none"
		return chutesReasoningControl{Effort: requested, Thinking: &thinking}, true
	case "chutes-deepseek-v4-pro-0813-unknown-hosted",
		"chutes-deepseek-v4.1-flash-1017-unknown-hosted",
		"chutes-deepseek-v4.1-flash-1017-uncensored":
		// Chutes passes both to DeepSeek's chat template, which reasons less at low than at high and
		// not at all with the switch off (captures chutes/deepseek-reasoning-efforts and
		// chutes/tee-reasoning-controls).
		if requested != "none" && requested != "low" && requested != "high" && requested != "max" {
			return chutesReasoningControl{}, false
		}
		thinking := requested != "none"
		return chutesReasoningControl{Effort: requested, Thinking: &thinking}, true
	default:
		return chutesReasoningControl{}, false
	}
}

func chutesReasoningEnabledWireControl(deploymentID string, enabled bool) (chutesReasoningControl, bool) {
	switch deploymentID {
	case "chutes-qwen3.8-27b", "chutes-qwen3.8-27b-uncensored":
		if enabled {
			return chutesReasoningControl{}, false
		}
		return chutesReasoningControl{Thinking: &enabled}, true
	case "chutes-deepseek-v3.2",
		"chutes-gemma-4-26b-a4b",
		"chutes-gemma-4-31b",
		"chutes-gemma-4-31b-it-heretic",
		"chutes-glm-5.1",
		"chutes-kimi-k2.6",
		"chutes-qwen3.5-27b",
		"chutes-qwen3.5-397b-a17b",
		"chutes-qwen3.6-27b":
		return chutesReasoningControl{Thinking: &enabled}, true
	default:
		return chutesReasoningControl{}, false
	}
}

func prepareChutesChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	if ctx == nil || request == nil {
		return nil, &schemas.BifrostError{
			IsBifrostError: true,
			Error:          &schemas.ErrorField{Message: catalog.ErrUnsupportedRequest.Error()},
		}
	}
	ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
	return prepareOpenAIChatBody(ctx, request, streaming)
}

func validateChutesChatPolicy(state *State) error {
	raw := state.Resolution.RawBody()
	for name := range raw {
		if !chutesAllowedChatFields[name] {
			return invalidRequest(name + " is not supported for Chutes deployments")
		}
	}
	if err := validateNumber(raw, "repetition_penalty"); err != nil {
		return err
	}
	for _, name := range []string{"max_completion_tokens", "max_tokens"} {
		if err := validateIntegerRange(raw, name, 1, state.Resolution.Deployment.MaxOutputTokens); err != nil {
			return err
		}
	}
	reasoning, _ := rawObject(raw["reasoning"])
	for name := range reasoning {
		// A token budget reaches a Chutes model as its nearest effort.
		if name != "effort" && name != "enabled" && name != "display" && name != "max_tokens" {
			return invalidRequest("reasoning." + name + " is not supported for Chutes deployments")
		}
	}
	if err := validateChatReasoningDisplay(raw); err != nil {
		return err
	}
	if err := validateChutesResponseFormat(raw["response_format"], state.Resolution.Deployment.Capabilities.StructuredOutputs); err != nil {
		return err
	}
	tools, err := validateChatTools(raw["tools"])
	if err != nil {
		return err
	}
	if len(tools) > 0 && !state.Resolution.Deployment.Capabilities.FunctionCalling {
		return invalidRequest("tools are not supported for the selected Chutes model")
	}
	return validateChatToolChoice(raw["tool_choice"], tools)
}

func validateChutesResponseFormat(raw json.RawMessage, supported bool) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	if !supported {
		return invalidRequest("response_format is not supported for the selected Chutes model")
	}
	format, ok := rawObject(raw)
	if !ok {
		return invalidRequest("response_format must be an object")
	}
	formatType := rawString(format["type"])
	switch formatType {
	case "json_object":
		if !onlyRawKeys(format, "type") {
			return invalidRequest("response_format json_object supports only type")
		}
	case "json_schema":
		if !onlyRawKeys(format, "type", "json_schema") {
			return invalidRequest("response_format json_schema supports only type and json_schema")
		}
		schema, ok := rawObject(format["json_schema"])
		if !ok || !onlyRawKeysOptional(schema, "description", "name", "schema", "strict") {
			return invalidRequest("response_format.json_schema is invalid")
		}
		if strings.TrimSpace(rawString(schema["name"])) == "" {
			return invalidRequest("response_format.json_schema.name is required")
		}
		if _, ok := rawObject(schema["schema"]); !ok {
			return invalidRequest("response_format.json_schema.schema must be an object")
		}
		if strict, exists := schema["strict"]; exists {
			if err := validateRawJSONBool(strict, "response_format.json_schema.strict"); err != nil {
				return err
			}
		}
	default:
		return invalidRequest("response_format.type must be json_object or json_schema for Chutes")
	}
	return nil
}
