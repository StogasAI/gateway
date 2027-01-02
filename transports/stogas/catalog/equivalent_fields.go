package catalog

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// dropNoOpCompatibilityFields accepts common SDK defaults without letting
// those fields select provider storage, routing, or non-text output. JSON null
// is omission for every optional top-level request field, and an empty
// end-user ID names no user. Explicit defaults go too, because some providers
// reject them, such as parallel_tool_calls: true, which only allows parallel
// calls and which Codex sends for every model.
// Required fields remain so the normal request validator can report them
// accurately. Meaningful unsupported values remain and are rejected by route
// policy.
func dropNoOpCompatibilityFields(rawData map[string]json.RawMessage, route Route) {
	for name, raw := range rawData {
		if name != "model" && name != "messages" && name != "input" && rawJSONNull(raw) {
			delete(rawData, name)
		}
	}
	dropRawFieldIf(rawData, "user", rawJSONNullOrEmptyString)
	dropRawFieldIf(rawData, "safety_identifier", rawJSONNullOrEmptyString)
	dropRawFieldIf(rawData, "tools", rawJSONNullOrEmptyArray)
	dropRawFieldIf(rawData, "parallel_tool_calls", rawJSONTrue)
	dropToolControls(rawData)
	switch route {
	case RouteChat:
		dropRawFieldIf(rawData, "response_format", rawJSONTextFormat)
		// false asks for no log probabilities, which every deployment returns without it.
		dropRawFieldIf(rawData, "logprobs", rawJSONFalse)
	case RouteResponses:
		dropRawFieldIf(rawData, "previous_response_id", rawJSONNullOrEmptyString)
		dropRawFieldIf(rawData, "conversation", rawJSONNullOrEmptyString)
		dropRawFieldIf(rawData, "text", func(raw json.RawMessage) bool {
			var text map[string]json.RawMessage
			return json.Unmarshal(raw, &text) == nil && len(text) == 1 && rawJSONTextFormat(text["format"])
		})
		dropRawFieldIf(rawData, "truncation", func(raw json.RawMessage) bool {
			return rawStringValue(raw) == "disabled"
		})
		// A provider without the field refuses prewarm by name, also its default (capture
		// azure/prompt-cache-prewarm).
		if options, _ := rawObjectValue(rawData["prompt_cache_options"]); rawJSONFalse(options["prewarm"]) {
			dropRawMember(rawData, "prompt_cache_options", "prewarm")
		}
		dropCodeImageOutputs(rawData)
		keepImageCallIDs(rawData)
	}
}

// takeObfuscation reads stream_options.include_obfuscation, OpenAI's name for the padding of a stream,
// or gives nil where the request says nothing. The gateway pads the stream itself, so no provider gets
// the field, and OpenAI goes on padding what it sends to the gateway.
func takeObfuscation(rawData map[string]json.RawMessage) *bool {
	var options struct {
		IncludeObfuscation *bool `json:"include_obfuscation"`
	}
	if json.Unmarshal(rawData["stream_options"], &options) != nil || options.IncludeObfuscation == nil {
		return nil
	}
	dropRawMember(rawData, "stream_options", "include_obfuscation")
	return options.IncludeObfuscation
}

// dropClientMetadata accepts what Codex sends about itself on Responses
// requests: client_metadata, a string map that it sends on every request, and
// request_country, the two-letter country that a trusted host chose, or null
// when that host does not know it. OpenAI's API reference lists neither. They
// change no output, price or data handling, and the gateway cannot trust a
// country that a client states, so neither reaches a provider.
func dropClientMetadata(rawData map[string]json.RawMessage) error {
	delete(rawData, "client_metadata")
	if raw, ok := rawData["request_country"]; ok {
		delete(rawData, "request_country")
		var country *string
		if json.Unmarshal(raw, &country) != nil || country != nil && !twoLetterCode(*country) {
			return invalidRequest("request_country", "Invalid value for 'request_country'. Use a two-letter country code or null.")
		}
	}
	return nil
}

func twoLetterCode(value string) bool {
	return len(value) == 2 && strings.IndexFunc(value, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') }) < 0
}

// responseHealingPlugin is the one plugin that a request can turn on. The gateway repairs the
// JSON text of a whole reply for it, as OpenRouter does for the same request field.
const responseHealingPlugin = "response-healing"

// takeRequestPlugins reads the request's plugins, a list of {id, enabled} objects as OpenRouter
// defines it, and reports whether it turns on response healing. The field is the gateway's own
// and never reaches a provider. Another plugin gets 400, because OpenRouter's other plugins change
// what the model reads or which model answers, and a client that asks for one must not get a
// reply made without it.
func takeRequestPlugins(rawData map[string]json.RawMessage) (bool, error) {
	raw, ok := rawData["plugins"]
	if !ok {
		return false, nil
	}
	delete(rawData, "plugins")
	var plugins []struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.Unmarshal(raw, &plugins); err != nil {
		return false, err
	}
	healing := false
	for index, plugin := range plugins {
		path := "plugins[" + strconv.Itoa(index) + "].id"
		switch {
		case plugin.ID != responseHealingPlugin:
			return false, invalidRequest(path, "Invalid value: '"+plugin.ID+"'. Supported values are: '"+responseHealingPlugin+"'.")
		case index > 0:
			return false, invalidRequest(path, "'"+path+"' repeats a plugin. Remove it.")
		}
		healing = plugin.Enabled == nil || *plugin.Enabled
	}
	return healing, nil
}

// dropToolControls drops the controls that choose between tools from a request without any. OpenAI rejects tool_choice
// and parallel_tool_calls there, and agent frameworks send them anyway.
func dropToolControls(rawData map[string]json.RawMessage) {
	if _, ok := rawData["tools"]; ok {
		return
	}
	// The input can bring tools that the request does not declare, which none keeps the model from calling.
	loaded := len(ResponsesLoadedTools(rawData["input"])) > 0
	dropRawFieldIf(rawData, "tool_choice", func(raw json.RawMessage) bool {
		choice := rawStringValue(raw)
		return choice == "auto" || choice == "none" && !loaded
	})
	if !loaded {
		dropRawFieldIf(rawData, "parallel_tool_calls", rawJSONFalse)
	}
}

// dropCodeImageOutputs removes the images that the input's code interpreter calls send back, which
// OpenAI ignores: a call reads the same input tokens with and without them (capture
// openai/container-replay). Each is a data URL that input checks and the hold would read as text.
// A call left with no outputs sends null, as a reply without include does.
func dropCodeImageOutputs(rawData map[string]json.RawMessage) {
	editInputItems(rawData, "code_interpreter_call", func(item map[string]json.RawMessage) bool {
		outputs, _ := rawjson.Array(item["outputs"])
		kept := make([]json.RawMessage, 0, len(outputs))
		for _, rawOutput := range outputs {
			if output, _ := rawObjectValue(rawOutput); rawStringValue(output["type"]) != "image" {
				kept = append(kept, rawOutput)
			}
		}
		if len(kept) == len(outputs) {
			return false
		}
		item["outputs"] = json.RawMessage("null")
		if len(kept) > 0 {
			encoded, err := sonic.Marshal(kept)
			if err != nil {
				return false
			}
			item["outputs"] = encoded
		}
		return true
	})
}

// keepImageCallIDs reduces each image generation call of the input to its type and ID. OpenAI reads
// a call sent back by its ID from the stored reply, whatever else the item holds: it read as many
// input tokens from an item with another image as from the ID alone (capture
// openai/image-generation-replay). The image is base64 that input checks and the hold would read as
// text. A call without an ID keeps only its type, which the request's checks refuse.
func keepImageCallIDs(rawData map[string]json.RawMessage) {
	editInputItems(rawData, "image_generation_call", func(item map[string]json.RawMessage) bool {
		changed := false
		for key := range item {
			if key != "type" && key != "id" {
				delete(item, key)
				changed = true
			}
		}
		return changed
	})
}

// editInputItems applies edit to each input item of a type, and encodes the input again when an
// edit changed an item.
func editInputItems(rawData map[string]json.RawMessage, itemType string, edit func(item map[string]json.RawMessage) bool) {
	input := rawData["input"]
	if !rawjson.Holds(input, itemType) {
		return
	}
	items, err := rawjson.Array(input)
	if err != nil {
		return
	}
	changed := false
	for index, rawItem := range items {
		item, err := rawjson.Object(rawItem)
		if err != nil || rawStringValue(item["type"]) != itemType || !edit(item) {
			continue
		}
		encoded, err := rawjson.Encode(item)
		if err != nil {
			return
		}
		items[index], changed = encoded, true
	}
	if !changed {
		return
	}
	if encoded, err := sonic.Marshal(items); err == nil {
		rawData["input"] = encoded
	}
}

func dropRawFieldIf(rawData map[string]json.RawMessage, name string, noOp func(json.RawMessage) bool) {
	if raw, ok := rawData[name]; ok && noOp(raw) {
		delete(rawData, name)
	}
}

func applyChatAliases(request *openaiprovider.OpenAIChatRequest) {
	if request.ChatParameters.MaxCompletionTokens != nil {
		return
	}
	if request.MaxTokens != nil {
		request.ChatParameters.MaxCompletionTokens = request.MaxTokens
		return
	}
	if request.ExtraParams == nil {
		return
	}
	maxTokensVal, exists := request.ExtraParams["max_tokens"]
	if !exists {
		return
	}
	switch value := maxTokensVal.(type) {
	case float64:
		maxTokens := int(value)
		request.ChatParameters.MaxCompletionTokens = &maxTokens
		delete(request.ExtraParams, "max_tokens")
		request.ChatParameters.ExtraParams = request.ExtraParams
	case int:
		request.ChatParameters.MaxCompletionTokens = &value
		delete(request.ExtraParams, "max_tokens")
		request.ChatParameters.ExtraParams = request.ExtraParams
	}
}

func applyResponsesAliases(rawData map[string]json.RawMessage, request *openaiprovider.OpenAIResponsesRequest) {
	if request == nil {
		return
	}
	rawEffort, ok := rawData["reasoning.effort"]
	if !ok {
		return
	}
	if request.ResponsesParameters.Reasoning != nil && request.ResponsesParameters.Reasoning.Effort != nil {
		return
	}
	var effort string
	if err := sonic.Unmarshal(rawEffort, &effort); err != nil {
		return
	}
	if request.ResponsesParameters.Reasoning == nil {
		request.ResponsesParameters.Reasoning = &schemas.ResponsesParametersReasoning{}
	}
	request.ResponsesParameters.Reasoning.Effort = &effort
}
