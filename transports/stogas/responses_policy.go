package stogas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	// The hosted tool calls that a hold covers when the client sets no cap. The provider receives
	// no cap either, so the model decides how many it makes and settlement charges those.
	defaultResponsesHostedToolCalls = 10
	// The content that a hold covers for each hosted call whose results the provider bills as
	// input. OpenAI bills a search on GPT-4o mini and GPT-4.1 mini as this fixed block, and one
	// search read 8,549 input tokens on GPT-5.5 and 9,590 on Claude Sonnet 4.6, prompt included
	// (live, July 28, 2026). Larger results settle above the hold.
	hostedCallContentTokens = 8000
	maxResponsesToolCalls   = 128
)

func validateCommonResponsesPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteResponses {
		return nil
	}
	raw := state.Resolution.RawBody()
	if len(raw) == 0 {
		return invalidRequest("Invalid responses request")
	}
	if _, ok := raw["input"]; !ok {
		return invalidRequest("input is required")
	}
	for _, name := range catalog.ResponsesRefusedFields {
		if _, ok := raw[name]; ok {
			return unsupportedParameterError(name)
		}
	}
	if !state.PreparedCredential.UsesBYOK() {
		if err := state.Resolution.ProviderState().ManagedRefusal(); err != nil {
			return err
		}
	}
	// Claude takes them, and Chat Completions takes them as stop.
	if err := validateStopSequenceArray(raw["stop_sequences"], "stop_sequences", maxPortableStopSequences); err != nil {
		return err
	}
	if state.Resolution.Bridged() {
		// The Chat Completions body keeps only the function tools that tool_choice allows, so its
		// checks cannot tell what tool_choice asked, and the reply checks hold the reply to it.
		var tools []schemas.ResponsesTool
		if rawJSONValueSet(raw["tools"]) {
			if err := sonic.Unmarshal(raw["tools"], &tools); err != nil {
				return invalidRequest("tools must be an array")
			}
			if err := validateBridgedResponsesNamespaces(raw["tools"]); err != nil {
				return err
			}
		}
		if err := validateResponsesToolChoice(state, raw["tool_choice"], tools); err != nil {
			return err
		}
	}
	if err := validateResponsesInclude(state, raw["include"]); err != nil {
		return err
	}
	if err := validateJSONBool(raw, "store"); err != nil {
		return err
	}
	if err := validateString(raw, "previous_response_id"); err != nil {
		return err
	}
	if err := validateResponsesConversation(raw["conversation"]); err != nil {
		return err
	}
	if err := validateJSONBool(raw, "stream"); err != nil {
		return err
	}
	if err := validateStreamOptions(raw, false, true); err != nil {
		return err
	}
	if err := validateJSONBool(raw, "parallel_tool_calls"); err != nil {
		return err
	}
	if err := validatePromptCacheKey(raw["prompt_cache_key"]); err != nil {
		return err
	}
	if err := validateString(raw, "instructions"); err != nil {
		return err
	}
	if err := validateNumber(raw, "temperature"); err != nil {
		return err
	}
	if err := validateNumber(raw, "top_p"); err != nil {
		return err
	}
	if err := validateInteger(raw, "max_output_tokens"); err != nil {
		return err
	}
	if err := validateIntegerRange(raw, "max_tool_calls", 1, maxResponsesToolCalls); err != nil {
		return err
	}
	metadata, err := parseMetadata(raw["metadata"], state.MetadataHeader)
	if err != nil {
		return err
	}
	state.Metadata = metadata
	if state.Labels, err = parseLabels(raw["labels"]); err != nil {
		return err
	}
	for _, format := range state.Resolution.UpdatedFormats() {
		if _, err := validateResponsesTextFormat(format.Raw, format.Path); err != nil {
			return catalog.ItemError(err)
		}
	}
	if err := validateResponsesTextConfig(state, raw["text"]); err != nil {
		return err
	}
	if err := validateResponsesTruncation(raw["truncation"]); err != nil {
		return err
	}
	if err := validateResponsesAccessPrograms(raw["access_programs"]); err != nil {
		return err
	}
	return validateResponsesInput(state, raw["input"])
}

// validateResponsesConversation checks a conversation that the request adds to: its ID, or an
// object with only the ID, as OpenAI takes it.
func validateResponsesConversation(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	if _, ok := rawStringValue(raw); ok {
		return nil
	}
	object, ok := rawObject(raw)
	if !ok || object == nil {
		return invalidRequest("conversation must be a conversation ID or an object with id")
	}
	if err := rejectUnsupportedInputKeys(object, "conversation", "id"); err != nil {
		return err
	}
	if _, ok := rawStringValue(object["id"]); !ok {
		return invalidRequest("conversation.id must be a string")
	}
	return nil
}

// validateBridgedResponsesNamespaces checks the namespaces of a request that its deployment takes
// through Chat Completions. The translation turns their tools into function tools, whose checks
// cannot tell what the namespaces held.
func validateBridgedResponsesNamespaces(raw json.RawMessage) error {
	tools, _ := rawjson.Array(raw)
	seen := make(map[string]bool)
	for index, rawTool := range tools {
		tool, err := rawjson.Object(rawTool)
		if err != nil || catalog.CanonicalResponsesToolType(rawString(tool["type"])) != schemas.ResponsesToolTypeNamespace {
			continue
		}
		path := fmt.Sprintf("tools[%d]", index)
		name, err := validateResponsesNamespaceTool(tool, path, false)
		if err != nil {
			return err
		}
		if seen[name] {
			return invalidRequest(path + ".name duplicates another namespace")
		}
		seen[name] = true
	}
	return nil
}

// validateResponsesAccessPrograms checks OpenAI's cyber access program selection, which routing
// sends to OpenAI's own Responses route alone. OpenAI treats an empty object as omission.
func validateResponsesAccessPrograms(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	programs, ok := rawObject(raw)
	if !ok {
		return invalidRequest("access_programs must be an object")
	}
	if err := rejectUnsupportedInputKeys(programs, "access_programs", "cyber"); err != nil {
		return err
	}
	cyber, exists := programs["cyber"]
	if !exists {
		return nil
	}
	switch program, _ := rawStringValue(cyber); program {
	case "standard", "daybreak_blue", "daybreak_red":
		return nil
	}
	return invalidRequest("access_programs.cyber must be standard, daybreak_blue or daybreak_red")
}

func validateResponsesTextConfig(state *State, raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	text, ok := rawObject(raw)
	if !ok || !onlyRawKeysOptional(text, "format", "verbosity") {
		return invalidRequest("text must contain only format and verbosity")
	}
	if verbosity, exists := text["verbosity"]; exists && rawJSONValueSet(verbosity) {
		if _, ok := rawStringValue(verbosity); !ok {
			return invalidRequest("text.verbosity must be a string")
		}
	}
	if !rawJSONValueSet(text["format"]) {
		return nil
	}
	formatType, err := validateResponsesTextFormat(text["format"], "text.format")
	if err == nil && responsesUsesAnthropicWire(state) && formatType != "json_schema" {
		err = invalidRequest("text.format.type must be json_schema for Anthropic-format deployments")
	}
	return err
}

// validateResponsesTextFormat checks a format of the reply and returns its type.
func validateResponsesTextFormat(raw json.RawMessage, path string) (string, error) {
	format, ok := rawObject(raw)
	if !ok {
		return "", invalidRequest(path + " must be an object")
	}
	formatType, ok := rawStringValue(format["type"])
	if !ok {
		return "", invalidRequest(path + ".type must be a string")
	}
	switch formatType {
	case "text", "json_object":
		if !onlyRawKeys(format, "type") {
			return "", invalidRequest(path + " type " + formatType + " supports only type")
		}
	case "json_schema":
		if err := rejectUnknownRawKeys(format, path, "type", "name", "description", "schema", "strict"); err != nil {
			return "", err
		}
		definition := make(map[string]json.RawMessage, len(format)-1)
		for name, value := range format {
			if name != "type" {
				definition[name] = value
			}
		}
		if err := validateStructuredOutputDefinitionMap(definition, path); err != nil {
			return "", err
		}
	default:
		return "", invalidRequest(path + ".type must be text, json_object, or json_schema")
	}
	return formatType, nil
}

func validateJSONBool(raw map[string]json.RawMessage, name string) error {
	valueRaw, ok := raw[name]
	if !ok {
		return nil
	}
	var value bool
	if err := sonic.Unmarshal(valueRaw, &value); err != nil {
		return invalidRequest(name + " must be a boolean")
	}
	return nil
}

func validateString(raw map[string]json.RawMessage, name string) error {
	valueRaw, ok := raw[name]
	if !ok {
		return nil
	}
	var value string
	if err := sonic.Unmarshal(valueRaw, &value); err != nil {
		return invalidRequest(name + " must be a string")
	}
	return nil
}

func validateIntegerRange(raw map[string]json.RawMessage, name string, min int, max int) error {
	valueRaw, ok := raw[name]
	if !ok {
		return nil
	}
	var value int
	if err := sonic.Unmarshal(valueRaw, &value); err != nil {
		return invalidRequest(name + " must be an integer")
	}
	if value < min || value > max {
		return invalidRequest(name + " is outside the supported range")
	}
	return nil
}

func validateResponsesTruncation(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var value string
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return invalidRequest("truncation must be a string")
	}
	return nil
}

func parseResponsesTools(state *State, raw json.RawMessage) ([]schemas.ResponsesTool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var rawTools []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &rawTools); err != nil {
		return nil, invalidRequest("tools must be an array")
	}
	seenNames := make(map[string]bool, len(rawTools))
	seenNamespaces := make(map[string]bool)
	seenHostedTypes := make(map[schemas.ResponsesToolType]bool, len(rawTools))
	seenServers := make(map[string]bool)
	seenSources := make(map[string]bool)
	// deferred is the first tool that defers its loading to a tool search.
	deferred := ""
	for index, rawTool := range rawTools {
		if err := validateRawResponsesToolType(state, rawTool); err != nil {
			return nil, err
		}
		toolType, name, err := validateRawResponsesToolShape(state, rawTool, index)
		if err != nil {
			return nil, err
		}
		switch toolType {
		case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom:
			if seenNames[name] {
				return nil, invalidRequest(fmt.Sprintf("tools[%d].name duplicates another client tool", index))
			}
			seenNames[name] = true
			if deferred == "" && rawBool(rawTool["defer_loading"]) {
				deferred = fmt.Sprintf("tools[%d]", index)
			}
		case schemas.ResponsesToolTypeNamespace:
			if seenNamespaces[name] {
				return nil, invalidRequest(fmt.Sprintf("tools[%d].name duplicates another namespace", index))
			}
			seenNamespaces[name] = true
			for member, entry := range catalog.ResponsesToolList([]map[string]json.RawMessage{rawTool}) {
				if err := validateRawResponsesToolType(state, entry.Tool); err != nil {
					return nil, err
				}
				if deferred == "" && rawBool(entry.Tool["defer_loading"]) {
					deferred = fmt.Sprintf("tools[%d].tools[%d]", index, member)
				}
				if entry.Namespace != "" {
					continue
				}
				// The namespace functions holds top-level tools, so its tools share their names.
				memberName := rawString(entry.Tool["name"])
				if seenNames[memberName] {
					return nil, invalidRequest(fmt.Sprintf("tools[%d].tools[%d].name duplicates another client tool", index, member))
				}
				seenNames[memberName] = true
			}
		case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch,
			schemas.ResponsesToolTypeToolSearch, schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeImageGeneration,
			catalog.ResponsesToolTypeEnterpriseWebSearch, catalog.ResponsesToolTypeGoogleMaps:
			if seenHostedTypes[toolType] {
				return nil, invalidRequest(fmt.Sprintf("tools[%d].type duplicates another %s tool", index, toolType))
			}
			seenHostedTypes[toolType] = true
		case catalog.ResponsesToolTypeVertexAISearch:
			// Google takes several data stores, each as a tool of its own
			// (capture google-cloud/generate-content-data-store).
			source := rawString(rawTool["datastore"]) + rawString(rawTool["engine"])
			if seenSources[source] {
				return nil, invalidRequest(fmt.Sprintf("tools[%d] names the data store of another %s tool", index, toolType))
			}
			seenSources[source] = true
		case schemas.ResponsesToolTypeMCP:
			// A response names each MCP server by its label, so labels must differ.
			if seenServers[name] {
				return nil, invalidRequest(fmt.Sprintf("tools[%d].server_label duplicates another MCP server", index))
			}
			seenServers[name] = true
			if deferred == "" && rawBool(rawTool["defer_loading"]) {
				deferred = fmt.Sprintf("tools[%d]", index)
			}
		}
	}
	// A Messages client runs its own tool search and loads a deferred tool with a tool_reference
	// in a tool result, which every Claude hosting takes.
	if deferred != "" && !messagesRequest(state) {
		// Core keeps defer_loading only for the models that it knows take tool search, and would
		// send the tool with all the others at once to any other.
		if model := state.Resolution.Deployment.Upstream.Model; !openaiprovider.SupportsToolSearch(state.Resolution.Provider, model) {
			return nil, invalidRequest(deferred + ".defer_loading is not supported for model " + model)
		}
		if !seenHostedTypes[schemas.ResponsesToolTypeToolSearch] {
			return nil, invalidRequest(deferred + ".defer_loading needs a tool_search tool")
		}
	}
	var tools []schemas.ResponsesTool
	if err := sonic.Unmarshal(raw, &tools); err != nil {
		return nil, invalidRequest("tools must be an array")
	}
	for _, tool := range tools {
		switch tool.Type {
		case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom, schemas.ResponsesToolTypeNamespace:
		case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch:
		case schemas.ResponsesToolTypeMCP, schemas.ResponsesToolTypeToolSearch, schemas.ResponsesToolTypeFileSearch:
		case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer:
		case schemas.ResponsesToolTypeCodeInterpreter, schemas.ResponsesToolTypeImageGeneration:
		case catalog.AnthropicBashToolType, catalog.AnthropicTextEditorToolType:
		case catalog.ResponsesToolTypeEnterpriseWebSearch, catalog.ResponsesToolTypeGoogleMaps, catalog.ResponsesToolTypeVertexAISearch:
		default:
			return nil, invalidRequest("Only function, custom, namespace, shell, apply_patch, computer, tool_search, file_search, code_interpreter, image_generation, web_fetch, enterprise_web_search, google_maps, vertex_ai_search, and priced hosted web search tools are supported")
		}
	}
	return tools, nil
}

func validateResponsesToolPolicy(
	state *State,
	raw map[string]json.RawMessage,
	validateNonempty func([]schemas.ResponsesTool) error,
) error {
	tools, err := parseResponsesTools(state, raw["tools"])
	if err != nil {
		return err
	}
	if len(tools) == 0 {
		if _, ok := raw["max_tool_calls"]; ok {
			return invalidRequest("max_tool_calls requires supported tools")
		}
	} else if err := validateNonempty(tools); err != nil {
		return err
	}
	return validateResponsesToolChoice(state, raw["tool_choice"], tools)
}

func validateRawResponsesToolShape(state *State, tool map[string]json.RawMessage, index int) (schemas.ResponsesToolType, string, error) {
	path := fmt.Sprintf("tools[%d]", index)
	toolType := catalog.CanonicalResponsesToolType(rawString(tool["type"]))
	if name, ok := catalog.AnthropicClientToolName(rawString(tool["type"])); ok {
		return toolType, name, validateAnthropicClientTool(tool, path, name)
	}
	switch toolType {
	case schemas.ResponsesToolTypeFunction:
		name, err := validateResponsesFunctionTool(tool, path, false)
		return toolType, name, err
	case schemas.ResponsesToolTypeCustom:
		name, err := validateResponsesCustomTool(tool, path)
		return toolType, name, err
	case schemas.ResponsesToolTypeNamespace:
		name, err := validateResponsesNamespaceTool(tool, path, false)
		return toolType, name, err
	case schemas.ResponsesToolTypeToolSearch:
		return toolType, "", validateResponsesToolSearchTool(tool, path)
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview:
		return toolType, "", validateResponsesWebSearchTool(state, tool, path, toolType)
	case schemas.ResponsesToolTypeWebFetch:
		return toolType, "", validateResponsesWebFetchTool(state, tool, path)
	case schemas.ResponsesToolTypeFileSearch:
		return toolType, "", validateResponsesFileSearchTool(tool, path)
	case schemas.ResponsesToolTypeMCP:
		server, err := validateResponsesMCPTool(state, tool, path)
		return toolType, server.label, err
	case schemas.ResponsesToolTypeShell:
		return toolType, "", validateResponsesShellTool(tool, path)
	case schemas.ResponsesToolTypeCodeInterpreter:
		return toolType, "", validateResponsesCodeInterpreterTool(tool, path)
	case schemas.ResponsesToolTypeImageGeneration:
		return toolType, "", checkInputShape(tool, path, imageGenerationToolShape)
	case schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer:
		return toolType, "", rejectUnsupportedResponsesToolKeys(tool, path, "type")
	default:
		return toolType, "", nil
	}
}

// imageGenerationToolShape lists the settings of image generation. Core rebuilds the tool and would
// drop another key, and OpenAI checks the values, such as sizes, formats and the image models that
// it runs. The mask is an image that the request's attachment checks read (inputfiles.MaskBlock).
var imageGenerationToolShape = inputShape{"type": inputText, "action": inputText, "background": inputText,
	"complexity": inputText, "frame_count": inputInteger, "frame_duration_ms": inputInteger, "input_fidelity": inputText,
	"input_image_mask": inputShape{"image_url": inputText, "file_id": inputText}, "model": inputText,
	"moderation": inputText, "output_compression": inputInteger, "output_format": inputText,
	"partial_images": inputInteger, "quality": inputText, "size": inputText,
	"svg": inputShape{"model": inputText, "reasoning": inputShape{"effort": inputText}}}

// validateAnthropicClientTool checks one of Anthropic's bash and text editor tools. Anthropic
// fixes its name, which joins the names of the request's function tools.
func validateAnthropicClientTool(tool map[string]json.RawMessage, path, name string) error {
	keys := []string{"type", "name", "cache_control"}
	if rawString(tool["type"]) == catalog.AnthropicTextEditorToolType {
		keys = append(keys, "max_characters")
	}
	if err := rejectUnsupportedResponsesToolKeys(tool, path, keys...); err != nil {
		return err
	}
	if declared, _ := rawStringValue(tool["name"]); declared != name {
		return invalidRequest(path + ".name must be " + name)
	}
	if raw, ok := tool["max_characters"]; ok {
		if value, ok := rawIntegerValue(raw); !ok || value < 1 {
			return invalidRequest(path + ".max_characters must be a positive integer")
		}
	}
	return validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control")
}

// takesTypedTool reports whether the deployment takes a tool that OpenAI's models call by its type
// (catalog.ResolvedRequest.TakesTypedTool).
func takesTypedTool(state *State, tool catalog.TypedTool) bool {
	return state != nil && state.Resolution.TakesTypedTool(tool)
}

// typedToolInput refuses an input item of a typed tool that the deployment does not take.
func typedToolInput(state *State, itemType string, tool catalog.TypedTool) error {
	if takesTypedTool(state, tool) {
		return nil
	}
	return invalidRequest(catalog.UnsupportedTypedTool("The input item type "+itemType, tool))
}

// compactionInput refuses an item of OpenAI's compaction on a deployment that does not take it.
func compactionInput(state *State) error {
	if state != nil && state.Resolution.ServesCompaction("input") {
		return nil
	}
	return invalidRequest(catalog.UnsupportedCompaction("input"))
}

// validateResponsesToolSearchTool checks a tool_search tool. OpenAI runs the search over the
// request's deferred tools, or with execution client, the model asks the client, which answers
// with the tools to load. The two produce different reply items, so execution must be one of them.
func validateResponsesToolSearchTool(tool map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "execution", "description", "parameters"); err != nil {
		return err
	}
	if raw := tool["execution"]; rawJSONValueSet(raw) {
		if execution, _ := rawStringValue(raw); execution != "server" && execution != schemas.ToolSearchExecutionClient {
			return invalidRequest(path + ".execution must be server or client")
		}
	}
	if raw := tool["description"]; rawJSONValueSet(raw) {
		if err := validateResponsesToolDescription(raw, path+".description"); err != nil {
			return err
		}
	}
	if raw := tool["parameters"]; rawJSONValueSet(raw) {
		if schema, ok := rawObject(raw); !ok || schema == nil {
			return invalidRequest(path + ".parameters must be an object")
		}
	}
	return nil
}

// validateResponsesShellTool checks a shell tool: one that the client runs, in a local environment
// or where the tool names none, or a hosted shell, which runs in a container that OpenAI makes for
// the request (container_auto) or one that the request names (container_reference). The core's
// typed decode drops keys that it does not know, so this refuses them rather than forward another
// tool, and a key that it knows could name content in the account that no check would see.
func validateResponsesShellTool(tool map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "environment", "allowed_callers"); err != nil {
		return err
	}
	if err := validateDirectCallers(tool["allowed_callers"], path+".allowed_callers"); err != nil {
		return err
	}
	raw, ok := tool["environment"]
	if !ok || !rawJSONValueSet(raw) {
		return nil
	}
	path += ".environment"
	environment, ok := rawObject(raw)
	if !ok {
		return invalidRequest(path + " must be an object")
	}
	switch kind, _ := rawStringValue(environment["type"]); kind {
	case "local":
		if err := rejectUnsupportedResponsesToolKeys(environment, path, "type", "skills"); err != nil {
			return err
		}
	case "container_auto":
		if err := validateContainerOptions(environment, path, "skills"); err != nil {
			return err
		}
	case "container_reference":
		if err := rejectUnsupportedResponsesToolKeys(environment, path, "type", "container_id"); err != nil {
			return err
		}
		_, err := requiredInputString(environment, "container_id", path, false)
		return err
	default:
		return invalidRequest(path + ".type must be local, container_auto or container_reference")
	}
	rawSkills := environment["skills"]
	if !rawJSONValueSet(rawSkills) {
		return nil
	}
	var skills []map[string]json.RawMessage
	if err := sonic.Unmarshal(rawSkills, &skills); err != nil {
		return invalidRequest(path + ".skills must be an array of objects")
	}
	local := rawString(environment["type"]) == "local"
	for index, skill := range skills {
		if err := validateResponsesShellSkill(skill, fmt.Sprintf("%s.skills[%d]", path, index), local); err != nil {
			return err
		}
	}
	return nil
}

// validateResponsesShellSkill checks a skill of a shell: a directory of the client's in a local
// environment, or in a container a skill that the account holds (skill_reference) or a zip archive
// that the request sends (inline).
func validateResponsesShellSkill(skill map[string]json.RawMessage, path string, local bool) error {
	if local {
		if err := rejectUnsupportedResponsesToolKeys(skill, path, "name", "description", "path"); err != nil {
			return err
		}
		return requiredInputStrings(skill, path, "name", "description", "path")
	}
	switch kind, _ := rawStringValue(skill["type"]); kind {
	case "skill_reference":
		if err := rejectUnsupportedResponsesToolKeys(skill, path, "type", "skill_id", "version"); err != nil {
			return err
		}
		if err := optionalInputStrings(skill, path, "version"); err != nil {
			return err
		}
		_, err := requiredInputString(skill, "skill_id", path, false)
		return err
	case "inline":
		if err := rejectUnsupportedResponsesToolKeys(skill, path, "type", "name", "description", "source"); err != nil {
			return err
		}
		source, ok := rawObject(skill["source"])
		if !ok {
			return invalidRequest(path + ".source must be an object")
		}
		if err := rejectUnsupportedResponsesToolKeys(source, path+".source", "type", "media_type", "data"); err != nil {
			return err
		}
		if err := requiredInputStrings(source, path+".source", "type", "media_type", "data"); err != nil {
			return err
		}
		return requiredInputStrings(skill, path, "name", "description")
	default:
		return invalidRequest(path + ".type must be skill_reference or inline")
	}
}

// validateResponsesCodeInterpreterTool checks a code interpreter tool, which runs in a container
// that the request names by its ID or one that OpenAI makes for the request (auto).
func validateResponsesCodeInterpreterTool(tool map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "container", "allowed_callers"); err != nil {
		return err
	}
	if err := validateDirectCallers(tool["allowed_callers"], path+".allowed_callers"); err != nil {
		return err
	}
	path += ".container"
	if id, ok := rawStringValue(tool["container"]); ok {
		if strings.TrimSpace(id) == "" {
			return invalidRequest(path + " must name a container")
		}
		return nil
	}
	container, ok := rawObject(tool["container"])
	if !ok {
		return invalidRequest(path + " must be a container ID or an object")
	}
	if kind, _ := rawStringValue(container["type"]); kind != "auto" {
		return invalidRequest(path + ".type must be auto")
	}
	return validateContainerOptions(container, path)
}

// validateContainerOptions checks the options of a container that OpenAI makes for the request: the
// files that it mounts, its memory and its network policy, and the keys in extra. Each key that the
// gateway does not know could name content in the account that no check would see.
func validateContainerOptions(options map[string]json.RawMessage, path string, extra ...string) error {
	if err := rejectUnsupportedResponsesToolKeys(options, path, append([]string{"type", "file_ids", "memory_limit", "network_policy"}, extra...)...); err != nil {
		return err
	}
	for _, key := range []string{"file_ids", "memory_limit"} {
		kind := inputTexts
		if key == "memory_limit" {
			kind = inputText
		}
		if raw := options[key]; rawJSONValueSet(raw) {
			if err := checkInputKind(raw, path+"."+key, kind); err != nil {
				return err
			}
		}
	}
	raw := options["network_policy"]
	if !rawJSONValueSet(raw) {
		return nil
	}
	path += ".network_policy"
	policy, ok := rawObject(raw)
	if !ok {
		return invalidRequest(path + " must be an object")
	}
	switch kind, _ := rawStringValue(policy["type"]); kind {
	case "disabled":
		return rejectUnsupportedResponsesToolKeys(policy, path, "type")
	case "allowlist":
		return checkInputShape(policy, path, inputShape{"type": inputText, "allowed_domains": inputTexts,
			"domain_secrets": inputObjects{"domain": inputText, "name": inputText, "value": inputText}})
	default:
		return invalidRequest(path + ".type must be disabled or allowlist")
	}
}

// validateDirectCallers accepts allowed_callers that let only the model call the tool. A program
// that the model's code runs can call a tool too, and the reply checks take no such calls.
func validateDirectCallers(raw json.RawMessage, path string) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	var callers []string
	if err := sonic.Unmarshal(raw, &callers); err != nil || len(callers) == 0 {
		return invalidRequest(path + " must list callers")
	}
	for _, caller := range callers {
		if caller != "direct" {
			return invalidRequest(path + " can only be direct; programmatic calls are not supported")
		}
	}
	return nil
}

// validateResponsesNamespaceTool checks a namespace and its tools. A namespace holds only function
// and custom tools, as on OpenAI. The tools of a namespace need different names, so that a call
// names one of them. loaded marks a namespace that a tool_search_output loads.
func validateResponsesNamespaceTool(tool map[string]json.RawMessage, path string, loaded bool) (string, error) {
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "name", "description", "tools"); err != nil {
		return "", err
	}
	name, err := requiredInputString(tool, "name", path, false)
	if err != nil {
		return "", err
	}
	if err := validateResponsesToolDescription(tool["description"], path+".description"); err != nil {
		return "", err
	}
	members, err := rawjson.Array(tool["tools"])
	if err != nil || len(members) == 0 {
		return "", invalidRequest(path + ".tools must be a non-empty array")
	}
	seen := make(map[string]bool, len(members))
	for index, raw := range members {
		memberPath := fmt.Sprintf("%s.tools[%d]", path, index)
		member, err := rawjson.Object(raw)
		if err != nil {
			return "", invalidRequest(memberPath + " must be an object")
		}
		memberType := rawString(member["type"])
		if memberType != "function" && memberType != "custom" {
			return "", invalidRequest(memberPath + ".type must be function or custom")
		}
		if _, ok := member["cache_control"]; ok {
			return "", invalidRequest(memberPath + ".cache_control is not supported")
		}
		var memberName string
		if memberType == "function" {
			memberName, err = validateResponsesFunctionTool(member, memberPath, loaded)
		} else {
			memberName, err = validateResponsesCustomTool(member, memberPath)
		}
		if err != nil {
			return "", err
		}
		if seen[memberName] {
			return "", invalidRequest(memberPath + ".name duplicates another tool in the namespace")
		}
		seen[memberName] = true
	}
	return name, nil
}

// validateResponsesFunctionTool checks a function tool. loaded marks one that a tool_search_output
// loads, which can carry the output_schema that OpenAI's own search returns each function with.
func validateResponsesFunctionTool(tool map[string]json.RawMessage, path string, loaded bool) (string, error) {
	keys := []string{"parameters", "strict", "defer_loading"}
	if loaded {
		keys = append(keys, "output_schema")
	}
	name, err := validateNamedResponsesTool(tool, path, keys...)
	if err != nil {
		return "", err
	}
	// Null parameters are none, as OpenAI reads them (capture openai/bare-functions).
	if parameters := tool["parameters"]; rawJSONValueSet(parameters) {
		var schema map[string]json.RawMessage
		if err := sonic.Unmarshal(parameters, &schema); err != nil {
			return "", invalidRequest(path + ".parameters must be an object")
		}
	}
	if raw := tool["output_schema"]; rawJSONValueSet(raw) {
		if schema, ok := rawObject(raw); !ok || schema == nil {
			return "", invalidRequest(path + ".output_schema must be an object")
		}
	}
	for _, key := range []string{"strict", "defer_loading"} {
		if raw, ok := tool[key]; ok {
			var value bool
			if err := sonic.Unmarshal(raw, &value); err != nil {
				return "", invalidRequest(path + "." + key + " must be a boolean")
			}
		}
	}
	if err := validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control"); err != nil {
		return "", err
	}
	return name, nil
}

func validateResponsesCustomTool(tool map[string]json.RawMessage, path string) (string, error) {
	name, err := validateNamedResponsesTool(tool, path, "format", "defer_loading")
	if err != nil {
		return "", err
	}
	if raw, ok := tool["defer_loading"]; ok {
		var deferred bool
		if err := sonic.Unmarshal(raw, &deferred); err != nil {
			return "", invalidRequest(path + ".defer_loading must be a boolean")
		}
	}
	if formatRaw, ok := tool["format"]; ok {
		format, ok := rawObject(formatRaw)
		if !ok || format == nil {
			return "", invalidRequest(path + ".format must be an object")
		}
		switch rawString(format["type"]) {
		case "text":
			if err := rejectUnsupportedResponsesToolKeys(format, path+".format", "type"); err != nil {
				return "", err
			}
		case "grammar":
			if err := rejectUnsupportedResponsesToolKeys(format, path+".format", "type", "definition", "syntax"); err != nil {
				return "", err
			}
			if err := validateCustomToolGrammar(format, path+".format"); err != nil {
				return "", err
			}
		default:
			return "", invalidRequest(path + ".format.type must be text or grammar")
		}
	}
	if err := validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control"); err != nil {
		return "", err
	}
	return name, nil
}

func validateNamedResponsesTool(tool map[string]json.RawMessage, path string, additionalKeys ...string) (string, error) {
	keys := append([]string{"type", "name", "description", "cache_control"}, additionalKeys...)
	if err := rejectUnsupportedResponsesToolKeys(tool, path, keys...); err != nil {
		return "", err
	}
	name, err := requiredInputString(tool, "name", path, false)
	if err != nil {
		return "", err
	}
	if err := validateName(name, path+".name"); err != nil {
		return "", err
	}
	if err := validateResponsesToolDescription(tool["description"], path+".description"); err != nil {
		return "", err
	}
	return name, nil
}

func validateResponsesWebSearchTool(state *State, tool map[string]json.RawMessage, path string, toolType schemas.ResponsesToolType) error {
	if responsesUsesAnthropicWire(state) {
		if toolType == schemas.ResponsesToolTypeWebSearchPreview {
			return invalidRequest("web_search_preview tools are not supported for Anthropic-format deployments")
		}
		if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "name", "max_uses", "filters", "user_location", "cache_control",
			"external_web_access", "allowed_callers", "response_inclusion"); err != nil {
			return err
		}
		if err := validateClaudeWebToolVersion(tool, path, catalog.HostedToolWebSearch); err != nil {
			return err
		}
		// Claude searches only the live web. Codex asks for cached pages by default, which keep
		// live pages and the instructions they can hold away from the model.
		if access, ok := tool["external_web_access"]; ok && !rawBool(access) {
			return invalidRequest(path + ".external_web_access must be true for Anthropic-format deployments, which search only the live web")
		}
		if err := validateHostedToolName(tool["name"], path+".name", "web_search"); err != nil {
			return err
		}
		if err := validateResponsesHostedToolMaxUses(tool["max_uses"], path+".max_uses"); err != nil {
			return err
		}
		if err := validateResponsesDomainFilters(tool["filters"], path+".filters"); err != nil {
			return err
		}
		if err := validateResponsesUserLocation(tool["user_location"], path+".user_location"); err != nil {
			return err
		}
		return validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control")
	}

	allowed := []string{"type", "search_context_size", "user_location"}
	if toolType == schemas.ResponsesToolTypeWebSearch {
		// Searching only cached pages changes neither the call fee nor the content billed, and a
		// search for images costs what one for text does: the call fee and the content at the
		// model's rates. Its settings choose how many images come back and whether they carry a
		// caption, which changes only that content.
		allowed = append(allowed, "filters", "external_web_access", "search_content_types", "image_settings")
	}
	if err := rejectUnsupportedResponsesToolKeys(tool, path, allowed...); err != nil {
		return err
	}
	if err := validateResponsesSearchContextSize(tool["search_context_size"], path+".search_context_size"); err != nil {
		return err
	}
	if err := validateResponsesUserLocation(tool["user_location"], path+".user_location"); err != nil {
		return err
	}
	if toolType == schemas.ResponsesToolTypeWebSearch {
		if raw := tool["search_content_types"]; rawJSONValueSet(raw) {
			var kinds []string
			if err := sonic.Unmarshal(raw, &kinds); err != nil {
				return invalidRequest(path + ".search_content_types must be an array of text and image")
			}
			for _, kind := range kinds {
				if kind != "text" && kind != "image" {
					return invalidRequest(path + ".search_content_types must be an array of text and image")
				}
			}
		}
		if err := validateResponsesImageSettings(tool["image_settings"], path+".image_settings"); err != nil {
			return err
		}
		return validateResponsesDomainFilters(tool["filters"], path+".filters")
	}
	return nil
}

func validateResponsesImageSettings(raw json.RawMessage, path string) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	settings, ok := rawObject(raw)
	if !ok {
		return invalidRequest(path + " must be an object")
	}
	if err := rejectUnsupportedResponsesToolKeys(settings, path, "max_results", "caption"); err != nil {
		return err
	}
	if count, exists, err := rawInteger(settings["max_results"], path+".max_results"); err != nil {
		return err
	} else if exists && count < 1 {
		return invalidRequest(path + ".max_results must be a positive integer")
	}
	if caption := settings["caption"]; len(caption) > 0 {
		if value := strings.TrimSpace(string(caption)); value != "true" && value != "false" {
			return invalidRequest(path + ".caption must be a boolean")
		}
	}
	return nil
}

// validateClaudeWebToolVersion checks what a Claude web search or web fetch tool takes at its
// version: who may call it, and the settings that later versions added. The model calls the tool
// itself (direct), and from the versions of February 2026 the code that Claude writes may call it
// too, which is their default. Anthropic documents that code execution as free only at those
// versions, and no reply measures a container's hours, so the basic version takes no code caller.
// Web fetch reads past its cache from March 2026 (use_cache), and both tools leave the results
// that code read out of the reply from 18 March 2026 (response_inclusion).
func validateClaudeWebToolVersion(tool map[string]json.RawMessage, path string, hosted catalog.HostedTool) error {
	versions := catalog.ClaudeWebToolVersions[hosted]
	date := catalog.ClaudeWebToolDate(rawString(tool["type"]))
	if raw := tool["allowed_callers"]; rawJSONValueSet(raw) {
		var callers []string
		if err := sonic.Unmarshal(raw, &callers); err != nil || len(callers) == 0 {
			return invalidRequest(path + ".allowed_callers must list callers")
		}
		for _, caller := range callers {
			if caller != "direct" && caller != catalog.ClaudeCodeCaller {
				return invalidRequest(path + ".allowed_callers can list direct and " + catalog.ClaudeCodeCaller)
			}
		}
	}
	// Anthropic runs code execution for the basic version too when the tool names a code caller,
	// and charges for the container's time there, which the gateway does not price.
	if catalog.WebToolLetsCodeCall(tool) && date < catalog.ClaudeWebToolDate(versions[1]) {
		return invalidRequest(path + ".allowed_callers lets code call the tool, which needs " + versions[1] + " or later")
	}
	if raw := tool["use_cache"]; rawJSONValueSet(raw) {
		if date < "20260309" {
			return invalidRequest(path + ".use_cache needs web_fetch_20260309 or later")
		}
		if value := strings.TrimSpace(string(raw)); value != "true" && value != "false" {
			return invalidRequest(path + ".use_cache must be a boolean")
		}
	}
	if raw := tool["response_inclusion"]; rawJSONValueSet(raw) {
		if date < "20260318" {
			return invalidRequest(path + ".response_inclusion needs " + versions[len(versions)-1])
		}
		if value := rawString(raw); value != "full" && value != "excluded" {
			return invalidRequest(path + ".response_inclusion must be full or excluded")
		}
	}
	return nil
}

func validateResponsesWebFetchTool(state *State, tool map[string]json.RawMessage, path string) error {
	if !responsesUsesAnthropicWire(state) {
		return nil
	}
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "name", "max_uses", "max_content_tokens", "filters", "cache_control",
		"allowed_callers", "use_cache", "response_inclusion"); err != nil {
		return err
	}
	if err := validateClaudeWebToolVersion(tool, path, catalog.HostedToolWebFetch); err != nil {
		return err
	}
	if err := validateHostedToolName(tool["name"], path+".name", "web_fetch"); err != nil {
		return err
	}
	if err := validateResponsesHostedToolMaxUses(tool["max_uses"], path+".max_uses"); err != nil {
		return err
	}
	if value, exists, err := rawInteger(tool["max_content_tokens"], path+".max_content_tokens"); err != nil {
		return err
	} else if exists {
		maximum := 0
		if state != nil && state.Resolution != nil {
			maximum = state.Resolution.Deployment.ContextWindowTokens
		}
		if value < 1 || maximum > 0 && value > maximum {
			return invalidRequest(path + ".max_content_tokens is outside the supported range")
		}
	}
	if err := validateResponsesDomainFilters(tool["filters"], path+".filters"); err != nil {
		return err
	}
	return validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control")
}

// validateResponsesFileSearchTool refuses what core would drop from a file_search tool on its way to
// OpenAI: a key that core's type does not hold, at any depth. Core's parse refuses values of the
// wrong kind, an operator that it does not know and filters without their parts, and OpenAI checks
// the values themselves, such as whether the vector stores are in the account and which rankers
// exist.
func validateResponsesFileSearchTool(tool map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedResponsesToolKeys(tool, path, "type", "vector_store_ids", "max_num_results", "ranking_options", "filters"); err != nil {
		return err
	}
	if options, _ := rawObject(tool["ranking_options"]); options != nil {
		if err := rejectUnsupportedResponsesToolKeys(options, path+".ranking_options", "ranker", "score_threshold", "hybrid_search"); err != nil {
			return err
		}
		if hybrid, _ := rawObject(options["hybrid_search"]); hybrid != nil {
			if err := rejectUnsupportedResponsesToolKeys(hybrid, path+".ranking_options.hybrid_search", "embedding_weight", "text_weight"); err != nil {
				return err
			}
		}
	}
	return validateFileSearchFilter(tool["filters"], path+".filters")
}

// validateFileSearchFilter refuses what core would drop from a filter: and and or hold only their
// type and filters, and a comparison only its type, key and value.
func validateFileSearchFilter(raw json.RawMessage, path string) error {
	filter, _ := rawObject(raw)
	if filter == nil {
		return nil
	}
	if kind, _ := rawStringValue(filter["type"]); kind != "and" && kind != "or" {
		return rejectUnsupportedResponsesToolKeys(filter, path, "type", "key", "value")
	}
	if err := rejectUnsupportedResponsesToolKeys(filter, path, "type", "filters"); err != nil {
		return err
	}
	filters, _ := rawjson.Array(filter["filters"])
	for index, nested := range filters {
		if err := validateFileSearchFilter(nested, fmt.Sprintf("%s.filters[%d]", path, index)); err != nil {
			return err
		}
	}
	return nil
}

func validateResponsesToolDescription(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	if _, ok := rawStringValue(raw); !ok {
		return invalidRequest(path + " must be a string")
	}
	return nil
}

func validateResponsesToolCacheControl(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	value, ok := rawObject(raw)
	if !ok || value == nil {
		return invalidRequest(path + " must be an object")
	}
	return nil
}

func validateHostedToolName(raw json.RawMessage, path string, expected string) error {
	if len(raw) == 0 {
		return nil
	}
	name, ok := rawStringValue(raw)
	if !ok || name != expected {
		return invalidRequest(path + " must be " + expected)
	}
	return nil
}

func validateResponsesHostedToolMaxUses(raw json.RawMessage, path string) error {
	value, exists, err := rawInteger(raw, path)
	if err != nil || !exists {
		return err
	}
	if value < 1 || value > maxResponsesToolCalls {
		return invalidRequest(path + " is outside the supported range")
	}
	return nil
}

func validateResponsesSearchContextSize(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	value, ok := rawStringValue(raw)
	if !ok {
		return invalidRequest(path + " must be a string")
	}
	if value != "low" && value != "medium" && value != "high" {
		return invalidRequest(path + " must be low, medium, or high")
	}
	return nil
}

func validateResponsesUserLocation(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	location, ok := rawObject(raw)
	if !ok || location == nil {
		return invalidRequest(path + " must be an object")
	}
	if err := rejectUnsupportedResponsesToolKeys(location, path, "type", "city", "region", "country", "timezone"); err != nil {
		return err
	}
	if rawString(location["type"]) != "approximate" {
		return invalidRequest(path + ".type must be approximate")
	}
	for _, key := range []string{"city", "region", "timezone"} {
		if value, exists := location[key]; exists {
			if text, ok := rawStringValue(value); !ok || !hasNonWhitespace(text) {
				return invalidRequest(path + "." + key + " must be a non-empty string")
			}
		}
	}
	if country, exists := location["country"]; exists {
		value, ok := rawStringValue(country)
		if !ok || len(value) != 2 || !isASCIIAlpha(value[0]) || !isASCIIAlpha(value[1]) {
			return invalidRequest(path + ".country must be a two-letter country code")
		}
	}
	return nil
}

func validateResponsesDomainFilters(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	filters, ok := rawObject(raw)
	if !ok || filters == nil {
		return invalidRequest(path + " must be an object")
	}
	allowed := []string{"allowed_domains", "blocked_domains"}
	if err := rejectUnsupportedResponsesToolKeys(filters, path, allowed...); err != nil {
		return err
	}
	seen := make(map[string]string)
	count := 0
	for _, key := range allowed {
		rawDomains, exists := filters[key]
		if !exists {
			continue
		}
		var domains []string
		if err := sonic.Unmarshal(rawDomains, &domains); err != nil || len(domains) == 0 {
			return invalidRequest(path + "." + key + " must be a non-empty array of domains")
		}
		for _, domain := range domains {
			normalized := strings.ToLower(strings.TrimSpace(domain))
			if !validWebSearchDomain(normalized) {
				return invalidRequest(path + "." + key + " contains an invalid domain")
			}
			if previous, duplicate := seen[normalized]; duplicate {
				return invalidRequest(path + "." + key + " duplicates a domain from " + previous)
			}
			seen[normalized] = key
			count++
		}
	}
	if count == 0 {
		return invalidRequest(path + " must contain a domain list")
	}
	return nil
}

// A filter names a domain, and a name that ends in a number is an IPv4 address
// to browsers, which domain filters do not cover.
func validWebSearchDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		hostEndsInNumber(domain) {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := 0; index < len(label); index++ {
			value := label[index]
			if !isASCIIAlpha(value) && (value < '0' || value > '9') && value != '-' {
				return false
			}
		}
	}
	return true
}

func isASCIIAlpha(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

// rejectUnsupportedResponsesToolKeys names the first unsupported key in sorted order, so a request
// gets the same error every time.
func rejectUnsupportedResponsesToolKeys(object map[string]json.RawMessage, path string, keys ...string) error {
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if !slices.Contains(keys, key) {
			return invalidRequest(path + "." + key + " is not supported")
		}
	}
	return nil
}

func responsesUsesAnthropicWire(state *State) bool {
	return stateUsesClaudeWire(state)
}

// validateResponsesInclude checks include, whose values ask for more in a reply. OpenAI takes each of them
// from a request without the tool that it names, and more than once (capture openai/include-values), and SDKs
// send some of them by themselves, so a deployment refuses only a value whose addition its reply would lack.
// Claude and Gemini always return the sources of a search and the output of code.
func validateResponsesInclude(state *State, raw json.RawMessage) error {
	values, err := validateStringArray(raw, "include", 0)
	if err != nil {
		return err
	}
	claude := responsesUsesAnthropicWire(state)
	for index, value := range values {
		lacks := false
		switch value {
		case "reasoning.encrypted_content", "web_search_call.action.sources", "file_search_call.results", "code_interpreter_call.outputs",
			"computer_call_output.output.image_url", "message.input_image.image_url":
		case schemas.ResponsesIncludeOutputTextLogProbs:
			// The checks of Chat Completions decide on a translated request.
			lacks = claude
		case "web_search_call.results":
			lacks = (claude || state.Resolution.Bridged()) && slices.ContainsFunc(state.Resolution.HostedTools(), func(tool catalog.HostedTool) bool {
				return tool == catalog.HostedToolWebSearch || tool == catalog.HostedToolEnterpriseWebSearch
			})
		default:
			return invalidRequest(fmt.Sprintf("include[%d] is not supported", index))
		}
		if lacks {
			return invalidRequest(fmt.Sprintf("include[%d] is not supported for the selected deployment", index))
		}
	}
	return nil
}

// messagesRequest reports a request that came in on the Messages route. Its Responses form holds
// a few of Anthropic's own fields, which the Responses route does not take.
func messagesRequest(state *State) bool {
	return state != nil && state.Resolution != nil && state.Resolution.Messages
}

// effortSystemMessage reports a Messages request's system message that sets the effort of the
// turns after it (output_config), as Claude Code sends one.
func effortSystemMessage(state *State, item map[string]json.RawMessage) bool {
	return messagesRequest(state) && rawString(item["role"]) == "system" && rawJSONValueSet(item["output_config"])
}

// emptyMessageContent reports content that holds nothing, such as the content of a system message
// that only sets the effort.
func emptyMessageContent(raw json.RawMessage) bool {
	if text, ok := rawStringValue(raw); ok {
		return text == ""
	}
	items, err := rawjson.Array(raw)
	return err == nil && len(items) == 0
}

func validateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	rawType := rawString(tool["type"])
	if rawType == "" {
		return invalidRequest("tools must declare a type")
	}
	if state == nil || state.Resolution == nil {
		return invalidRequest("Only function, custom, and priced hosted web search tools are supported")
	}
	if state.Adapter == nil {
		return invalidRequest("Only function, custom, and priced hosted web search tools are supported")
	}
	return state.Adapter.ValidateRawResponsesToolType(state, tool)
}

// hostedToolOffered refuses a hosted tool that the deployment's route does not run for it, whose
// price and data handling the catalog therefore does not state. Routing already skips such
// deployments, so this guards the adapters.
func hostedToolOffered(state *State, rawTool map[string]json.RawMessage) error {
	tool, hosted := catalog.HostedToolOf(rawTool)
	if !hosted || state == nil || state.Resolution == nil {
		return nil
	}
	if _, ok := state.Resolution.Deployment.HostedTools[tool]; ok {
		return nil
	}
	return unavailableTool(state, string(tool))
}

// unavailableTool refuses a tool that the deployment does not take.
func unavailableTool(state *State, name string) error {
	return invalidRequest(name + " is not available on deployment " + state.Resolution.Deployment.ID + ". Remove the tool or choose another deployment.")
}

// responsesHasHostedTool reports whether a request lists a hosted tool whose calls max_tool_calls
// caps. It caps image generation (capture openai/image-generation) and no call of a hosted shell
// (capture openai/container-tool-calls).
func responsesHasHostedTool(tools []schemas.ResponsesTool) bool {
	for _, tool := range tools {
		switch tool.Type {
		case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch,
			schemas.ResponsesToolTypeMCP, schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeCodeInterpreter,
			schemas.ResponsesToolTypeImageGeneration:
			return true
		}
	}
	return false
}

func responsesHostedToolChoiceAllowsCalls(raw map[string]json.RawMessage) bool {
	if raw == nil {
		return true
	}
	choiceRaw, ok := raw["tool_choice"]
	if !ok || len(choiceRaw) == 0 || string(choiceRaw) == "null" {
		return true
	}
	trimmed := strings.TrimSpace(string(choiceRaw))
	if trimmed == "" {
		return true
	}
	if trimmed[0] == '"' {
		return rawString(choiceRaw) != "none"
	}
	choice, ok := rawObject(choiceRaw)
	if !ok {
		return true
	}
	if rawString(choice["type"]) == "allowed_tools" {
		rawAllowed := choice["tools"]
		var allowed []map[string]json.RawMessage
		if err := sonic.Unmarshal(rawAllowed, &allowed); err != nil {
			return true
		}
		for _, tool := range allowed {
			if catalog.SelectsHostedTool(raw, rawString(tool["type"])) {
				return true
			}
		}
		return false
	}
	return catalog.SelectsHostedTool(raw, rawString(choice["type"]))
}

func validateResponsesToolChoice(state *State, raw json.RawMessage, tools []schemas.ResponsesTool) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if len(tools) == 0 {
		return invalidRequest("tool_choice requires supported tools")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" && trimmed[0] == '"' {
		switch rawString(raw) {
		case "auto", "none", "required":
			return nil
		default:
			return invalidRequest("tool_choice must be auto, none, required, or a supported tool selector")
		}
	}
	choice, ok := rawObject(raw)
	if !ok {
		return invalidRequest("tool_choice must be auto, none, required, or a supported tool selector")
	}
	selectable := selectableResponsesTools(state, tools)
	if rawString(choice["type"]) != "allowed_tools" {
		return selectable.validate(state, choice, "tool_choice")
	}
	if err := rejectUnsupportedResponsesToolKeys(choice, "tool_choice", "type", "mode", "tools"); err != nil {
		return err
	}
	mode, err := requiredInputString(choice, "mode", "tool_choice", false)
	if err != nil {
		return err
	}
	if mode != "auto" && mode != "required" {
		return invalidRequest("tool_choice.mode must be auto or required")
	}
	var allowed []map[string]json.RawMessage
	if err := sonic.Unmarshal(choice["tools"], &allowed); err != nil || len(allowed) == 0 {
		return invalidRequest("tool_choice.tools must list at least one tool")
	}
	for index, selector := range allowed {
		if err := selectable.validate(state, selector, fmt.Sprintf("tool_choice.tools[%d]", index)); err != nil {
			return err
		}
	}
	return nil
}

// selectableTools are the declared tools of a Responses request as tool_choice can select them:
// functions and custom tools by name, MCP servers by label, and every other tool by its type, a web
// tool by the type that the request declares it with.
type selectableTools struct {
	named    map[string]schemas.ResponsesToolType
	servers  map[string]bool
	types    map[schemas.ResponsesToolType]bool
	declared map[string]bool
}

func selectableResponsesTools(state *State, tools []schemas.ResponsesTool) selectableTools {
	selectable := selectableTools{named: responsesNamedTools(tools), servers: map[string]bool{},
		types: map[schemas.ResponsesToolType]bool{}, declared: map[string]bool{}}
	for _, tool := range tools {
		selectable.types[tool.Type] = true
		if tool.Type == schemas.ResponsesToolTypeMCP && tool.ResponsesToolMCP != nil {
			selectable.servers[tool.ResponsesToolMCP.ServerLabel] = true
		}
	}
	if state != nil {
		for _, tool := range state.Resolution.RawTools() {
			selectable.declared[strings.TrimSpace(rawString(tool["type"]))] = true
		}
	}
	return selectable
}

// validate checks a selector: the tool_choice, or an entry of the tools that it allows.
func (t selectableTools) validate(state *State, selector map[string]json.RawMessage, path string) error {
	rawType := rawString(selector["type"])
	toolType, err := validateResponsesToolSelectorType(state, selector)
	if err != nil {
		return err
	}
	switch toolType {
	case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom:
		if err := rejectUnsupportedResponsesToolKeys(selector, path, "type", "name"); err != nil {
			return err
		}
		name := strings.TrimSpace(rawString(selector["name"]))
		if !validName(name) {
			return invalidRequest(path + " must name a " + string(toolType) + " tool")
		}
		if t.named[name] != toolType {
			return invalidRequest(path + " selects an unknown " + string(toolType) + " tool")
		}
		return nil
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch:
		if err := rejectUnsupportedResponsesToolKeys(selector, path, "type"); err != nil {
			return err
		}
		if !t.declared[strings.TrimSpace(rawType)] {
			return invalidRequest(path + " selects an undeclared hosted tool version")
		}
		return nil
	case schemas.ResponsesToolTypeMCP:
		return t.validateMCP(selector, path)
	case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer,
		schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeCodeInterpreter, schemas.ResponsesToolTypeImageGeneration,
		catalog.ResponsesToolTypeEnterpriseWebSearch, catalog.ResponsesToolTypeGoogleMaps, catalog.ResponsesToolTypeVertexAISearch:
		if err := rejectUnsupportedResponsesToolKeys(selector, path, "type"); err != nil {
			return err
		}
		if !t.types[toolType] {
			return invalidRequest(path + " selects an undeclared " + string(toolType) + " tool")
		}
		return nil
	default:
		return invalidRequest(path + " must select a supported tool")
	}
}

// validateMCP checks a selector of a declared MCP server, and optionally of one of its tools by name.
func (t selectableTools) validateMCP(selector map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedResponsesToolKeys(selector, path, "type", "server_label", "name"); err != nil {
		return err
	}
	if label, _ := rawStringValue(selector["server_label"]); label == "" || !t.servers[label] {
		return invalidRequest(path + " selects an undeclared MCP server")
	}
	if raw := selector["name"]; rawJSONValueSet(raw) {
		if name, ok := rawStringValue(raw); !ok || strings.TrimSpace(name) == "" {
			return invalidRequest(path + ".name must name a tool")
		}
	}
	return nil
}

// validateResponsesToolSelectorType checks the type of a tool that tool_choice names or that its
// allowed_tools list. Claude's tool_choice names a client tool or a web tool, and no MCP server
// (capture anthropic/tool-choice). A list for Gemini can hold the tools that it runs itself.
func validateResponsesToolSelectorType(state *State, selector map[string]json.RawMessage) (schemas.ResponsesToolType, error) {
	rawType := strings.TrimSpace(rawString(selector["type"]))
	toolType := catalog.CanonicalResponsesToolType(rawType)
	if hosted, ok := catalog.HostedToolOf(selector); ok && stateRunsGemini(state) {
		if _, runs := catalog.GeminiBuiltInTool(hosted); runs {
			return toolType, nil
		}
	}
	if responsesUsesAnthropicWire(state) {
		switch {
		case rawType == "function", toolType == schemas.ResponsesToolTypeWebSearch, toolType == schemas.ResponsesToolTypeWebFetch:
			return toolType, nil
		}
		return toolType, invalidRequest("tool_choice can select only function, web_search and web_fetch tools on Claude")
	}
	switch toolType {
	case schemas.ResponsesToolTypeFunction:
		if rawType == "function" {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeCustom:
		if rawType == "custom" {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeWebSearch:
		if state != nil && state.Resolution != nil && state.Resolution.Provider == schemas.OpenAI && openAIWebSearchToolType(rawType) {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeWebSearchPreview:
		if state != nil && state.Resolution != nil && state.Resolution.Provider == schemas.OpenAI && openAIWebSearchToolType(rawType) {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeMCP:
		if rawType == "mcp" && responsesMCPSupported(state) {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer:
		if tool, typed := catalog.TypedToolOf(selector); typed && takesTypedTool(state, tool) {
			return toolType, nil
		}
	case schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeCodeInterpreter, schemas.ResponsesToolTypeImageGeneration:
		if rawType == string(toolType) && state != nil && state.Resolution != nil && state.Resolution.Provider == schemas.OpenAI {
			return toolType, nil
		}
	}
	return toolType, invalidRequest("tool_choice must select a supported tool")
}

func responsesToolTypeExists(tools []schemas.ResponsesTool, toolType schemas.ResponsesToolType) bool {
	for _, tool := range tools {
		if tool.Type == toolType {
			return true
		}
	}
	return false
}

// responsesNamedTools maps the name of each top-level function or custom tool, including those in
// the namespace functions, to its type. The two types share one name space, so a name finds at most
// one declared tool. tool_choice can name only these tools, as on OpenAI.
func responsesNamedTools(tools []schemas.ResponsesTool) map[string]schemas.ResponsesToolType {
	named := make(map[string]schemas.ResponsesToolType, len(tools))
	for _, tool := range tools {
		switch {
		case tool.Name == nil:
		case tool.Type == schemas.ResponsesToolTypeFunction || tool.Type == schemas.ResponsesToolTypeCustom:
			named[*tool.Name] = tool.Type
		// tool_choice names one of Anthropic's client tools as a function.
		case catalog.CanonicalResponsesToolType(string(tool.Type)) == schemas.ResponsesToolTypeFunction:
			named[*tool.Name] = schemas.ResponsesToolTypeFunction
		case tool.Type == schemas.ResponsesToolTypeNamespace && *tool.Name == providerutils.DefaultToolNamespace && tool.ResponsesToolNamespace != nil:
			for _, member := range tool.ResponsesToolNamespace.Tools {
				if member.Name != nil {
					named[*member.Name] = member.Type
				}
			}
		}
	}
	return named
}

func onlyRawKeys(object map[string]json.RawMessage, keys ...string) bool {
	if len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

type responsesInputValidation struct {
	// calls holds the kind of each client tool call whose output has not come yet, by the call's ID, and
	// early each output that came before its call.
	calls map[string]string
	early map[string]earlyOutput
	// answered holds the IDs of the calls that have their output, true where it came behind the call. Some
	// gateways and servers number the calls of each reply anew, so a later call can take such an ID again
	// (capture openai/repeated-call-ids).
	answered map[string]bool
	// heldCalls reports a request that continues a reply or a conversation that the provider
	// holds, whose outputs can answer calls that only the provider has. The provider matches
	// those itself.
	heldCalls bool
	// hostedShells holds the call IDs of the shell calls that ran in a container, whose outputs
	// OpenAI wrote, as it writes the results of other hosted tools.
	hostedShells map[string]bool
}

type earlyOutput struct{ kind, path string }

// answering reports that a call and its output stand on both sides of the current item, which does not end the
// turn of the call.
func (v *responsesInputValidation) answering() bool {
	return len(v.calls) > 0 || len(v.early) > 0 && !v.heldCalls
}

// call records the client tool call callID of kind.
func (v *responsesInputValidation) call(callID, kind, path string) error {
	_, waits := v.calls[callID]
	free, answered := v.answered[callID]
	output, early := v.early[callID]
	switch {
	case waits || answered && !free:
		return invalidRequest(path + ".call_id duplicates another client tool call that has no output behind it")
	case !early:
		v.calls[callID] = kind
	case output.kind != kind:
		return invalidRequest(path + ".call_id selects a different client tool type")
	default:
		delete(v.early, callID)
		v.answered[callID] = false
	}
	return nil
}

// output records the client's output of the call callID, a call of kind.
func (v *responsesInputValidation) output(callID, kind, path string) error {
	call, waits := v.calls[callID]
	_, early := v.early[callID]
	_, answered := v.answered[callID]
	switch {
	case early || answered && !waits:
		return invalidRequest(path + ".call_id duplicates a client tool output")
	case !waits:
		v.early[callID] = earlyOutput{kind: kind, path: path}
	case call != kind:
		return invalidRequest(path + ".call_id selects a different client tool type")
	default:
		delete(v.calls, callID)
		v.answered[callID] = true
	}
	return nil
}

func validateResponsesInput(state *State, raw json.RawMessage) error {
	if len(raw) == 0 {
		return invalidRequest("input is required")
	}
	trimmed := bytes.TrimSpace(raw)
	// The providers read an empty text here as a missing input, and one in a message as a message that says
	// nothing (capture openai/blank-messages).
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return invalidRequest("input must be a non-empty string or array")
	}
	if trimmed[0] == '"' {
		if _, ok := rawjson.String(raw); !ok {
			return invalidRequest("input must be a string or array")
		}
		return rejectBlankClaudeMessage(state, string(schemas.ResponsesInputMessageRoleUser), raw, "input")
	}
	if trimmed[0] != '[' {
		return invalidRequest("input must be a string or array")
	}
	items, err := rawjson.Array(raw)
	if err != nil {
		return invalidRequest("input must be a string or array")
	}
	if len(items) == 0 {
		return invalidRequest("input must contain at least one item")
	}
	validation := responsesInputValidation{
		calls:        make(map[string]string),
		early:        make(map[string]earlyOutput),
		answered:     make(map[string]bool),
		hostedShells: make(map[string]bool),
		heldCalls:    state != nil && state.Resolution.ProviderState().Held != "",
	}
	var turn inputTurn
	for index, itemRaw := range items {
		path := fmt.Sprintf("input[%d]", index)
		item, err := rawjson.Object(itemRaw)
		if err != nil {
			return invalidRequest(path + " must be an object")
		}
		itemType := rawString(item["type"])
		role := rawString(item["role"])
		if rawType, exists := item["type"]; exists {
			value, ok := rawStringValue(rawType)
			if !ok || !hasNonWhitespace(value) {
				return invalidRequest(path + ".type must be a string")
			}
		}
		if messagesRequest(state) && strings.HasSuffix(itemType, "_call") && itemType != "function_call" {
			// A Messages request can mark a hosted tool's call or result as a cache breakpoint.
			delete(item, "cache_control")
		}
		switch itemType {
		case "", "message":
			if err := validateResponsesMessageInput(state, item, path); err != nil {
				return err
			}
			switch {
			case validation.answering():
			case role == "assistant":
				turn.output()
			default:
				turn.message()
			}
			if responsesUsesAnthropicWire(state) && index == len(items)-1 && role == "assistant" {
				if err := rejectTrailingAssistantWhitespace(item["content"], path+".content"); err != nil {
					return err
				}
			}
		case string(schemas.ResponsesMessageTypeAgentMessage):
			if err := validateResponsesAgentMessageInput(state, item, path); err != nil {
				return err
			}
			if !validation.answering() {
				turn.message()
			}
		case "function_call":
			if err := validateResponsesToolCallInput(state, item, path, "function", &validation); err != nil {
				return err
			}
			turn.call()
		case "function_call_output":
			if err := validateResponsesToolCallOutputInput(state, item, path, "function", &validation); err != nil {
				return err
			}
			switch callID := rawString(item["call_id"]); {
			case callID != "":
				turn.result(callID)
			case !validation.answering():
				// No call asked for the output, so it is news to the model, as a message is.
				turn.message()
			}
		case "custom_tool_call":
			if !takesCustomTools(state) {
				return invalidRequest(path + ": " + customToolsUnsupported)
			}
			if err := validateResponsesToolCallInput(state, item, path, "custom", &validation); err != nil {
				return err
			}
			turn.call()
		case "custom_tool_call_output":
			if !takesCustomTools(state) {
				return invalidRequest(path + ": " + customToolsUnsupported)
			}
			if err := validateResponsesToolCallOutputInput(state, item, path, "custom", &validation); err != nil {
				return err
			}
			turn.result(rawString(item["call_id"]))
		case "shell_call", "apply_patch_call":
			// A deployment that does not read a hosted shell's steps never gets them, as with other
			// hosted tools (catalog.ResolvedRequest.KeepReadableHistory).
			tool, client := catalog.TypedToolOf(item)
			if client {
				if err := typedToolInput(state, itemType, tool); err != nil {
					return err
				}
			}
			hosted := !client
			if err := validateResponsesLocalToolCallInput(item, path, itemType, hosted, &validation); err != nil {
				return err
			}
			turn.call()
		case "shell_call_output", "apply_patch_call_output":
			hosted := itemType == "shell_call_output" && validation.hostedShells[rawString(item["call_id"])]
			if !hosted {
				tool := catalog.ShellTool
				if itemType == "apply_patch_call_output" {
					tool = catalog.ApplyPatchTool
				}
				if err := typedToolInput(state, itemType, tool); err != nil {
					return err
				}
			}
			if err := validateResponsesLocalToolOutputInput(item, path, itemType, hosted, &validation); err != nil {
				return err
			}
			if hosted {
				turn.call()
			} else {
				turn.result(rawString(item["call_id"]))
			}
		case "computer_call":
			if err := typedToolInput(state, itemType, catalog.ComputerTool); err != nil {
				return err
			}
			if err := validateResponsesComputerCallInput(item, path, &validation); err != nil {
				return err
			}
			turn.call()
		case "computer_call_output":
			if err := typedToolInput(state, itemType, catalog.ComputerTool); err != nil {
				return err
			}
			if err := validateResponsesComputerOutputInput(state, item, path, &validation); err != nil {
				return err
			}
			turn.result(rawString(item["call_id"]))
		case "reasoning":
			if err := validateResponsesReasoningInput(item, path); err != nil {
				return err
			}
			if !validation.answering() {
				turn.output()
			}
		case "mcp_list_tools", "mcp_call", "mcp_approval_request", "mcp_approval_response":
			if !responsesMCPSupported(state) {
				return invalidRequest(itemType + " input items are supported only on deployments that run remote MCP tools")
			}
			if err := validateResponsesMCPInput(item, path, itemType, stateUsesClaudeWire(state)); err != nil {
				return err
			}
			if itemType == "mcp_approval_response" {
				// An approval answers the model as a client tool result does.
				turn.result(rawString(item["approval_request_id"]))
			} else {
				turn.call()
			}
		case "web_search_call", "web_fetch_call", "file_search_call":
			if err := validateResponsesHostedCallInput(item, path, itemType); err != nil {
				return err
			}
			turn.call()
		case "code_interpreter_call":
			shape := codeInterpreterCallShape
			if rawJSONValueSet(item["code_execution_tool_name"]) {
				shape = claudeCodeExecutionCallShape
			}
			if err := checkInputShape(item, path, shape); err != nil {
				return err
			}
			if err := validateHostedCallCaller(item, path, "code_execution_caller"); err != nil {
				return err
			}
			turn.call()
		case "image_generation_call":
			// Planning has reduced the call to its type and ID (catalog's keepImageCallIDs), which
			// OpenAI reads the image by from the stored reply.
			if id, ok := rawStringValue(item["id"]); !ok || strings.TrimSpace(id) == "" {
				return invalidRequest(path + ".id is required, because OpenAI reads a generated image by its ID from the stored response. Send an image without one as an input_image.")
			}
			turn.call()
		case "tool_search_call", "tool_search_output":
			tool, _ := catalog.TypedToolOf(item)
			if err := typedToolInput(state, itemType, tool); err != nil {
				return err
			}
			callID, err := validateResponsesToolSearchInput(item, path, itemType, &validation)
			if err != nil {
				return err
			}
			if itemType == "tool_search_output" && callID != "" {
				turn.result(callID)
			} else {
				turn.call()
			}
		case "compaction":
			if err := compactionInput(state); err != nil {
				return err
			}
			if err := validateResponsesCompactionInput(state, item, path); err != nil {
				return err
			}
			turn.output()
		case catalog.CompactionTriggerItem:
			// It asks for a compaction of the input before it. That it comes last is OpenAI's rule.
			if err := compactionInput(state); err != nil {
				return err
			}
			if err := rejectUnsupportedInputKeys(item, path, "type", "id"); err != nil {
				return err
			}
			if err := validateResponsesInputItemIdentity(item, path); err != nil {
				return err
			}
		case "input_text", "input_image", "input_file", "input_audio", "input_video":
			return invalidRequest(path + " is a content part, which goes in a message's content")
		default:
			return invalidRequest(path + ".type is not supported")
		}
	}
	if len(validation.early) > 0 && !validation.heldCalls {
		first := slices.MinFunc(slices.Collect(maps.Values(validation.early)), func(a, b earlyOutput) int { return strings.Compare(a.path, b.path) })
		return invalidRequest(first.path + ".call_id must match a client tool call in the input")
	}
	for _, kind := range validation.calls {
		return invalidRequest(kind + " tool calls require one matching output in the same stateless input")
	}
	if responsesMCPSupported(state) {
		if err := validateResponsesMCPApprovals(raw, state.Resolution.RawTools(), validation.heldCalls); err != nil {
			return err
		}
		if stateUsesClaudeWire(state) {
			if err := validateClaudeMCPCalls(raw, state.Resolution); err != nil {
				return err
			}
		}
	}
	if state != nil {
		state.answeredCallIDs = turn.answered
	}
	return nil
}

func validateResponsesMessageInput(state *State, item map[string]json.RawMessage, path string) error {
	keys := []string{"type", "id", "status", "role", "phase", "content"}
	if effortSystemMessage(state, item) {
		keys = append(keys, "output_config")
		if emptyMessageContent(item["content"]) {
			// The message only sets the effort, so the model reads nothing in it.
			return rejectUnsupportedInputKeys(item, path, keys...)
		}
	}
	if err := rejectUnsupportedInputKeys(item, path, keys...); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	if rawType, exists := item["type"]; exists && rawString(rawType) != "message" {
		return invalidRequest(path + ".type must be message")
	}
	role, ok := rawStringValue(item["role"])
	if !ok {
		return invalidRequest(path + ".role must be a string")
	}
	switch role {
	case "assistant", "developer", "system", "user":
	default:
		return invalidRequest(path + ".role is not supported")
	}
	// OpenAI's newer models label each message of a reply as commentary or the final answer, and a
	// client that sends the reply back keeps the label.
	if raw, ok := item["phase"]; ok {
		if phase, ok := rawStringValue(raw); !ok || role != "assistant" || phase != "commentary" && phase != "final_answer" {
			return invalidRequest(path + ".phase must be commentary or final_answer on an assistant message")
		}
	}
	content, ok := item["content"]
	if !ok {
		return invalidRequest(path + ".content is required")
	}
	if err := validateResponsesMessageContent(state, content, path+".content", role); err != nil {
		return err
	}
	return rejectBlankClaudeMessage(state, role, content, path+".content")
}

// validateResponsesMessageContent checks a message's content: a text, which can be empty, or its parts.
func validateResponsesMessageContent(state *State, raw json.RawMessage, path string, role string) error {
	if _, ok := rawjson.String(raw); ok {
		return nil
	}
	blocks, err := rawjson.Array(raw)
	if err != nil || len(blocks) == 0 {
		return invalidRequest(path + " must be text or a non-empty array of content parts")
	}
	for index, blockRaw := range blocks {
		blockPath := fmt.Sprintf("%s[%d]", path, index)
		block, err := rawjson.Object(blockRaw)
		if err != nil {
			return invalidRequest(blockPath + " must be an object")
		}
		switch rawString(block["type"]) {
		case "input_text":
			if err := rejectUnsupportedInputKeys(block, blockPath, "type", "text", "cache_control", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			if role == "assistant" {
				return invalidRequest(blockPath + ".type must be output_text or refusal for assistant history")
			}
			if _, ok := rawjson.String(block["text"]); !ok {
				return invalidRequest(blockPath + ".text must be a string")
			}
		case "output_text":
			if err := rejectUnsupportedInputKeys(block, blockPath, "type", "text", "annotations", "logprobs", "cache_control", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			if role != "assistant" {
				return invalidRequest(blockPath + ".type is supported only for assistant history")
			}
			if _, ok := rawjson.String(block["text"]); !ok {
				return invalidRequest(blockPath + ".text must be a string")
			}
			if err := validateResponsesOutputAnnotations(state, block["annotations"], blockPath+".annotations"); err != nil {
				return err
			}
			if err := validateResponsesOutputLogProbs(block["logprobs"], blockPath+".logprobs"); err != nil {
				return err
			}
		case "refusal":
			if err := rejectUnsupportedInputKeys(block, blockPath, "type", "refusal"); err != nil {
				return err
			}
			if role != "assistant" {
				return invalidRequest(blockPath + ".type is supported only for assistant history")
			}
			if _, ok := rawjson.String(block["refusal"]); !ok {
				return invalidRequest(blockPath + ".refusal must be a string")
			}
		case "compaction":
			// Claude's summary, which it reads in place of everything before it. It takes one back
			// only beside the edit that writes them (capture anthropic/compaction-block), and no
			// other model takes the edit.
			if err := rejectUnsupportedInputKeys(block, blockPath, "type", "summary", "encrypted_content", "cache_control", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			if role != "assistant" && role != "user" {
				return invalidRequest(blockPath + ".type compaction requires an assistant or user message")
			}
			if state == nil || !anthropicContextManagementUsesCompaction(state.Resolution.RawBody()["context_management"]) {
				return invalidRequest(blockPath + ".type compaction requires context_management with the edit compact_20260112")
			}
			if text, ok := rawStringValue(block["summary"]); !ok || text == "" {
				return invalidRequest(blockPath + ".summary must be a non-empty string")
			}
		// Routing read the input_video parts of the other messages as files (inputfiles.FoldVideos).
		case "input_file", "input_image", "input_audio", "input_video":
			if role != "user" {
				return invalidRequest(blockPath + " attachments require a user message or a tool result")
			}
			if err := validateNativeAttachment(state, block, blockPath, true); err != nil {
				return err
			}
		default:
			return invalidRequest(blockPath + ".type must be input_text, input_image, input_file, input_audio, input_video, output_text or refusal")
		}
	}
	return nil
}

func validateResponsesOutputAnnotations(state *State, raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	var annotations []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &annotations); err != nil || annotations == nil {
		return invalidRequest(path + " must be an array")
	}
	for index, annotation := range annotations {
		annotationPath := fmt.Sprintf("%s[%d]", path, index)
		switch rawString(annotation["type"]) {
		case "file_citation":
			if err := validateResponsesFileCitation(annotation, annotationPath); err != nil {
				return err
			}
			continue
		case "container_file_citation":
			if err := validateResponsesContainerFileCitation(annotation, annotationPath); err != nil {
				return err
			}
			continue
		}
		allowed := []string{"type", "start_index", "end_index", "title", "url"}
		if responsesUsesAnthropicWire(state) {
			allowed = append(allowed, "text", "encrypted_index")
		}
		if err := rejectUnsupportedInputKeys(annotation, annotationPath, allowed...); err != nil {
			return err
		}
		if rawString(annotation["type"]) != "url_citation" {
			return invalidRequest(annotationPath + ".type must be url_citation, file_citation or container_file_citation")
		}
		if err := validateResponsesAnnotationRange(annotation, annotationPath); err != nil {
			return err
		}
		if _, err := requiredInputString(annotation, "url", annotationPath, false); err != nil {
			return err
		}
		if _, err := requiredInputString(annotation, "title", annotationPath, true); err != nil {
			return err
		}
		for _, key := range []string{"text", "encrypted_index"} {
			if value, exists := annotation[key]; exists {
				if _, ok := rawStringValue(value); !ok {
					return invalidRequest(annotationPath + "." + key + " must be a string")
				}
			}
		}
	}
	return nil
}

// validateResponsesContainerFileCitation checks a citation of a file in a container, which code
// interpreter or a hosted shell wrote or read.
func validateResponsesContainerFileCitation(annotation map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(annotation, path, "type", "container_id", "file_id", "filename", "start_index", "end_index"); err != nil {
		return err
	}
	if err := requiredInputStrings(annotation, path, "container_id", "file_id"); err != nil {
		return err
	}
	if _, err := requiredInputString(annotation, "filename", path, true); err != nil {
		return err
	}
	return validateResponsesAnnotationRange(annotation, path)
}

// validateResponsesAnnotationRange checks the place in the text that a citation covers.
func validateResponsesAnnotationRange(annotation map[string]json.RawMessage, path string) error {
	start, startExists, startErr := rawInteger(annotation["start_index"], path+".start_index")
	if startErr != nil || !startExists || start < 0 {
		return invalidRequest(path + ".start_index must be a non-negative integer")
	}
	end, endExists, endErr := rawInteger(annotation["end_index"], path+".end_index")
	if endErr != nil || !endExists || end < start {
		return invalidRequest(path + ".end_index must be an integer at or after start_index")
	}
	return nil
}

// validateResponsesFileCitation checks a citation of a searched file as the gateway's replies give
// it: a file ID, a file name that may be empty and a place in the text.
func validateResponsesFileCitation(annotation map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(annotation, path, "type", "file_id", "filename", "index"); err != nil {
		return err
	}
	if _, err := requiredInputString(annotation, "file_id", path, false); err != nil {
		return err
	}
	if _, err := requiredInputString(annotation, "filename", path, true); err != nil {
		return err
	}
	if index, exists, err := rawInteger(annotation["index"], path+".index"); err != nil || !exists || index < 0 {
		return invalidRequest(path + ".index must be a non-negative integer")
	}
	return nil
}

func validateResponsesOutputLogProbs(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	var entries []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &entries); err != nil || entries == nil {
		return invalidRequest(path + " must be an array")
	}
	for index, entry := range entries {
		if err := validateResponsesOutputLogProb(entry, fmt.Sprintf("%s[%d]", path, index), true); err != nil {
			return err
		}
	}
	return nil
}

func validateResponsesOutputLogProb(entry map[string]json.RawMessage, path string, allowTop bool) error {
	allowed := []string{"token", "logprob", "bytes"}
	if allowTop {
		allowed = append(allowed, "top_logprobs")
	}
	if err := rejectUnsupportedInputKeys(entry, path, allowed...); err != nil {
		return err
	}
	if _, err := requiredInputString(entry, "token", path, true); err != nil {
		return err
	}
	var probability float64
	if value, exists := entry["logprob"]; !exists || sonic.Unmarshal(value, &probability) != nil {
		return invalidRequest(path + ".logprob must be a number")
	}
	if rawBytes, exists := entry["bytes"]; exists && strings.TrimSpace(string(rawBytes)) != "null" {
		var values []int
		if err := sonic.Unmarshal(rawBytes, &values); err != nil {
			return invalidRequest(path + ".bytes must be an array of bytes or null")
		}
		for _, value := range values {
			if value < 0 || value > 255 {
				return invalidRequest(path + ".bytes must contain integers from 0 to 255")
			}
		}
	}
	if !allowTop {
		return nil
	}
	if rawTop, exists := entry["top_logprobs"]; exists && strings.TrimSpace(string(rawTop)) != "null" {
		var top []map[string]json.RawMessage
		if err := sonic.Unmarshal(rawTop, &top); err != nil {
			return invalidRequest(path + ".top_logprobs must be an array or null")
		}
		for index, candidate := range top {
			if err := validateResponsesOutputLogProb(candidate, fmt.Sprintf("%s.top_logprobs[%d]", path, index), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateResponsesToolCallInput(state *State, item map[string]json.RawMessage, path string, kind string, validation *responsesInputValidation) error {
	allowed := []string{"type", "id", "status", "call_id", "name", "namespace"}
	payloadField := "arguments"
	if kind == "custom" {
		payloadField = "input"
	}
	allowed = append(allowed, payloadField)
	if messagesRequest(state) {
		// A Messages request can mark a tool call as a cache breakpoint.
		allowed = append(allowed, "cache_control")
	} else if kind == "function" {
		// A reply names the encrypted arguments of a call here (bindEncryptedArguments).
		allowed = append(allowed, "encrypted_function_args")
	}
	if err := rejectUnsupportedInputKeys(item, path, allowed...); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return err
	}
	if err := validateProviderToolCallID(callID, path+".call_id"); err != nil {
		return err
	}
	// A model can call a tool by another name than any that the request declares, and does not always write
	// its arguments as the JSON object that they should be (catalog.ResolvedRequest.KeepCarriedPreferences).
	if _, err := requiredInputString(item, "name", path, false); err != nil {
		return err
	}
	if _, err := requiredInputString(item, payloadField, path, true); err != nil {
		return err
	}
	return validation.call(callID, kind, path)
}

// validateResponsesAgentMessageInput checks what one of the client's agents wrote to another
// (catalog/agent_messages.go). Only the provider account that encrypted a message reads it, so its
// ciphertext must come back as a reply of that account returned it.
func validateResponsesAgentMessageInput(state *State, item map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "author", "recipient", "content"); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	if err := optionalInputStrings(item, path, "author", "recipient"); err != nil {
		return err
	}
	parts, err := rawjson.Array(item["content"])
	if err != nil || len(parts) == 0 {
		return invalidRequest(path + ".content must be a non-empty array of content parts")
	}
	for index, raw := range parts {
		partPath := fmt.Sprintf("%s.content[%d]", path, index)
		part, err := rawjson.Object(raw)
		if err != nil {
			return invalidRequest(partPath + " must be an object")
		}
		switch rawString(part["type"]) {
		case "input_text":
			if err := rejectUnsupportedInputKeys(part, partPath, "type", "text"); err != nil {
				return err
			}
			if _, ok := rawjson.String(part["text"]); !ok {
				return invalidRequest(partPath + ".text must be a string")
			}
		case catalog.EncryptedPart:
			if err := rejectUnsupportedInputKeys(part, partPath, "type", "encrypted_content"); err != nil {
				return err
			}
			encrypted, err := requiredInputString(part, "encrypted_content", partPath, false)
			if err != nil {
				return err
			}
			if err := state.Resolution.CheckCiphertext(catalog.MessageCiphertext, encrypted, partPath+".encrypted_content"); err != nil {
				return err
			}
		default:
			return invalidRequest(partPath + ".type must be input_text or encrypted_content")
		}
	}
	return rejectBlankClaudeMessage(state, string(schemas.ResponsesInputMessageRoleUser), item["content"], path+".content")
}

// validateResponsesToolSearchInput checks a tool_search_call or tool_search_output that a reply
// returned, or the client's output for its own search, and returns the call ID of a search that the
// client runs. That search's output answers the call, as a client tool result does. OpenAI's own
// search has no call ID and needs no answer.
func validateResponsesToolSearchInput(item map[string]json.RawMessage, path, itemType string, validation *responsesInputValidation) (string, error) {
	payload := "arguments"
	if itemType == "tool_search_output" {
		payload = "tools"
	}
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "status", "call_id", "execution", payload); err != nil {
		return "", err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return "", err
	}
	if itemType == "tool_search_call" {
		if arguments, ok := rawObject(item["arguments"]); !ok || arguments == nil {
			return "", invalidRequest(path + ".arguments must be an object")
		}
	} else if err := validateResponsesLoadedTools(item["tools"], path+".tools"); err != nil {
		return "", err
	}
	execution, _ := rawStringValue(item["execution"])
	switch execution {
	case "server":
		if rawJSONValueSet(item["call_id"]) {
			return "", invalidRequest(path + ".call_id must be null when the provider runs the search")
		}
		return "", nil
	case schemas.ToolSearchExecutionClient:
	default:
		return "", invalidRequest(path + ".execution must be server or client")
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return "", err
	}
	if len(callID) > 64 {
		return "", invalidRequest(path + ".call_id must contain at most 64 bytes")
	}
	record := validation.output
	if itemType == "tool_search_call" {
		record = validation.call
	}
	if err := record(callID, "tool_search", path); err != nil {
		return "", err
	}
	return callID, nil
}

// validateResponsesLoadedTools checks the tools that a tool_search_output loads, which the model
// then calls as it calls the request's own tools: function, custom and namespace tools, checked as
// those are.
func validateResponsesLoadedTools(raw json.RawMessage, path string) error {
	tools, err := rawjson.Array(raw)
	if err != nil {
		return invalidRequest(path + " must be an array")
	}
	for index, rawTool := range tools {
		toolPath := fmt.Sprintf("%s[%d]", path, index)
		tool, err := rawjson.Object(rawTool)
		if err != nil {
			return invalidRequest(toolPath + " must be an object")
		}
		// OpenAI receives the item as the client sends it.
		if _, ok := tool["cache_control"]; ok {
			return invalidRequest(toolPath + ".cache_control is not supported")
		}
		switch rawString(tool["type"]) {
		case "function":
			_, err = validateResponsesFunctionTool(tool, toolPath, true)
		case "custom":
			_, err = validateResponsesCustomTool(tool, toolPath)
		case "namespace":
			_, err = validateResponsesNamespaceTool(tool, toolPath, true)
		default:
			return invalidRequest(toolPath + ".type must be function, custom or namespace")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// codeInterpreterCallShape is a code interpreter call that a reply returned: its code, its container
// and the logs that it wrote. Planning has dropped the images that the code showed (catalog's
// dropCodeImageOutputs), which OpenAI ignores in input.
var codeInterpreterCallShape = inputShape{"type": inputText, "id": inputText, "status": inputText, "code": inputText,
	"container_id": inputText, "outputs": inputObjects{"type": inputText, "logs": inputText, "url": inputText}}

// claudeCodeExecutionCallShape is a call of Claude's code execution that a reply returned, which a
// web search or web fetch let Claude's code call: the code, its container, and what the run
// returned, which is its output, an output that Anthropic encrypted, or an error code.
var claudeCodeExecutionCallShape = inputShape{"type": inputText, "id": inputText, "status": inputText, "call_id": inputText,
	"code": inputText, "container_id": inputText, "outputs": inputObjects{"type": inputText, "logs": inputText},
	"code_execution_tool_name": inputText, "code_execution_input": inputText, "code_execution_result_type": inputText,
	"code_execution_stdout": inputText, "code_execution_stderr": inputText, "code_execution_return_code": inputInteger,
	"code_execution_encrypted_stdout": inputText, "code_execution_error_code": inputText, "code_execution_caller": hostedCallCallerShape,
	"code_execution_files": inputObjects{"file_id": inputText}, "code_execution_container_expires_at": inputText}

// validateResponsesLocalToolCallInput checks a replayed shell_call or apply_patch_call. Each key
// holds the type that OpenAI returns it with; OpenAI decides the rest, such as which statuses and
// operations it takes back. hosted marks a shell call that ran in a container, whose output OpenAI
// wrote, so no client output answers it.
func validateResponsesLocalToolCallInput(item map[string]json.RawMessage, path, itemType string, hosted bool, validation *responsesInputValidation) error {
	payloadKey, kind := "action", "shell"
	allowed := []string{"type", "id", "status", "call_id", "action", "environment"}
	if itemType == "apply_patch_call" {
		payloadKey, kind = "operation", "apply_patch"
		allowed = []string{"type", "id", "status", "call_id", "operation"}
	}
	if err := rejectUnsupportedInputKeys(item, path, allowed...); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return err
	}
	if len(callID) > 64 {
		return invalidRequest(path + ".call_id must contain at most 64 bytes")
	}
	if validation.hostedShells[callID] {
		return invalidRequest(path + ".call_id duplicates another hosted shell call")
	}
	payload, ok := rawObject(item[payloadKey])
	if !ok {
		return invalidRequest(path + "." + payloadKey + " must be an object")
	}
	payloadPath := path + "." + payloadKey
	if kind == "shell" {
		if err := rejectUnsupportedInputKeys(payload, payloadPath, "commands", "timeout_ms", "max_output_length"); err != nil {
			return err
		}
		var commands []string
		if raw, ok := payload["commands"]; !ok || sonic.Unmarshal(raw, &commands) != nil {
			return invalidRequest(payloadPath + ".commands must be an array of strings")
		}
		for _, key := range []string{"timeout_ms", "max_output_length"} {
			if raw, ok := payload[key]; ok {
				if value, ok := rawIntegerValue(raw); !ok || value < 0 {
					return invalidRequest(payloadPath + "." + key + " must be a non-negative integer")
				}
			}
		}
		// A replayed call names the environment that ran it: the client's, or a container.
		if raw, ok := item["environment"]; ok {
			environment, _ := rawObject(raw)
			switch kind := rawString(environment["type"]); {
			case !hosted && kind == "local" && len(environment) == 1:
			case hosted && kind == "container_reference" && len(environment) == 2 && strings.TrimSpace(rawString(environment["container_id"])) != "":
				_, waits := validation.calls[callID]
				if _, answered := validation.answered[callID]; waits || answered {
					return invalidRequest(path + ".call_id duplicates another client tool call")
				}
				validation.hostedShells[callID] = true
				return nil
			default:
				return invalidRequest(path + ".environment must be {\"type\": \"local\"} or a container_reference with a container_id")
			}
		}
	} else {
		if err := rejectUnsupportedInputKeys(payload, payloadPath, "type", "path", "diff"); err != nil {
			return err
		}
		for _, key := range []string{"type", "path"} {
			if _, err := requiredInputString(payload, key, payloadPath, false); err != nil {
				return err
			}
		}
		if raw, ok := payload["diff"]; ok {
			if _, ok := rawStringValue(raw); !ok {
				return invalidRequest(payloadPath + ".diff must be a string")
			}
		}
	}
	return validation.call(callID, kind, path)
}

// validateResponsesLocalToolOutputInput checks the client's result of a shell_call or
// apply_patch_call, or the output that OpenAI wrote for a hosted shell's call.
func validateResponsesLocalToolOutputInput(item map[string]json.RawMessage, path, itemType string, hosted bool, validation *responsesInputValidation) error {
	kind := "shell"
	allowed := []string{"type", "id", "status", "call_id", "output", "max_output_length"}
	if itemType == "apply_patch_call_output" {
		kind = "apply_patch"
		allowed = []string{"type", "id", "status", "call_id", "output"}
	}
	if err := rejectUnsupportedInputKeys(item, path, allowed...); err != nil {
		return err
	}
	if raw, ok := item["id"]; ok {
		if _, err := requiredInputString(map[string]json.RawMessage{"id": raw}, "id", path, false); err != nil {
			return err
		}
	}
	if raw, ok := item["status"]; ok {
		if _, ok := rawStringValue(raw); !ok {
			return invalidRequest(path + ".status must be a string")
		}
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return err
	}
	if !hosted {
		if err := validation.output(callID, kind, path); err != nil {
			return err
		}
	}
	if kind == "apply_patch" {
		if raw, ok := item["output"]; ok {
			if _, ok := rawStringValue(raw); !ok {
				return invalidRequest(path + ".output must be a string")
			}
		}
	} else {
		var outputs []map[string]json.RawMessage
		if raw, ok := item["output"]; !ok || sonic.Unmarshal(raw, &outputs) != nil {
			return invalidRequest(path + ".output must be an array of objects")
		}
		for index, output := range outputs {
			outputPath := fmt.Sprintf("%s.output[%d]", path, index)
			if err := rejectUnsupportedInputKeys(output, outputPath, "stdout", "stderr", "outcome"); err != nil {
				return err
			}
			for _, key := range []string{"stdout", "stderr"} {
				if _, err := requiredInputString(output, key, outputPath, true); err != nil {
					return err
				}
			}
			outcome, ok := rawObject(output["outcome"])
			if !ok {
				return invalidRequest(outputPath + ".outcome must be an object")
			}
			if err := rejectUnsupportedInputKeys(outcome, outputPath+".outcome", "type", "exit_code"); err != nil {
				return err
			}
			if _, err := requiredInputString(outcome, "type", outputPath+".outcome", false); err != nil {
				return err
			}
			if raw, ok := outcome["exit_code"]; ok {
				if _, ok := rawIntegerValue(raw); !ok {
					return invalidRequest(outputPath + ".outcome.exit_code must be an integer")
				}
			}
		}
		if raw, ok := item["max_output_length"]; ok {
			if value, ok := rawIntegerValue(raw); !ok || value < 0 {
				return invalidRequest(path + ".max_output_length must be a non-negative integer")
			}
		}
	}
	return nil
}

// validateResponsesComputerCallInput checks a replayed computer_call. OpenAI decides which actions
// exist and what each holds. A call of the retired preview holds one action, which core replays
// as the list that the computer tool takes.
func validateResponsesComputerCallInput(item map[string]json.RawMessage, path string, validation *responsesInputValidation) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "status", "call_id", "actions", "action", "pending_safety_checks"); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return err
	}
	if len(callID) > 64 {
		return invalidRequest(path + ".call_id must contain at most 64 bytes")
	}
	var actions []map[string]json.RawMessage
	if raw, ok := item["actions"]; ok && sonic.Unmarshal(raw, &actions) != nil {
		return invalidRequest(path + ".actions must be an array of objects")
	}
	for index, action := range actions {
		if err := validateResponsesComputerAction(action, fmt.Sprintf("%s.actions[%d]", path, index)); err != nil {
			return err
		}
	}
	if raw := item["action"]; rawJSONValueSet(raw) {
		action, ok := rawObject(raw)
		if !ok || action == nil {
			return invalidRequest(path + ".action must be an object")
		}
		if err := validateResponsesComputerAction(action, path+".action"); err != nil {
			return err
		}
	}
	if err := validateResponsesSafetyChecks(item["pending_safety_checks"], path+".pending_safety_checks"); err != nil {
		return err
	}
	return validation.call(callID, "computer", path)
}

func validateResponsesComputerAction(action map[string]json.RawMessage, path string) error {
	if action == nil {
		return invalidRequest(path + " must be an object")
	}
	_, err := requiredInputString(action, "type", path, false)
	return err
}

// validateResponsesComputerOutputInput checks the client's answer to a computer_call: a screenshot,
// which gets the checks of an image in a user message.
func validateResponsesComputerOutputInput(state *State, item map[string]json.RawMessage, path string, validation *responsesInputValidation) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "status", "call_id", "output", "acknowledged_safety_checks"); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	callID, err := requiredInputString(item, "call_id", path, false)
	if err != nil {
		return err
	}
	if err := validation.output(callID, "computer", path); err != nil {
		return err
	}
	screenshot, ok := rawObject(item["output"])
	if !ok || screenshot == nil || rawString(screenshot["type"]) != "computer_screenshot" {
		return invalidRequest(path + ".output must be a computer_screenshot")
	}
	if err := validateNativeAttachment(state, screenshot, path+".output", true); err != nil {
		return err
	}
	return validateResponsesSafetyChecks(item["acknowledged_safety_checks"], path+".acknowledged_safety_checks")
}

// validateResponsesSafetyChecks checks the safety checks of a computer call, which OpenAI raises
// and the client acknowledges in its answer by repeating them.
func validateResponsesSafetyChecks(raw json.RawMessage, path string) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	var checks []map[string]json.RawMessage
	if sonic.Unmarshal(raw, &checks) != nil {
		return invalidRequest(path + " must be an array of objects")
	}
	for index, check := range checks {
		checkPath := fmt.Sprintf("%s[%d]", path, index)
		if check == nil {
			return invalidRequest(checkPath + " must be an object")
		}
		if err := rejectUnsupportedInputKeys(check, checkPath, "id", "code", "message"); err != nil {
			return err
		}
		if _, err := requiredInputString(check, "id", checkPath, false); err != nil {
			return err
		}
		for _, key := range []string{"code", "message"} {
			if value := check[key]; rawJSONValueSet(value) {
				if _, ok := rawStringValue(value); !ok {
					return invalidRequest(checkPath + "." + key + " must be a string")
				}
			}
		}
	}
	return nil
}

// responsesCallNamespace reads the namespace of a call to a client tool, which the request's parse
// found to be a string. The namespace functions holds top-level tools, so it reads as none, as an
// empty one does.
func responsesCallNamespace(item map[string]json.RawMessage) string {
	namespace, _ := rawStringValue(item["namespace"])
	if namespace == providerutils.DefaultToolNamespace {
		return ""
	}
	return namespace
}

// validateResponsesToolCallOutputInput checks the output of a client tool. A function's output can name the
// function, and then needs no call: OpenAI takes one that no call asked for, such as a message that Codex
// passes on from another of its threads (capture openai/outputs-without-calls).
func validateResponsesToolCallOutputInput(state *State, item map[string]json.RawMessage, path string, kind string, validation *responsesInputValidation) error {
	keys := []string{"type", "id", "status", "call_id", "output"}
	if kind == "function" {
		keys = append(keys, "name", "namespace")
	}
	if messagesRequest(state) {
		// A Messages request can mark a tool result as a cache breakpoint.
		keys = append(keys, "cache_control")
	}
	if err := rejectUnsupportedInputKeys(item, path, keys...); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	if err := optionalInputStrings(item, path, "name", "namespace"); err != nil {
		return err
	}
	if _, answers := item["call_id"]; answers || kind != "function" {
		callID, err := requiredInputString(item, "call_id", path, false)
		if err != nil {
			return err
		}
		if err := validation.output(callID, kind, path); err != nil {
			return err
		}
	} else if name, _ := rawStringValue(item["name"]); strings.TrimSpace(name) == "" {
		return invalidRequest(path + " needs the call_id of the call that it answers, or the name of its function when no call asked for it")
	}
	if err := validateResponsesToolOutput(state, item["output"], path+".output"); err != nil {
		return err
	}
	return nil
}

// validateResponsesToolOutput checks a tool's output: a string, which may be empty, or the parts
// that OpenAI's Responses API takes there, input_text, input_image, input_file and input_audio. An
// attachment gets the checks of one in a user message, and routing read a video as a file
// (inputfiles.FoldVideos).
func validateResponsesToolOutput(state *State, raw json.RawMessage, path string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return invalidRequest(path + " is required")
	}
	if trimmed[0] != '[' {
		if _, ok := rawStringValue(raw); !ok {
			return invalidRequest(path + " must be a string or an array of input_text, input_image, input_file, input_audio and input_video parts")
		}
		return nil
	}
	parts, err := rawjson.Array(raw)
	if err != nil || len(parts) == 0 {
		return invalidRequest(path + " must be a string or a non-empty array of input_text, input_image, input_file, input_audio and input_video parts")
	}
	for index, partRaw := range parts {
		partPath := fmt.Sprintf("%s[%d]", path, index)
		part, err := rawjson.Object(partRaw)
		if err != nil {
			return invalidRequest(partPath + " must be an object")
		}
		// Claude refuses a cache marker inside a tool result.
		if rawJSONValueSet(part["cache_control"]) {
			return invalidRequest(partPath + ".cache_control is not supported in a tool output")
		}
		switch rawString(part["type"]) {
		case "input_text":
			if err := rejectUnsupportedInputKeys(part, partPath, "type", "text", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			if _, ok := rawStringValue(part["text"]); !ok {
				return invalidRequest(partPath + ".text must be a string")
			}
		case "input_image", "input_file", "input_audio":
			if err := validateNativeAttachment(state, part, partPath, true); err != nil {
				return err
			}
		case "tool_reference":
			// A Messages client's own tool search answers with the deferred tools to load.
			if !messagesRequest(state) {
				return invalidRequest(partPath + ".type must be input_text, input_image, input_file, input_audio or input_video")
			}
			if err := rejectUnsupportedInputKeys(part, partPath, "type", "tool_name"); err != nil {
				return err
			}
		default:
			return invalidRequest(partPath + ".type must be input_text, input_image, input_file, input_audio or input_video")
		}
	}
	return nil
}

// validateResponsesReasoningInput checks a reasoning item that a reply returned. Its encrypted
// content holds OpenAI's encrypted reasoning or a Claude block, and without it, its content holds
// plain reasoning text. An item with neither holds nothing to continue from, such as one whose
// encrypted content a client dropped or a stored reply never had. It also takes the format and
// signature of OpenRouter's items, so that a conversation can move from OpenRouter: a signature
// makes the text of the item's one content block Claude's thinking, and no provider reads a
// format back. The checks are the same on every deployment, and each deployment gets only the
// items that it takes back (catalog.ResolvedRequest.KeepReadableHistory).
func validateResponsesReasoningInput(item map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "status", "summary", "content", "encrypted_content", "format", "signature"); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	if err := optionalInputStrings(item, path, "format"); err != nil {
		return err
	}
	if _, signed := item["signature"]; signed {
		if _, err := requiredInputString(item, "signature", path, false); err != nil {
			return err
		}
		var content []json.RawMessage
		if raw, ok := item["content"]; ok && sonic.Unmarshal(raw, &content) == nil && len(content) > 1 {
			return invalidRequest(path + ".content must hold at most one block when signature is set")
		}
	}
	if raw, ok := item["summary"]; ok {
		if err := validateResponsesReasoningTextBlocks(raw, path+".summary", "summary_text"); err != nil {
			return err
		}
	}
	if raw, ok := item["content"]; ok {
		if err := validateResponsesReasoningTextBlocks(raw, path+".content", "reasoning_text"); err != nil {
			return err
		}
	}
	if rawJSONValueSet(item["encrypted_content"]) {
		encrypted, err := requiredInputString(item, "encrypted_content", path, false)
		if err != nil {
			return err
		}
		// A Claude block and OpenAI's bound encrypted reasoning come back as a reply returned them.
		intact := catalog.IntactEncryptedReasoning(encrypted)
		if anthropicprovider.HoldsThinkingBlock(encrypted) {
			_, intact = anthropicprovider.DecodeThinkingBlock(encrypted)
		}
		if !intact {
			return invalidRequest(path + ".encrypted_content must be sent back unchanged")
		}
		return nil
	}
	return nil
}

func validateResponsesReasoningTextBlocks(raw json.RawMessage, path string, expectedType string) error {
	var blocks []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &blocks); err != nil {
		return invalidRequest(path + " must be an array")
	}
	for index, block := range blocks {
		blockPath := fmt.Sprintf("%s[%d]", path, index)
		if err := rejectUnsupportedInputKeys(block, blockPath, "type", "text"); err != nil {
			return err
		}
		if rawString(block["type"]) != expectedType {
			return invalidRequest(blockPath + ".type must be " + expectedType)
		}
		if _, err := requiredInputString(block, "text", blockPath, true); err != nil {
			return err
		}
	}
	return nil
}

func validateResponsesInputItemIdentity(item map[string]json.RawMessage, path string) error {
	if raw, ok := item["id"]; ok {
		if _, err := requiredInputString(map[string]json.RawMessage{"id": raw}, "id", path, false); err != nil {
			return err
		}
	}
	if raw, ok := item["status"]; ok {
		status, ok := rawStringValue(raw)
		if !ok {
			return invalidRequest(path + ".status must be a string")
		}
		switch status {
		case "completed", "in_progress", "incomplete":
		default:
			return invalidRequest(path + ".status is not supported")
		}
	}
	return nil
}

// customToolsUnsupported refuses a custom tool's call or output that a conversation sends back to a
// deployment without custom tools, which routing kept for the request's other tools.
const customToolsUnsupported = "custom tool calls are not supported for the selected deployment"

// takesCustomTools reports whether the deployment takes custom tools and their calls itself.
func takesCustomTools(state *State) bool {
	return state != nil && state.Resolution != nil && state.Resolution.Deployment.Capabilities.CustomTools
}
