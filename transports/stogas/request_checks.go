package stogas

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// The gateway refuses a request for four reasons of its own, all of them here or in routing (catalog): it
// could not bill what the request asks for, the request would expose an account or a credential, a policy
// could not read what the model reads, or the interface of a deployment has no place for something that the
// client asked for, so that a reply would lack it without a word. What a request may hold at all is listed
// once (catalog's request_fields.go). Everything else, such as the values of its settings, the order of its
// messages and what a model does with them, is for the provider to say, and the client gets the provider's
// own error.

// ValidateRequest checks a request against the pair that is about to serve it, and gives its typed form the
// history and the preferences that the pair reads.
func ValidateRequest(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	resolution, raw := state.Resolution, state.Resolution.RawBody()
	// Routing gives no managed credential to a request that names state or a file of an account, and this holds
	// it to that.
	if !state.PreparedCredential.UsesBYOK() {
		if err := resolution.ProviderState().ManagedRefusal(); err != nil {
			return err
		}
		if part := resolution.InputFiles().FileID; part != "" {
			return catalog.ManagedFileIDRefusal(part)
		}
	}
	var err error
	if state.Metadata, err = parseMetadata(raw["metadata"], state.MetadataHeader); err != nil {
		return err
	}
	if state.Labels, err = parseLabels(raw["labels"]); err != nil {
		return err
	}
	if err := checkCacheLifetimes(resolution.Route, raw); err != nil {
		return err
	}
	if err := resolution.CheckCiphertexts(); err != nil {
		return err
	}
	if err := checkPlaces(state); err != nil {
		return err
	}
	if err := checkMCP(state); err != nil {
		return err
	}
	state.answeredCallIDs = answeredCalls(resolution.Route, raw)
	// The client's own words about caching count also where the deployment goes without them.
	state.promptCache = gatewayPromptCache(resolution)
	sentNothing := resolution.WithoutInput()
	if err := resolution.KeepReadableHistory(); err != nil {
		return err
	}
	if resolution.WithoutInput() && !sentNothing {
		return invalidRequest("The request holds only earlier output that the selected model does not read. Add a message.")
	}
	resolution.KeepCarriedPreferences()
	if resolution.Bridged() {
		return resolution.Translate()
	}
	return nil
}

// wireState is the state of the request that its provider gets. For a bridged request, it is a state of its
// own that holds the translation, so that a hold reads the provider's interface and changes nothing of the
// client's state.
func wireState(state *State) *State {
	if state == nil || !state.Resolution.Bridged() {
		return state
	}
	pair := state.Pair
	pair.Resolution = state.Resolution.WireView()
	return &State{Pair: pair}
}

func invalidRequest(message string) error {
	return catalog.APIError{StatusCode: http.StatusBadRequest, Type: catalog.ErrorTypeInvalidRequest, Message: message}
}

// noPlace refuses what the deployment's interface cannot carry, at its path in the request.
func noPlace(state *State, path string) error {
	return state.Resolution.Deployment.NoPlace(path)
}

// checkCacheLifetimes keeps the prompt cache entries that a request writes to the kinds and the lifetimes
// that the catalog prices, since another could cost more to write. The provider decides which parts may
// carry a mark and how many it takes.
func checkCacheLifetimes(route catalog.Route, raw map[string]json.RawMessage) error {
	for _, mark := range cacheControls(route, raw) {
		if fields, _ := rawObject(mark.value); rawString(fields["type"]) != "ephemeral" {
			return invalidRequest(mark.path + ".type must be ephemeral")
		} else if !slices.Contains([]string{"", "5m", "1h"}, rawString(fields["ttl"])) {
			return invalidRequest(mark.path + ".ttl must be 5m or 1h")
		}
	}
	if _, err := readPromptCacheBreakpoints(rawPromptContent(route, raw)); err != nil {
		return err
	}
	options, _ := rawObject(raw["prompt_cache_options"])
	if !slices.Contains([]string{"", "implicit", "explicit"}, rawString(options["mode"])) {
		return invalidRequest("prompt_cache_options.mode must be implicit or explicit")
	}
	if ttl := rawString(options["ttl"]); ttl != "" && !validPromptCacheTTL(ttl) {
		return invalidRequest("prompt_cache_options.ttl must be 30m or 12h")
	}
	return nil
}

// carriedToolSettings lists the settings that a wire carries of the hosted tools whose settings the wires do
// not share, beside their type. The name of a tool that the provider runs and a mark for its cache change
// nothing about the reply, so they go without a word where the wire has no place for them.
var carriedToolSettings = struct {
	openAI, claude, gemini map[catalog.HostedTool][]string
}{
	openAI: map[catalog.HostedTool][]string{
		catalog.HostedToolWebSearch: {"search_context_size", "user_location", "filters", "external_web_access", "search_content_types", "image_settings"},
	},
	claude: map[catalog.HostedTool][]string{
		catalog.HostedToolWebSearch: {"max_uses", "filters", "user_location", "allowed_callers", "response_inclusion", "external_web_access"},
		catalog.HostedToolWebFetch:  {"max_uses", "max_content_tokens", "filters", "allowed_callers", "use_cache", "response_inclusion", "citations"},
		// A Messages request keeps the settings of its own toolset.
		catalog.HostedToolMCP: {"server_label", "server_url", "authorization", "allowed_tools", "require_approval", "defer_loading", "default_config", "tool_configs", "pinned_tools"},
		// Claude knows its own tool search and takes no description of it.
		catalog.HostedToolToolSearch: {"execution"},
	},
	gemini: map[catalog.HostedTool][]string{
		catalog.HostedToolWebSearch:       {"external_web_access"},
		catalog.HostedToolWebFetch:        {},
		catalog.HostedToolCodeInterpreter: {"container"},
		catalog.HostedToolFileSearch:      {"vector_store_ids", "max_num_results", "filters"},
	},
}

// checkPlaces refuses what a client asked for and the wire of the deployment has no place for. Core would
// leave it out, and the client would pay for a reply that lacks it. A setting that only tunes the reply goes
// without a word instead (catalog.ResolvedRequest.KeepCarriedPreferences).
func checkPlaces(state *State) error {
	resolution, raw := state.Resolution, state.Resolution.RawBody()
	claude, gemini := stateUsesClaudeWire(state), stateRunsGemini(state)
	carried := carriedToolSettings.openAI
	switch {
	case claude:
		carried = carriedToolSettings.claude
		for _, name := range []string{"logprobs", "top_logprobs"} {
			if rawJSONValueSet(raw[name]) {
				return noPlace(state, name)
			}
		}
		if err := checkClaudeToolChoice(state, raw["tool_choice"]); err != nil {
			return err
		}
		if err := checkClaudeCallCap(state); err != nil {
			return err
		}
	case gemini:
		carried = carriedToolSettings.gemini
	}
	if claude || gemini {
		formats := replyFormats(resolution)
		for _, path := range slices.Sorted(maps.Keys(formats)) {
			// Claude has no JSON mode without a schema.
			if kind := rawString(formats[path]["type"]); kind != "text" && kind != "json_schema" && (claude || kind != "json_object") {
				return catalog.ItemError(noPlace(state, path+".type"))
			}
		}
	}
	// A deployment without namespaces gets their tools one by one, so no list can name a namespace there.
	if choice, _ := rawObject(raw["tool_choice"]); resolution.FlattensNamespaces() {
		for index, entry := range rawjson.Items(choice["tools"]) {
			if tool, _ := rawObject(entry); rawString(tool["type"]) == string(schemas.ResponsesToolTypeNamespace) {
				return noPlace(state, "tool_choice.tools["+strconv.Itoa(index)+"].type")
			}
		}
	}
	if !claude && rawJSONValueSet(raw["stop_sequences"]) {
		return noPlace(state, "stop_sequences")
	}
	// Claude's context edits are an object, and OpenAI's compaction is a list.
	if management := raw["context_management"]; rawJSONValueSet(management) && (rawjson.Kind(management) == '{') != claude {
		return noPlace(state, "context_management")
	}
	if _, compacts := anthropicCompactionTrigger(raw["context_management"]); compacts && resolution.Route == catalog.RouteChat {
		return invalidRequest("context_management.edits[].type compact_20260112 requires the Responses or Messages API, because a Chat Completions reply cannot return the summary to send back")
	}
	if rawJSONValueSet(raw["web_search_options"]) && openAIChatSearchMeter(resolution.Deployment.Pricing) == "" {
		return noPlace(state, "web_search_options")
	}
	if err := checkInclude(state, raw["include"], claude); err != nil {
		return err
	}
	fileSearches := 0
	for index, tool := range resolution.RawTools() {
		path := "tools[" + strconv.Itoa(index) + "]"
		if _, own := catalog.AnthropicClientToolName(rawString(tool["type"])); own && !claude {
			return noPlace(state, path+".type")
		}
		hosted, ok := catalog.HostedToolOf(tool)
		if !ok {
			continue
		}
		if settings, own := carried[hosted]; own {
			for _, name := range slices.Sorted(maps.Keys(tool)) {
				if rawJSONValueSet(tool[name]) && !slices.Contains([]string{"type", "name", "cache_control"}, name) && !slices.Contains(settings, name) {
					return noPlace(state, path+"."+name)
				}
			}
		}
		// Only OpenAI has a search that keeps away from the live web, and the instructions that it can hold from
		// the model.
		if live := tool["external_web_access"]; (claude || gemini) && rawJSONValueSet(live) && !rawBool(live) {
			return noPlace(state, path+".external_web_access")
		}
		if container := tool["container"]; gemini && rawJSONValueSet(container) {
			if options, _ := rawObject(container); len(options) != 1 || rawString(options["type"]) != "auto" {
				return invalidRequest(`Gemini runs code in its own sandbox; set container to {"type":"auto"}`)
			}
		}
		// Google runs only the last of several (capture google-ai-studio/generate-content-file-search).
		if hosted == catalog.HostedToolFileSearch {
			if fileSearches++; gemini && fileSearches > 1 {
				return invalidRequest(path + " is a second file_search, and Gemini runs only one. List every store in the vector_store_ids of one tool")
			}
		}
		// Claude's basic web tools run no code. Asked to, Anthropic would add its code execution, whose
		// container hours no reply measures.
		if version := catalog.ClaudeWebToolDate(rawString(tool["type"])); claude && catalog.WebToolLetsCodeCall(tool) &&
			(version == "" || slices.Index(catalog.ClaudeWebToolVersions[hosted], rawString(tool["type"])) == 0) {
			return invalidRequest(path + ".allowed_callers lets code call the tool, which needs " + catalog.ClaudeWebToolVersions[hosted][1] + " or later")
		}
	}
	// Google calls a search of either by one name (capture google-cloud/generate-content-tool-combination),
	// so no reply says what each cost.
	if hosted := resolution.HostedTools(); gemini && slices.Contains(hosted, catalog.HostedToolWebSearch) && slices.Contains(hosted, catalog.HostedToolEnterpriseWebSearch) {
		return invalidRequest("Use web_search or enterprise_web_search, not both, for Gemini")
	}
	return nil
}

// replyFormats yields each format that a request sets for its reply, by its path: its own and those of its
// configuration updates.
func replyFormats(resolution *catalog.ResolvedRequest) map[string]map[string]json.RawMessage {
	formats := map[string]map[string]json.RawMessage{}
	raw := resolution.RawBody()
	if format, _ := rawObject(raw["response_format"]); format != nil {
		formats["response_format"] = format
	}
	text, _ := rawObject(raw["text"])
	if format, _ := rawObject(text["format"]); format != nil {
		formats["text.format"] = format
	}
	for _, update := range resolution.UpdatedFormats() {
		if format, _ := rawObject(update.Raw); format != nil {
			formats[update.Path] = format
		}
	}
	return formats
}

// checkInclude checks include, whose values ask for more in a reply. OpenAI takes each of them from a request
// without the tool that it names, and more than once (capture openai/include-values), and SDKs send some of
// them by themselves, so a deployment refuses only a value whose addition its reply would lack. Claude and
// Gemini always return the sources of a search, the output of code and what a file search found.
func checkInclude(state *State, raw json.RawMessage, claude bool) error {
	for index, item := range rawjson.Items(raw) {
		path := "include[" + strconv.Itoa(index) + "]"
		switch rawString(item) {
		case schemas.ResponsesIncludeOutputTextLogProbs:
			if claude {
				return noPlace(state, path)
			}
		case "web_search_call.results":
			searches := slices.ContainsFunc(state.Resolution.HostedTools(), func(tool catalog.HostedTool) bool {
				return tool == catalog.HostedToolWebSearch || tool == catalog.HostedToolEnterpriseWebSearch
			})
			if searches && (claude || state.Resolution.Bridged()) {
				return noPlace(state, path)
			}
		}
	}
	return nil
}

// checkClaudeToolChoice refuses a choice that forces a tool that Claude's tool_choice cannot name, because
// core would let the model choose.
func checkClaudeToolChoice(state *State, raw json.RawMessage) error {
	choice, _ := rawObject(raw)
	switch catalog.CanonicalResponsesToolType(rawString(choice["type"])) {
	case "", "allowed_tools", schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebFetch,
		schemas.ResponsesToolTypeToolSearch:
		return nil
	}
	return noPlace(state, "tool_choice.type")
}

// checkClaudeCallCap refuses max_tool_calls where it has nothing to become. Claude caps the calls of each web
// tool by itself (capture anthropic/web-search-and-fetch), so the same cap on two would let twice the calls
// run, and its MCP connector takes no cap at all.
func checkClaudeCallCap(state *State) error {
	resolution := state.Resolution
	if !rawJSONValueSet(resolution.RawBody()["max_tool_calls"]) {
		return nil
	}
	tools := resolution.HostedTools()
	if slices.Contains(tools, catalog.HostedToolMCP) {
		return invalidRequest("max_tool_calls is not supported beside remote MCP tools on Claude, which takes no cap on their calls")
	}
	reached := resolution.ReachedHostedTools()
	if slices.Contains(reached, catalog.HostedToolWebSearch) && slices.Contains(reached, catalog.HostedToolWebFetch) {
		return invalidRequest("max_tool_calls is not supported beside both web_search and web_fetch on Claude, which caps each tool's calls separately. Set max_uses on each tool")
	}
	return nil
}

// checkMCP keeps the remote MCP servers of a request, and the calls that its input makes run, to what the
// request's policies read: the declared tools.
func checkMCP(state *State) error {
	resolution, claude := state.Resolution, stateUsesClaudeWire(state)
	declared := map[string]map[string]json.RawMessage{}
	for index, tool := range resolution.RawTools() {
		if hosted, _ := catalog.HostedToolOf(tool); hosted != catalog.HostedToolMCP {
			continue
		}
		path := "tools[" + strconv.Itoa(index) + "]"
		declared[rawString(tool["server_label"])] = tool
		// A server that a policy cannot name would pass every rule that denies servers by name.
		if slices.Contains(catalog.MCPServerNames(tool), "") {
			return invalidRequest(path + " must name its server by connector_id, tunnel_id, or an https server_url with a plain host and path: " +
				"no user name, space, backslash, dot segment, empty segment or encoded slash")
		}
		approval, _ := rawObject(tool["require_approval"])
		for name, raw := range map[string]json.RawMessage{
			".allowed_tools": tool["allowed_tools"], ".require_approval.always": approval["always"], ".require_approval.never": approval["never"]} {
			if filter, _ := rawObject(raw); filter != nil && claude {
				return noPlace(state, path+name)
			}
		}
		if claude && rawString(tool["require_approval"]) != "never" {
			return invalidRequest(path + ".require_approval must be never, because Claude runs each call without asking")
		}
	}
	return checkMCPCalls(state, declared)
}

// answeredCalls returns the IDs of the client's calls whose results come after the latest output of the model
// in the input, which the request log links to the calls that it recorded.
func answeredCalls(route catalog.Route, raw map[string]json.RawMessage) []string {
	var turn inputTurn
	if route == catalog.RouteChat {
		for _, message := range rawjson.Items(raw["messages"]) {
			switch fields, _ := rawObject(message); rawString(fields["role"]) {
			case "assistant":
				turn.output()
			case "tool":
				turn.result(rawString(fields["tool_call_id"]))
			default:
				turn.message()
			}
		}
		return turn.answered
	}
	// While a call waits for its result, other items belong to its turn.
	waiting := map[string]bool{}
	for _, raw := range rawjson.Items(raw["input"]) {
		item, _ := rawObject(raw)
		callID, kind := rawString(item["call_id"]), rawString(item["type"])
		switch kind {
		case "", "message", "agent_message", "reasoning":
			switch {
			case len(waiting) > 0:
			case kind == "reasoning", rawString(item["role"]) == "assistant":
				turn.output()
			default:
				turn.message()
			}
		case "compaction":
			turn.output()
		case catalog.CompactionTriggerItem:
		case "mcp_approval_response":
			turn.result(rawString(item["approval_request_id"]))
		case "function_call", "custom_tool_call":
			turn.call()
			waiting[callID] = true
		case "function_call_output", "custom_tool_call_output":
			if callID == "" {
				// No call asked for the output, so it is news to the model, as a message is.
				turn.message()
				continue
			}
			turn.result(callID)
			delete(waiting, callID)
		case "shell_call_output", "apply_patch_call_output", "computer_call_output", "tool_search_output":
			if waiting[callID] {
				turn.result(callID)
				delete(waiting, callID)
			} else {
				turn.call()
			}
		default:
			turn.call()
			if callID != "" && (catalog.ClientCallByType(item) || rawString(item["execution"]) == schemas.ToolSearchExecutionClient) {
				waiting[callID] = true
			}
		}
	}
	return turn.answered
}
