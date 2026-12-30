package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// Every model that calls functions takes a request's functions and custom tools. Any other tool belongs to some
// providers: one that the provider runs, one that its models know by the type alone, or one that the gateway does not
// know. Another provider refuses the type, or runs something else under it.
//
// So a deployment gets such a tool as the client wrote it, but for the version in the name of one of Claude's, or not
// at all. The deployments that take every tool of a request serve it. When none of them can, those that lack the
// fewest serve it without the tools that they lack: the model may leave a tool unused, so every client reads a reply
// without its calls. Bifrost, LiteLLM, agentgateway, AxonHub and the AI SDK leave a tool out too. A tool_choice that
// asks for a missing tool refuses the request, because no reply could hold what it asks for. The record of a call
// names the loss (tools in policy.RequestParams), and a policy can refuse it (routing.dropParameters).

// toolNeed is what a tool needs of a deployment.
type toolNeed struct {
	kind schemas.ResponsesToolType
	// hosted is the tool that the provider runs, or empty for one that the client runs.
	hosted HostedTool
	// version is the version of one of Claude's tools that the request names. Another model runs its own tool of that
	// kind, as a Messages request can name none of them without a version.
	version string
	// wires are those that have a place for every limit that the request sets on the tool.
	wires [toolWires]bool
	// code says that Claude's code may call the tool, which runs code execution beside it, programs that only the
	// model's programs may, and pinned that the request fixes an MCP server's tools (ClaudeMCPToolListingVersion).
	// enterprise says that the request lists Gemini's enterprise search beside this one, unnamed that an image
	// generation names no model, nested that a tool of an unknown type stands in a namespace, strange that a limit of
	// the tool holds a word that the gateway does not know, and waits that Claude calls it while other tools still run
	// (AnthropicWaitToolType).
	code, programs, pinned, enterprise, unnamed, nested, strange, waits bool
}

// native reports whether only the provider whose interface the request uses may know the tool as the client wrote it.
func (n toolNeed) native() bool { return n.kind == schemas.ResponsesToolTypeAsWritten || n.strange }

// everyWire holds what sets no limit.
var everyWire = [toolWires]bool{true, true, true}

// chatSearchOptions is the field of a Chat Completions request that stands for a search tool.
const chatSearchOptions = "web_search_options"

// takesTool reports whether the deployment gets a tool with these needs as the client wrote it.
func (d *Deployment) takesTool(need toolNeed, provider schemas.ModelProvider, route Route, messages bool) bool {
	wire := d.toolWire()
	if !need.wires[wire] || need.programs && !d.runsPrograms() || need.native() && !d.takesNative(route, messages) {
		return false
	}
	switch need.kind {
	case schemas.ResponsesToolTypeAsWritten:
		return !need.nested || !d.flattensNamespaces() // Only a function has a flat name.
	case chatSearchOptions:
		return ChatSearchMeter(d.Pricing) != "" && !d.bridges(route)
	case schemas.ResponsesToolTypeFunction:
		// Anthropic's own client tools.
		return wire == toolWireClaude && (!need.waits || d.Capabilities.AsyncTools)
	case schemas.ResponsesToolTypeProgrammaticToolCalling:
		return d.runsPrograms()
	case schemas.ResponsesToolTypeToolSearch:
		return d.Capabilities.ToolSearch && (need.hosted == "" || runsToolSearch(provider, wire == toolWireClaude))
	case schemas.ResponsesToolTypeVideoRead:
		return d.Capabilities.VideoRead
	case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer:
		if need.hosted == "" {
			// OpenAI's models call them as they call a function.
			at := providerRoutes[d.RouteID]
			return d.speaksOpenAIResponses(route) && d.Capabilities.FunctionCalling &&
				openaiprovider.ServesToolType(need.kind, cmp.Or(at.cloud, at.coreProvider()), d.ModelID)
		}
	}
	offer, offered := d.HostedTools[need.hosted]
	if !offered || need.pinned && !offer.RunsMCPToolListing() {
		return false
	}
	if _, runsCode := d.HostedTools[HostedToolCodeInterpreter]; wire == toolWireClaude &&
		(need.version != "" && !slices.Contains(offer.Versions, need.version) || need.code && !runsCode) {
		return false
	}
	// Azure makes images with a deployment of the customer's own, which the tool has to name.
	if need.unnamed && provider == schemas.Azure {
		return false
	}
	// Google calls a search of either by one name (capture google-cloud/generate-content-tool-combination), so no
	// reply says what each cost.
	_, other := d.HostedTools[HostedToolEnterpriseWebSearch]
	return !need.enterprise || !other
}

// toolSettings are the settings that a wire has, beside their type, of the tools whose settings the wires do not
// share. external_web_access is one of every wire, because a search that stays off the web is a tool of its own
// (HostedToolWebSearchCached).
var toolSettings = [toolWires]map[HostedTool][]string{
	toolWireOpenAI: {
		HostedToolWebSearch: {"search_context_size", "user_location", "filters", "external_web_access", "search_content_types", "image_settings"},
	},
	toolWireClaude: {
		HostedToolWebSearch:       {"max_uses", "filters", "user_location", "allowed_callers", "response_inclusion", "external_web_access"},
		HostedToolWebFetch:        {"max_uses", "max_content_tokens", "filters", "allowed_callers", "use_cache", "response_inclusion", "citations"},
		HostedToolCodeInterpreter: {"container"},
		// A Messages request keeps the settings of its own toolset.
		HostedToolMCP: {"server_label", "server_url", "authorization", "allowed_tools", "require_approval", "defer_loading", "default_config", "tool_configs", "pinned_tools"},
		// Claude knows its own tool search and takes no description of it.
		HostedToolToolSearch: {"execution"},
	},
	toolWireGemini: {
		HostedToolWebSearch:       {"external_web_access"},
		HostedToolWebFetch:        {},
		HostedToolCodeInterpreter: {"container"},
		HostedToolFileSearch:      {"vector_store_ids", "max_num_results", "filters"},
	},
}

// toolLimits are the settings that say what a tool may reach, and for whom. Without one the tool could do what the client
// ruled out, so a deployment whose wire has no place for one does not get the tool. Every other setting tunes the tool,
// which goes without it (tuningLost). So does one that says how often the tool runs or how much it reads (max_uses,
// max_content_tokens and the request's max_tool_calls): every provider ends its own loop, Anthropic's after ten calls,
// and a model that lost its search would answer without one.
var toolLimits = []string{"allowed_callers", "connector_id", "container", "filters", "headers", "tunnel_id"}

// hasSetting reports whether the wire has a place for a setting of a tool.
func (w toolWire) hasSetting(hosted HostedTool, name string) bool {
	settings, own := toolSettings[w][hosted]
	return !own || slices.Contains(settings, name)
}

// holdsLimits reports whether the wire has a place for every limit that the request sets on a tool.
func (w toolWire) holdsLimits(hosted HostedTool, tool map[string]json.RawMessage) bool {
	for _, name := range toolLimits {
		if !rawJSONValueSet(tool[name]) || w.hasSetting(hosted, name) {
			continue
		}
		// The model itself calls every tool, which is all that this list may say.
		if callers, _ := rawStringListValue(tool[name]); name != "allowed_callers" || !slices.Equal(callers, []string{callerModel}) {
			return false
		}
	}
	switch {
	case hosted == HostedToolMCP && w == toolWireClaude:
		// Claude's connector runs each call without asking, and takes the names of a server's tools alone.
		return rawStringValue(tool["require_approval"]) == "never" && rawjson.Kind(tool["allowed_tools"]) != '{'
	case hosted == HostedToolMCP:
		return listsServerTools(tool)
	case hosted == HostedToolCodeInterpreter:
		return w.holdsContainer(tool["container"])
	}
	return true
}

// listsServerTools reports whether a list of the tools that a server may run, which is all that OpenAI's interface has
// (allowed_tools), says what the toolset of a Messages request does. No list rules single tools out, and an empty one lets
// every tool run.
func listsServerTools(toolset map[string]json.RawMessage) bool {
	if gjson.GetBytes(toolset["default_config"], "enabled").Raw == "false" {
		names, _ := rawStringListValue(toolset["allowed_tools"])
		return len(names) > 0
	}
	configs, _ := rawObjectValue(toolset["tool_configs"])
	for _, config := range configs {
		if gjson.GetBytes(config, "enabled").Raw == "false" {
			return false
		}
	}
	return true
}

// holdsContainer reports whether the wire runs code in the container that a request asks for. A container has the ID of
// the provider that made it. Claude's containers and Gemini's sandbox take no files and reach no network.
func (w toolWire) holdsContainer(container json.RawMessage) bool {
	if id := rawStringValue(container); id != "" {
		return w != toolWireGemini && strings.HasPrefix(id, claudeContainerID) == (w == toolWireClaude)
	}
	options, object := rawObjectValue(container)
	files, _ := rawjson.Array(options["file_ids"])
	network, _ := rawObjectValue(options["network_policy"])
	reach := rawStringValue(network["type"])
	return w == toolWireOpenAI || (object || !rawJSONValueSet(container)) && len(files) == 0 && (reach == "" || reach == "disabled")
}

// tuningLost lists, for each wire, the settings of a request's tools that it has no place for and that only tune the
// tools, as paths. Of a function's, only Claude reads examples of its input.
func tuningLost(raw json.RawMessage) (lost [toolWires]unknownFields) {
	tools, _ := splitTools(raw)
	lone := loneToolCap(tools)
	for _, tool := range tools {
		hosted, runs := HostedToolOf(tool)
		if !runs {
			if examples, _ := rawjson.Array(tool["input_examples"]); len(examples) > 0 && rawStringValue(tool["type"]) == "function" {
				lost[toolWireOpenAI].add("tools.input_examples")
				lost[toolWireGemini].add("tools.input_examples")
			}
			continue
		}
		for wire := range toolWires {
			for _, name := range slices.Sorted(maps.Keys(tool)) {
				if name == "max_uses" && lone != nil && wire == toolWireOpenAI {
					continue // The cap of the request holds it (capLoneTool).
				}
				if rawJSONValueSet(tool[name]) && !wire.hasSetting(hosted, name) && !slices.Contains(toolLimits, name) &&
					!slices.Contains([]string{"type", "name", "cache_control", asWrittenField}, name) {
					lost[wire].add("tools." + name)
				}
			}
			if options, _ := rawObjectValue(tool["container"]); wire != toolWireOpenAI && rawJSONValueSet(options["memory_limit"]) {
				lost[wire].add("tools.container.memory_limit")
			}
		}
	}
	return lost
}

// loneToolCap is the max_uses of the only tool whose calls the provider runs, or nil. A cap on the calls of the whole
// request holds that tool to it too.
func loneToolCap(tools []map[string]json.RawMessage) json.RawMessage {
	var lone map[string]json.RawMessage
	for _, tool := range tools {
		switch hosted, runs := HostedToolOf(tool); {
		case !runs || hosted == HostedToolToolSearch || hosted == HostedToolPrograms:
		case lone != nil:
			return nil
		default:
			lone = tool
		}
	}
	if uses := lone["max_uses"]; rawJSONValueSet(uses) {
		return uses
	}
	return nil
}

// losesCallCap reports whether the provider runs a tool of the request without regard to max_tool_calls. OpenAI's
// interface takes the field. Claude caps each web tool by itself (capture anthropic/web-search-and-fetch), so one cap
// on two of them lets twice the calls run, and neither its MCP connector nor its code execution takes a cap. Gemini has
// none.
func (r *ResolvedRequest) losesCallCap() bool {
	run := slices.DeleteFunc(slices.Clone(r.tools.listed), func(tool HostedTool) bool { return tool == HostedToolToolSearch || tool == HostedToolPrograms })
	switch wire := r.Deployment.toolWire(); {
	case wire == toolWireOpenAI || len(run) == 0:
		return false
	case wire == toolWireClaude:
		return len(run) > 1 || run[0] != HostedToolWebSearch && run[0] != HostedToolWebFetch
	}
	return true
}

// capLoneTool writes the cap of the request's only hosted tool as the cap of the request, which is the one that OpenAI's
// interface has.
func (r *ResolvedRequest) capLoneTool() {
	if r.responses == nil || r.Bridged() || r.Deployment.toolWire() != toolWireOpenAI {
		return
	}
	uses, set := rawIntValue(loneToolCap(r.pricing.RawTools))
	if most := r.responses.MaxToolCalls; set && (most == nil || *most > uses) {
		r.responses.MaxToolCalls, r.pricing.RawBody["max_tool_calls"] = &uses, json.RawMessage(strconv.Itoa(uses))
	}
}

// builtInTools are the tools of a request that not every deployment takes.
type builtInTools struct {
	list []builtInTool
	// needs are the different needs of these tools, and askedBy names the part of the request that cannot go without
	// one, or is empty.
	needs   []toolNeed
	askedBy []string
}

type builtInTool struct {
	toolSlot
	// name is the tool's type as errors, simulations and dry runs name it, and need the index of what it needs.
	name string
	need int
}

func (t *builtInTools) add(need toolNeed, askedBy string) int {
	index := slices.Index(t.needs, need)
	if index < 0 {
		index = len(t.needs)
		t.needs, t.askedBy = append(t.needs, need), append(t.askedBy, "")
	}
	t.askedBy[index] = cmp.Or(t.askedBy[index], askedBy)
	return index
}

// The needs of what only the provider whose interface the request uses may know, of a function that only the model's
// programs call, of a video in the conversation, and of the search of Chat Completions.
var (
	nativeNeed     = toolNeed{kind: schemas.ResponsesToolTypeAsWritten, wires: everyWire}
	programsNeed   = toolNeed{kind: schemas.ResponsesToolTypeProgrammaticToolCalling, hosted: HostedToolPrograms, wires: everyWire}
	videoNeed      = toolNeed{kind: schemas.ResponsesToolTypeVideoRead, wires: everyWire}
	chatSearchNeed = toolNeed{kind: chatSearchOptions, wires: everyWire}
)

// readBuiltInTools reads the tools of a request that not every deployment takes. The input brings only functions of its
// own (ResponsesLoadedTools).
func readBuiltInTools(route Route, raw map[string]json.RawMessage, input RequestInput) (tools builtInTools) {
	if route == RouteChat {
		if rawJSONValueSet(raw[chatSearchOptions]) {
			tools.list = []builtInTool{{toolSlot{-1, -1}, chatSearchOptions, tools.add(chatSearchNeed, "")}}
		}
		return tools
	}
	// A word that only such a provider may know can also stand in the input, which goes whole or not at all
	// (groupPlanner.plan), in include or in tool_choice.
	if input.unvetted.native != nil {
		tools.add(nativeNeed, "")
	}
	if path := videoIn(raw["input"]); path != "" {
		tools.add(videoNeed, path)
	}
	type listed struct {
		toolSlot
		tool map[string]json.RawMessage
	}
	var others []listed
	hosts := map[HostedTool]bool{}
	list := func(slot toolSlot, tool map[string]json.RawMessage) {
		switch schemas.ResponsesToolType(rawStringValue(tool["type"])) {
		case "": // The check of the tools names it.
		case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom:
			if onlyProgramsCall(tool) {
				tools.add(programsNeed, "allowed_callers")
			}
		default:
			hosted, _ := HostedToolOf(tool)
			hosts[hosted], others = true, append(others, listed{slot, tool})
		}
	}
	for index, entry := range rawjson.Items(raw["tools"]) {
		tool, _ := rawjson.Object(entry)
		if rawStringValue(tool["type"]) != string(schemas.ResponsesToolTypeNamespace) {
			list(toolSlot{index, -1}, tool)
			continue
		}
		for member, entry := range rawjson.Items(tool["tools"]) {
			nested, _ := rawjson.Object(entry)
			list(toolSlot{index, member}, nested)
		}
	}
	stores := 0
	ownContainer := readClaudeContainer(raw[containerField]).sent != nil
	changes, _ := input.messagesContext[toolChangesKey{}].(toolChanges)
	for _, other := range others {
		tool := other.tool
		if written, unknown := toolAsWritten(tool); unknown {
			need := nativeNeed
			need.nested = other.member >= 0
			tools.list = append(tools.list, builtInTool{other.toolSlot, shortened(rawStringValue(written["type"])), tools.add(need, "")})
			continue
		}
		rawType := rawStringValue(tool["type"])
		hosted, _ := HostedToolOf(tool)
		need := toolNeed{
			kind: CanonicalResponsesToolType(rawType), hosted: hosted, code: WebToolLetsCodeCall(tool), programs: onlyProgramsCall(tool),
			pinned:     len(tool["pinned_tools"]) > 0,
			enterprise: hosted == HostedToolWebSearch && hosts[HostedToolEnterpriseWebSearch],
			unnamed:    hosted == HostedToolImageGeneration && rawStringValue(tool["model"]) == "",
			waits:      rawType == AnthropicWaitToolType,
		}
		strange, _ := rawObjectValue(tool[asWrittenField])
		need.strange = slices.ContainsFunc(toolLimits, func(name string) bool { return rawJSONValueSet(strange[name]) && !rawJSONValueSet(tool[name]) })
		name := string(need.kind)
		if ClaudeToolDate(rawType) != "" {
			need.version, name = rawType, rawType
		} else if hosted == "" {
			name = rawType
		}
		for wire := range toolWires {
			need.wires[wire] = wire.holdsLimits(hosted, tool)
		}
		if hosted == HostedToolCodeInterpreter && ownContainer || changes.withdraws(tool) {
			// Only Claude runs code in the container of a Messages request, beside the skills in it, and reads a message
			// that withdraws a tool.
			need.wires[toolWireOpenAI], need.wires[toolWireGemini] = false, false
		}
		if hosted == HostedToolFileSearch {
			// Google runs only the last of several (capture google-ai-studio/generate-content-file-search).
			stores++
			need.wires[toolWireGemini] = need.wires[toolWireGemini] && stores == 1
		}
		askedBy := ""
		if need.waits && holdsResultStatus(raw["input"]) {
			askedBy = "tool_result.status"
		}
		tools.list = append(tools.list, builtInTool{other.toolSlot, name, tools.add(need, askedBy)})
	}
	return tools
}

// videoIn is the path of the first part of an input that only a model with OpenAI's video_read tool reads: a video, or
// a call or a result of the tool.
func videoIn(input json.RawMessage) string {
	if !bytes.Contains(input, []byte(`"input_video_reference"`)) && !bytes.Contains(input, []byte(`"video_read_call`)) &&
		!bytes.Contains(input, []byte(`"video_metadata_call`)) {
		return ""
	}
	for index, entry := range rawjson.Items(input) {
		item, _ := rawjson.Object(entry)
		if kind := rawStringValue(item["type"]); strings.HasPrefix(kind, "video_") {
			return fmt.Sprintf("input[%d]", index)
		}
		for part, entry := range rawjson.Items(item["content"]) {
			if block, _ := rawjson.Object(entry); rawStringValue(block["type"]) == "input_video_reference" {
				return fmt.Sprintf("input[%d].content[%d]", index, part)
			}
		}
	}
	return ""
}
