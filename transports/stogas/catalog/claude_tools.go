package catalog

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// ClaudeMCPConnectorVersions lists the versions of Claude's MCP connector that the gateway sends,
// oldest first: the anthropic-beta values that name them. From ClaudeMCPToolListingVersion on, a
// reply starts with the tools that each server lists (mcp_tool_listing), a request takes that
// block back, and a toolset can pin its tools, none of which the older version takes (capture
// anthropic/mcp-tool-listing). Reviewed 2026-12-08:
// https://platform.claude.com/docs/en/agents-and-tools/mcp-connector
var ClaudeMCPConnectorVersions = []string{"mcp-client-2025-11-20", ClaudeMCPToolListingVersion}

const ClaudeMCPToolListingVersion = "mcp-client-2026-09-15"

// RunsMCPToolListing reports whether Claude's connector on the offer's route writes and takes
// back the tools that a server lists.
func (o HostedToolOffer) RunsMCPToolListing() bool {
	return slices.Contains(o.Versions, ClaudeMCPToolListingVersion)
}

// ClaudeToolVersions lists the versions of Claude's web search, web fetch and code execution that the
// gateway knows, oldest first. The first is the basic version, which the unversioned name gets. A request
// never runs another version than the one it names, and one that the list lacks is a tool of an unknown
// type (unvetted). Reviewed 2026-12-29:
// https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-search-tool#:~:text=Three%20versions%20of%20the%20web%20search%20tool%20are%20available,
// https://platform.claude.com/docs/en/agents-and-tools/tool-use/web-fetch-tool#:~:text=The%20latest%20web%20fetch%20tool%20version,web_fetch_20260318
// and https://platform.claude.com/docs/en/agents-and-tools/tool-use/code-execution-tool
var ClaudeToolVersions = map[HostedTool][]string{
	HostedToolWebSearch:       {"web_search_20250305", "web_search_20260209", "web_search_20260318"},
	HostedToolWebFetch:        {"web_fetch_20250910", "web_fetch_20260209", "web_fetch_20260309", "web_fetch_20260318"},
	HostedToolCodeInterpreter: {"code_execution_20250825", ClaudeCodeCaller, "code_execution_20260521"},
}

// ClaudeCodeCaller is the caller that a Claude web tool names to let code execution call it.
const ClaudeCodeCaller = "code_execution_20260120"

// claudeCodeCallerDate is the first version date of Claude's web tools that lets code call the
// tool unless the tool says otherwise.
const claudeCodeCallerDate = "20260209"

// ClaudeToolDate is the version date in the type of Claude's web search, web fetch or code execution, such
// as 20260209, or "" for an unversioned name and any other type. OpenAI writes its dates with
// underscores, so its types have none.
func ClaudeToolDate(rawType string) string {
	for _, prefix := range []string{"web_search_", "web_fetch_", "code_execution_"} {
		if date, ok := strings.CutPrefix(rawType, prefix); ok && len(date) == 8 && strings.Trim(date, "0123456789") == "" {
			return date
		}
	}
	return ""
}

// renameClaudeTools writes Claude's web search, web fetch and code execution as another model's own tools: only Claude's
// have a name beside a type with a version, and OpenAI's code interpreter names the container that it makes.
func (r *ResolvedRequest) renameClaudeTools() {
	if r.responses == nil || r.UsesClaudeWire() {
		return
	}
	named := func(tool schemas.ResponsesTool) bool {
		return tool.Name != nil && slices.Contains([]schemas.ResponsesToolType{schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebFetch,
			schemas.ResponsesToolTypeCodeInterpreter}, tool.Type)
	}
	if slices.ContainsFunc(r.responses.Tools, named) {
		tools := slices.Clone(r.responses.Tools)
		for index := range tools {
			if tool := &tools[index]; named(*tool) {
				tool.Name = nil
				if code := tool.ResponsesToolCodeInterpreter; tool.Type == schemas.ResponsesToolTypeCodeInterpreter && (code == nil || code.Container == nil) {
					tool.ResponsesToolCodeInterpreter = &schemas.ResponsesToolCodeInterpreter{Container: map[string]any{"type": "auto"}}
				}
			}
		}
		r.responses.Tools = tools
	}
	if choice := r.responses.ToolChoice; choice != nil && choice.ResponsesToolChoiceStruct != nil {
		if kind := string(choice.ResponsesToolChoiceStruct.Type); ClaudeToolDate(kind) != "" {
			chosen := *choice.ResponsesToolChoiceStruct
			chosen.Type = schemas.ResponsesToolChoiceType(CanonicalResponsesToolType(kind))
			r.responses.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &chosen}
		}
	}
}

// WebToolLetsCodeCall reports whether a web search or web fetch tool lets code that Claude writes
// call it, which Anthropic names dynamic filtering: the tool lists a caller other than direct, or
// it lists none and its version is of February 2026 or later, whose default is code execution.
// Anthropic then adds code execution to the request, whose container keeps what it processed, so
// the request also runs HostedToolCodeInterpreter.
func WebToolLetsCodeCall(tool map[string]json.RawMessage) bool {
	rawType := rawStringValue(tool["type"])
	switch CanonicalResponsesToolType(rawType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebFetch:
	default:
		return false
	}
	if raw := tool["allowed_callers"]; rawJSONValueSet(raw) {
		callers, _ := rawjson.Array(raw)
		return slices.ContainsFunc(callers, func(caller json.RawMessage) bool { return rawStringValue(caller) != callerModel })
	}
	return ClaudeToolDate(rawType) >= claudeCodeCallerDate
}

// Anthropic's bash, text editor and memory tools are functions whose schema Claude already knows. A
// request declares one by its dated type and fixed name, Claude calls it by that name with JSON
// arguments, and the client runs it and returns the result as for any function. These versions
// are the ones that every listed Claude model takes.
//
// A toolset is one entry for many such functions, with which Claude uses the client's computer or
// browser. Each call names the function, such as left_click, and its toolset, which the result repeats
// (capture anthropic/memory-and-toolsets). Only a Messages request holds one, because no other
// interface has a place for the toolset of a call.
//
// Claude calls the wait tool while a call of another tool still runs, whose result says so in its status and
// comes again when the tool is done (capture anthropic/async-tools). Only a Messages request holds one, because
// OpenAI marks the call instead (takesAsyncTools).
const (
	AnthropicBashToolType        = "bash_20250124"
	AnthropicTextEditorToolType  = "text_editor_20250728"
	AnthropicMemoryToolType      = "memory_20250818"
	AnthropicWaitToolType        = "wait_20261101"
	AnthropicComputerToolsetType = "computer_toolset_20260801"
	AnthropicBrowserToolsetType  = "browser_toolset_20260801"
)

// AnthropicClientToolName returns the name that Anthropic fixes for one of its client tools, and for a
// toolset the name that its calls carry.
func AnthropicClientToolName(rawType string) (string, bool) {
	switch strings.TrimSpace(rawType) {
	case AnthropicBashToolType:
		return "bash", true
	case AnthropicTextEditorToolType:
		return "str_replace_based_edit_tool", true
	case AnthropicMemoryToolType:
		return "memory", true
	case AnthropicWaitToolType:
		return "wait", true
	case AnthropicComputerToolsetType:
		return "computer", true
	case AnthropicBrowserToolsetType:
		return "browser", true
	}
	return "", false
}
