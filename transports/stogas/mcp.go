package stogas

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// Remote MCP tools run on the provider's side. OpenAI's Responses API lists a server's tools,
// asks the client to approve a call or makes the call itself, and reports each step as an output
// item that names the server by its label, and Azure's does the same (captures azure/mcp-*). A
// call needs the client's approval unless require_approval says never for its tool, and an
// approved call runs in the next request, which carries the approval.
//
// Anthropic's MCP connector runs each call that Claude makes without asking, and puts the call
// and its result in Claude's message, which core reads as an mcp_call. Beside a call of a client
// tool, Claude defers the MCP call: it runs in the next request, which sends the call back, and
// its result opens the next reply (capture anthropic/mcp-connector).
//
// The gateway checks every MCP item against the declared servers, holds a typical result for
// each listing and call, counts each call as a hosted tool call, and keeps the server's
// credentials out of redaction and exports.

// The keys of OpenAI's mcp tool. connector_id, server_url and tunnel_id name the server, and
// OpenAI checks that exactly one is set.
var mcpToolKeys = []string{
	"type", "server_label", "server_url", "connector_id", "tunnel_id", "server_description",
	"authorization", "headers", "allowed_tools", "allowed_callers", "require_approval", "defer_loading",
}

const maxMCPServerLabelBytes = 256

// mcpServer is one declared MCP tool as the gateway reads it.
type mcpServer struct {
	label string
	// unattended is true when require_approval lets some tool run without the client's approval.
	unattended bool
}

// responsesMCPSupported reports whether the deployment takes remote MCP tools: where the catalog
// offers them on its route, which OpenAI's and Azure's Responses APIs do with the same fields,
// approvals and items, and Claude does where Anthropic runs its MCP connector.
func responsesMCPSupported(state *State) bool {
	if state == nil || state.Resolution == nil {
		return false
	}
	_, offered := state.Resolution.Deployment.HostedTools[catalog.HostedToolMCP]
	return offered
}

// validateResponsesMCPTool reads one MCP tool. The typed decode of the request has already
// checked the type of each field that it keeps, and it drops keys that it does not know, so
// this refuses those keys rather than forward a tool that differs from the one that was sent.
func validateResponsesMCPTool(state *State, tool map[string]json.RawMessage, path string) (mcpServer, error) {
	if stateUsesClaudeWire(state) {
		return validateClaudeMCPTool(state, tool, path)
	}
	if err := rejectUnsupportedResponsesToolKeys(tool, path, mcpToolKeys...); err != nil {
		return mcpServer{}, err
	}
	label, ok := rawStringValue(tool["server_label"])
	if !ok || !validMCPServerLabel(label) {
		return mcpServer{}, invalidRequest(path + ".server_label must name the server in 1 to 256 bytes without spaces at either end")
	}
	// A policy names a server by what the tool sets. A server that it cannot name would pass
	// every rule that denies servers by name.
	if slices.Contains(catalog.MCPServerNames(tool), "") {
		return mcpServer{}, invalidRequest(path + " must name its server by connector_id, tunnel_id, or a server_url with a plain host and path: " +
			"no backslash, dot segment, empty segment or encoded slash")
	}
	if err := validateMCPToolFilter(tool["allowed_tools"], path+".allowed_tools"); err != nil {
		return mcpServer{}, err
	}
	if err := validateDirectCallers(tool["allowed_callers"], path+".allowed_callers"); err != nil {
		return mcpServer{}, err
	}
	if raw := tool["defer_loading"]; rawJSONValueSet(raw) {
		var deferred bool
		if err := sonic.Unmarshal(raw, &deferred); err != nil {
			return mcpServer{}, invalidRequest(path + ".defer_loading must be a boolean")
		}
		// A tool search that loads an MCP server's tools is unreviewed.
		if deferred {
			return mcpServer{}, invalidRequest(path + ".defer_loading is not supported for MCP tools")
		}
	}
	unattended, err := mcpRunsWithoutApproval(tool["require_approval"], path+".require_approval")
	if err != nil {
		return mcpServer{}, err
	}
	return mcpServer{label: label, unattended: unattended}, nil
}

// claudeMCPToolKeys are the keys of a remote MCP tool that Anthropic's MCP connector runs: it takes
// a server's URL, name and authorization token, and which of the server's tools are on.
var claudeMCPToolKeys = []string{"type", "server_label", "server_url", "authorization", "allowed_tools", "require_approval", "cache_control"}

// validateClaudeMCPTool reads a remote MCP tool for Claude. Claude runs each call without asking
// the client, which require_approval must say, and core writes allowed_tools as the toolset's tools
// that are on, so only a list of names says what Claude may call. A Messages request keeps its
// toolset's own settings (default_config and tool_configs), whose deferred loading it refuses.
func validateClaudeMCPTool(state *State, tool map[string]json.RawMessage, path string) (mcpServer, error) {
	keys := claudeMCPToolKeys
	if messagesRequest(state) {
		keys = append(slices.Clone(keys), "default_config", "tool_configs", "pinned_tools")
	}
	if err := rejectUnsupportedResponsesToolKeys(tool, path, keys...); err != nil {
		return mcpServer{}, err
	}
	label, ok := rawStringValue(tool["server_label"])
	if !ok || !validMCPServerLabel(label) {
		return mcpServer{}, invalidRequest(path + ".server_label must name the server in 1 to 256 bytes without spaces at either end")
	}
	if slices.Contains(catalog.MCPServerNames(tool), "") {
		return mcpServer{}, invalidRequest(path + " must name its server by a server_url with a plain host and path: " +
			"no backslash, dot segment, empty segment or encoded slash")
	}
	if setting, _ := rawStringValue(tool["require_approval"]); setting != "never" {
		return mcpServer{}, invalidRequest(path + ".require_approval must be never, because Claude runs each call without asking")
	}
	if raw := tool["allowed_tools"]; rawJSONValueSet(raw) {
		var names []string
		if sonic.Unmarshal(raw, &names) != nil {
			return mcpServer{}, invalidRequest(path + ".allowed_tools must list the names of the tools that Claude may call")
		}
	}
	return mcpServer{label: label, unattended: true}, validateResponsesToolCacheControl(tool["cache_control"], path+".cache_control")
}

func validMCPServerLabel(label string) bool {
	if label == "" || len(label) > maxMCPServerLabelBytes || strings.TrimSpace(label) != label {
		return false
	}
	for _, character := range label {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

// validateMCPToolFilter checks allowed_tools, or one side of require_approval, when it is a
// filter rather than a list of tool names. The forwarded filter leaves out an empty tool_names,
// which would widen it from no tool to every tool, so the gateway refuses one.
func validateMCPToolFilter(raw json.RawMessage, path string) error {
	filter, ok := rawObject(raw)
	if !ok {
		return nil
	}
	if err := rejectUnsupportedResponsesToolKeys(filter, path, "tool_names", "read_only"); err != nil {
		return err
	}
	if names, err := rawjson.Array(filter["tool_names"]); err == nil && len(names) == 0 {
		return invalidRequest(path + ".tool_names must name at least one tool")
	}
	return nil
}

// mcpRunsWithoutApproval reads require_approval. OpenAI asks for approval of every call by
// default, so only never, or a never filter, lets a call run on its own.
func mcpRunsWithoutApproval(raw json.RawMessage, path string) (bool, error) {
	if !rawJSONValueSet(raw) {
		return false, nil
	}
	if setting, ok := rawStringValue(raw); ok {
		switch setting {
		case "always", "never":
			return setting == "never", nil
		default:
			return false, invalidRequest(path + " must be always, never, or a filter of always and never")
		}
	}
	filters, ok := rawObject(raw)
	if !ok {
		return false, invalidRequest(path + " must be always, never, or a filter of always and never")
	}
	if err := rejectUnsupportedResponsesToolKeys(filters, path, "always", "never"); err != nil {
		return false, err
	}
	for _, side := range []string{"always", "never"} {
		if err := validateMCPToolFilter(filters[side], path+"."+side); err != nil {
			return false, err
		}
	}
	return catalog.MCPRunsWithoutApproval(raw), nil
}

// enabledMCPServers returns the declared MCP tools that tool_choice leaves callable, of a request
// whose checks passed.
func enabledMCPServers(rawBody map[string]json.RawMessage, rawTools []map[string]json.RawMessage) []mcpServer {
	var servers []mcpServer
	allowed := mcpLabelsAllowedByToolChoice(rawBody)
	for _, tool := range rawTools {
		if catalog.CanonicalResponsesToolType(rawString(tool["type"])) != schemas.ResponsesToolTypeMCP {
			continue
		}
		server := mcpServer{label: rawString(tool["server_label"]), unattended: catalog.MCPRunsWithoutApproval(tool["require_approval"])}
		if allowed == nil || allowed[server.label] {
			servers = append(servers, server)
		}
	}
	return servers
}

// mcpLabelsAllowedByToolChoice returns the MCP servers that tool_choice selects, an empty set
// when it allows no MCP call, and nil when it allows every server.
func mcpLabelsAllowedByToolChoice(rawBody map[string]json.RawMessage) map[string]bool {
	choice := rawBody["tool_choice"]
	if mode, ok := rawStringValue(choice); ok {
		if mode == "none" {
			return map[string]bool{}
		}
		return nil
	}
	object, ok := rawObject(choice)
	if !ok {
		return nil
	}
	selected := map[string]bool{}
	if rawString(object["type"]) == "allowed_tools" {
		var tools []map[string]json.RawMessage
		if sonic.Unmarshal(object["tools"], &tools) == nil {
			for _, tool := range tools {
				if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP {
					selected[rawString(tool["server_label"])] = true
				}
			}
		}
		return selected
	}
	if catalog.CanonicalResponsesToolType(rawString(object["type"])) == schemas.ResponsesToolTypeMCP {
		selected[rawString(object["server_label"])] = true
	}
	return selected
}

// mcpApprovedCall is an approval in a request's input that lets a call run.
type mcpApprovedCall struct {
	// index is the approval's position in the input.
	index int
	// server and name are the server's label and the tool of the approval request that the
	// approval answers, or "" when the input holds no such request.
	server, name string
}

// mcpApprovedCalls returns the approvals in an input that let a call run, once per approval
// request and in input order. An approval lets a call run when it says approve true and no
// mcp_call in the input reports its call yet: a replayed conversation repeats earlier approvals
// with the calls that ran, and those calls run no more.
func mcpApprovedCalls(rawInput json.RawMessage) []mcpApprovedCall {
	items, err := rawjson.Array(rawInput)
	if err != nil {
		return nil
	}
	objects := make([]map[string]json.RawMessage, len(items))
	requests, ran := map[string]map[string]json.RawMessage{}, map[string]bool{}
	for index, raw := range items {
		item, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		objects[index] = item
		switch rawString(item["type"]) {
		case string(schemas.ResponsesMessageTypeMCPApprovalRequest):
			requests[rawString(item["id"])] = item
		case string(schemas.ResponsesMessageTypeMCPCall):
			if id := rawString(item["approval_request_id"]); id != "" {
				ran[id] = true
			}
		}
	}
	var approved []mcpApprovedCall
	for index, item := range objects {
		if item == nil || rawString(item["type"]) != string(schemas.ResponsesMessageTypeMCPApprovalResponses) {
			continue
		}
		var approve bool
		id := rawString(item["approval_request_id"])
		if sonic.Unmarshal(item["approve"], &approve) != nil || !approve || ran[id] {
			continue
		}
		ran[id] = true
		request := requests[id]
		approved = append(approved, mcpApprovedCall{index: index, server: rawString(request["server_label"]), name: rawString(request["name"])})
	}
	return approved
}

// validateResponsesMCPApprovals checks that each approved call that a request lets run answers
// an approval request in the same input, of a tool that a server that the request declares lets
// the model call, which is what the request's policies read. OpenAI needs both to run the call,
// and the hold covers only such calls. A request that continues what the provider holds (held) can
// approve a request that only the provider has, whose server OpenAI finds among the declared ones.
func validateResponsesMCPApprovals(rawInput json.RawMessage, rawTools []map[string]json.RawMessage, held bool) error {
	approved := mcpApprovedCalls(rawInput)
	if len(approved) == 0 {
		return nil
	}
	declared := declaredMCPTools(rawTools)
	for _, call := range approved {
		path := "input[" + strconv.Itoa(call.index) + "]"
		if call.server == "" {
			if held {
				continue
			}
			return invalidRequest(path + " must answer an mcp_approval_request in the same input")
		}
		if err := checkMCPCallDeclared(declared, call.server, call.name, path+" approves"); err != nil {
			return err
		}
	}
	return nil
}

// declaredMCPTools returns a request's MCP tools by their server's label.
func declaredMCPTools(rawTools []map[string]json.RawMessage) map[string]map[string]json.RawMessage {
	declared := map[string]map[string]json.RawMessage{}
	for _, tool := range rawTools {
		if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP {
			declared[rawString(tool["server_label"])] = tool
		}
	}
	return declared
}

// checkMCPCallDeclared refuses a call that the input makes run, unless a declared MCP tool names
// its server and lets the model call its tool: one that allowed_tools names when it lists names,
// and for Claude one that the toolset's settings leave on. The request's policies read the declared
// tools, and the provider runs the call that the input names.
func checkMCPCallDeclared(declared map[string]map[string]json.RawMessage, server, name, path string) error {
	tool, ok := declared[server]
	if !ok {
		return invalidRequest(path + " a call to an MCP server that tools does not declare")
	}
	allowed := tool["allowed_tools"]
	if filter, ok := rawObject(allowed); ok {
		allowed = filter["tool_names"]
	}
	var names []string
	if sonic.Unmarshal(allowed, &names) == nil && names != nil && !slices.Contains(names, name) {
		return invalidRequest(path + " a call to a tool that allowed_tools leaves out")
	}
	type config struct {
		Enabled *bool `json:"enabled"`
	}
	var defaults config
	var configs map[string]*config
	_ = sonic.Unmarshal(tool["default_config"], &defaults)
	_ = sonic.Unmarshal(tool["tool_configs"], &configs)
	enabled := defaults.Enabled == nil || *defaults.Enabled
	if own := configs[name]; own != nil && own.Enabled != nil {
		enabled = *own.Enabled
	}
	if !enabled {
		return invalidRequest(path + " a call to a tool that the MCP server's tool turns off")
	}
	return nil
}

func responsesMCPServerUnattended(servers []mcpServer) bool {
	for _, server := range servers {
		if server.unattended {
			return true
		}
	}
	return false
}

// openAIResponsesMCPHoldMeters holds input for what remote MCP servers add to the model's
// context: the tool list of each declared server that the input does not replay, which OpenAI
// fetches whatever tool_choice says (capture openai/mcp-listing), and the result of each call. The request names the servers, so no listing or result has a known size, and the
// hold takes what a hosted call typically reads (hostedCallContentTokens), as for a web search.
// Settlement charges what the provider counts, so a larger result is billed and only the
// reservation is smaller. A server that asks for approval runs the calls that the input approves.
// One that does not can run calls up to max_tool_calls, which counts MCP calls (capture
// openai/mcp-max-tool-calls) and which all hosted tools share, so the search hold already covers
// them when the request also searches the web or files.
func openAIResponsesMCPHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	if req.Route != openAIAdapterRouteResponses {
		return nil
	}
	servers := enabledMCPServers(req.RawBody, req.RawTools)
	listed := mcpListedServers(req.RawBody["input"])
	// An approved call answers an earlier approval request, so it counts whatever tool_choice
	// now selects.
	reads := len(mcpApprovedCalls(req.RawBody["input"]))
	for _, tool := range req.RawTools {
		if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP && !listed[rawString(tool["server_label"])] {
			reads++
		}
	}
	if responsesMCPServerUnattended(servers) && searchContentHoldTokensForKind(req, responsesSearchHoldKind(req)) == 0 {
		reads += responsesHostedToolHoldQuantity(req)
	}
	if reads == 0 {
		return nil
	}
	return billing.AppendTokenMeterCost(nil, req.Deployment.Pricing, billing.MeterInputTokens, reads*hostedCallContentTokens, true, billing.TokenRateHighest)
}

// mcpListedServers returns the labels of the servers whose tool list the input replays. OpenAI
// fetches no new list for them. A list that failed is no list: core leaves it out of a Claude
// request, and the provider asks the server again.
func mcpListedServers(rawInput json.RawMessage) map[string]bool {
	listed := map[string]bool{}
	items, err := rawjson.Array(rawInput)
	if err != nil {
		return listed
	}
	for _, raw := range items {
		if item, err := rawjson.Object(raw); err == nil && rawString(item["type"]) == string(schemas.ResponsesMessageTypeMCPListTools) &&
			!rawJSONValueSet(item["error"]) {
			listed[rawString(item["server_label"])] = true
		}
	}
	return listed
}

// validateResponsesMCPInput checks an MCP item that a stateless request replays: an earlier
// listing, call or approval request, or the client's answer to an approval request. Claude asks
// for no approval, so its input holds listings and calls alone. A deployment whose connector
// takes no listing gets the input without it (readableResponsesItem).
func validateResponsesMCPInput(item map[string]json.RawMessage, path string, itemType string, claude bool) error {
	if claude && itemType != "mcp_call" && itemType != "mcp_list_tools" {
		return invalidRequest(itemType + " input items are not supported for Claude, which runs an MCP server's calls without asking")
	}
	switch itemType {
	case "mcp_list_tools":
		if err := rejectUnsupportedInputKeys(item, path, "type", "id", "server_label", "tools", "error"); err != nil {
			return err
		}
		if err := requiredInputStrings(item, path, "id", "server_label"); err != nil {
			return err
		}
		var tools []map[string]json.RawMessage
		if err := sonic.Unmarshal(item["tools"], &tools); err != nil || tools == nil {
			return invalidRequest(path + ".tools must list the server's tools")
		}
		for _, tool := range tools {
			if name, ok := rawStringValue(tool["name"]); !ok || name == "" {
				return invalidRequest(path + ".tools must name each tool")
			}
		}
		return optionalInputStrings(item, path, "error")
	case "mcp_call":
		if claude {
			return validateClaudeMCPCallInput(item, path)
		}
		if err := rejectUnsupportedInputKeys(item, path, "type", "id", "server_label", "name", "arguments", "output", "error", "status", "approval_request_id"); err != nil {
			return err
		}
		if err := requiredInputStrings(item, path, "id", "server_label", "name"); err != nil {
			return err
		}
		if _, err := requiredInputString(item, "arguments", path, true); err != nil {
			return err
		}
		if raw := item["status"]; rawJSONValueSet(raw) {
			status, ok := rawStringValue(raw)
			if !ok || !stringInSet(status, "in_progress", "completed", "incomplete", "calling", "failed") {
				return invalidRequest(path + ".status is not supported")
			}
		}
		return optionalInputStrings(item, path, "output", "approval_request_id")
	case "mcp_approval_request":
		if err := rejectUnsupportedInputKeys(item, path, "type", "id", "server_label", "name", "arguments"); err != nil {
			return err
		}
		if err := requiredInputStrings(item, path, "id", "server_label", "name"); err != nil {
			return err
		}
		_, err := requiredInputString(item, "arguments", path, true)
		return err
	case "mcp_approval_response":
		if err := rejectUnsupportedInputKeys(item, path, "type", "id", "approval_request_id", "approve", "reason"); err != nil {
			return err
		}
		if err := requiredInputStrings(item, path, "approval_request_id"); err != nil {
			return err
		}
		var approve bool
		if err := sonic.Unmarshal(item["approve"], &approve); err != nil {
			return invalidRequest(path + ".approve must be a boolean")
		}
		return optionalInputStrings(item, path, "id", "reason")
	default:
		return invalidRequest(path + ".type is not supported")
	}
}

// validateProviderResponsesMCPItem checks an MCP output item from a server that the request
// declared. A call or an approval request also needs a tool that the server's tool lets the model
// call, and tool_choice to allow the server, unless the call answers an approval. OpenAI lists a declared server's tools whatever tool_choice says
// (capture openai/mcp-listing), and so does Claude's connector from the version that lists them
// (capture anthropic/mcp-tool-listing). Claude asks for no approval, and the result of a call that
// it deferred from the previous reply, which the request's input holds (claudeDeferredMCPCalls),
// names only the call: it ran before Claude wrote this reply, whatever tool_choice says.
func validateProviderResponsesMCPItem(state *State, item *schemas.ResponsesMessage, observed *providerResponsesItem) error {
	tool := item.ResponsesToolMessage
	if item.Role != nil || item.Phase != nil || item.Content != nil || item.ResponsesReasoning != nil || tool == nil || state == nil {
		return ErrProviderResponseMalformed
	}
	claude := responsesUsesAnthropicWire(state)
	if claude && (*item.Type == schemas.ResponsesMessageTypeMCPApprovalRequest ||
		*item.Type == schemas.ResponsesMessageTypeMCPCall && !validClaudeMCPResult(item)) {
		return ErrProviderResponseMalformed
	}
	if claude && tool.Name == nil && *item.Type == schemas.ResponsesMessageTypeMCPCall {
		if _, deferred := state.mcpDeferredCalls[*item.ID]; !deferred || tool.ServerLabel != nil || tool.Arguments != nil ||
			item.Status == nil || *item.Status == "in_progress" || !validProviderMCPCallFields(tool) {
			return ErrProviderResponseMalformed
		}
		observed.callID = observed.id
		return nil
	}
	if tool.ServerLabel == nil || !state.providerTools().mcpDeclared[*tool.ServerLabel] {
		return ErrProviderResponseMalformed
	}
	// A call or an approval request names a tool that the request lets the model call, which is
	// what the request's policies read.
	if tool.Name != nil && checkMCPCallDeclared(declaredMCPTools(state.Resolution.RawTools()), *tool.ServerLabel, *tool.Name, "") != nil {
		return ErrProviderResponseMalformed
	}
	if tool.Name != nil {
		observed.mcpTool = *tool.Name
	}
	observed.mcpServer = *tool.ServerLabel
	approved := *item.Type == schemas.ResponsesMessageTypeMCPCall && tool.ResponsesMCPApprovalResponse != nil &&
		tool.ResponsesMCPApprovalResponse.ApprovalRequestID != ""
	if *item.Type != schemas.ResponsesMessageTypeMCPListTools && !approved && !state.providerTools().mcp[*tool.ServerLabel] {
		return ErrProviderResponseMalformed
	}
	if !validProviderMCPCallFields(tool) {
		return ErrProviderResponseMalformed
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeMCPListTools:
		if tool.Name != nil || tool.Arguments != nil || tool.Output != nil ||
			tool.ResponsesMCPApprovalResponse != nil || tool.ResponsesMCPListTools == nil ||
			len(tool.ResponsesMCPListTools.Tools) > maxProviderResponseItems || !validMCPListError(tool.Error) {
			return ErrProviderResponseMalformed
		}
		for _, listed := range tool.ResponsesMCPListTools.Tools {
			if !validProviderText(listed.Name, maxProviderResponseBodySize, false) ||
				!validOptionalProviderText(listed.Description, maxProviderResponseBodySize, true) {
				return ErrProviderResponseMalformed
			}
		}
		return nil
	case schemas.ResponsesMessageTypeMCPApprovalRequest:
		if tool.Output != nil || tool.Error != nil || tool.ResponsesMCPListTools != nil ||
			tool.ResponsesMCPApprovalResponse != nil || !validMCPCallNameAndArguments(tool) {
			return ErrProviderResponseMalformed
		}
		observed.name = *tool.Name
		return recordProviderResponsesMCPApprovalRequest(state, observed.id)
	case schemas.ResponsesMessageTypeMCPCall:
		if tool.ResponsesMCPListTools != nil || !validMCPCallNameAndArguments(tool) ||
			tool.Output != nil && !claude && (tool.Output.ResponsesToolCallOutputStr == nil ||
				tool.Output.ResponsesFunctionToolCallOutputBlocks != nil || tool.Output.ResponsesComputerToolCallOutput != nil ||
				tool.Output.ResponsesShellCallOutput != nil ||
				!validProviderText(*tool.Output.ResponsesToolCallOutputStr, maxProviderResponseBodySize, true)) ||
			!validProviderToolError(tool.Error) || !validMCPCallApproval(tool.ResponsesMCPApprovalResponse) {
			return ErrProviderResponseMalformed
		}
		observed.name = *tool.Name
		return validateAndRecordProviderResponsesToolCall(state, item, observed, false)
	default:
		return ErrProviderResponseMalformed
	}
}

// validProviderMCPCallFields reports an MCP item that sets none of the fields of other tools' items.
func validProviderMCPCallFields(tool *schemas.ResponsesToolMessage) bool {
	return tool.CallID == nil && tool.Namespace == nil && tool.Execution == nil && tool.Async == nil && tool.Action == nil &&
		tool.Caller == nil && tool.ToolsetName == nil && tool.ItemCaller == nil && tool.CreatedBy == nil &&
		tool.ResponsesFileSearchToolCall == nil && tool.ResponsesComputerToolCall == nil &&
		tool.ResponsesComputerToolCallOutput == nil && tool.ResponsesCodeInterpreterToolCall == nil &&
		tool.ResponsesCustomToolCall == nil && tool.ResponsesImageGenerationCall == nil &&
		tool.ResponsesShellCall == nil && tool.ResponsesApplyPatchCall == nil && tool.ResponsesAdvisorCall == nil &&
		tool.ResponsesToolSearchCall == nil && tool.ResponsesWebFetchCall == nil && tool.ResponsesCodeExecutionCall == nil
}

// validClaudeMCPResult checks a call of Anthropic's MCP connector as core reads it: in progress
// without a result, completed with text, or failed with the result's content in an
// mcp_tool_execution_error.
func validClaudeMCPResult(item *schemas.ResponsesMessage) bool {
	tool := item.ResponsesToolMessage
	if item.Status == nil || tool.ResponsesMCPApprovalResponse != nil || tool.ResponsesMCPListTools != nil {
		return false
	}
	switch output := tool.Output; *item.Status {
	case "in_progress":
		return output == nil && tool.Error == nil
	case "completed":
		if output == nil || tool.Error != nil || output.ResponsesComputerToolCallOutput != nil || output.ResponsesShellCallOutput != nil {
			return false
		}
		if output.ResponsesToolCallOutputStr != nil {
			return output.ResponsesFunctionToolCallOutputBlocks == nil &&
				validProviderText(*output.ResponsesToolCallOutputStr, maxProviderResponseBodySize, true)
		}
		for _, part := range output.ResponsesFunctionToolCallOutputBlocks {
			if part.Type != schemas.ResponsesOutputMessageContentTypeText || part.Text == nil || part.CacheControl != nil ||
				!validProviderText(*part.Text, maxProviderResponseBodySize, true) {
				return false
			}
		}
		return output.ResponsesFunctionToolCallOutputBlocks != nil
	case "failed":
		return output == nil && tool.Error != nil && tool.Error.ResponsesToolMessageErrorStruct != nil &&
			tool.Error.ResponsesToolMessageErrorStruct.Type == "mcp_tool_execution_error" && validProviderToolError(tool.Error)
	}
	return false
}

// claudeDeferredMCPCall reports an mcp_call that Claude deferred beside a call of a client tool: it
// ends its reply in progress, and runs in the next request, which sends it back.
func claudeDeferredMCPCall(state *State, item *schemas.ResponsesMessage) bool {
	return responsesUsesAnthropicWire(state) && item != nil && item.Type != nil && *item.Type == schemas.ResponsesMessageTypeMCPCall &&
		item.Status != nil && *item.Status == "in_progress" && item.ResponsesToolMessage != nil &&
		item.ResponsesToolMessage.Name != nil && item.ResponsesToolMessage.Output == nil && item.ResponsesToolMessage.Error == nil
}

func validMCPCallNameAndArguments(tool *schemas.ResponsesToolMessage) bool {
	return tool.Name != nil && validProviderText(*tool.Name, maxProviderResponseBodySize, false) &&
		tool.Arguments != nil && (*tool.Arguments == "" || catalog.ValidateJSONObjectText(*tool.Arguments))
}

func validMCPListError(value *schemas.ResponsesToolMessageError) bool {
	return value == nil || value.ResponsesToolMessageErrorStruct == nil && value.ResponsesToolMessageErrorStr != nil &&
		validProviderText(*value.ResponsesToolMessageErrorStr, maxProviderResponseBodySize, true)
}

// validProviderToolError checks the error of a hosted tool's call: a failed MCP call's or image
// generation call's. Its code, content and moderation details stay as the provider sent them.
func validProviderToolError(value *schemas.ResponsesToolMessageError) bool {
	switch {
	case value == nil:
		return true
	case value.ResponsesToolMessageErrorStr != nil:
		return value.ResponsesToolMessageErrorStruct == nil &&
			validProviderText(*value.ResponsesToolMessageErrorStr, maxProviderResponseBodySize, true)
	case value.ResponsesToolMessageErrorStruct != nil:
		failure := value.ResponsesToolMessageErrorStruct
		return validProviderText(failure.Type, 256, false) &&
			validOptionalProviderText(failure.Message, maxProviderResponseBodySize, true) &&
			validOptionalProviderText(failure.Param, maxProviderResponseBodySize, true)
	default:
		return false
	}
}

// A call that ran after an approval names it, and one that ran without names none: OpenAI sends
// a null approval_request_id (capture openai/mcp-max-tool-calls). The approval's own fields stay
// empty.
func validMCPCallApproval(approval *schemas.ResponsesMCPApprovalResponse) bool {
	return approval == nil || !approval.Approve && approval.Reason == nil &&
		(approval.ApprovalRequestID == "" || validProviderResponseID(approval.ApprovalRequestID))
}

// recordProviderResponsesMCPApprovalRequest counts an approval request once as the tool call
// that a required tool_choice asks for. No call ran, so it is not a hosted tool call.
func recordProviderResponsesMCPApprovalRequest(state *State, id string) error {
	if state == nil {
		return nil
	}
	if state.responsesToolCallIDs == nil {
		state.responsesToolCallIDs = make(map[string]string)
	}
	if prior, seen := state.responsesToolCallIDs[id]; seen {
		if prior != id {
			return ErrProviderResponseMalformed
		}
		return nil
	}
	state.responsesToolCallIDs[id] = id
	state.responsesDeclaredCalls++
	return nil
}

// validateProviderResponsesMCPEvent follows the lifecycle events of a listing or a call. Each
// may be absent, but none may repeat or come after the item's end.
func validateProviderResponsesMCPEvent(state *State, response *schemas.BifrostResponsesStreamResponse) error {
	if state == nil || response == nil || response.OutputIndex == nil {
		return ErrProviderResponseMalformed
	}
	item, ok := state.responsesItems[*response.OutputIndex]
	if !ok || item.done {
		return ErrProviderResponseMalformed
	}
	switch response.Type {
	case schemas.ResponsesStreamResponseTypeMCPListToolsInProgress, schemas.ResponsesStreamResponseTypeMCPCallInProgress:
		if item.stage != 0 {
			return ErrProviderResponseMalformed
		}
		item.stage = 1
	case schemas.ResponsesStreamResponseTypeMCPListToolsCompleted, schemas.ResponsesStreamResponseTypeMCPListToolsFailed,
		schemas.ResponsesStreamResponseTypeMCPCallCompleted, schemas.ResponsesStreamResponseTypeMCPCallFailed:
		if item.stage > 1 {
			return ErrProviderResponseMalformed
		}
		item.stage = 2
	default:
		return ErrProviderResponseMalformed
	}
	state.responsesItems[*response.OutputIndex] = item
	return nil
}

// validateProviderResponsesMCPArgumentsEvent collects a call's streamed arguments. A call that
// runs after an approval can arrive with its arguments already set and stream none.
func validateProviderResponsesMCPArgumentsEvent(state *State, response *schemas.BifrostResponsesStreamResponse) error {
	if state == nil || response == nil || response.OutputIndex == nil {
		return ErrProviderResponseMalformed
	}
	item, ok := state.responsesItems[*response.OutputIndex]
	if !ok || item.done || item.valueDone {
		return ErrProviderResponseMalformed
	}
	switch response.Type {
	case schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta:
		if response.Delta == nil || !validProviderText(*response.Delta, maxProviderResponseBodySize, true) ||
			!validOptionalProviderText(response.Obfuscation, maxProviderResponseBodySize, true) {
			return ErrProviderResponseMalformed
		}
		if item.value == nil {
			item.value = &bytes.Buffer{}
		}
		if !appendProviderBuffer(item.value, *response.Delta) {
			return ErrProviderResponseMalformed
		}
	case schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone:
		if response.Arguments == nil || *response.Arguments != "" && !catalog.ValidateJSONObjectText(*response.Arguments) ||
			item.value != nil && item.value.String() != *response.Arguments {
			return ErrProviderResponseMalformed
		}
		if item.value == nil {
			item.value = bytes.NewBufferString(*response.Arguments)
		}
		item.valueDone = true
	default:
		return ErrProviderResponseMalformed
	}
	state.responsesItems[*response.OutputIndex] = item
	return nil
}

// validateProviderResponsesCompletedMCPItem ends a streamed MCP item. Streamed arguments must
// be complete and match the call's final arguments.
func validateProviderResponsesCompletedMCPItem(streamItem providerResponsesItem, finalItem *schemas.ResponsesMessage) error {
	if streamItem.itemType != schemas.ResponsesMessageTypeMCPCall || streamItem.value == nil {
		return nil
	}
	if !streamItem.valueDone || finalItem == nil || finalItem.ResponsesToolMessage == nil ||
		finalItem.ResponsesToolMessage.Arguments == nil || *finalItem.ResponsesToolMessage.Arguments != streamItem.value.String() {
		return ErrProviderResponseMalformed
	}
	return nil
}

// claudeMCPOutputBlock and claudeMCPErrorShape are the result of a call of Anthropic's MCP
// connector as core reads it: text, as a string or a list of text parts, and a failed call's
// error, which keeps the result's content blocks as Anthropic wrote them.
var (
	claudeMCPOutputBlock = inputShape{"type": inputText, "text": inputText}
	claudeMCPErrorShape  = inputShape{"type": inputText, "content": inputObjects(claudeMCPOutputBlock)}
)

// validateClaudeMCPCallInput checks an mcp_call that a Claude request replays, in each of the forms
// in which core reads the blocks of Anthropic's MCP connector: a call with its result, a call that
// Claude deferred beside a call of a client tool (in_progress, without a result), and the result
// of a deferred call, which opens the next reply and names only the call's ID.
func validateClaudeMCPCallInput(item map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "server_label", "name", "arguments", "output", "error", "status"); err != nil {
		return err
	}
	if err := requiredInputStrings(item, path, "id"); err != nil {
		return err
	}
	_, output := item["output"]
	_, failure := item["error"]
	status, _ := rawStringValue(item["status"])
	switch _, named := item["name"]; {
	case output && failure:
		return invalidRequest(path + " must hold either output or error")
	case named:
		if err := requiredInputStrings(item, path, "server_label", "name"); err != nil {
			return err
		}
		if _, err := requiredInputString(item, "arguments", path, true); err != nil {
			return err
		}
	case !output && !failure:
		return invalidRequest(path + " must name the tool that it calls, or hold the result of a call before it")
	default:
		if err := rejectUnsupportedInputKeys(item, path, "type", "id", "output", "error", "status"); err != nil {
			return err
		}
	}
	if raw := item["status"]; rawJSONValueSet(raw) && !(status == "in_progress" && !output && !failure ||
		status == "completed" && output || status == "failed" && failure) {
		return invalidRequest(path + ".status must be in_progress for a call without a result, completed for one with output, or failed for one with error")
	}
	if raw := item["output"]; output {
		if _, ok := rawStringValue(raw); !ok {
			parts, err := rawjson.Array(raw)
			if err != nil {
				return invalidRequest(path + ".output must be a string or a list of text parts")
			}
			for index, rawPart := range parts {
				partPath := path + ".output[" + strconv.Itoa(index) + "]"
				part, ok := rawObject(rawPart)
				kind := rawString(part["type"])
				if !ok || kind != "output_text" && kind != "input_text" {
					return invalidRequest(partPath + " must be a text part")
				}
				if err := checkInputShape(part, partPath, claudeMCPOutputBlock); err != nil {
					return err
				}
				if _, err := requiredInputString(part, "text", partPath, true); err != nil {
					return err
				}
			}
		}
	}
	if failure {
		object, ok := rawObject(item["error"])
		if !ok || rawString(object["type"]) != "mcp_tool_execution_error" {
			return invalidRequest(path + ".error must be an mcp_tool_execution_error")
		}
		if err := checkInputShape(object, path+".error", claudeMCPErrorShape); err != nil {
			return err
		}
	}
	return nil
}

// claudeDeferredMCPCalls returns the MCP calls that Claude runs in a request before it writes its
// reply: each call that it deferred beside a call of a client tool, and whose result the input
// does not hold, by ID. Each must be a call of a tool that the request declares, as for an approved
// call on OpenAI. A result must answer a call before it in the input.
func claudeDeferredMCPCalls(rawInput json.RawMessage, rawTools []map[string]json.RawMessage) (map[string]string, error) {
	items, err := rawjson.Array(rawInput)
	if err != nil {
		return nil, nil
	}
	type deferredCall struct {
		index            int
		id, server, name string
		answered         bool
	}
	var pending []deferredCall
	ids := map[string]int{}
	for index, raw := range items {
		item, err := rawjson.Object(raw)
		if err != nil || rawString(item["type"]) != string(schemas.ResponsesMessageTypeMCPCall) {
			continue
		}
		path := "input[" + strconv.Itoa(index) + "]"
		id := rawString(item["id"])
		named := rawJSONValueSet(item["name"])
		switch result := rawJSONValueSet(item["output"]) || rawJSONValueSet(item["error"]); {
		case named && !result:
			if _, repeated := ids[id]; repeated {
				return nil, invalidRequest(path + ".id repeats the ID of an MCP call before it")
			}
			ids[id] = len(pending)
			pending = append(pending, deferredCall{index: index, id: id, server: rawString(item["server_label"]), name: rawString(item["name"])})
		case !named:
			at, ok := ids[id]
			if !ok || pending[at].answered {
				return nil, invalidRequest(path + " holds the result of an MCP call that the input does not hold before it")
			}
			pending[at].answered = true
		}
	}
	declared := declaredMCPTools(rawTools)
	calls := map[string]string{}
	for _, call := range pending {
		if call.answered {
			continue
		}
		if err := checkMCPCallDeclared(declared, call.server, call.name, "input["+strconv.Itoa(call.index)+"] runs"); err != nil {
			return nil, err
		}
		calls[call.id] = call.server
	}
	return calls, nil
}

// redactResponsesToolCredentials writes the reply's copy of each tool, which the gateway builds
// from the request, without its credentials. An MCP tool reads as OpenAI writes it: <redacted> for
// its authorization and for each header value, and its server_url as sent (capture
// openai/mcp-approval-replay). Each domain secret of a container's network policy reads
// <redacted> too.
func redactResponsesToolCredentials(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	const redacted = "<redacted>"
	for index := range tools {
		tool := &tools[index]
		switch {
		case tool.Type == schemas.ResponsesToolTypeMCP && tool.ResponsesToolMCP != nil:
			server := tool.ResponsesToolMCP
			if server.Authorization != nil {
				server.Authorization = schemas.Ptr(redacted)
			}
			if server.Headers != nil {
				for name := range *server.Headers {
					(*server.Headers)[name] = redacted
				}
			}
		case tool.Type == schemas.ResponsesToolTypeShell && tool.ResponsesToolShell != nil && tool.ResponsesToolShell.Environment != nil &&
			tool.ResponsesToolShell.Environment.NetworkPolicy != nil:
			secrets := tool.ResponsesToolShell.Environment.NetworkPolicy.DomainSecrets
			for secret := range secrets {
				secrets[secret].Value = redacted
			}
		case tool.Type == schemas.ResponsesToolTypeCodeInterpreter && tool.ResponsesToolCodeInterpreter != nil:
			container, _ := tool.ResponsesToolCodeInterpreter.Container.(map[string]any)
			policy, _ := container["network_policy"].(map[string]any)
			secrets, _ := policy["domain_secrets"].([]any)
			for _, secret := range secrets {
				if secret, ok := secret.(map[string]any); ok {
					secret["value"] = redacted
				}
			}
		}
	}
	return tools
}

// ToolSecrets returns the credentials that a request's tools hold, which echoes, exports and
// error messages omit: each authorization and header value of an MCP tool, the user information,
// path and query of its server URL, where servers also take tokens, and each domain secret of a
// container's network policy.
func ToolSecrets(tools []map[string]json.RawMessage) []string {
	var secrets []string
	for _, tool := range tools {
		for _, options := range []json.RawMessage{tool["container"], tool["environment"]} {
			policy, _ := rawObject(options)
			policy, _ = rawObject(policy["network_policy"])
			var domainSecrets []struct {
				Value string `json:"value"`
			}
			if json.Unmarshal(policy["domain_secrets"], &domainSecrets) == nil {
				for _, secret := range domainSecrets {
					secrets = append(secrets, secret.Value)
				}
			}
		}
		if rawString(tool["type"]) != string(schemas.ResponsesToolTypeMCP) {
			continue
		}
		secrets = append(secrets, rawString(tool["authorization"]))
		var headers map[string]string
		if sonic.Unmarshal(tool["headers"], &headers) == nil {
			for _, value := range headers {
				secrets = append(secrets, value)
			}
		}
		if parsed, err := url.Parse(rawString(tool["server_url"])); err == nil {
			secrets = append(secrets, parsed.User.String(), parsed.EscapedPath(), parsed.RawQuery)
		}
	}
	return secrets
}
