package stogas

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"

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
// The gateway keeps the calls that a request makes run to the tools that it declares, holds a
// typical result for each listing and call, counts each call as a hosted tool call, and keeps the
// server's credentials out of redaction and exports.

// mcpRunsUnattended reports whether tool_choice leaves an MCP server callable that lets some tool
// run without the client's approval.
func mcpRunsUnattended(rawBody map[string]json.RawMessage, rawTools []map[string]json.RawMessage) bool {
	allowed := mcpLabelsAllowedByToolChoice(rawBody)
	return slices.ContainsFunc(rawTools, func(tool map[string]json.RawMessage) bool {
		return catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP &&
			(allowed == nil || allowed[rawString(tool["server_label"])]) && catalog.MCPRunsWithoutApproval(tool["require_approval"])
	})
}

// mcpLabelsAllowedByToolChoice returns the MCP servers that tool_choice leaves callable: an empty
// set when it allows no MCP call, and nil when it allows every server.
func mcpLabelsAllowedByToolChoice(rawBody map[string]json.RawMessage) map[string]bool {
	choice := catalog.LimitingToolChoice(rawBody)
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
	var tools []map[string]json.RawMessage
	if rawString(object["type"]) == "allowed_tools" && sonic.Unmarshal(object["tools"], &tools) == nil {
		for _, tool := range tools {
			if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP {
				selected[rawString(tool["server_label"])] = true
			}
		}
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

// checkMCPCalls keeps the calls that a request's input makes run to the tools that the request declares, which
// is what its policies read: on OpenAI a call that the input approves, and on Claude one that waits for its
// result (catalog.ResolvedRequest.WaitingCalls). An approval without its request in the input answers one that
// only the provider holds. A model that runs no approved call would answer as if the call had run, so it does not get
// the request. Every earlier step of a server that ran is history, which goes as each model reads it
// (catalog.ResolvedRequest.KeepReadableHistory).
func checkMCPCalls(state *State, declared map[string]map[string]json.RawMessage) error {
	resolution := state.Resolution
	input := resolution.RawBody()["input"]
	_, runs := resolution.Deployment.HostedTools[catalog.HostedToolMCP]
	for _, call := range mcpApprovedCalls(input) {
		if !runs || resolution.UsesClaudeWire() {
			return noPlace(state, "input["+strconv.Itoa(call.index)+"].type")
		}
		if call.server == "" {
			continue
		}
		if err := checkMCPCallDeclared(declared, call.server, call.name, "input["+strconv.Itoa(call.index)+"] approves"); err != nil {
			return err
		}
	}
	waiting := resolution.WaitingCalls()
	for index, raw := range rawjson.Items(input) {
		item, _ := rawObject(raw)
		if rawString(item["type"]) != string(schemas.ResponsesMessageTypeMCPCall) || waiting[rawString(item["id"])] != catalog.HostedToolMCP ||
			!rawJSONValueSet(item["name"]) || rawJSONValueSet(item["output"]) || rawJSONValueSet(item["error"]) {
			continue
		}
		if err := checkMCPCallDeclared(declared, rawString(item["server_label"]), rawString(item["name"]), "input["+strconv.Itoa(index)+"] runs"); err != nil {
			return err
		}
	}
	return nil
}

// checkMCPCallDeclared refuses a call unless a declared MCP tool names its server and lets the model
// call its tool: one that allowed_tools names when it lists names, and for Claude one that the
// toolset's settings leave on.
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
	listed := mcpListedServers(req.RawBody["input"])
	// An approved call answers an earlier approval request, so it counts whatever tool_choice
	// now selects.
	reads := len(mcpApprovedCalls(req.RawBody["input"]))
	for _, tool := range req.RawTools {
		if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP && !listed[rawString(tool["server_label"])] {
			reads++
		}
	}
	if mcpRunsUnattended(req.RawBody, req.RawTools) && responsesSearchHoldKind(req) == "" {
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

// redactResponsesToolCredentials writes the reply's copy of each tool, which the gateway builds
// from the request, without its credentials. An MCP tool reads as OpenAI writes it: <redacted> for
// its authorization and for each header value, and its server_url as sent (capture
// openai/mcp-approval-replay). Each domain secret of a container's network policy reads
// <redacted> too. What the gateway does not know of a tool can be a credential as well, so the reply leaves it out.
func redactResponsesToolCredentials(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	const redacted = "<redacted>"
	for index := range tools {
		tool := &tools[index]
		kind := tool.WrittenType()
		tool.AsWritten = nil
		switch {
		case tool.ResponsesToolNamespace != nil:
			redactResponsesToolCredentials(tool.ResponsesToolNamespace.Tools)
		case tool.Type == schemas.ResponsesToolTypeAsWritten:
			tool.AsWritten, _ = sonic.Marshal(struct {
				Type string  `json:"type"`
				Name *string `json:"name,omitempty"`
			}{kind, tool.Name})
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
// container's network policy. It looks for them in what the gateway does not know of a tool too.
func ToolSecrets(tools []map[string]json.RawMessage) []string {
	var secrets []string
	for _, tool := range tools {
		if written, ok := rawObject(tool["as_written"]); ok {
			secrets = append(secrets, ToolSecrets([]map[string]json.RawMessage{written})...)
		}
		for _, raw := range rawjson.Items(tool["tools"]) {
			if member, ok := rawObject(raw); ok {
				secrets = append(secrets, ToolSecrets([]map[string]json.RawMessage{member})...)
			}
		}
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
