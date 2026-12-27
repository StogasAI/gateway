package catalog

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// TypedTool is a tool of OpenAI's Responses API that its models call by its type, where they call any
// other by the name that the request gives it. Each costs only its tokens, and its calls and results
// replay in input without stored state (captures openai/computer-use, openai/tool-search and
// azure/tool-search, and live on November 12, 2026).
type TypedTool string

const (
	// The client runs these.
	ApplyPatchTool   TypedTool = "apply_patch"
	ComputerTool     TypedTool = "computer"
	ShellTool        TypedTool = "shell"
	ClientToolSearch TypedTool = "tool_search with execution client"
	// ServerToolSearch is a search that the provider runs over the request's deferred tools.
	ServerToolSearch TypedTool = "tool_search with execution server"
)

// typedToolProviders are the core providers that take each typed tool for OpenAI's models. OpenAI's
// guide for Bedrock lists computer use and a tool search that the client runs, as pydantic-ai recorded
// computer use there, and its guide for Google Cloud and Google's own page list a shell and a tool
// search that the client runs. Neither names apply_patch or a tool search that the provider runs.
// Azure's apply_patch, computer and shell are unreviewed.
var typedToolProviders = map[TypedTool][]schemas.ModelProvider{
	ApplyPatchTool:   {schemas.OpenAI},
	ComputerTool:     {schemas.OpenAI, CoreProviderAWSOpenAIResponses},
	ShellTool:        {schemas.OpenAI, CoreProviderGoogleCloudOpenAIResponses},
	ClientToolSearch: {schemas.OpenAI, schemas.Azure, CoreProviderAWSOpenAIResponses, CoreProviderGoogleCloudOpenAIResponses},
	ServerToolSearch: {schemas.OpenAI, schemas.Azure},
}

// openAIPlaces names the places that run OpenAI's models as a message does.
var openAIPlaces = map[schemas.ModelProvider]string{
	schemas.OpenAI: "OpenAI", schemas.Azure: "Azure",
	CoreProviderAWSOpenAIResponses: "AWS", CoreProviderGoogleCloudOpenAIResponses: "Google Cloud",
}

// OnlyForOpenAIModels says that a part of a request works only with OpenAI's models at some places.
func OnlyForOpenAIModels(subject string, providers []schemas.ModelProvider) string {
	places := make([]string, len(providers))
	for index, provider := range providers {
		places[index] = openAIPlaces[provider]
	}
	return subject + " is supported only for OpenAI's models on " + policy.Enumerated(places, "and")
}

// UnsupportedTypedTool is the message for a part of a request that needs a typed tool, on a deployment
// that does not take it.
func UnsupportedTypedTool(subject string, tool TypedTool) string {
	return OnlyForOpenAIModels(subject, typedToolProviders[tool])
}

// TypedToolOf reads the typed tool that a declared tool runs, or that a call or its result in the
// input belongs to, if any. A hosted shell is none: the provider runs it (HostedToolOf), and its call
// names the container that ran it.
func TypedToolOf(item map[string]json.RawMessage) (TypedTool, bool) {
	kind := rawStringValue(item["type"])
	switch kind {
	case "apply_patch_call", "apply_patch_call_output":
		return ApplyPatchTool, true
	case "computer_call", "computer_call_output":
		return ComputerTool, true
	case "shell_call":
		environment, _ := rawjson.Object(item["environment"])
		place := rawStringValue(environment["type"])
		return ShellTool, place == "" || place == "local"
	case "tool_search_call", "tool_search_output":
		return toolSearchOf(item), true
	}
	switch CanonicalResponsesToolType(kind) {
	case schemas.ResponsesToolTypeApplyPatch:
		return ApplyPatchTool, true
	case schemas.ResponsesToolTypeComputer:
		return ComputerTool, true
	case schemas.ResponsesToolTypeShell:
		_, hosted := HostedToolOf(item)
		return ShellTool, !hosted
	case schemas.ResponsesToolTypeToolSearch:
		return toolSearchOf(item), true
	}
	return "", false
}

func toolSearchOf(item map[string]json.RawMessage) TypedTool {
	if rawStringValue(item["execution"]) == schemas.ToolSearchExecutionClient {
		return ClientToolSearch
	}
	return ServerToolSearch
}

// TakesTypedTool reports whether the deployment takes a typed tool on the request's route.
func (r *ResolvedRequest) TakesTypedTool(tool TypedTool) bool {
	return r != nil && r.Deployment.takesTypedTool(r.Provider, r.Route, tool)
}

func (d Deployment) takesTypedTool(provider schemas.ModelProvider, route Route, tool TypedTool) bool {
	return d.servesOpenAIModel(provider, route, typedToolProviders[tool]...)
}

// typedToolUse is a typed tool that a request uses, with the field that first holds it.
type typedToolUse struct {
	tool  TypedTool
	field string
}

// typedToolUses lists the typed tools of a Responses request once each: those that it declares, then
// those that only its input uses, whose calls and results a conversation can send back without them.
func typedToolUses(raw map[string]json.RawMessage) []typedToolUse {
	var uses []typedToolUse
	for _, field := range []string{"tools", "input"} {
		entries, _ := rawjson.Array(raw[field])
		for _, entry := range entries {
			item, err := rawjson.Object(entry)
			if err != nil {
				continue
			}
			tool, typed := TypedToolOf(item)
			if typed && !slices.ContainsFunc(uses, func(use typedToolUse) bool { return use.tool == tool }) {
				uses = append(uses, typedToolUse{tool: tool, field: field})
			}
		}
	}
	return uses
}

// refusedTypedTool is the refusal of the first typed tool of a request that a deployment does not
// take, or nil.
func refusedTypedTool(selection routingSelection, route Route, uses []typedToolUse) error {
	for _, use := range uses {
		if !selection.deployment.takesTypedTool(selection.provider, route, use.tool) {
			return APIError{
				StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
				Message: UnsupportedTypedTool("The tool "+string(use.tool), use.tool), Param: use.field,
			}
		}
	}
	return nil
}
