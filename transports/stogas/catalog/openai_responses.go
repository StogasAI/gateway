package catalog

import (
	"encoding/json"
	"strconv"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// Some parts of a request have a place only in OpenAI's Responses API: the tools that OpenAI's models call
// by their type, its compaction and what its models encrypt for an agent. They rule out a deployment on
// another interface. Whether a deployment on this one takes them is its provider's to say, so the gateway
// sends them as the client wrote them.

// speaksOpenAIResponses reports whether the deployment gets a request on route over OpenAI's Responses API,
// as the client wrote it.
func (d Deployment) speaksOpenAIResponses(provider schemas.ModelProvider, route Route) bool {
	return route == RouteResponses && !d.bridges(route) && !d.UsesClaudeWire(provider)
}

// servesOpenAIModel reports whether the deployment runs one of OpenAI's models on the Responses API of
// OpenAI or Azure. Azure runs the models of other authors on that API too.
func (d Deployment) servesOpenAIModel(provider schemas.ModelProvider, route Route) bool {
	return d.speaksOpenAIResponses(provider, route) &&
		(provider == schemas.OpenAI || provider == schemas.Azure && d.Upstream.ModelFormat == "OpenAI")
}

// onlyOnOpenAIResponses returns the path of the first part of a Responses request that no other interface
// has a place for, or "".
func onlyOnOpenAIResponses(raw map[string]json.RawMessage) string {
	if compactsAtThreshold(raw) {
		return "context_management"
	}
	for _, field := range []string{"tools", "input"} {
		for index, entry := range rawjson.Items(raw[field]) {
			item, _ := rawjson.Object(entry)
			switch kind := rawStringValue(item["type"]); {
			case UsesTypedTool(item), kind == CompactionTriggerItem, kind == string(schemas.ResponsesMessageTypeCompaction):
				return field + "[" + strconv.Itoa(index) + "].type"
			}
		}
	}
	for ciphertext := range accountCiphertexts(raw["input"]) {
		return ciphertext.path
	}
	return ""
}

// UsesTypedTool reports whether a tool, or an item of the input, is one that OpenAI's models call by its
// type, where they call any other by the name that the request gives it, or a call of one or its result. The
// client runs each of them or OpenAI searches the request's own tools, so they cost only their tokens. A
// hosted shell is none of them: the provider runs it (HostedToolOf), and its call names the container that
// ran it.
func UsesTypedTool(item map[string]json.RawMessage) bool {
	kind := rawStringValue(item["type"])
	switch kind {
	case "apply_patch_call", "apply_patch_call_output", "computer_call", "computer_call_output", "tool_search_call", "tool_search_output":
		return true
	case "shell_call":
		environment, _ := rawjson.Object(item["environment"])
		place := rawStringValue(environment["type"])
		return place == "" || place == "local"
	}
	switch CanonicalResponsesToolType(kind) {
	case schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer, schemas.ResponsesToolTypeToolSearch:
		return true
	case schemas.ResponsesToolTypeShell:
		_, hosted := HostedToolOf(item)
		return !hosted
	}
	return false
}

// CompactionTriggerItem is the type of the input item that asks OpenAI to compact the input before
// it, which core has no name for.
const CompactionTriggerItem = "compaction_trigger"

// compactsAtThreshold reports a request that asks for OpenAI's compaction once its context reaches a size,
// which is a list in context_management. Claude's context edits are an object.
func compactsAtThreshold(raw map[string]json.RawMessage) bool {
	return rawjson.Kind(raw["context_management"]) == '['
}

// selectsAccessProgram reports an access_programs object that names a program. OpenAI reads an object
// without one as none.
func selectsAccessProgram(raw json.RawMessage) bool {
	programs, _ := rawObjectValue(raw)
	return rawJSONValueSet(programs["cyber"])
}

// prewarms reports prompt_cache_options that ask for a prewarm, which writes the prompt cache and generates
// nothing.
func prewarms(raw json.RawMessage) bool {
	var options struct {
		Prewarm bool `json:"prewarm"`
	}
	return len(raw) > 0 && sonic.Unmarshal(raw, &options) == nil && options.Prewarm
}
