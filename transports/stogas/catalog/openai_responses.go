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
// sends them as the client wrote them. An earlier call of such a tool rules out nothing, because every other
// model reads it as one of a function (bridge.CallAsFunction).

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
	for index, entry := range rawjson.Items(raw["tools"]) {
		if tool, _ := rawjson.Object(entry); calledByType(tool) {
			return "tools[" + strconv.Itoa(index) + "].type"
		}
	}
	for index, entry := range rawjson.Items(raw["input"]) {
		item, _ := rawjson.Object(entry)
		if kind := rawStringValue(item["type"]); kind == CompactionTriggerItem || kind == string(schemas.ResponsesMessageTypeCompaction) {
			return "input[" + strconv.Itoa(index) + "].type"
		}
	}
	for ciphertext := range accountCiphertexts(raw["input"]) {
		return ciphertext.path
	}
	return ""
}

// calledByType reports whether a tool is one that OpenAI's models alone call by its type, where they call any
// other by the name that the request gives it. The client runs each of them, so they cost only their tokens. A
// hosted shell is none of them, because the provider runs it (HostedToolOf). Claude has a tool search too
// (Capabilities.ToolSearch).
func calledByType(tool map[string]json.RawMessage) bool {
	switch CanonicalResponsesToolType(rawStringValue(tool["type"])) {
	case schemas.ResponsesToolTypeApplyPatch, schemas.ResponsesToolTypeComputer:
		return true
	case schemas.ResponsesToolTypeShell:
		_, hosted := HostedToolOf(tool)
		return !hosted
	}
	return false
}

// ClientCallByType reports whether an item of the input is the call of such a tool. The call of a hosted shell
// names the container that ran it.
func ClientCallByType(item map[string]json.RawMessage) bool {
	switch rawStringValue(item["type"]) {
	case "apply_patch_call", "computer_call":
		return true
	case "shell_call":
		environment, _ := rawjson.Object(item["environment"])
		place := rawStringValue(environment["type"])
		return place == "" || place == "local"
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
