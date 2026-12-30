package gemini

import (
	"encoding/json"
	"fmt"

	"github.com/bytedance/sonic"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// OwnTool writes a tool that Gemini runs itself, by its name in a request (OwnToolSearch and the others). A request
// in OpenAI's Chat Completions format has no place for one, so its caller adds each tool to the converted request.
// declared is the tool as OpenAI's Responses format has it, which only a search of the caller's own stores is
// written from.
func OwnTool(name string, declared map[string]json.RawMessage) (Tool, error) {
	switch name {
	case OwnToolSearch:
		return Tool{GoogleSearch: &GoogleSearch{}}, nil
	case OwnToolEnterpriseSearch:
		return Tool{EnterpriseWebSearch: &EnterpriseWebSearch{}}, nil
	case OwnToolMaps:
		return Tool{GoogleMaps: &GoogleMaps{}}, nil
	case OwnToolURLContext:
		return Tool{URLContext: &URLContext{}}, nil
	case OwnToolCodeExecution:
		return Tool{CodeExecution: &ToolCodeExecution{}}, nil
	case OwnToolFileSearch:
		written, err := json.Marshal(declared)
		if err != nil {
			return Tool{}, err
		}
		var search schemas.ResponsesToolFileSearch
		if err := sonic.Unmarshal(written, &search); err != nil {
			return Tool{}, err
		}
		tool, err := toFileSearch(&search)
		return Tool{FileSearch: tool}, err
	case OwnToolRetrieval:
		tool, err := toDataStoreSearch(declared)
		return Tool{Retrieval: tool}, err
	}
	return Tool{}, fmt.Errorf("Gemini has no tool named %q", name)
}

// toDataStoreSearch writes a search of Google Cloud's data stores. Its fields have Google's names, but for the
// number of results, which is named as OpenAI's tools name one, and Google judges their values.
func toDataStoreSearch(declared map[string]json.RawMessage) (*Retrieval, error) {
	search := make(map[string]json.RawMessage, len(declared))
	for name, value := range declared {
		switch name {
		case "type":
		case "max_results":
			search["maxResults"] = value
		default:
			search[name] = value
		}
	}
	raw, err := providerUtils.MarshalSorted(map[string]any{"vertexAiSearch": search})
	return &Retrieval{raw: raw}, err
}
