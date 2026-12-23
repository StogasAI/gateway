package stogas

import (
	"errors"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// geminiAsksForCalls reports whether the request asks Gemini for the calls of its own tools.
//
// It does beside functions, because each call comes with a signature that holds what the tool found,
// and the next step sends it back. Google AI Studio takes the two kinds of tool together only so. Agent
// Platform takes them without it too, but then the step after a function's result does not have what a
// search found, so Gemini searches again, which Google bills, or answers from memory (capture
// google-cloud/generate-content-tool-combination). A client carries the calls as encrypted reasoning,
// like the signatures.
//
// It does with Google Maps, because only the calls name the queries, which Google bills.
func geminiAsksForCalls(state *State) bool {
	own := geminiBuiltInTools(state)
	return slices.Contains(own, "googleMaps") || len(own) > 0 && len(state.Resolution.WireView().RawTools()) > 0
}

// geminiOwnToolParts reads the parts of Gemini's own tools that a client sent back as encrypted
// reasoning (geminiReply.ownToolDetails), or nil for a signature, which is base64 and never a list.
// Google reads such a part only from its signature: another address or result in it changes nothing
// (capture google-cloud/generate-content-tool-combination).
func geminiOwnToolParts(data string) ([]*geminiprovider.Part, error) {
	if !strings.HasPrefix(data, "[") {
		return nil, nil
	}
	var parts []*geminiprovider.Part
	err := sonic.UnmarshalString(data, &parts)
	for index, part := range parts {
		if part == nil || (part.ToolCall == nil) == (part.ToolResponse == nil) || len(part.ThoughtSignature) == 0 {
			err = errors.New("not a signed part of a tool")
			break
		}
		parts[index] = &geminiprovider.Part{ToolCall: part.ToolCall, ToolResponse: part.ToolResponse, ThoughtSignature: part.ThoughtSignature}
	}
	if err != nil || len(parts) == 0 {
		return nil, invalidRequest("Encrypted reasoning must be sent back unchanged")
	}
	return parts, nil
}

// geminiMayCite reports whether Gemini can have named the source of a citation: a page that it quotes or
// that one of its own tools found, or a document of a data store, whose address can also be a file in Cloud
// Storage or a resource name.
func geminiMayCite(state *State, source string) bool {
	if strings.HasPrefix(source, "gs://") || strings.HasPrefix(source, "projects/") {
		return slices.Contains(geminiBuiltInTools(state), catalog.GeminiRetrievalTool) && validProviderText(source, 16*1024, false) && !strings.ContainsAny(source, "\r\n")
	}
	return stateRunsGemini(state) && validProviderHTTPURL(source)
}
