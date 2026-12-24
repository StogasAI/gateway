package stogas

import (
	"encoding/json"
	"slices"
	"strings"

	bedrockprovider "github.com/maximhq/bifrost/core/providers/bedrock"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// OpenAIFormatAdapter serves a model that takes OpenAI's format on a provider other than OpenAI,
// such as Kimi on Azure or AWS, or an open model or Meta's Muse on Google Cloud. OpenAI's checks,
// holds and billing apply, and the provider runs no hosted tool but remote MCP on Azure.
type OpenAIFormatAdapter struct {
	OpenAIAdapter
}

// ValidateRequest refuses a request for log probabilities where Bedrock returns none, because the
// client would read a reply without them. Its Chat Completions API answers 200 without them for the
// models that it serves through an inference profile (capture aws/chat-completions-request-fields),
// and returns them for the models that run in the Region of each request (capture
// aws/chat-completions-in-region-fields). AWS documents none on its Responses API. Routing leaves out
// an AWS deployment whose record states no logit_bias, and every AWS deployment for
// web_search_options, because none has search prices.
func (a OpenAIFormatAdapter) ValidateRequest(state *State) error {
	if err := a.OpenAIAdapter.ValidateRequest(state); err != nil {
		return err
	}
	resolution := state.Resolution
	if resolution.Provider != catalog.ProviderAWS ||
		resolution.CoreProvider() == catalog.CoreProviderAWSChatCompletions && resolution.Deployment.Upstream.Regions != nil {
		return nil
	}
	if field := logProbsField(resolution.RawBody()); field != "" {
		return invalidRequest(field + " is not supported for the selected AWS deployment")
	}
	return nil
}

// logProbsField names what asks for log probabilities in a request on either interface, or "".
func logProbsField(raw map[string]json.RawMessage) string {
	for _, name := range []string{"logprobs", "top_logprobs"} {
		if rawJSONValueSet(raw[name]) {
			return name
		}
	}
	var include []string
	if json.Unmarshal(raw["include"], &include) == nil && slices.Contains(include, schemas.ResponsesIncludeOutputTextLogProbs) {
		return "include value " + schemas.ResponsesIncludeOutputTextLogProbs
	}
	return ""
}

// SanitizeRequest sends a reasoning switch as an effort, the one reasoning control of the format, as
// Fireworks documents for the models that it serves. Google Cloud refuses the effort none and turns
// reasoning on and off through each open model's chat template.
func (a OpenAIFormatAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	if state.Resolution.CoreProvider() == catalog.CoreProviderGoogleCloudChatCompletions {
		state.Resolution.SendReasoningSwitchToTemplate()
	} else {
		state.Resolution.SendReasoningSwitchAsEffort()
	}
	return nil
}

// joinTextParts makes one text of a whole reply whose content is a list of parts, as Mistral Medium 3.5
// writes it on Azure when it refers to a tool or a tool's result (capture
// azure/other-model-formats-tool-choice-none). Chat Completions has no part for such a reference, and
// Azure itself leaves the references of Mistral Large 3 out of a whole reply (capture
// azure/mistral-content-parts). Core joins the parts of a stream.
func joinTextParts(reply *schemas.BifrostChatResponse) {
	for _, choice := range reply.Choices {
		if choice.ChatNonStreamResponseChoice == nil || choice.Message == nil || choice.Message.Content == nil || choice.Message.Content.ContentBlocks == nil {
			continue
		}
		var text strings.Builder
		for _, part := range choice.Message.Content.ContentBlocks {
			if part.Type == schemas.ChatContentBlockTypeText && part.Text != nil {
				text.WriteString(*part.Text)
			}
		}
		joined := text.String()
		choice.Message.Content = &schemas.ChatMessageContent{ContentStr: &joined}
	}
}

// IngestResponse and IngestChunk give a reply of Bedrock the form of every other provider's
// (bedrockReply, bedrockReasoning). On Chat Completions, DeepSeek V3.2 also leaves the opening tag of
// its tool call markup at the end of the text before a call, which core's filter removes, holding
// back a stream's text while it can still be that tag.
func (a OpenAIFormatAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if resp != nil && resp.ChatResponse != nil {
		joinTextParts(resp.ChatResponse)
	}
	if bedrockResponses(state) && resp != nil && resp.ResponsesResponse != nil {
		state.bedrockReply.correct(state, resp.ResponsesResponse)
	}
	if bedrockChat(state) && resp != nil && resp.ChatResponse != nil {
		dsml := bedrockprovider.IsDSMLLeakModel(nil, state.Resolution.Deployment.Upstream.Model)
		for index := range resp.ChatResponse.Choices {
			reply := resp.ChatResponse.Choices[index].ChatNonStreamResponseChoice
			if reply == nil || reply.Message == nil || reply.Message.Content == nil || reply.Message.Content.ContentStr == nil {
				continue
			}
			text := *reply.Message.Content.ContentStr
			reasoning, answer, tagged := bedrockReasoning(text)
			assistant := reply.Message.ChatAssistantMessage
			if dsml && assistant != nil && len(assistant.ToolCalls) > 0 {
				answer = bedrockprovider.StripDSMLLeak(answer)
			}
			if !tagged && answer == text {
				continue
			}
			// A reply with nothing but reasoning or a tool call has no content, as OpenAI's has none.
			reply.Message.Content.ContentStr = &answer
			if answer == "" {
				reply.Message.Content = nil
			}
			if reasoning != "" {
				if assistant == nil {
					assistant = &schemas.ChatAssistantMessage{}
					reply.Message.ChatAssistantMessage = assistant
				}
				assistant.Reasoning, assistant.ReasoningDetails = bedrockReasoningText(reasoning)
			}
		}
	}
	return a.OpenAIAdapter.IngestResponse(state, resp, bifrostErr)
}

func (a OpenAIFormatAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if bedrockResponses(state) && chunk != nil && chunk.BifrostResponsesStreamResponse != nil {
		state.bedrockReply.correctEvent(state, chunk.BifrostResponsesStreamResponse)
	}
	if bedrockChat(state) && chunk != nil && chunk.BifrostChatResponse != nil {
		for index := range chunk.BifrostChatResponse.Choices {
			stream := chunk.BifrostChatResponse.Choices[index].ChatStreamResponseChoice
			if stream == nil || stream.Delta == nil || stream.Delta.Content == nil {
				continue
			}
			reasoning, answer, tagged := bedrockReasoning(*stream.Delta.Content)
			if !tagged {
				continue
			}
			stream.Delta.Content = &answer
			if answer == "" {
				stream.Delta.Content = nil
			}
			if reasoning != "" {
				stream.Delta.Reasoning, stream.Delta.ReasoningDetails = bedrockReasoningText(reasoning)
			}
		}
		if state.bedrockDSML == nil && bedrockprovider.IsDSMLLeakModel(nil, state.Resolution.Deployment.Upstream.Model) {
			state.bedrockDSML = &bedrockprovider.DSMLStreamFilter{}
		}
		state.bedrockDSML.FilterChatChunk(chunk.BifrostChatResponse)
	}
	return a.OpenAIAdapter.IngestChunk(state, chunk)
}

// bedrockChat reports whether a request runs on Bedrock's Chat Completions API.
func bedrockChat(state *State) bool {
	return state != nil && state.Resolution != nil && state.Resolution.CoreProvider() == catalog.CoreProviderAWSChatCompletions
}

// Bedrock's Chat Completions API writes the reasoning of a model that has no reasoning field of
// its own into the text, in these tags before the answer: around all of it in a reply, and around
// each piece in a stream (capture aws/chat-completions-in-region-reasoning). AWS documents the tags
// for InvokeModel, which takes the same body.
const (
	bedrockReasoningOpen  = "<reasoning>"
	bedrockReasoningClose = "</reasoning>"
)

// bedrockReasoning splits text that starts with tagged reasoning into the reasoning and the answer
// after it. Text cut off inside the reasoning is all reasoning.
func bedrockReasoning(text string) (reasoning, answer string, tagged bool) {
	answer = text
	for strings.HasPrefix(answer, bedrockReasoningOpen) {
		rest := answer[len(bedrockReasoningOpen):]
		end := strings.Index(rest, bedrockReasoningClose)
		if end < 0 {
			return reasoning + rest, "", true
		}
		reasoning, answer, tagged = reasoning+rest[:end], rest[end+len(bedrockReasoningClose):], true
	}
	return reasoning, answer, tagged
}

// bedrockReasoningText returns the reasoning and details that core gives a reply whose provider
// returns its reasoning in a field.
func bedrockReasoningText(reasoning string) (*string, []schemas.ChatReasoningDetails) {
	text := reasoning
	return &reasoning, []schemas.ChatReasoningDetails{{Index: 0, Type: schemas.BifrostReasoningDetailsTypeText, Text: &text}}
}

func (OpenAIFormatAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	toolType := catalog.CanonicalResponsesToolType(rawString(tool["type"]))
	custom := takesCustomTools(state)
	switch toolType {
	case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeCustom, schemas.ResponsesToolTypeNamespace:
		// Anthropic's client tools read as functions, which only Claude takes.
		_, anthropicTool := catalog.AnthropicClientToolName(rawString(tool["type"]))
		if !anthropicTool && (custom || toolType != schemas.ResponsesToolTypeCustom) {
			return nil
		}
	}
	// The only hosted tool that the catalog offers on these routes is remote MCP, which Azure's
	// Responses API runs as OpenAI's own does.
	if err := hostedToolOffered(state, tool); err != nil {
		return err
	}
	if rawString(tool["type"]) == "mcp" && responsesMCPSupported(state) {
		return nil
	}
	if toolType == schemas.ResponsesToolTypeToolSearch && responsesToolSearchSupported(state) {
		return nil
	}
	supported := "function and namespace"
	switch {
	case responsesToolSearchSupported(state):
		supported = "function, custom, namespace, tool_search, and remote MCP"
	case custom:
		supported = "function, custom, and namespace"
	}
	return invalidRequest("Only " + supported + " tools are supported for " + providerName(state) + " deployments")
}

// providerName is the name of the deployment's provider in a message.
func providerName(state *State) string {
	if state == nil || state.Resolution == nil {
		return "Azure"
	}
	switch state.Resolution.Provider {
	case catalog.ProviderAWS:
		return "AWS"
	case catalog.ProviderGoogleCloud:
		return "Google Cloud"
	}
	return "Azure"
}
