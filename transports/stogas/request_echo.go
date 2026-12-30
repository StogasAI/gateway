package stogas

import (
	"cmp"
	"encoding/json"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// requestEcho are the parameters of a request that a Responses reply repeats.
type requestEcho struct {
	Conversation         *schemas.ResponsesResponseConversation `json:"conversation"`
	PreviousResponseID   *string                                `json:"previous_response_id"`
	Include              []string                               `json:"include"`
	Instructions         *string                                `json:"instructions"`
	MaxOutputTokens      *int                                   `json:"max_output_tokens"`
	MaxToolCalls         *int                                   `json:"max_tool_calls"`
	Metadata             *map[string]any                        `json:"metadata"`
	ParallelToolCalls    *bool                                  `json:"parallel_tool_calls"`
	PromptCacheKey       *string                                `json:"prompt_cache_key"`
	PromptCacheRetention *string                                `json:"prompt_cache_retention"`
	PromptCacheOptions   *schemas.PromptCacheOptions            `json:"prompt_cache_options"`
	PresencePenalty      *float64                               `json:"presence_penalty"`
	FrequencyPenalty     *float64                               `json:"frequency_penalty"`
	Reasoning            *schemas.ResponsesParametersReasoning  `json:"reasoning"`
	SafetyIdentifier     *string                                `json:"safety_identifier"`
	StreamOptions        *schemas.ResponsesStreamOptions        `json:"stream_options"`
	Temperature          *float64                               `json:"temperature"`
	Text                 *schemas.ResponsesTextConfig           `json:"text"`
	TopLogProbs          *int                                   `json:"top_logprobs"`
	TopP                 *float64                               `json:"top_p"`
	ToolChoice           *schemas.ResponsesToolChoice           `json:"tool_choice"`
	Tools                []schemas.ResponsesTool                `json:"tools"`
	Truncation           *string                                `json:"truncation"`
}

// echoRequest writes the parameters that a reply repeats as the client sent them, because the provider got some
// of them in another form: a redacted text, the hash of an identifier, or a tool's credentials. A setting that
// the client left out, or that the deployment serves the request without, keeps what the provider says it ran
// with, except where the gateway sent one of its own, and so does one that lets the model choose: OpenAI
// answers the context auto and the summary auto with what it chose.
func echoRequest(resolution *catalog.ResolvedRequest, response *schemas.BifrostResponsesResponse) error {
	sent, body := requestEcho{}, resolution.WireView().RawBody()
	encoded, err := json.Marshal(body)
	if err != nil || json.Unmarshal(encoded, &sent) != nil {
		return ErrProviderResponseMalformed
	}
	if effort := rawString(body["reasoning.effort"]); sent.Reasoning == nil && effort != "" {
		sent.Reasoning = &schemas.ResponsesParametersReasoning{Effort: &effort}
	}
	if sent.Reasoning, sent.Text, err = resolution.OwnSettings(sent.Reasoning, sent.Text); err != nil {
		return ErrProviderResponseMalformed
	}
	if own, ran := sent.Reasoning, response.Reasoning; own != nil && ran != nil {
		own.Effort, own.Mode = cmp.Or(own.Effort, ran.Effort), cmp.Or(own.Mode, ran.Mode)
		own.Context, own.Summary = cmp.Or(ran.Context, own.Context), cmp.Or(ran.Summary, own.Summary)
	}
	if own, ran := sent.Text, response.Text; own != nil && ran != nil {
		own.Format, own.Verbosity = cmp.Or(own.Format, ran.Format), cmp.Or(own.Verbosity, ran.Verbosity)
	}
	if own, ran := sent.PromptCacheOptions, response.PromptCacheOptions; own != nil && ran != nil {
		own.Mode, own.TTL = cmp.Or(own.Mode, ran.Mode), cmp.Or(own.TTL, ran.TTL)
	}
	response.Conversation = nil
	if sent.Conversation != nil {
		// OpenAI gives the conversation as an object, whichever form the request named it in.
		id := sent.Conversation.ResponsesResponseConversationStr
		if object := sent.Conversation.ResponsesResponseConversationStruct; object != nil {
			id = &object.ID
		}
		response.Conversation = &schemas.ResponsesResponseConversation{
			ResponsesResponseConversationStruct: &schemas.ResponsesResponseConversationStruct{ID: stringValue(id)},
		}
	}
	response.Instructions = nil
	if own := resolution.ClientInstructions(sent.Instructions); own != nil {
		response.Instructions = &schemas.ResponsesResponseInstructions{ResponsesResponseInstructionsStr: own}
	}
	response.PreviousResponseID = sent.PreviousResponseID
	response.Include = sent.Include
	response.Metadata = cmp.Or(sent.Metadata, response.Metadata)
	response.PromptCacheKey = sent.PromptCacheKey
	response.SafetyIdentifier = sent.SafetyIdentifier
	response.StreamOptions = sent.StreamOptions
	response.Tools = redactResponsesToolCredentials(sent.Tools)

	response.Background = cmp.Or(response.Background, new(false))
	response.Store = cmp.Or(response.Store, new(resolution.ProviderState().Store))
	response.MaxOutputTokens = cmp.Or(sent.MaxOutputTokens, response.MaxOutputTokens)
	response.MaxToolCalls = cmp.Or(sent.MaxToolCalls, response.MaxToolCalls)
	response.ParallelToolCalls = cmp.Or(sent.ParallelToolCalls, response.ParallelToolCalls)
	response.PromptCacheOptions = cmp.Or(sent.PromptCacheOptions, response.PromptCacheOptions)
	response.PromptCacheRetention = cmp.Or(sent.PromptCacheRetention, response.PromptCacheRetention)
	response.PresencePenalty = cmp.Or(sent.PresencePenalty, response.PresencePenalty)
	response.FrequencyPenalty = cmp.Or(sent.FrequencyPenalty, response.FrequencyPenalty)
	response.Reasoning = cmp.Or(sent.Reasoning, response.Reasoning)
	response.Temperature = cmp.Or(sent.Temperature, response.Temperature)
	response.Text = cmp.Or(sent.Text, response.Text)
	response.TopLogProbs = cmp.Or(sent.TopLogProbs, response.TopLogProbs)
	response.TopP = cmp.Or(sent.TopP, response.TopP)
	response.ToolChoice = cmp.Or(sent.ToolChoice, response.ToolChoice)
	response.Truncation = cmp.Or(sent.Truncation, response.Truncation)
	return nil
}

// FailedResponse is the response of a Responses stream that fails: its error, and what every reply repeats of
// the request. It holds no output, because the client has what had arrived.
func FailedResponse(state *State, failure schemas.ResponsesResponseError) (*schemas.BifrostResponsesResponse, error) {
	response := &schemas.BifrostResponsesResponse{Status: new(schemas.ResponsesResponseStatusFailed), Error: &failure}
	return response, echoRequest(state.Resolution.ClientView(), response)
}
