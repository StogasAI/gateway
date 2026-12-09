package stogas

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// searchModelRequest is a Chat Completions request to a search model with the given messages.
func searchModelRequest(messages ...json.RawMessage) string {
	list, _ := json.Marshal(messages)
	return fmt.Sprintf(`{"model":"gpt-5-search-api","messages":%s,"web_search_options":{"search_context_size":"low"},"max_completion_tokens":300}`, list)
}

// TestRecordedSearchModelReplyReturnsInALaterRequest sends the gateway the message that OpenAI's
// search model returned, as a client that keeps the conversation does, and the request that
// OpenAI took with it.
func TestRecordedSearchModelReplyReturnsInALaterRequest(t *testing.T) {
	capture := providerCapture(t, "openai/search-models-chat")
	var reply struct {
		Choices []struct {
			Message json.RawMessage `json:"message"`
		} `json:"choices"`
	}
	if err := sonic.Unmarshal(exchange(t, capture, "reply").Response.Body, &reply); err != nil || len(reply.Choices) != 1 {
		t.Fatalf("recorded reply: %v", err)
	}
	user := json.RawMessage(`{"role":"user","content":"hi"}`)
	if err := validateResolvedChat(t, searchModelRequest(user, reply.Choices[0].Message, user)); err != nil {
		t.Fatalf("the gateway refuses the message that the search model returned: %v", err)
	}
	var taken struct {
		Messages []json.RawMessage `json:"messages"`
	}
	sentBack := exchange(t, capture, "reply sent back")
	if err := sonic.Unmarshal(sentBack.Request.Body, &taken); err != nil || sentBack.Response.Status != 200 {
		t.Fatalf("recorded request: status %d, %v", sentBack.Response.Status, err)
	}
	if err := validateResolvedChat(t, searchModelRequest(taken.Messages...)); err != nil {
		t.Fatalf("the gateway refuses a conversation that OpenAI took: %v", err)
	}
}

// TestRecordedSearchModelUsageBillsOneCallAndThePagesItRead prices the usage that OpenAI reported
// for a search, whole and at the end of a stream: the pages count as prompt tokens, far more than
// the question holds, and the request pays one search-model call.
func TestRecordedSearchModelUsageBillsOneCallAndThePagesItRead(t *testing.T) {
	capture := providerCapture(t, "openai/search-models-chat")
	whole := exchange(t, capture, "reply")
	events := exchange(t, capture, "stream").Response.Events
	for name, body := range map[string]json.RawMessage{"reply": whole.Response.Body, "stream": events[len(events)-1]} {
		var reported struct {
			Usage *schemas.BifrostLLMUsage `json:"usage"`
		}
		if err := sonic.Unmarshal(body, &reported); err != nil || reported.Usage == nil {
			t.Fatalf("%s: no usage: %v", name, err)
		}
		if reported.Usage.PromptTokens < 1000 {
			t.Fatalf("%s: the recording counts %d prompt tokens, which holds no pages", name, reported.Usage.PromptTokens)
		}
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(searchModelRequest(json.RawMessage(`{"role":"user","content":"hi"}`))),
		})
		if err != nil {
			t.Fatal(err)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		for _, step := range []func(*State) error{state.Adapter.ValidateRequest, state.Adapter.SanitizeRequest, state.Adapter.EstimateHold} {
			if err := step(state); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		setSignalsFromUsage(state, reported.Usage)
		if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		input := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)
		if input == nil || input.Quantity != strconv.Itoa(reported.Usage.PromptTokens) {
			t.Fatalf("%s: input meter %#v, want %d tokens", name, input, reported.Usage.PromptTokens)
		}
		if call := findMeterEstimate(state.FinalMeters, MeterOpenAIChatCompletionSearchModelCalls); call == nil || call.Quantity != "1" {
			t.Fatalf("%s: search call meter %#v, want one call", name, call)
		}
		if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
			t.Fatalf("%s: the hold %s is below the cost %s", name, state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
		}
	}
}
