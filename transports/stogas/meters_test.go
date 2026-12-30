package stogas

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func TestEstimatedInputMeterIsIndependentOfReportedAndChargedUsage(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions",
		Body: []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":16}`)})
	if err != nil {
		t.Fatal(err)
	}
	estimate, known := resolution.EstimatedInputTokens()
	if !known || estimate <= 0 {
		t.Fatal("request has no local estimate")
	}
	state := testState(&State{Resolution: resolution})
	before := metersForState(state)
	if _, invented := before[billing.MeterTotalInputTokens]; invented {
		t.Fatal("estimate became observed usage")
	}
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{PromptTokens: 4, CompletionTokens: 1, TotalTokens: 5})
	after := metersForState(state)
	for _, meters := range []billing.EventMeters{before, after} {
		meter := meters[billing.MeterEstimatedInputTokens]
		if meter.Quantity != strconv.Itoa(estimate) || meter.RateKey != nil || meter.RateUSD != nil || meter.USD != nil {
			t.Fatalf("estimate changed or acquired a price: %#v", meter)
		}
	}
	if after[billing.MeterTotalInputTokens].Quantity != "4" {
		t.Fatal("estimate replaced actual usage")
	}
}

func TestHeldOutputMeterRecordsTheHoldsOutput(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		// The request's own limit bounds what OpenAI writes, reasoning included.
		{`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":16}`, "16"},
		// Grok reasons past the request's limit, so its hold covers the deployment's maximum.
		{`{"model":"provider:azure grok-4.7","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":16}`, ""},
	} {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(test.body)})
		if err != nil {
			t.Fatal(err)
		}
		hold, err := baseHoldEstimate(testState(&State{Resolution: resolution}))
		if err != nil {
			t.Fatal(err)
		}
		state := testState(&State{Resolution: resolution, Hold: hold})
		want := test.want
		if want == "" {
			want = strconv.Itoa(resolution.Deployment.MaxOutputTokens)
		}
		meter := metersForState(state)[billing.MeterHeldOutputTokens]
		if meter.Quantity != want || meter.RateKey != nil || meter.USD != nil {
			t.Fatalf("%s: held output meter = %#v, want %s without a price", resolution.Deployment.ID, meter, want)
		}
	}
	// A request that never held records nothing.
	if _, recorded := metersForState(testState(&State{}))[billing.MeterHeldOutputTokens]; recorded {
		t.Fatal("a request without a hold recorded held output")
	}
}

func TestMetersKeepActualUsageAboveHold(t *testing.T) {
	state := testState(&State{
		Hold: HoldEstimate{Meters: []catalog.MeterEstimate{
			{MeterKey: billing.MeterInputTokens, Quantity: "50", HoldRequired: true},
			{MeterKey: billing.MeterOutputTokens, Quantity: "20", HoldRequired: true},
		}},
		FinalMeters: []catalog.MeterEstimate{
			{MeterKey: billing.MeterInputTokens, Quantity: "100", RateKey: billing.RatePerMillionTokens, RateUSD: "2", AmountUSD: "0.0002"},
		},
	})
	usage := &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 30, TotalTokens: 130}
	setSignalsFromUsage(state, usage)
	setSignalsFromUsage(state, usage) // A terminal usage snapshot is cumulative.
	meters := metersForState(state)
	if state.Signals.PromptTokens() != 100 || meters[billing.MeterInputTokens].Quantity != "100" {
		t.Fatalf("actual billed usage was lost: %#v", meters)
	}
	for key, quantity := range map[string]string{billing.MeterTotalInputTokens: "100", billing.MeterTotalOutputTokens: "30", billing.MeterTotalTokens: "130"} {
		meter := meters[key]
		if meter.Quantity != quantity || meter.RateKey != nil || meter.RateUSD != nil || meter.USD != nil {
			t.Fatalf("%s: %#v", key, meter)
		}
	}
	encoded, err := json.Marshal(meters[billing.MeterTotalTokens])
	if err != nil || string(encoded) != `{"quantity":"130"}` {
		t.Fatalf("informational meter = %s, %v", encoded, err)
	}
}

func TestMeterTotalsDoNotDoubleCountCacheDurationsOrUnknownUsage(t *testing.T) {
	state := testState(&State{})
	setSignalsFromUsage(state, &schemas.BifrostLLMUsage{
		PromptTokens: 1300, CompletionTokens: 10, TotalTokens: 1310,
		PromptTokensDetails: &schemas.ChatPromptTokensDetails{CachedReadTokens: 300, CachedWriteTokens: 300,
			CachedWriteTokenDetails: &schemas.ChatCachedWriteTokenDetails{CachedWriteTokens5m: 100, CachedWriteTokens1h: 200}},
	})
	meters := metersForState(state)
	if meters[billing.MeterTotalCacheWriteTokens].Quantity != "300" || meters[billing.MeterTotalInputTokens].Quantity != "1300" || meters[billing.MeterTotalTokens].Quantity != "1310" {
		t.Fatalf("cache parts counted twice: %#v", meters)
	}
	partial := testState(&State{})
	setSignalsFromUsage(partial, &schemas.BifrostLLMUsage{CompletionTokens: 10})
	if _, invented := metersForState(partial)[billing.MeterTotalTokens]; invented {
		t.Fatal("partial usage became a known total")
	}
	if len(metersForState(testState(&State{}))) != 0 {
		t.Fatal("unknown usage became zero")
	}
}

// Claude states at the end of a stream that it did not think.
func TestAStreamOfClaudeWithoutThinkingReportsZeroReasoningTokens(t *testing.T) {
	events := exchange(t, providerCapture(t, "anthropic/service-tiers"), "auto streamed").Response.Events
	for _, responses := range []bool{false, true} {
		state := testState(&State{})
		for _, chunk := range claudeStreamChunks(t, testCallContext(t, nil), events, responses) {
			switch event := chunk.BifrostResponsesStreamResponse; {
			case event == nil:
				setSignalsFromUsage(state, chunk.BifrostChatResponse.Usage)
			case event.Response != nil:
				setSignalsFromUsage(state, event.Response.Usage.ToBifrostLLMUsage())
			}
		}
		if meter, ok := metersForState(state)[billing.MeterReasoningTokens]; !ok || meter.Quantity != "0" {
			t.Errorf("responses=%t: reasoning tokens = %+v, reported %t", responses, meter, ok)
		}
	}
}

// Grok's usage counts reasoning apart from the completion, on Azure and on Google Cloud alike. A client reads, and
// Stogas bills, every token that the model generated as completion, in a whole reply and in a stream.
func TestGroksReasoningIsBilledAndShownAsCompletion(t *testing.T) {
	for name, recorded := range map[string]providerExchange{
		"whole":  exchange(t, providerCapture(t, "azure/other-model-formats-output-limits"), "grok-4.7 with max_tokens of 12"),
		"stream": exchange(t, providerCapture(t, "google-cloud/chat-completions-grok-4"), "xai/grok-4.7 parallel calls in a stream"),
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if len(recorded.Response.Events) == 0 {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(recorded.Response.Body)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				for _, event := range recorded.Response.Events {
					_, _ = io.WriteString(w, "data: "+encodeJSON(t, event)+"\n\n")
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}))
			t.Cleanup(server.Close)
			state := testCallState(schemas.Azure, schemas.ChatCompletionRequest)
			var usage *schemas.BifrostLLMUsage
			if provider := testProviders(t, schemas.Azure, server.URL); len(recorded.Response.Events) == 0 {
				reply, failure := provider.Call(testCallContext(t, state), testCall(schemas.Azure, "grok-4.7", false, false))
				if failure != nil {
					t.Fatalf("%+v", failure.Error)
				}
				if err := state.Adapter.IngestResponse(state, reply, nil); err != nil {
					t.Fatal(err)
				}
				usage = reply.ChatResponse.Usage
			} else {
				stream, failure := provider.Stream(testCallContext(t, state), testCall(schemas.Azure, "grok-4.7", false, true))
				if failure != nil {
					t.Fatalf("%+v", failure.Error)
				}
				for _, chunk := range streamChunks(t, stream) {
					if err := state.Adapter.IngestChunk(state, chunk); err != nil {
						t.Fatal(err)
					}
					if chunk.BifrostChatResponse.Usage != nil {
						usage = chunk.BifrostChatResponse.Usage
					}
				}
			}
			reasoning := usage.CompletionTokensDetails.ReasoningTokens
			if generated := usage.TotalTokens - usage.PromptTokens; reasoning == 0 || usage.CompletionTokens != generated ||
				state.Signals.CompletionTokens() != generated || state.Signals.ReasoningTokens() != reasoning {
				t.Errorf("the client reads %+v with %d reasoning tokens, and %d with %d are billed, want %d", usage, reasoning,
					state.Signals.CompletionTokens(), state.Signals.ReasoningTokens(), generated)
			}
		})
	}
}

func TestReasoningMeterIsZeroOnlyWhenTheProviderReportsIt(t *testing.T) {
	chat := func(payload string) *schemas.BifrostLLMUsage {
		var usage schemas.BifrostLLMUsage
		if err := schemas.Unmarshal([]byte(payload), &usage); err != nil {
			t.Fatal(err)
		}
		usage.NormalizeReasoningTokens()
		return &usage
	}
	responses := func(payload string) *schemas.BifrostLLMUsage {
		var usage schemas.ResponsesResponseUsage
		if err := schemas.Unmarshal([]byte(payload), &usage); err != nil {
			t.Fatal(err)
		}
		return usage.ToBifrostLLMUsage()
	}
	claude := func(payload string) *schemas.BifrostLLMUsage {
		var usage anthropicprovider.AnthropicUsage
		if err := schemas.Unmarshal([]byte(payload), &usage); err != nil {
			t.Fatal(err)
		}
		return anthropicprovider.ConvertAnthropicUsageToBifrostUsage(&usage).ToBifrostLLMUsage()
	}
	const counts = `"prompt_tokens":4,"completion_tokens":6,"total_tokens":10`
	for name, test := range map[string]struct {
		snapshots []*schemas.BifrostLLMUsage
		want      string // "" means the meter is absent.
	}{
		"reported zero":                             {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":0}}`)}, "0"},
		"reported count":                            {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":4}}`)}, "4"},
		"top-level count":                           {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"reasoning_tokens":4}`)}, "4"},
		"top-level default zero":                    {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"reasoning_tokens":0}`)}, ""},
		"no details":                                {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `}`)}, ""},
		"null details":                              {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"completion_tokens_details":null}`)}, ""},
		"count above completion":                    {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":9}}`)}, ""},
		"Responses reported zero":                   {[]*schemas.BifrostLLMUsage{responses(`{"input_tokens":4,"output_tokens":6,"total_tokens":10,"output_tokens_details":{"reasoning_tokens":0}}`)}, "0"},
		"Responses without details":                 {[]*schemas.BifrostLLMUsage{responses(`{"input_tokens":4,"output_tokens":6,"total_tokens":10}`)}, ""},
		"Claude reported zero":                      {[]*schemas.BifrostLLMUsage{claude(`{"input_tokens":4,"output_tokens":6,"output_tokens_details":{"thinking_tokens":0}}`)}, "0"},
		"Claude reported count":                     {[]*schemas.BifrostLLMUsage{claude(`{"input_tokens":4,"output_tokens":6,"output_tokens_details":{"thinking_tokens":5}}`)}, "5"},
		"Claude without a breakdown":                {[]*schemas.BifrostLLMUsage{claude(`{"input_tokens":4,"output_tokens":6}`)}, ""},
		"Claude with web searches and no breakdown": {[]*schemas.BifrostLLMUsage{claude(`{"input_tokens":4,"output_tokens":6,"server_tool_use":{"web_search_requests":1}}`)}, ""},
		"a later report is kept": {[]*schemas.BifrostLLMUsage{
			chat(`{` + counts + `}`),
			chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":0}}`),
			chat(`{` + counts + `}`),
		}, "0"},
		"negative count":           {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":-5}}`)}, ""},
		"negative top-level count": {[]*schemas.BifrostLLMUsage{chat(`{` + counts + `,"reasoning_tokens":-5}`)}, ""},
		"a later count above completion replaces an earlier count": {[]*schemas.BifrostLLMUsage{
			chat(`{"prompt_tokens":4,"completion_tokens":3,"total_tokens":7,"completion_tokens_details":{"reasoning_tokens":2}}`),
			chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":9}}`),
		}, ""},
		"a count survives a later snapshot without one": {[]*schemas.BifrostLLMUsage{
			chat(`{` + counts + `,"completion_tokens_details":{"reasoning_tokens":2}}`),
			chat(`{` + counts + `}`),
		}, "2"},
	} {
		t.Run(name, func(t *testing.T) {
			state := testState(&State{})
			for _, usage := range test.snapshots {
				setSignalsFromUsage(state, usage)
			}
			meters := metersForState(state)
			meter, ok := meters[billing.MeterReasoningTokens]
			if test.want == "" && ok || test.want != "" && meter.Quantity != test.want {
				t.Fatalf("reasoning meter = %#v (present %v), want %q", meter, ok, test.want)
			}
			// Output tokens stay completion minus reported reasoning, so unknown reasoning
			// never changes them.
			if meters[billing.MeterTotalOutputTokens].Quantity != "6" {
				t.Fatalf("total output = %#v", meters[billing.MeterTotalOutputTokens])
			}
		})
	}
}
