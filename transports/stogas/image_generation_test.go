package stogas

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// Each recorded reply passes. OpenAI makes each image, so the log keeps no call for the client to
// answer, and no call bills anything of its own: OpenAI bills the image model's tokens, which the
// reply reports apart from its usage, to the customer's account.
func TestOpenAIImageGenerationRepliesPass(t *testing.T) {
	for _, test := range []struct {
		capture, name string
		images        int
	}{
		{"image-generation", "an image", 1},
		{"image-generation", "an image edited", 1},
		{"image-generation", "SVG output", 1},
		{"image-generation", "two images", 2},
		// max_tool_calls caps image generation, and the call that it stops ends generating, without
		// an image.
		{"image-generation", "two images under max_tool_calls 1", 2},
		{"image-generation", "an image sent back as an input image", 0},
		{"image-generation-replay", "a stored image", 1},
		{"image-generation-replay", "the image sent back by its ID", 0},
		{"image-generation-replay", "the image sent back with another result", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := hostedToolExchange(t, test.capture, test.name)
			state := customerFileSearchState(t, request)
			if err := ingestHostedToolReply(state, recorded.responsesReply(t)); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			calls := state.loggedToolCalls()
			if len(calls) != test.images {
				t.Fatalf("logged calls %+v, want %d images", calls, test.images)
			}
			for _, call := range calls {
				if call.Type != "image_generation_call" || call.CallID != "" {
					t.Fatalf("logged %+v, want an image that OpenAI made", call)
				}
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			for _, meter := range state.FinalMeters {
				if strings.HasPrefix(meter.MeterKey, "openai_responses_") {
					t.Fatalf("an image billed %+v", meter)
				}
			}
		})
	}
}

// A stream passes with the events that OpenAI sent, and without image generation's lifecycle
// events, which a call that max_tool_calls stops never finishes.
func TestOpenAIImageGenerationStreamsAsRecorded(t *testing.T) {
	recorded, request := hostedToolExchange(t, "image-generation", "a streamed image")
	state := customerFileSearchState(t, request)
	state.Signals = &StandardSignals{Prompt: 10, Completion: 10}
	for sequence, event := range recorded.responsesStream(t) {
		event.SequenceNumber = sequence
		if event.Response != nil {
			event.Response.Model = state.Resolution.Deployment.Upstream.Model
		}
		if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}); err != nil {
			t.Fatalf("recorded event %s refused: %v", event.Type, err)
		}
	}
	calls := state.loggedToolCalls()
	if len(calls) != 1 || calls[0].Type != "image_generation_call" || calls[0].CallID != "" || calls[0].DoneAt.Before(calls[0].StartedAt) {
		t.Fatalf("logged calls = %+v, want one timed image", calls)
	}

	type stream = []*schemas.BifrostResponsesStreamResponse
	withoutLifecycle := func(events stream) stream {
		return slices.DeleteFunc(events, func(event *schemas.BifrostResponsesStreamResponse) bool {
			switch event.Type {
			case schemas.ResponsesStreamResponseTypeImageGenerationCallInProgress, schemas.ResponsesStreamResponseTypeImageGenerationCallGenerating,
				schemas.ResponsesStreamResponseTypeImageGenerationCallCompleted:
				return true
			}
			return false
		})
	}
	if err := replayLocalToolStream(customerFileSearchState(t, request), withoutLifecycle(recorded.responsesStream(t))); err != nil {
		t.Fatalf("a stream without the lifecycle events got %v", err)
	}
}

// Azure makes images on the customer's own deployment of an image model. The tool names it in model, as a request names
// every other deployment, and Azure reads the name in a header alone (capture azure/image-generation). OpenAI gets the
// name of its model where the client wrote it.
func TestAzureGetsTheImageDeploymentInAHeader(t *testing.T) {
	const header = "X-Ms-Oai-Image-Generation-Deployment"
	catalogtest.UseFallback(t)
	recorded := func(name string) (providerExchange, map[string]any) {
		exchange := exchange(t, providerCapture(t, "azure/image-generation"), name)
		var request map[string]any
		decodeExactly(t, exchange.Request.Body, &request)
		return exchange, request
	}
	send := func(deployment string, request map[string]any, tools ...any) (*State, error) {
		request["model"], request["tools"] = "deployment:"+deployment, tools
		var fields map[string]json.RawMessage
		decodeExactly(t, []byte(encodeJSON(t, request)), &fields)
		return recordedState(t, "/v1/responses", fields)
	}
	for _, name := range []string{"an image", "a streamed image"} {
		for deployment, own := range map[string]bool{"azure-gpt-5.6-luna": true, "openai-gpt-5.6-luna": false} {
			exchange, request := recorded(name)
			tool := request["tools"].([]any)[0].(map[string]any)
			tool["model"] = "gpt-image-2.6"
			state, err := send(deployment, request, tool, map[string]any{"type": "function", "name": "look"})
			if err != nil {
				t.Fatalf("%s to %s: %v", name, deployment, err)
			}
			call, err := runCall(t, state, answerWithEventNames(exchange))
			if err != nil || call.failure != nil {
				t.Fatalf("%s to %s: %v, %+v", name, deployment, err, call.failure)
			}
			var headers []string
			if own {
				delete(tool, "model")
				headers = []string{"gpt-image-2.6"}
			}
			if got := call.headers.Values(header); !slices.Equal(got, headers) {
				t.Errorf("%s: %s names %v in the header, want %v", name, deployment, got, headers)
			}
			if sent := gjson.GetBytes(call.sent, "tools.0").Raw; !sameJSON(t, []byte(sent), []byte(encodeJSON(t, tool))) {
				t.Errorf("%s: %s gets the tool %s, want %s", name, deployment, sent, encodeJSON(t, tool))
			}
			image := gjson.Get(encodeJSON(t, call.responses(t)), `output.#(type=="image_generation_call").result`).String()
			if !strings.HasPrefix(image, "/9j/") {
				t.Errorf("%s: the reply from %s has the image %.20q", name, deployment, image)
			}
		}
	}

	image := func(model any) map[string]any { return map[string]any{"type": "image_generation", "model": model} }
	const must = "tools[0].model must name your Azure deployment of an image model"
	for name, test := range map[string]struct {
		tools []any
		want  string
	}{
		"no name":                 {[]any{map[string]any{"type": "image_generation"}}, must},
		"an empty name":           {[]any{image("")}, must},
		"a path":                  {[]any{image("a/b")}, must},
		"a second line":           {[]any{image("a\r\nx-other: b")}, must},
		"two deployments":         {[]any{image("a"), image("b")}, "tools[1].model must name the same Azure deployment as tools[0].model"},
		"one deployment, twice":   {[]any{image("a"), image("a")}, ""},
		"a second without a name": {[]any{image("a"), map[string]any{"type": "image_generation"}}, "tools[1].model must name the same Azure deployment as tools[0].model"},
	} {
		_, request := recorded("an image")
		_, err := send("azure-gpt-5.6-luna", request, test.tools...)
		if got := catalog.PublicError(err).Message; test.want == "" && err != nil || test.want != "" && got != test.want {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

// A call sent back reaches OpenAI as its type and ID alone. OpenAI reads the image by its ID from
// the stored reply, whatever else the item holds (capture openai/image-generation-replay). No other
// deployment can read the stored reply, so each one goes on without the image and the record says so.
func TestOpenAIImageGenerationCallsSentBack(t *testing.T) {
	for _, test := range []struct{ capture, name string }{
		{"image-generation-replay", "the image sent back by its ID"},
		{"image-generation-replay", "the image sent back with another result"},
		{"image-generation", "an image sent back"},
		{"image-generation", "an image sent back without the tool"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, request := hostedToolExchange(t, test.capture, test.name)
			var sent, wire struct {
				Input []json.RawMessage `json:"input"`
			}
			if err := json.Unmarshal([]byte(request), &sent); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(fileSearchProviderBody(t, customerFileSearchState(t, request)), &wire); err != nil {
				t.Fatal(err)
			}
			if len(wire.Input) != len(sent.Input) {
				t.Fatalf("OpenAI got %d items of %d", len(wire.Input), len(sent.Input))
			}
			for index := range sent.Input {
				want := withoutStatus(t, sent.Input[index])
				var item struct{ Type, ID string }
				if err := json.Unmarshal(sent.Input[index], &item); err != nil {
					t.Fatal(err)
				}
				if item.Type == "image_generation_call" {
					want = []byte(`{"type":"image_generation_call","id":"` + item.ID + `"}`)
				}
				if !sameJSON(t, withoutStatus(t, wire.Input[index]), want) {
					t.Fatalf("input[%d] sent as %s, want %s", index, wire.Input[index], want)
				}
			}
		})
	}

	_, request := hostedToolExchange(t, "image-generation-replay", "the image sent back by its ID")
	for _, model := range []string{"deployment:anthropic-claude-sonnet-4-6", "deployment:google-cloud-gemini-3.8-flash"} {
		_, ctx, state := providerBody(t, "/v1/responses", changedRequest(t, request, func(body map[string]any) {
			body["model"] = model
			delete(body, "tools")
		}))
		body := string(preparedProviderBody(t, ctx))
		if provider := state.Resolution.ProviderState(); strings.Contains(body, "image_generation_call") || strings.Contains(body, "ig_") ||
			!slices.Equal(droppedHistory(state), []string{"image_generation"}) || len(provider.Fields) != 0 || provider.Reads != "" {
			t.Errorf("%s gets %s, names %v and reads %+v", model, body, droppedHistory(state), provider)
		}
	}
}

// An image that the request makes reaches the client in the reply, but one that the input sends
// back by its ID lives in a stored reply in one account, so only the account's owner can send it,
// and no input check reads it.
func TestOpenAIImageGenerationProviderState(t *testing.T) {
	_, made := hostedToolExchange(t, "image-generation", "an image")
	if provider := customerFileSearchState(t, made).Resolution.ProviderState(); len(provider.Fields) != 0 {
		t.Fatalf("an image that the request makes reads as provider state %+v", provider)
	}
	_, sentBack := hostedToolExchange(t, "image-generation-replay", "the image sent back by its ID")
	provider := customerFileSearchState(t, sentBack).Resolution.ProviderState()
	if !slices.Equal(provider.Fields, []string{"image_generation_call"}) || provider.Reads != "input[1]" || provider.Keeps {
		t.Fatalf("provider state %+v", provider)
	}
	if err := provider.ManagedRefusal(); err == nil || !strings.Contains(err.Error(), "input[1] needs your own provider credential") {
		t.Fatalf("Stogas's own credential got %v", err)
	}
}

// OpenAI adds its instructions for the tool to the input, under tool_choice none too, and the
// model reads each image that it makes, as the input tokens of each recorded reply show. The hold
// takes both, and each image that the input sends back, which OpenAI reads from the stored reply.
func TestOpenAIImageGenerationHold(t *testing.T) {
	inputTokens := func(recorded providerExchange) int64 {
		var usage struct {
			Usage struct {
				InputTokens int64 `json:"input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(recorded.Response.Body, &usage); err != nil {
			t.Fatal(err)
		}
		return usage.Usage.InputTokens
	}
	recorded, declared := hostedToolExchange(t, "image-generation", "the tool under tool_choice none")
	_, bare := hostedToolExchange(t, "image-generation", "without the tool")
	held := heldInputTokensOf(t, customerFileSearchState(t, declared))
	if without := heldInputTokensOf(t, customerFileSearchState(t, bare)); held < inputTokens(recorded) || held-without < 342 {
		t.Fatalf("held %d with the tool and %d without it; OpenAI counted %d", held, without, inputTokens(recorded))
	}
	for _, name := range []string{"an image", "an image edited", "SVG output", "two images", "two images under max_tool_calls 1"} {
		recorded, request := hostedToolExchange(t, "image-generation", name)
		if held := heldInputTokensOf(t, customerFileSearchState(t, request)); held < inputTokens(recorded) {
			t.Fatalf("%s: held %d; OpenAI counted %d", name, held, inputTokens(recorded))
		}
	}

	recorded, sentBack := hostedToolExchange(t, "image-generation-replay", "the image sent back by its ID")
	withoutCall := changedRequest(t, sentBack, func(body map[string]any) {
		body["input"] = slices.Delete(body["input"].([]any), 1, 2)
	})
	held = heldInputTokensOf(t, customerFileSearchState(t, sentBack))
	if without := heldInputTokensOf(t, customerFileSearchState(t, withoutCall)); held < inputTokens(recorded) || held-without < hostedCallContentTokens {
		t.Fatalf("held %d with the call and %d without it; OpenAI counted %d", held, without, inputTokens(recorded))
	}
}

// Each setting reaches OpenAI as the client sent it, and OpenAI checks its value. Only OpenAI's own
// Responses API makes images, and policy can refuse the tool by name.
func TestOpenAIImageGenerationToolShapes(t *testing.T) {
	for _, tools := range []string{
		`[{"type":"image_generation","action":"edit","background":"transparent","input_fidelity":"high","input_image_mask":{"file_id":"file-1"},` +
			`"model":"gpt-image-1","moderation":"low","output_compression":50,"output_format":"png","partial_images":2,"quality":"high","size":"1024x1536"}]`,
		`[{"type":"image_generation","output_format":"svg","svg":{"model":"gpt-6-luna","reasoning":{"effort":"low"}}}]`,
		`[{"type":"image_generation","output_format":"gif","complexity":"high","frame_count":4,"frame_duration_ms":250}]`,
	} {
		state := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":`+tools+`}`)
		if got := state.Resolution.HostedTools(); !slices.Equal(got, []catalog.HostedTool{catalog.HostedToolImageGeneration}) {
			t.Fatalf("hosted tools of %s = %v", tools, got)
		}
		var wire struct {
			Tools json.RawMessage `json:"tools"`
		}
		if err := json.Unmarshal(fileSearchProviderBody(t, state), &wire); err != nil {
			t.Fatal(err)
		}
		if !sameJSON(t, wire.Tools, []byte(tools)) {
			t.Fatalf("OpenAI got tools %s", wire.Tools)
		}
	}
	for _, test := range []struct{ name, tools, want string }{
		// Core reads each setting as its type, and the body does not parse.
		{"partial images as text", `[{"type":"image_generation","partial_images":"2"}]`, "tools[0].partial_images has an invalid type or value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := customerRequestError(t, []byte(`{"model":"provider:openai gpt-5.5","input":"hi","tools":`+test.tools+`}`))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want %q", err, test.want)
			}
		})
	}
	err := customerRequestError(t, []byte(`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"image_generation"}]}`))
	if err == nil || !strings.Contains(err.Error(), "No deployment for this request runs") {
		t.Fatalf("Claude with image generation got %v", err)
	}
}
