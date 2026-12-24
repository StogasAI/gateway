package stogas

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// gptOnGoogleBody prepares a client's request for one of OpenAI's GPT models on Google Cloud and
// returns the body that Agent Platform's Responses API receives.
func gptOnGoogleBody(t *testing.T, path, body string) (map[string]json.RawMessage, *State) {
	t.Helper()
	state, err := resolveGoogleState(t, path, body)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Resolution.RunsOpenAIOnCloud() || state.Resolution.CoreProvider() != catalog.CoreProviderGoogleCloudOpenAIResponses {
		t.Fatalf("the request runs on %s", state.Resolution.CoreProvider())
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	SetState(ctx, state)
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if request.ResponsesRequest == nil || request.ResponsesRequest.Provider != catalog.CoreProviderGoogleCloudOpenAIResponses {
		t.Fatalf("the request is no Responses request of the route: %+v", request)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	sent := map[string]json.RawMessage{}
	if err := json.Unmarshal(preparedProviderBody(t, ctx), &sent); err != nil {
		t.Fatal(err)
	}
	return sent, state
}

// OpenAI's GPT models on Google Cloud take OpenAI's own Responses API, so a request reaches Agent
// Platform as it reaches OpenAI: the bare model, the effort, encrypted reasoning for the next turn,
// function, custom and namespace tools as the client named them, the prompt cache key and the
// customer's user. The gateway stores nothing there.
func TestGoogleCloudSendsOpenAIModelsAResponsesRequest(t *testing.T) {
	catalogtest.UseFallback(t)
	sent, _ := gptOnGoogleBody(t, "/v1/responses", `{
		"model":"google-cloud-gpt-6.3-astra-us",
		"input":"hi",
		"reasoning":{"effort":"max"},
		"text":{"verbosity":"low"},
		"prompt_cache_key":"thread-1",
		"user":"user-1",
		"max_output_tokens":4096,
		"tools":[
			{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}},
			{"type":"custom","name":"run","description":"Runs a script"},
			{"type":"namespace","name":"crm","description":"CRM tools","tools":[{"type":"function","name":"find","parameters":{"type":"object","properties":{}}}]}
		]
	}`)
	for field, want := range map[string]string{
		"model":             `"gpt-6.3-astra"`,
		"store":             `false`,
		"include":           `["reasoning.encrypted_content"]`,
		"prompt_cache_key":  `"thread-1"`,
		"user":              `"user-1"`,
		"max_output_tokens": `4096`,
	} {
		if got := string(sent[field]); got != want {
			t.Errorf("%s = %s, want %s", field, got, want)
		}
	}
	var reasoning struct {
		Effort string `json:"effort"`
	}
	var text struct {
		Verbosity string `json:"verbosity"`
	}
	var tools []struct {
		Type, Name string
		Tools      []struct{ Name string }
	}
	if json.Unmarshal(sent["reasoning"], &reasoning) != nil || reasoning.Effort != "max" {
		t.Errorf("reasoning = %s", sent["reasoning"])
	}
	if json.Unmarshal(sent["text"], &text) != nil || text.Verbosity != "low" {
		t.Errorf("text = %s", sent["text"])
	}
	if err := json.Unmarshal(sent["tools"], &tools); err != nil || len(tools) != 3 ||
		tools[0].Type != "function" || tools[0].Name != "lookup" ||
		tools[1].Type != "custom" || tools[1].Name != "run" ||
		tools[2].Type != "namespace" || tools[2].Name != "crm" || len(tools[2].Tools) != 1 || tools[2].Tools[0].Name != "find" {
		t.Errorf("tools = %s (%v)", sent["tools"], err)
	}

	// A Chat Completions request reaches the same API.
	sent, state := gptOnGoogleBody(t, "/v1/chat/completions", `{
		"model":"google-cloud-gpt-6.2-sol",
		"messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}],
		"reasoning_effort":"high",
		"max_completion_tokens":2048
	}`)
	if string(sent["model"]) != `"gpt-6.2-sol"` || string(sent["store"]) != "false" || string(sent["max_output_tokens"]) != "2048" ||
		json.Unmarshal(sent["reasoning"], &reasoning) != nil || reasoning.Effort != "high" || len(sent["input"]) == 0 {
		t.Errorf("translated body = %v", sent)
	}
	if state.Resolution.WireRoute() != catalog.RouteResponses {
		t.Errorf("the Chat Completions request calls %s", state.Resolution.WireRoute())
	}
}

// A shell and a tool search that the client runs, and OpenAI's compaction, which Google and OpenAI list
// for Agent Platform, reach it as the client wrote them, with their calls and results.
func TestGoogleCloudTakesOpenAIsClientToolsAndCompaction(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, test := range map[string]struct{ fields, input, tools string }{
		"a shell": {
			input: `[{"type":"message","role":"user","content":"List the files."},{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]}},{"type":"shell_call_output","call_id":"call_1","output":[{"stdout":"a.txt","stderr":"","outcome":{"type":"exit","exit_code":0}}]}]`,
			tools: `[{"type":"shell"}]`,
		},
		"a tool search": {
			input: `[{"type":"message","role":"user","content":"Find it."},{"type":"tool_search_call","call_id":"call_1","execution":"client","arguments":{"goal":"crm"}},{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[{"type":"function","name":"find","defer_loading":true,"parameters":{"type":"object","properties":{}}}]}]`,
			tools: `[{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object","properties":{"goal":{"type":"string"}}}}]`,
		},
		"a compaction at a threshold": {fields: `"context_management":[{"type":"compaction","compact_threshold":1000}],`, input: `[{"type":"message","role":"user","content":"hi"}]`},
		"a compaction on request":     {input: `[{"type":"message","role":"user","content":"hi"},{"type":"compaction_trigger"}]`},
	} {
		client := `{"model":"google-cloud-gpt-6.3-astra",` + test.fields + `"input":` + test.input
		if test.tools != "" {
			client += `,"tools":` + test.tools
		}
		sent, _ := gptOnGoogleBody(t, "/v1/responses", client+`}`)
		if !sameJSON(t, sent["input"], json.RawMessage(test.input)) || test.tools != "" && !sameJSON(t, sent["tools"], json.RawMessage(test.tools)) {
			t.Errorf("%s: Google gets input %s and tools %s", name, sent["input"], sent["tools"])
		}
		if test.fields != "" && !sameJSON(t, sent["context_management"], json.RawMessage(`[{"type":"compaction","compact_threshold":1000}]`)) {
			t.Errorf("%s: Google gets %s", name, sent["context_management"])
		}
	}
}

// Google serves no hosted tool, stored state, background work, audio or 12-hour cache write for OpenAI's
// models. It has no computer tool, and OpenAI's guide leaves apply_patch out.
func TestGoogleCloudRefusesWhatItDoesNotServeForOpenAIModels(t *testing.T) {
	catalogtest.UseFallback(t)
	const model = `"model":"google-cloud-gpt-6.3-astra",`
	if _, err := resolveGoogleState(t, "/v1/responses", `{`+model+`"input":"hi"}`); err != nil {
		t.Fatalf("the plain request: %v", err)
	}
	for name, test := range map[string]struct{ body, want string }{
		"web search":      {`"input":"hi","tools":[{"type":"web_search"}]`, "runs web_search"},
		"file search":     {`"input":"hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]`, "runs file_search"},
		"code":            {`"input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]`, "runs code_interpreter"},
		"remote MCP":      {`"input":"hi","tools":[{"type":"mcp","server_label":"docs","server_url":"https://mcp.example.com"}]`, "runs mcp"},
		"a hosted shell":  {`"input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto"}}]`, "runs shell"},
		"a hosted search": {`"input":"hi","tools":[{"type":"tool_search"}]`, "The tool tool_search with execution server is supported only for OpenAI's models on OpenAI and Azure"},
		"a computer":      {`"input":"hi","tools":[{"type":"computer"}]`, "The tool computer is supported only for OpenAI's models on OpenAI and AWS"},
		"apply_patch":     {`"input":"hi","tools":[{"type":"apply_patch"}]`, "The tool apply_patch is supported only for OpenAI's models on OpenAI"},
		"stored response": {`"input":"hi","previous_response_id":"resp_1"`, "previous_response_id needs"},
		"store":           {`"input":"hi","store":true`, "store needs"},
		"background":      {`"input":"hi","background":true`, "background is not supported"},
		"audio":           {`"input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAA"}]}]`, "audio"},
	} {
		if _, err := resolveGoogleState(t, "/v1/responses", `{`+model+test.body+`}`); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}

	// Google Cloud refuses explicit cache options, so the request runs with its automatic cache.
	sent, _ := gptOnGoogleBody(t, "/v1/responses", `{`+model+`"input":"hi","prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`)
	if options, ok := sent["prompt_cache_options"]; ok {
		t.Errorf("prompt_cache_options = %s", options)
	}
}

// No reply of OpenAI's models on Agent Platform has been recorded, and Google reports Meta's models
// under their publisher, so a reply may name the model with or without openai/. Any other model
// is a mismatch, and OpenAI's own API never reports a publisher.
func TestGoogleCloudReplyNamesTheOpenAIModel(t *testing.T) {
	catalogtest.UseFallback(t)
	state, err := resolveGoogleState(t, "/v1/responses", `{"model":"google-cloud-gpt-6.3-astra","input":"hi"}`)
	if err != nil {
		t.Fatal(err)
	}
	for reported, want := range map[string]error{
		"gpt-6.3-astra":                   nil,
		"gpt-6.3-astra-2026-12-11":        nil,
		"openai/gpt-6.3-astra":            nil,
		"openai/gpt-6.3-astra-2026-12-11": nil,
		"openai/gpt-6.2-astra":            ErrProviderExecutionMismatch,
		"meta/gpt-6.3-astra":              ErrProviderExecutionMismatch,
		"gpt-6.2-sol":                     ErrProviderExecutionMismatch,
	} {
		if got := validateActualResponseModel(state, reported); got != want {
			t.Errorf("%s: %v, want %v", reported, got, want)
		}
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"openai-gpt-6.3-astra","input":"hi"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got := validateActualResponseModel(testPair(resolution), "openai/gpt-6.3-astra"); got != ErrProviderExecutionMismatch {
		t.Errorf("OpenAI's own API with a publisher: %v", got)
	}
}
