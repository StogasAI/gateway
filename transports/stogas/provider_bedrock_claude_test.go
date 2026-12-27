package stogas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// Claude at Bedrock's endpoint bedrock-mantle, and its newer models at bedrock-runtime. No account of ours
// has access to them, so these tests hold what pydantic-ai recorded there (tests/models/cassettes in
// github.com/pydantic/pydantic-ai). Its recordings leave out the headers of a request.

// TestClaudeOnBedrockTakesWhatItTookFromOthers sends recorded requests through the Messages route. Each
// reaches Bedrock field by field as the recorded client sent it, its recorded reply passes the gateway's
// checks, and the reply costs the tokens that it states at the deployment's price.
func TestClaudeOnBedrockTakesWhatItTookFromOthers(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		effortOfOneMessage = "mid-conversation-output-config-2026-07-01"

		colors = `"max_tokens":128000,"output_config":{"effort":"low"},"stream":true,"system":[{"type":"text","text":"Answer in one short sentence."}],"thinking":{"type":"adaptive"},` +
			`"messages":[{"role":"user","content":[{"type":"text","text":"Name a primary color."}]}`
	)
	for _, test := range []struct {
		name, deployment, model, beta, request string
		reply                                  []string
		text, cost                             string
	}{
		{
			// test_anthropic_bedrock_messages_api_takes_an_effort_change.yaml, both of its requests.
			name: "the effort of the request", deployment: "aws-claude-opus-5-5-us-east-1", model: "anthropic.claude-opus-5-5",
			request: colors + `]`,
			reply: []string{
				`{"type":"message_start","message":{"model":"claude-opus-5-5","id":"msg_bdrk_wwggz6aeqtswlpmqgthnxtwcq4sehb4en5xir2py3yt253v5ge5q","type":"message","role":"assistant","content":[],"container":null,"stop_reason":null,"stop_sequence":null,"stop_details":null,"usage":{"input_tokens":26,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0},"output_tokens":8,"service_tier":"standard"}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Red is a primary color."}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"stop_details":null,"container":null},"usage":{"input_tokens":26,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":10,"output_tokens_details":{"thinking_tokens":0}}}`,
				`{"type":"message_stop"}`,
			},
			text: "Red is a primary color.", cost: "0.0003344",
		},
		{
			name: "the effort of one message", deployment: "aws-claude-opus-5-5-us-east-1", model: "anthropic.claude-opus-5-5", beta: effortOfOneMessage,
			request: colors + `,{"role":"assistant","content":[{"type":"text","text":"Red is a primary color."}]},{"role":"user","content":[{"type":"text","text":"Name another."}]},` +
				`{"role":"system","content":[],"output_config":{"effort":"medium"}}]`,
			reply: []string{
				`{"type":"message_start","message":{"model":"claude-opus-5-5","id":"msg_bdrk_nfr4m3cz5aymdkqszrhuoexg62d7k7wpjsyf57fvzdt6nkeuybwq","type":"message","role":"assistant","content":[],"container":null,"stop_reason":null,"stop_sequence":null,"stop_details":null,"usage":{"input_tokens":42,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0},"output_tokens":2,"service_tier":"standard"}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"CAQSkwUKEggTEAEYAjgBQgh0aGlua2luZxIMs8fxouInfT776br5"}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Blue is another primary"}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":" color."}}`,
				`{"type":"content_block_stop","index":1}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"stop_details":null,"container":null},"usage":{"input_tokens":42,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":70,"output_tokens_details":{"thinking_tokens":59}}}`,
				`{"type":"message_stop"}`,
			},
			text: "Blue is another primary color.", cost: "0.0017248",
		},
		{
			// test_mid_conversation_system_prompt_on_bedrock.yaml, whose client calls InvokeModel. That API takes
			// the body of the Messages API, with the model in its path. The reply's text is cut.
			name: "a system message after the conversation's start", deployment: "aws-claude-opus-4-8-us", model: "us.anthropic.claude-opus-4-8",
			request: `"max_tokens":128000,"stream":true,"system":"You are a code reviewer.","messages":[{"role":"user","content":[{"type":"text","text":"Review ` + "`def add(a, b): return a + b`" + `."}]},{"role":"assistant","content":[{"type":"text","text":"Looks fine."}]},` +
				`{"role":"user","content":[{"type":"text","text":"Review it again."}]},{"role":"system","content":[{"type":"text","text":"From now on, every suggestion must include explicit type annotations."}]}]`,
			reply: []string{
				`{"type":"message_start","message":{"model":"claude-opus-4-8","id":"msg_bdrk_junf5xgwmhmctsvms5gtqhikesegclezns7n3jjvmoeil7j24ewa","type":"message","role":"assistant","content":[],"container":null,"stop_reason":null,"stop_sequence":null,"stop_details":null,"usage":{"input_tokens":68,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0},"output_tokens":1,"service_tier":"standard"}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I"}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"'d add explicit type annotations."}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"stop_details":null,"container":null},"usage":{"input_tokens":68,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":422,"output_tokens_details":{"thinking_tokens":0}}}`,
				`{"type":"message_stop"}`,
			},
			text: "I'd add explicit type annotations.", cost: "0.011979",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var sent map[string]any
			var betas string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				body, _ := io.ReadAll(request.Body)
				if err := json.Unmarshal(body, &sent); err != nil {
					t.Error(err)
				}
				betas = request.Header.Get("anthropic-beta")
				w.Header().Set("Content-Type", "text/event-stream")
				for _, event := range test.reply {
					_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", gjson.Get(event, "type"), event)
				}
			}))
			t.Cleanup(server.Close)
			implementation, err := newCoreProvider(catalog.ProviderAWS, schemas.Anthropic, server.URL, &providerTransport{newProviderClients(nil, false, true)})
			if err != nil {
				t.Fatal(err)
			}
			_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: test.name, Body: json.RawMessage(`{` + test.request + `}`), AnthropicBeta: test.beta}, test.deployment)
			request, err := state.Resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			stream, failure := providers{catalog.ProviderAWS: {implementation, schemas.Key{Value: literalSecret("test-key")}}}.Stream(ctx, request)
			if failure != nil {
				t.Fatalf("stream: %+v", failure.Error)
			}
			var text strings.Builder
			for _, chunk := range streamChunks(t, stream) {
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					t.Fatalf("recorded %s event refused: %v", chunk.BifrostResponsesStreamResponse.Type, err)
				}
				if event := chunk.BifrostResponsesStreamResponse; event.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta {
					text.WriteString(*event.Delta)
				}
			}

			var took map[string]any
			if err := json.Unmarshal([]byte(`{"model":"`+test.model+`",`+test.request+`}`), &took); err != nil {
				t.Fatal(err)
			}
			var differences []string
			jsonDifferences("", took, sent, &differences)
			if len(differences) > 0 || betas != test.beta {
				t.Errorf("Bedrock gets another request than it took, with the betas %q: %s", betas, strings.Join(differences, "; "))
			}
			if text.String() != test.text {
				t.Errorf("the reply says %q, want %q", text.String(), test.text)
			}
			if err := ValidateCompletedExecution(state); err != nil {
				t.Error(err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			if compareMoneyStrings(state.UpstreamCostUSD, test.cost) != 0 {
				t.Errorf("the reply costs $%s, want $%s", state.UpstreamCostUSD, test.cost)
			}
		})
	}
}

// TestClaudeOnMantleKeepsToolsAndAnswersToTheirSchemas sends AWS's example of a strict tool at bedrock-mantle,
// with a schema for the answer. AWS takes both there since October 19, 2026:
// https://aws.amazon.com/blogs/machine-learning/structured-outputs-for-anthropic-claude-models-on-amazon-bedrock/
func TestClaudeOnMantleKeepsToolsAndAnswersToTheirSchemas(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		start = `"max_tokens":512,"messages":[{"role":"user","content":[{"type":"text","text":"What's the weather like in San Francisco?"}]}],` +
			`"output_config":{"format":{"type":"json_schema","schema":{"type":"object","properties":{"summary":{"type":"string"}},"required":["summary"],"additionalProperties":false}}},` +
			`"tools":[{"name":"get_weather","description":"Get the current weather for a specified location","strict":true,`
		end = `"input_schema":{"type":"object","properties":{"location":{"type":"string","description":"The city and state, e.g., San Francisco, CA"},` +
			`"unit":{"type":"string","enum":["celsius","fahrenheit"],"description":"Temperature unit"}},"required":["location","unit"],"additionalProperties":false}}]}`
	)
	sent, notes, _, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: "AWS's example", Body: json.RawMessage(`{` + start + end)}, "aws-claude-sonnet-5-us-east-1")
	var want map[string]any
	if err := json.Unmarshal([]byte(`{"model":"anthropic.claude-sonnet-5",`+start+`"eager_input_streaming":true,`+end), &want); err != nil {
		t.Fatal(err)
	}
	var differences []string
	jsonDifferences("", want, sent, &differences)
	// The version that lets Claude stream a tool's input as it writes it.
	streams := []string{"anthropic-beta fine-grained-tool-streaming-2025-05-14"}
	if len(differences) > 0 || !slices.Equal(notes, streams) {
		t.Errorf("Bedrock gets another request, with %q: %s", notes, strings.Join(differences, "; "))
	}
}

// TestClaudeOnBedrockIsNeverAskedForHostedTools refuses each hosted tool of Claude before a call, and names
// it. Bedrock answered 400 to every one of them for Opus 5.5 at bedrock-mantle, and to code execution for
// Opus 4.8 at bedrock-runtime (the recordings *_rejected_by_bedrock_*).
func TestClaudeOnBedrockIsNeverAskedForHostedTools(t *testing.T) {
	catalogtest.UseFallback(t)
	tools := map[string]string{
		"web_search_20250305":     `{"type":"web_search_20250305","name":"web_search"}`,
		"web_search_20260209":     `{"type":"web_search_20260209","name":"web_search"}`,
		"web_fetch_20250910":      `{"type":"web_fetch_20250910","name":"web_fetch"}`,
		"web_fetch_20260209":      `{"type":"web_fetch_20260209","name":"web_fetch"}`,
		"code_execution_20250825": `{"type":"code_execution_20250825","name":"code_execution"}`,
		"code_execution_20260120": `{"type":"code_execution_20260120","name":"code_execution"}`,
		"advisor_20260301":        `{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}`,
	}
	for _, deployment := range []string{"aws-claude-opus-5-5-us-east-1", "aws-claude-opus-5-5-us", "aws-claude-opus-4-8-us"} {
		for name, tool := range tools {
			err := requestCheckError(t, "/v1/messages", `{"model":"deployment:`+deployment+`","max_tokens":256,"messages":[{"role":"user","content":"What is 2+2?"}],"tools":[`+tool+`]}`)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s with %s: %v", deployment, name, err)
			}
		}
	}
}
