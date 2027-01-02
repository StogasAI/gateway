package stogas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/tidwall/gjson"
)

// testAccount is the provider account that the credential of every test pair reaches.
const testAccount = "acct-test"

// boundReasoning is OpenAI's encrypted reasoning that the test account produced, as a reply returns
// it.
func boundReasoning(content string) string {
	return "openai:" + testAccount + ":" + content
}

// historyDeployments are a deployment of each kind that takes back different reasoning: Claude,
// OpenAI's models on OpenAI and Azure, Gemini on Google Cloud, and open models on Azure and Chutes.
var historyDeployments = []string{"deployment:anthropic-claude-sonnet-4-6", "provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol", "deployment:google-cloud-gemini-3.8-flash", "deployment:azure-deepseek-v4-flash-0423", "deployment:chutes-glm-5.2"}

// openModels are the deployments of historyDeployments that take back plain reasoning.
var openModels = []string{"deployment:azure-deepseek-v4-flash-0423", "deployment:chutes-glm-5.2"}

// providerHistory is the conversation of a provider's body: OpenAI's input or messages, or Gemini's
// contents.
func providerHistory(body map[string]json.RawMessage) string {
	return string(body["input"]) + string(body["messages"]) + string(body["contents"])
}

// testPair is the state of a pair whose credential reaches the test account.
func testPair(resolution *catalog.ResolvedRequest) *State {
	resolution.SetAccountTag(testAccount)
	return NewState(resolution, "sk-test")
}

// providerBody passes a request on path through its checks and returns the body that its provider
// gets, with the context of the provider call.
func providerBody(t *testing.T, path, body string) (map[string]json.RawMessage, *schemas.BifrostContext, *State) {
	t.Helper()
	return providerBodyOf(t, catalog.RequestInput{Path: path, Body: []byte(body)})
}

// providerBodyOf is providerBody for a request with other input, such as a redaction policy.
func providerBodyOf(t *testing.T, input catalog.RequestInput) (map[string]json.RawMessage, *schemas.BifrostContext, *State) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	return attemptBody(t, resolution)
}

// attemptBody is providerBody for one attempt of a request.
func attemptBody(t *testing.T, resolution *catalog.ResolvedRequest) (map[string]json.RawMessage, *schemas.BifrostContext, *State) {
	t.Helper()
	return stateBody(t, testPair(resolution))
}

// stateBody is attemptBody for an attempt with its credential.
func stateBody(t *testing.T, state *State) (map[string]json.RawMessage, *schemas.BifrostContext, *State) {
	t.Helper()
	resolution := state.Resolution
	if err := ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetState(ctx, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(preparedProviderBody(t, ctx), &fields); err != nil {
		t.Fatal(err)
	}
	return fields, ctx, state
}

// requestCheckError is the error of the checks of a request on path.
func requestCheckError(t *testing.T, path, body string) error {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: path, Body: []byte(body)})
	if err != nil {
		return err
	}
	state := testPair(resolution)
	return resolution.ClientError(ValidateRequest(state))
}

// claudeThinkingContent is the encrypted content of the reasoning item in which a Claude reply
// returns a thinking block.
func claudeThinkingContent(t *testing.T, thinking string) string {
	t.Helper()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	var message anthropic.AnthropicMessageResponse
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":"msg_01","type":"message","role":"assistant","model":"claude-sonnet-4-6",`+
		`"content":[{"type":"thinking","thinking":%q,"signature":"sig-%s"},{"type":"text","text":"Hi."}],`+
		`"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`, thinking, thinking)), &message); err != nil {
		t.Fatal(err)
	}
	for _, item := range message.ToBifrostResponsesResponse(ctx).Output {
		if item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
			return *item.ResponsesReasoning.EncryptedContent
		}
	}
	t.Fatal("the reply has no encrypted reasoning")
	return ""
}

// assistantBlocks are the content blocks of the assistant turns of an Anthropic body, joined as
// Anthropic joins consecutive messages of one role.
func assistantBlocks(t *testing.T, body map[string]json.RawMessage) [][]map[string]json.RawMessage {
	t.Helper()
	var messages []struct {
		Role    string                       `json:"role"`
		Content []map[string]json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(body["messages"], &messages); err != nil {
		t.Fatal(err)
	}
	var turns [][]map[string]json.RawMessage
	for index, message := range messages {
		if message.Role != "assistant" {
			continue
		}
		if index > 0 && messages[index-1].Role == "assistant" {
			turns[len(turns)-1] = append(turns[len(turns)-1], message.Content...)
		} else {
			turns = append(turns, message.Content)
		}
	}
	return turns
}

// blockFields reads the named fields of each block, so that a comparison ignores the fields that
// core adds, such as cache controls.
func blockFields(blocks []map[string]json.RawMessage, names ...string) string {
	var fields []string
	for _, block := range blocks {
		var parts []string
		for _, name := range names {
			if value, ok := block[name]; ok {
				parts = append(parts, name+"="+string(value))
			}
		}
		fields = append(fields, strings.Join(parts, " "))
	}
	return strings.Join(fields, "\n")
}

const weatherTool = `"tools":[{"type":"function","name":"get_weather","description":"Look up the weather.",` +
	`"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}]`

// A Claude turn with signed thinking, redacted thinking, text, an omitted progress update and a
// tool call, streamed as Anthropic streams it.
var claudeToolTurnStream = []string{
	`{"type":"message_start","message":{"id":"msg_01round","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Look up "}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Paris."}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBsig"}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"EmwKAhgB"}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
	`{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Checking."}}`,
	`{"type":"content_block_stop","index":2}`,
	`{"type":"content_block_start","index":3,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
	`{"type":"content_block_delta","index":3,"delta":{"type":"thinking_delta","thinking":""}}`,
	`{"type":"content_block_delta","index":3,"delta":{"type":"signature_delta","signature":"EqQBupdate"}}`,
	`{"type":"content_block_stop","index":3}`,
	`{"type":"content_block_start","index":4,"content_block":{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{}}}`,
	`{"type":"content_block_delta","index":4,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Paris\"}"}}`,
	`{"type":"content_block_stop","index":4}`,
	`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":40}}`,
	`{"type":"message_stop"}`,
}

// A Responses client, such as Codex, gets each of Claude's thinking blocks as one of OpenAI's
// reasoning items, which pass the gateway's checks of the reply. The next request sends the blocks
// that start the turn back to Anthropic exactly as Claude returned them, with the text and the tool
// call, and leaves out the progress update after the text, which Anthropic allows.
func TestClaudeReasoningRoundTripsThroughResponses(t *testing.T) {
	request := `{"model":"deployment:anthropic-claude-sonnet-4-6","reasoning":{"effort":"medium"},"include":["reasoning.encrypted_content"],` +
		`"max_output_tokens":2048,"stream":true,` + weatherTool + `,"input":[{"role":"user","content":"Weather in Paris?"}]}`
	body, ctx, state := providerBody(t, "/v1/responses", request)
	if _, ok := body["include"]; ok {
		t.Fatalf("include reached Anthropic: %s", body["include"])
	}
	streamState := anthropic.AcquireAnthropicResponsesStreamState()
	defer anthropic.ReleaseAnthropicResponsesStreamState(streamState)
	var output []schemas.ResponsesMessage
	sequence := 0
	for _, line := range claudeToolTurnStream {
		var event anthropic.AnthropicStreamEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, streamState)
		if bifrostErr != nil {
			t.Fatalf("convert %s: %v", event.Type, bifrostErr.Error)
		}
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}); err != nil {
				t.Fatalf("ingest %s: %v", chunk.Type, err)
			}
			if chunk.Type == schemas.ResponsesStreamResponseTypeCompleted {
				output = chunk.Response.Output
			}
		}
		sequence += len(chunks)
	}
	if len(output) != 5 {
		t.Fatalf("output = %d items, want reasoning, reasoning, message, reasoning, function call", len(output))
	}
	items := make([]string, 0, len(output))
	for _, item := range output {
		encoded, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, string(encoded))
	}
	next := `{"model":"deployment:anthropic-claude-sonnet-4-6","reasoning":{"effort":"medium"},"include":["reasoning.encrypted_content"],"max_output_tokens":2048,` +
		weatherTool + `,"input":[{"role":"user","content":"Weather in Paris?"},` + strings.Join(items, ",") +
		`,{"type":"function_call_output","call_id":"toolu_01","output":"18 C and sunny"}]}`
	nextBody, _, _ := providerBody(t, "/v1/responses", next)
	turns := assistantBlocks(t, nextBody)
	got := blockFields(turns[0], "type", "thinking", "signature", "data", "text", "id", "name", "input")
	want := strings.Join([]string{
		`type="thinking" thinking="Look up Paris." signature="EqQBsig"`,
		`type="redacted_thinking" data="EmwKAhgB"`,
		`type="text" text="Checking."`,
		`type="tool_use" id="toolu_01" name="get_weather" input={"city":"Paris"}`,
	}, "\n")
	if len(turns) != 1 || got != want {
		t.Fatalf("assistant blocks =\n%s\nwant\n%s", got, want)
	}
}

// One input with Claude's, OpenAI's and plain reasoning: each deployment gets only the reasoning
// that it takes back. OpenAI-format deployments get only the encrypted reasoning of their own
// account, with the provider's own content and without its summary, and never another account's
// or content that the gateway did not bind.
func TestResponsesDeploymentsGetOnlyReasoningTheyTakeBack(t *testing.T) {
	input := `"input":[{"role":"user","content":"hi"},` +
		`{"type":"reasoning","id":"rs_claude","summary":[{"type":"summary_text","text":"Plan."}],"encrypted_content":"` + claudeThinkingContent(t, "Plan.") + `"},` +
		`{"type":"reasoning","id":"rs_openai","summary":[{"type":"summary_text","text":"Summed up."}],"encrypted_content":"` + boundReasoning("gAAAAopaque") + `"},` +
		`{"type":"reasoning","id":"rs_other","summary":[],"encrypted_content":"openai:acct-other:gAAAAother"},` +
		`{"type":"reasoning","id":"rs_unbound","summary":[],"encrypted_content":"gAAAAunbound"},` +
		`{"type":"reasoning","id":"rs_plain","summary":[],"content":[{"type":"reasoning_text","text":"Thinking."}]},` +
		`{"role":"assistant","content":[{"type":"output_text","text":"Hello."}]},{"role":"user","content":"again"}]`

	body, _, _ := providerBody(t, "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6",`+input+`}`)
	if got := blockFields(assistantBlocks(t, body)[0], "type", "thinking", "signature", "text"); got != `type="thinking" thinking="Plan." signature="sig-Plan."`+"\n"+`type="text" text="Hello."` {
		t.Fatalf("Claude's assistant blocks =\n%s", got)
	}
	for _, model := range []string{"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol"} {
		body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`",`+input+`}`)
		var items []map[string]json.RawMessage
		if err := json.Unmarshal(body["input"], &items); err != nil {
			t.Fatal(err)
		}
		var reasoning []string
		for _, item := range items {
			if string(item["type"]) == `"reasoning"` {
				reasoning = append(reasoning, string(item["id"])+"="+string(item["encrypted_content"]))
			}
		}
		if got := strings.Join(reasoning, ","); got != `"rs_openai"="gAAAAopaque"` || !strings.Contains(string(body["input"]), `"Hello."`) ||
			strings.Contains(string(body["input"]), "Summed up.") {
			t.Fatalf("%s input = %s", model, body["input"])
		}
	}
}

// A reasoning model of OpenAI's returns its reasoning only as encrypted content, so the gateway asks
// for that content beside what the client asks for, once.
func TestResponsesAskForEncryptedReasoningBesideTheClientsInclude(t *testing.T) {
	for _, test := range []struct{ include, want string }{
		{``, `["reasoning.encrypted_content"]`},
		{`,"include":[]`, `["reasoning.encrypted_content"]`},
		{`,"include":["message.output_text.logprobs"]`, `["message.output_text.logprobs","reasoning.encrypted_content"]`},
		{`,"include":["reasoning.encrypted_content","web_search_call.action.sources"]`, `["reasoning.encrypted_content","web_search_call.action.sources"]`},
	} {
		for _, model := range []string{"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol"} {
			body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`","input":"hi"`+test.include+`}`)
			if got := string(body["include"]); got != test.want {
				t.Errorf("%s with %q: include = %s, want %s", model, test.include, got, test.want)
			}
		}
	}
}

// One Chat Completions history with Claude's, OpenAI's and plain reasoning: each deployment gets
// only the reasoning that it takes back, and an assistant message that held only reasoning that a
// deployment cannot read goes, since providers refuse an empty one.
func TestChatDeploymentsGetOnlyReasoningTheyTakeBack(t *testing.T) {
	messages := `"messages":[{"role":"user","content":"hi"},` +
		`{"role":"assistant","content":"Hello.","reasoning":"Greet.","reasoning_details":[{"index":0,"type":"reasoning.text","text":"Greet.","signature":"sig"},{"index":1,"type":"reasoning.encrypted","data":"redacted"}]},` +
		`{"role":"user","content":"Go on."},` +
		`{"role":"assistant","content":"More.","reasoning_details":[{"index":0,"type":"reasoning.encrypted","id":"rs_1","data":"gAAAAopaque"},` +
		`{"index":1,"type":"reasoning.encrypted","data":"` + boundReasoning("gAAAAwithout-id") + `"}]},` +
		`{"role":"user","content":"And?"},` +
		`{"role":"assistant","reasoning":"Plain thought."},` +
		`{"role":"user","content":"Done?"}]`

	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:anthropic-claude-sonnet-4-6",`+messages+`}`)
	turns := assistantBlocks(t, body)
	got := make([]string, 0, len(turns))
	for _, turn := range turns {
		got = append(got, blockFields(turn, "type", "thinking", "signature", "data", "text"))
	}
	want := []string{
		`type="thinking" thinking="Greet." signature="sig"` + "\n" + `type="redacted_thinking" data="redacted"` + "\n" + `type="text" text="Hello."`,
		`type="text" text="More."`,
	}
	if strings.Join(got, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Fatalf("Claude's assistant turns =\n%s", strings.Join(got, "\n--\n"))
	}

	for _, model := range openModels {
		body, _, _ = providerBody(t, "/v1/chat/completions", `{"model":"`+model+`",`+messages+`}`)
		var wire []map[string]json.RawMessage
		if err := json.Unmarshal(body["messages"], &wire); err != nil {
			t.Fatal(err)
		}
		var reasoning []string
		for _, message := range wire {
			if string(message["role"]) == `"assistant"` {
				reasoning = append(reasoning, string(message["reasoning_content"]))
			}
			if message["reasoning_details"] != nil || message["reasoning"] != nil {
				t.Fatalf("%s messages = %s", model, body["messages"])
			}
		}
		if strings.Join(reasoning, ",") != `,,"Plain thought."` {
			t.Fatalf("%s reasoning = %s", model, strings.Join(reasoning, ","))
		}
	}
}

// Reasoning history passes the same checks on every deployment, so whether a request is valid
// never depends on the deployment that routing picks. What a provider signed is for the provider to check.
func TestReasoningHistoryChecksAreTheSameOnEveryDeployment(t *testing.T) {
	for _, test := range []struct{ name, path, fields, want string }{
		{"altered Claude block", "/v1/responses", `"input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"bifrost:rt1:signature:anthropic-claude-v1:"},` +
			`{"role":"assistant","content":"Hello."},{"role":"user","content":"again"}]`, "Invalid value for 'input[1].encrypted_content'. Send it back unchanged."},
		{"unknown detail", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"Hello.",` +
			`"reasoning_details":[{"index":0,"type":"reasoning.plan","text":"Plan."}]},{"role":"user","content":"again"}]`, "Invalid value: 'reasoning.plan'. Supported values are: 'reasoning.encrypted', 'reasoning.summary', and 'reasoning.text'."},
		{"altered account item", "/v1/responses", `"input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"openai:acct-test"},` +
			`{"role":"assistant","content":"Hello."},{"role":"user","content":"again"}]`, "Invalid value for 'input[1].encrypted_content'. Send it back unchanged."},
		{"altered account detail", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"Hello.",` +
			`"reasoning_details":[{"index":0,"type":"reasoning.encrypted","id":"rs_1","data":"openai::gAAAA"}]},{"role":"user","content":"again"}]`, "Invalid value for 'messages[1].reasoning_details[0].data'. Send it back unchanged."},
		{"altered Gemini signature", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"Hello.",` +
			`"reasoning_details":[{"index":0,"type":"reasoning.encrypted","data":"gemini::AQID"}]},{"role":"user","content":"again"}]`, "Invalid value for 'messages[1].reasoning_details[0].data'. Send it back unchanged."},
		{"altered Gemini item", "/v1/responses", `"input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"gemini:acct-test"},` +
			`{"role":"assistant","content":"Hello."},{"role":"user","content":"again"}]`, "Invalid value for 'input[1].encrypted_content'. Send it back unchanged."},
	} {
		for _, model := range historyDeployments {
			t.Run(test.name+"/"+model, func(t *testing.T) {
				err := requestCheckError(t, test.path, `{"model":"`+model+`",`+test.fields+`}`)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("error = %v, want %q", err, test.want)
				}
			})
		}
	}
}

// A reply to a Responses request that did not include reasoning.encrypted_content returns reasoning
// items with a summary at most, and a client that appends the reply's output to its input sends
// them back. They hold nothing to continue from, so every deployment takes the request and gets
// the rest of the input. Plain reasoning reaches open models without the summary beside it.
func TestReasoningItemsWithNothingToContinueFromAreLeftOut(t *testing.T) {
	input := `"input":[{"role":"user","content":"Weather in Paris?"},` +
		`{"id":"rs_1","type":"reasoning","summary":[{"type":"summary_text","text":"Look it up."}]},` +
		`{"id":"rs_2","type":"reasoning","summary":[],"encrypted_content":null},` +
		`{"id":"rs_3","type":"reasoning","summary":[{"type":"summary_text","text":"Shown."}],"content":[{"type":"reasoning_text","text":"Paris, then."}]},` +
		`{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"Paris\"}"},` +
		`{"type":"function_call_output","call_id":"call_1","output":"18 C and sunny"}]`
	for _, model := range historyDeployments {
		body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`",`+weatherTool+`,`+input+`}`)
		history := providerHistory(body)
		if !strings.Contains(history, "get_weather") || !strings.Contains(history, "18 C and sunny") {
			t.Fatalf("%s lost the tool call or its result: %s", model, history)
		}
		for _, gone := range []string{"Look it up.", "Shown.", "rs_1", "rs_2"} {
			if strings.Contains(history, gone) {
				t.Fatalf("%s got %q: %s", model, gone, history)
			}
		}
		if plain := strings.Contains(history, "Paris, then."); plain != slices.Contains(openModels, model) {
			t.Fatalf("%s plain reasoning sent = %v: %s", model, plain, history)
		}
	}
}

// TestThinkingOfAMessagesRequest sends each form of an earlier thinking block to a model of each kind. Claude gets what it
// signed, also where the client left out the empty text of thinking that Claude did not show. Only the models that reason
// in plain text get thinking that nothing signed, which is how the gateway returns theirs. Beside signed or encrypted
// thinking it is the summary of that, and no model gets it. OpenAI gets its own under the ID of its item.
func TestThinkingOfAMessagesRequest(t *testing.T) {
	const hidden = `type="thinking" thinking="" signature="sig"`
	summary := func(beside string) string {
		return `{"type":"thinking","thinking":"Summary.","signature":""},` + beside
	}
	encrypted := func(content string) string { return `{"type":"redacted_thinking","data":"` + content + `"}` }
	for name, test := range map[string]struct {
		blocks, claude string
		plain, openai  bool
	}{
		"signed":                              {blocks: `{"type":"thinking","thinking":"Plan.","signature":"sig"}`, claude: `type="thinking" thinking="Plan." signature="sig"`},
		"signed and not shown":                {blocks: `{"type":"thinking","thinking":"","signature":"sig"}`, claude: hidden},
		"signed, without the empty text":      {blocks: `{"type":"thinking","signature":"sig"}`, claude: hidden},
		"with an empty signature":             {blocks: `{"type":"thinking","thinking":"Plan.","signature":""}`, plain: true},
		"without a signature":                 {blocks: `{"type":"thinking","thinking":"Plan."}`, plain: true},
		"without anything":                    {blocks: `{"type":"thinking","thinking":"","signature":""}`},
		"beside what Claude signed":           {blocks: summary(`{"type":"thinking","thinking":"Plan.","signature":"sig"}`), claude: `type="thinking" thinking="Plan." signature="sig"`},
		"beside what Claude encrypted":        {blocks: summary(encrypted("EmwKAhgB")), claude: `type="redacted_thinking" data="EmwKAhgB"`},
		"beside what OpenAI encrypted":        {blocks: summary(encrypted("brid_rs_1:" + boundReasoning("gAAAAopaque"))), openai: true},
		"of another account, and its summary": {blocks: summary(encrypted("brid_rs_1:openai:acct-other:gAAAAopaque"))},
	} {
		for _, model := range historyDeployments {
			body, _, _ := providerBody(t, "/v1/messages", `{"model":"`+model+`","max_tokens":2048,"messages":[{"role":"user","content":"hi"},`+
				`{"role":"assistant","content":[`+test.blocks+`,{"type":"text","text":"Hello."}]},{"role":"user","content":"again"}]}`)
			history := providerHistory(body)
			if !strings.Contains(history, "Hello.") || strings.Contains(history, "Summary.") || strings.Contains(history, "brid_") {
				t.Errorf("%s: %s got %s", name, model, history)
			}
			if strings.Contains(model, "claude") {
				want := strings.TrimPrefix(test.claude+"\n"+`type="text"`, "\n")
				if got := blockFields(assistantBlocks(t, body)[0], "type", "thinking", "signature", "data"); got != want {
					t.Errorf("%s: Claude got\n%s\nnot\n%s", name, got, want)
				}
				continue
			}
			if got := strings.Contains(history, "Plan."); got != (test.plain && slices.Contains(openModels, model)) {
				t.Errorf("%s: %s gets the text: %v: %s", name, model, got, history)
			}
			item := gjson.GetBytes(body["input"], `#(type=="reasoning")`)
			if got := item.Get("id").Str + " " + item.Get("encrypted_content").Str; test.openai && strings.Contains(model, "gpt") && got != "rs_1 gAAAAopaque" ||
				!test.openai && item.Exists() {
				t.Errorf("%s: %s gets the item %s", name, model, item.Raw)
			}
		}
	}
}

// OpenAI's reply after an image holds an assistant message without text (capture
// openai/image-generation). It passes as history, and only OpenAI's models on Responses, which take
// it back, get it: it holds nothing for a model to read, and gpt-oss refuses an empty reply (capture
// openai/blank-messages).
func TestAssistantMessagesWithoutTextGoOnlyToOpenAIResponses(t *testing.T) {
	const input = `[{"role":"user","content":"Draw a red circle."},{"id":"msg_1","type":"message","status":"completed",` +
		`"content":[{"type":"output_text","annotations":[],"logprobs":[],"text":""}],"phase":"final_answer","role":"assistant"},` +
		`{"role":"assistant","content":" "},{"role":"user","content":"Make it blue."}]`
	keeps := map[string]bool{"provider:openai gpt-5.5": true, "deployment:azure-gpt-5.6-sol": true}
	for _, model := range historyDeployments {
		body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`","input":`+input+`}`)
		history := providerHistory(body)
		kept := strings.Contains(history, `"role":"assistant"`) || strings.Contains(history, `"role":"model"`)
		if !strings.Contains(history, "Make it blue.") || kept != keeps[model] {
			t.Fatalf("%s history = %s", model, history)
		}
	}
}

// An empty reasoning_details or annotations array holds nothing: a client's stream accumulator
// leaves the first for a reply without reasoning, and OpenAI's own replies carry the second.
func TestEmptyReplyArraysInChatHistoryAreAccepted(t *testing.T) {
	messages := `"messages":[{"role":"user","content":"hi"},` +
		`{"role":"assistant","content":"Hello.","refusal":null,"annotations":[],"reasoning_details":[]},` +
		`{"role":"user","content":"again"}]`
	for _, model := range historyDeployments {
		body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"`+model+`",`+messages+`}`)
		history := providerHistory(body)
		if !strings.Contains(history, "Hello.") || strings.Contains(history, "annotations") || strings.Contains(history, "reasoning_details") {
			t.Fatalf("%s history = %s", model, history)
		}
	}
}

// TestChatReplyWithReasoningTextGoesBackUnchanged sends a reply's message back as a client that
// appends it to its history does. A reply carries reasoning text under both of its names,
// reasoning and reasoning_content, so a request takes both, and either alone.
func TestChatReplyWithReasoningTextGoesBackUnchanged(t *testing.T) {
	reply, err := sonic.Marshal(schemas.ChatMessage{
		Role:    schemas.ChatMessageRoleAssistant,
		Content: &schemas.ChatMessageContent{ContentStr: new("4")},
		ChatAssistantMessage: &schemas.ChatAssistantMessage{
			Reasoning:        new("two and two"),
			ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 0, Type: schemas.BifrostReasoningDetailsTypeText, Text: new("two and two")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(reply, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["reasoning"]) != `"two and two"` || string(fields["reasoning_content"]) != `"two and two"` {
		t.Fatalf("a reply carries reasoning under both names, got %s", reply)
	}
	conversation := func(assistant string) string {
		return `"messages":[{"role":"user","content":"2+2?"},` + assistant + `,{"role":"user","content":"again"}]`
	}
	for _, model := range historyDeployments {
		for name, assistant := range map[string]string{
			"the reply":              string(reply),
			"reasoning_content only": `{"role":"assistant","content":"4","reasoning_content":"two and two"}`,
			"reasoning only":         `{"role":"assistant","content":"4","reasoning":"two and two"}`,
		} {
			if err := requestCheckError(t, "/v1/chat/completions", `{"model":"`+model+`",`+conversation(assistant)+`}`); err != nil {
				t.Errorf("%s, %s: %v", model, name, err)
			}
		}
		for name, assistant := range map[string]string{
			"not a string": `{"role":"assistant","content":"4","reasoning_content":["two and two"]}`,
		} {
			if err := requestCheckError(t, "/v1/chat/completions", `{"model":"`+model+`",`+conversation(assistant)+`}`); err == nil {
				t.Errorf("%s, %s: accepted", model, name)
			}
		}
	}

	// Open models take plain reasoning back, once, whichever name the client used.
	for _, model := range openModels {
		for _, assistant := range []string{string(reply), `{"role":"assistant","content":"4","reasoning_content":"two and two"}`} {
			body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"`+model+`",`+conversation(assistant)+`}`)
			var wire []map[string]json.RawMessage
			if err := json.Unmarshal(body["messages"], &wire); err != nil {
				t.Fatal(err)
			}
			if string(wire[1]["reasoning_content"]) != `"two and two"` || wire[1]["reasoning"] != nil || wire[1]["reasoning_details"] != nil {
				t.Fatalf("%s assistant message = %s", model, body["messages"])
			}
		}
	}
}

// A conversation can move from OpenRouter, whose reasoning details carry a format, can lack an
// index, and include summaries. Every deployment takes them. No provider gets a summary, a format,
// or another provider's signed or encrypted reasoning, Claude gets its redacted thinking although
// OpenRouter gave it an ID, and open models get the plain reasoning of a message without a summary.
func TestOpenRouterReasoningDetailsAreAccepted(t *testing.T) {
	messages := `"messages":[{"role":"user","content":"hi"},` +
		`{"role":"assistant","content":"Hello.","reasoning":"Summed up.","reasoning_details":[` +
		`{"type":"reasoning.summary","summary":"Summed up.","id":"rs_1","format":"openai-responses-v1","index":0},` +
		`{"type":"reasoning.encrypted","data":"gAAAAforeign","id":"rs_1","format":"openai-responses-v1","index":0}]},` +
		`{"role":"user","content":"Go on."},` +
		`{"role":"assistant","content":"More.","reasoning":"Thought it through.","reasoning_details":[` +
		`{"type":"reasoning.text","text":"Thought it through.","format":"unknown"}]},` +
		`{"role":"user","content":"Next?"},` +
		`{"role":"assistant","content":"Last.","reasoning_details":[` +
		`{"type":"reasoning.encrypted","data":"claude-redacted","id":"rd_1","format":"anthropic-claude-v1","index":0},` +
		`{"type":"reasoning.encrypted","data":"gemini-signature","format":"google-gemini-v1","index":1},` +
		`{"type":"reasoning.text","text":"Gemini thought.","signature":"gemini-sig","format":"google-gemini-v1","index":2}]},` +
		`{"role":"user","content":"Done?"}]`
	for _, model := range historyDeployments {
		body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"`+model+`",`+messages+`}`)
		history := providerHistory(body)
		for _, gone := range []string{"Summed up.", "gAAAAforeign", "format", "gemini-signature", "gemini-sig", "Gemini thought."} {
			if strings.Contains(history, gone) {
				t.Fatalf("%s got %q: %s", model, gone, history)
			}
		}
		if plain := strings.Contains(history, "Thought it through."); plain != slices.Contains(openModels, model) {
			t.Fatalf("%s plain reasoning sent = %v: %s", model, plain, history)
		}
		claude := model == "deployment:anthropic-claude-sonnet-4-6"
		if claude {
			if got := blockFields(assistantBlocks(t, body)[2], "type", "data", "text"); got != `type="redacted_thinking" data="claude-redacted"`+"\n"+`type="text" text="Last."` {
				t.Fatalf("Claude's last assistant blocks =\n%s", got)
			}
		} else if strings.Contains(history, "claude-redacted") {
			t.Fatalf("%s got Claude's redacted thinking: %s", model, history)
		}
	}
}

// A conversation can move from OpenRouter, whose Responses reasoning items carry a format and, for
// Claude, the signature of the thinking in their content or the redacted thinking in their
// encrypted content. Claude gets both as its blocks, open models get plain reasoning, and no
// provider gets a format, a summary, or another provider's signed or encrypted reasoning.
func TestOpenRouterReasoningItemsAreAccepted(t *testing.T) {
	input := `"input":[{"role":"user","content":"hi"},` +
		`{"type":"reasoning","id":"rs_claude","format":"anthropic-claude-v1","signature":"sig-openrouter",` +
		`"summary":[{"type":"summary_text","text":"Summed up."}],"content":[{"type":"reasoning_text","text":"Thought it through."}]},` +
		`{"type":"reasoning","id":"rs_redacted","format":"anthropic-claude-v1","summary":[],"encrypted_content":"claude-redacted"},` +
		`{"type":"reasoning","id":"rs_openai","format":"openai-responses-v1","signature":null,` +
		`"summary":[{"type":"summary_text","text":"Summed up."}],"encrypted_content":"gAAAAforeign"},` +
		`{"type":"reasoning","id":"rs_xai","format":"xai-responses-v1","summary":[],"encrypted_content":"xai-encrypted"},` +
		`{"type":"reasoning","id":"rs_gemini","format":"google-gemini-v1","signature":"gemini-sig","summary":[],` +
		`"content":[{"type":"reasoning_text","text":"Gemini thought."}]},` +
		`{"type":"reasoning","id":"rs_plain","format":"unknown","summary":[],"content":[{"type":"reasoning_text","text":"Plain thought."}]},` +
		`{"role":"assistant","content":[{"type":"output_text","text":"Hello."}]},{"role":"user","content":"again"}]`
	for _, model := range historyDeployments {
		body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`",`+input+`}`)
		claude := model == "deployment:anthropic-claude-sonnet-4-6"
		if claude {
			if got := blockFields(assistantBlocks(t, body)[0], "type", "thinking", "signature", "data", "text"); got != `type="thinking" thinking="Thought it through." signature="sig-openrouter"`+"\n"+
				`type="redacted_thinking" data="claude-redacted"`+"\n"+`type="text" text="Hello."` {
				t.Fatalf("Claude's assistant blocks =\n%s", got)
			}
		}
		history := providerHistory(body)
		for _, gone := range []string{"Summed up.", "gAAAAforeign", "format", "anthropic-claude-v1", "xai-encrypted", "gemini-sig", "Gemini thought."} {
			if strings.Contains(history, gone) {
				t.Fatalf("%s got %q: %s", model, gone, history)
			}
		}
		if got := strings.Contains(history, "sig-openrouter") || strings.Contains(history, "claude-redacted"); got != claude {
			t.Fatalf("%s Claude's thinking sent = %v: %s", model, got, history)
		}
		if plain := strings.Contains(history, "Plain thought."); plain != slices.Contains(openModels, model) {
			t.Fatalf("%s plain reasoning sent = %v: %s", model, plain, history)
		}
	}
}

// A conversation can move from Gemini to any deployment, on either interface. Only Gemini, through
// the account that produced them, gets the thought signatures of a recorded reply back, and no
// deployment gets the summary of its thoughts, which a client shows. Through another account, Gemini
// gets Google's placeholder in place of each call's signature.
func TestGeminiReasoningGoesBackOnlyToItsAccount(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "google-cloud/generate-content-tools"), "tools at mode AUTO")
	message := geminiClientReply(t, geminiAsk+`}`, recorded).Choices[0].Message
	const summary = "My Thought Process for Fulfilling Your Weather Request"
	details := message.ChatAssistantMessage.ReasoningDetails
	if len(details) != 2 || details[1].Data == nil || !strings.Contains(*message.ChatAssistantMessage.Reasoning, summary) {
		t.Fatalf("the client got details %+v", details)
	}
	signature := strings.TrimPrefix(*details[1].Data, "gemini:"+testAccount+":")
	weather := `"tools":[{"type":"function","name":"get_weather","description":"Returns a city's weather.","strict":false,"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}}]`
	state, err := resolveGoogleState(t, "/v1/responses", `{"model":"deployment:google-cloud-gemini-3.8-flash","input":"What is the weather in Paris and in Rome? Look up each city.",`+weather+`}`)
	if err != nil {
		t.Fatal(err)
	}
	reply := ingestBridgedReply(t, state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)})
	input := []string{`{"role":"user","content":"What is the weather in Paris and in Rome? Look up each city."}`}
	for _, item := range reply.Output {
		encoded, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, string(encoded))
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCall {
			input = append(input, `{"type":"function_call_output","call_id":`+strconv.Quote(*item.CallID)+`,"output":"Sunny, 21 C"}`)
		}
	}
	for _, model := range historyDeployments {
		gemini := strings.HasPrefix(model, "deployment:google-cloud-gemini")
		for path, request := range map[string]string{
			"/v1/chat/completions": `{"model":"` + model + `","messages":` + geminiCallsBackMessages(t, message) + `,` + geminiWeather + `}`,
			"/v1/responses":        `{"model":"` + model + `","input":[` + strings.Join(input, ",") + `],` + weather + `}`,
		} {
			body, _, _ := providerBody(t, path, request)
			history := providerHistory(body)
			if strings.Contains(history, summary) || strings.Contains(history, "gemini:") || strings.Contains(history, signature) != gemini {
				t.Fatalf("%s on %s got %s", model, path, history)
			}
		}
	}
	other := *message
	other.ChatAssistantMessage = &schemas.ChatAssistantMessage{
		Reasoning:        message.ChatAssistantMessage.Reasoning,
		ReasoningDetails: slices.Clone(details),
		ToolCalls:        message.ChatAssistantMessage.ToolCalls,
	}
	other.ChatAssistantMessage.ReasoningDetails[1].Data = new("gemini:acct-other:" + signature)
	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:google-cloud-gemini-3.8-flash","messages":`+geminiCallsBackMessages(t, &other)+`,`+geminiWeather+`}`)
	if history := providerHistory(body); strings.Contains(history, signature) || strings.Count(history, `"thoughtSignature":"skip_thought_signature_validator"`) != 2 {
		t.Fatalf("another account's calls reached Gemini as %s", history)
	}
}

// TestEncryptedReasoningGoesBackWithoutItsSummary replays exchanges recorded from OpenAI and
// Azure, which bill encrypted reasoning the same with its summary as returned, empty or changed. A
// client's copy of the item goes back as the provider took it with an empty summary.
func TestEncryptedReasoningGoesBackWithoutItsSummary(t *testing.T) {
	exchanges := providerCapture(t, "openai/encrypted-reasoning-summary")
	for provider, model := range map[string]string{"openai": "provider:openai gpt-6-luna", "azure": "deployment:azure-gpt-5.6-sol"} {
		var billed []json.RawMessage
		for _, name := range []string{"replay with its summary", "replay with an empty summary", "replay with another summary"} {
			recorded := exchange(t, exchanges, provider+" "+name)
			var usage struct {
				Usage struct {
					InputTokens json.RawMessage `json:"input_tokens"`
				} `json:"usage"`
			}
			if err := json.Unmarshal(recorded.Response.Body, &usage); err != nil || recorded.Response.Status != 200 {
				t.Fatalf("%s %s: the provider answered %d in the recording", provider, name, recorded.Response.Status)
			}
			billed = append(billed, usage.Usage.InputTokens)
		}
		if string(billed[0]) != string(billed[1]) || string(billed[0]) != string(billed[2]) {
			t.Fatalf("%s billed %s input tokens in the recording", provider, billed)
		}
		returned := exchange(t, exchanges, provider+" replay with its summary")
		client, encrypted := recordedReasoningItem(t, returned.Request.Body)
		if summary := client.(map[string]any)["summary"].([]any); len(summary) == 0 {
			t.Fatalf("%s: the recorded item has no summary", provider)
		}
		took, _ := recordedReasoningItem(t, exchange(t, exchanges, provider+" replay with an empty summary").Request.Body)
		fields, _, _ := providerBody(t, "/v1/responses", forGateway(t, returned.Request.Body, model, encrypted))
		sent, _ := recordedReasoningItem(t, json.RawMessage(`{"input":`+string(fields["input"])+`}`))
		for _, field := range []string{"id", "summary", "encrypted_content"} {
			if !reflect.DeepEqual(sent.(map[string]any)[field], took.(map[string]any)[field]) {
				t.Fatalf("%s item sent = %v, the provider took %v", provider, sent, took)
			}
		}
	}
}

// TestRecordedOpenModelReasoningGoesBackAsTheProviderTookIt replays conversations recorded from
// the open models of Azure and Chutes, which took the reasoning_content of an earlier answer and of
// an earlier tool call back. Each recorded model maps to a test deployment of its provider.
func TestRecordedOpenModelReasoningGoesBackAsTheProviderTookIt(t *testing.T) {
	const history = " answer after both turns sent back with their reasoning"
	for _, replay := range []struct{ capture, exchange, model string }{
		{"azure/open-model-reasoning-tool-loop", "deepseek-v4-flash reasoning sent back", "deployment:azure-deepseek-v4-flash-0423"},
		{"azure/open-model-reasoning-tool-loop", "gpt-oss-120b reasoning sent back", "deployment:azure-gpt-oss-120b-v1"},
		{"azure/open-model-reasoning-history", "deepseek-v4-flash" + history, "deployment:azure-deepseek-v4-flash-0423"},
		{"azure/open-model-reasoning-history", "deepseek-v4-pro" + history, "deployment:azure-deepseek-v4-pro"},
		{"azure/open-model-reasoning-history", "gpt-oss-120b" + history, "deployment:azure-gpt-oss-120b-v1"},
		{"chutes/reasoning-history", "tencent/Hy4" + history, "deployment:chutes-glm-5.2"},
		{"chutes/reasoning-history", "deepseek-ai/DeepSeek-V4.1-Flash-1017" + history, "deployment:chutes-glm-5.2"},
		{"chutes/reasoning-history", "deepseek-ai/DeepSeek-V4-Pro-0813" + history, "deployment:chutes-glm-5.2"},
		{"chutes/reasoning-history", "zai-org/GLM-5.2-Fast" + history, "deployment:chutes-glm-5.2"},
		{"chutes/reasoning-history", "zai-org/GLM-5.3" + history, "deployment:chutes-glm-5.2"},
		{"chutes/reasoning-history", "moonshotai/Kimi-K2.7-Code" + history, "deployment:chutes-kimi-k3"},
		{"chutes/reasoning-history", "Qwen/Qwen3.8-2.4T-A95B" + history, "deployment:chutes-qwen3.8-27b"},
		{"chutes/reasoning-history", "Qwen/Qwen3.8-Max-0902" + history, "deployment:chutes-qwen3.8-27b"},
	} {
		replayReasoningHistory(t, exchange(t, providerCapture(t, replay.capture), replay.exchange), replay.model)
	}
}

// replayReasoningHistory sends a recorded conversation to a deployment as a client's request and
// checks that the gateway sends every assistant message with the reasoning_content that the
// provider took.
func replayReasoningHistory(t *testing.T, sent providerExchange, model string) {
	t.Helper()
	if sent.Response.Status != 200 {
		t.Fatalf("%s: the provider answered %d in the recording", sent.Name, sent.Response.Status)
	}
	var took struct {
		Tools    json.RawMessage              `json:"tools"`
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(sent.Request.Body, &took); err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]any{"model": model, "tools": took.Tools, "messages": took.Messages})
	if err != nil {
		t.Fatal(err)
	}
	body, _, _ := providerBody(t, "/v1/chat/completions", string(request))
	var wire []map[string]json.RawMessage
	if err := json.Unmarshal(body["messages"], &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire) != len(took.Messages) {
		t.Fatalf("%s: messages sent = %s, the provider took %s", sent.Name, body["messages"], sent.Request.Body)
	}
	for index, message := range took.Messages {
		if string(wire[index]["reasoning_content"]) != string(message["reasoning_content"]) {
			t.Fatalf("%s: message %d sent = %s, the provider took %s", sent.Name, index, body["messages"], sent.Request.Body)
		}
	}
}

// recordedReasoningItem is the reasoning item of a recorded request's input, decoded.
func recordedReasoningItem(t *testing.T, body json.RawMessage) (item any, encrypted string) {
	t.Helper()
	var request struct {
		Input []json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	for _, raw := range request.Input {
		var fields struct {
			Type             string `json:"type"`
			EncryptedContent string `json:"encrypted_content"`
		}
		if json.Unmarshal(raw, &fields) == nil && fields.Type == "reasoning" {
			if err := json.Unmarshal(raw, &item); err != nil {
				t.Fatal(err)
			}
			return item, fields.EncryptedContent
		}
	}
	t.Fatalf("no reasoning item in %s", body)
	return nil, ""
}

// forGateway turns a recorded provider request into the request that a client of the gateway
// sends for it: the gateway's model, and encrypted reasoning as a reply of the test account
// returned it.
func forGateway(t *testing.T, body json.RawMessage, model, encrypted string) string {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	fields["model"], _ = json.Marshal(model)
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == "" {
		return string(out)
	}
	return strings.Replace(string(out), encrypted, boundReasoning(encrypted), 1)
}

// TestRecordedEncryptedReasoningGoesBackAsTheProviderTookIt replays exchanges recorded from OpenAI
// and Azure. The gateway returns the recorded reply's encrypted reasoning bound to its account, and
// sends a client's copy of it back as the very item that the provider took in the recording, from
// a Responses item and from a Chat Completions reasoning detail with or without its id.
func TestRecordedEncryptedReasoningGoesBackAsTheProviderTookIt(t *testing.T) {
	for _, test := range []struct{ capture, model string }{
		{"openai/encrypted-reasoning-replay", "provider:openai gpt-6-luna"},
		{"azure/encrypted-reasoning-replay", "deployment:azure-gpt-5.6-sol"},
	} {
		t.Run(test.capture, func(t *testing.T) {
			exchanges := providerCapture(t, test.capture)
			for _, name := range []string{"replay as returned", "replay without id", "replay as the gateway sends it", "replay as the gateway sends it without id"} {
				if status := exchange(t, exchanges, name).Response.Status; status != 200 {
					t.Fatalf("%s: the provider answered %d in the recording", name, status)
				}
			}
			for _, name := range []string{"replay changed content", "replay another id", "replay without summary"} {
				if status := exchange(t, exchanges, name).Response.Status; status != 400 {
					t.Fatalf("%s: the provider answered %d in the recording", name, status)
				}
			}

			mint := exchange(t, exchanges, "mint")
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/v1/responses", Body: []byte(forGateway(t, mint.Request.Body, test.model, ""))})
			if err != nil {
				t.Fatal(err)
			}
			state := testPair(resolution)
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			reply := mint.responsesReply(t)
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			withID, encrypted := recordedReasoningItem(t, exchange(t, exchanges, "replay as the gateway sends it").Request.Body)
			withoutID, _ := recordedReasoningItem(t, exchange(t, exchanges, "replay as the gateway sends it without id").Request.Body)
			var id, callID string
			for _, item := range reply.Output {
				switch {
				case item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil:
					if got := *item.ResponsesReasoning.EncryptedContent; got != boundReasoning(encrypted) {
						t.Fatalf("the reply's reasoning is not bound to its account: %.40s", got)
					}
					id = *item.ID
				case item.ResponsesToolMessage != nil && item.ResponsesToolMessage.CallID != nil:
					callID = *item.ResponsesToolMessage.CallID
				}
			}
			if id == "" || callID == "" {
				t.Fatalf("the recorded reply needs reasoning and a call, got %d items", len(reply.Output))
			}

			sent := func(path, body string) any {
				t.Helper()
				fields, _, _ := providerBody(t, path, body)
				item, _ := recordedReasoningItem(t, json.RawMessage(`{"input":`+string(fields["input"])+`}`))
				return item
			}
			if got := sent("/v1/responses", forGateway(t, exchange(t, exchanges, "replay as returned").Request.Body, test.model, encrypted)); !reflect.DeepEqual(got, withID) {
				t.Fatalf("Responses item sent = %v, the provider took %v", got, withID)
			}
			chat := func(detailID string) string {
				return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"},{"role":"assistant","reasoning_details":[{"type":"reasoning.encrypted","index":0,"data":%q%s}],"tool_calls":[{"id":%q,"type":"function","function":{"name":"get_secret_number","arguments":"{}"}}]},{"role":"tool","tool_call_id":%q,"content":"41"}],"tools":[{"type":"function","function":{"name":"get_secret_number","parameters":{"type":"object","properties":{}}}}]}`,
					test.model, boundReasoning(encrypted), detailID, callID, callID)
			}
			if got := sent("/v1/chat/completions", chat(`,"id":"`+id+`"`)); !reflect.DeepEqual(got, withID) {
				t.Fatalf("Chat detail sent = %v, the provider took %v", got, withID)
			}
			if got := sent("/v1/chat/completions", chat("")); !reflect.DeepEqual(got, withoutID) {
				t.Fatalf("Chat detail without id sent = %v, the provider took %v", got, withoutID)
			}
		})
	}
}

// TestItemsWithoutTheirReasoningGoAsTheProviderTookThem replays exchanges recorded from OpenAI and
// Azure. A client sends back a reply that it got from a provider directly, so the gateway leaves
// out its encrypted reasoning, which no account claims, and sends the call after it with the id
// that the provider issued, as both providers took it in the recording, whichever issued the id.
func TestItemsWithoutTheirReasoningGoAsTheProviderTookThem(t *testing.T) {
	exchanges := providerCapture(t, "openai/items-without-their-reasoning")
	for name, recorded := range exchanges {
		if recorded.Response.Status != 200 {
			t.Fatalf("%s: the provider answered %d in the recording", name, recorded.Response.Status)
		}
	}
	items := func(t *testing.T, input json.RawMessage) (types []string, callID string) {
		t.Helper()
		var decoded []struct{ Type, ID string }
		if err := json.Unmarshal(input, &decoded); err != nil {
			t.Fatal(err)
		}
		for _, item := range decoded {
			types = append(types, item.Type)
			if item.Type == "function_call" {
				callID = item.ID
			}
		}
		return types, callID
	}
	for _, test := range []struct{ mint, took, model string }{
		{"openai mint", "openai call with its id, without its reasoning", "provider:openai gpt-6-luna"},
		{"openai mint", "openai call with its id, sent to azure", "deployment:azure-gpt-5.6-sol"},
		{"azure mint", "azure call with its id, sent to openai", "provider:openai gpt-6-luna"},
	} {
		t.Run(test.took, func(t *testing.T) {
			mint := exchange(t, exchanges, test.mint)
			var output struct {
				Output []json.RawMessage `json:"output"`
			}
			if err := json.Unmarshal(mint.Response.Body, &output); err != nil {
				t.Fatal(err)
			}
			var request map[string]json.RawMessage
			if err := json.Unmarshal(exchange(t, exchanges, test.took).Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			wantTypes, wantID := items(t, request["input"])
			var took []json.RawMessage
			if err := json.Unmarshal(request["input"], &took); err != nil {
				t.Fatal(err)
			}
			// The client's input: the question, the whole reply and the call's result.
			client := append(append([]json.RawMessage{took[0]}, output.Output...), took[len(took)-1])
			request["input"], _ = json.Marshal(client)
			request["model"], _ = json.Marshal(test.model)
			body, _ := json.Marshal(request)
			sent, _, _ := providerBody(t, "/v1/responses", string(body))
			gotTypes, gotID := items(t, sent["input"])
			if !slices.Equal(gotTypes, wantTypes) || gotID != wantID || wantID == "" {
				t.Fatalf("sent items %v with call id %q, the provider took %v with %q", gotTypes, gotID, wantTypes, wantID)
			}
		})
	}
}

// TestRecordedConversationBetweenGPTAndClaude replays capture anthropic/conversation-with-gpt, in
// which GPT and Claude continue one conversation in turn with reasoning, function calls and, on
// Responses, web searches. Each recorded reply reaches the client through the gateway, and the
// client's next request reaches the other provider as that provider took it in the recording: with
// its own reasoning and searches, and of the other's turns only the text and the calls.
func TestRecordedConversationBetweenGPTAndClaude(t *testing.T) {
	capture := providerCapture(t, "anthropic/conversation-with-gpt")
	const gpt, claude = "provider:openai gpt-5.6-luna", "deployment:anthropic-claude-haiku-5-5"
	for _, chat := range []bool{false, true} {
		prefix, path := "", "/v1/responses"
		if chat {
			prefix, path = "chat ", "/v1/chat/completions"
		}
		t.Run(path, func(t *testing.T) {
			var first struct {
				Input []struct{ Content string } `json:"input"`
				Tools []map[string]any           `json:"tools"`
			}
			if err := json.Unmarshal(exchange(t, capture, prefix+"gpt calls").Request.Body, &first); err != nil {
				t.Fatal(err)
			}
			var history []any
			user := func(text string) { history = append(history, map[string]any{"role": "user", "content": text}) }
			result := func(callID string) {
				if chat {
					history = append(history, map[string]any{"role": "tool", "tool_call_id": callID, "content": `{"recorded":true}`})
				} else {
					history = append(history, map[string]any{"type": "function_call_output", "call_id": callID, "output": `{"recorded":true}`})
				}
			}
			request := func(model string) string {
				fields := map[string]any{"model": model, "tools": first.Tools, "input": history, "max_output_tokens": 4000}
				if chat {
					var tools []any
					for _, tool := range first.Tools {
						tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
							"name": tool["name"], "description": tool["description"], "parameters": tool["parameters"], "strict": true,
						}})
					}
					fields = map[string]any{"model": model, "tools": tools, "messages": history, "max_completion_tokens": 4000, "reasoning_effort": "high"}
				}
				return encodeJSON(t, fields)
			}
			// turn sends the client's next request, compares what its provider gets with the request
			// that the provider took in the recording, and adds the recorded reply as the client gets
			// it. It returns the IDs of the reply's calls.
			turn := func(name, model string) []string {
				t.Helper()
				recorded := exchange(t, capture, prefix+name)
				sent, ctx, state := providerBody(t, path, request(model))
				var want, got []any
				if model == claude {
					var took struct{ Messages []any }
					if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(sent["messages"], &got); err != nil {
						t.Fatal(err)
					}
					want, got = claudeTurns(withoutNulls(took.Messages).([]any)), claudeTurns(withoutNulls(got).([]any))
				} else {
					var took struct{ Input []any }
					if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(sent["input"], &got); err != nil {
						t.Fatal(err)
					}
					want, got = openAIItemsAsTaken(took.Input), openAIItemsAsTaken(got)
				}
				var differences []string
				jsonDifferences(name, want, got, &differences)
				if len(differences) > 0 {
					t.Fatalf("%s:\n%s", name, strings.Join(differences, "\n"))
				}

				response := &schemas.BifrostResponse{}
				if model == claude {
					// The capture stores the reply indented, and Claude returns it compact.
					var compact bytes.Buffer
					if err := json.Compact(&compact, recorded.Response.Body); err != nil {
						t.Fatal(err)
					}
					var message anthropic.AnthropicMessageResponse
					if err := json.Unmarshal(compact.Bytes(), &message); err != nil {
						t.Fatal(err)
					}
					if chat {
						response.ChatResponse = message.ToBifrostChatResponse(ctx)
						response.ChatResponse.BackfillParams(&schemas.BifrostChatRequest{Model: message.Model})
					} else {
						response.ResponsesResponse = message.ToBifrostResponsesResponse(ctx)
					}
				} else {
					response.ResponsesResponse = recorded.responsesReply(t)
				}
				if err := state.Adapter.IngestResponse(state, response, nil); err != nil {
					t.Fatalf("%s: recorded reply refused: %v", name, err)
				}
				client, err := BridgedResponse(state, response)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				var calls []string
				if chat {
					message := client.ChatResponse.Choices[0].Message
					if message.ChatAssistantMessage != nil {
						for _, call := range message.ToolCalls {
							calls = append(calls, *call.ID)
						}
					}
					history = append(history, decodeJSON(t, message))
				} else {
					for _, item := range client.ResponsesResponse.Output {
						if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCall {
							calls = append(calls, *item.CallID)
						}
						history = append(history, decodeJSON(t, item))
					}
				}
				if len(calls) > 1 {
					t.Fatalf("%s: %d calls", name, len(calls))
				}
				return calls
			}

			user(first.Input[0].Content)
			for _, callID := range turn("gpt calls", gpt) {
				result(callID)
			}
			var asked struct {
				Messages []struct{ Content []struct{ Text string } }
			}
			if err := json.Unmarshal(exchange(t, capture, prefix+"claude continues gpt").Request.Body, &asked); err != nil {
				t.Fatal(err)
			}
			ask := asked.Messages[len(asked.Messages)-1].Content
			user(ask[len(ask)-1].Text)
			for _, callID := range turn("claude continues gpt", claude) {
				result(callID)
			}
			user("Which two versions did you record? Answer in one sentence.")
			turn("gpt continues claude", gpt)
			user("Thanks. Reply with OK.")
			turn("claude continues gpt again", claude)
		})
	}
}

// openAIItemsAsTaken is the input of a request to OpenAI with what may differ in a request that
// OpenAI took alike: the item ID of a Claude call, which a reply converted from Claude gets at
// random, and the type of a message item that names its role.
func openAIItemsAsTaken(input []any) []any {
	for _, item := range input {
		item := item.(map[string]any)
		if callID, _ := item["call_id"].(string); strings.HasPrefix(callID, "toolu_") && item["id"] != nil {
			item["id"] = "fc_"
		}
		if item["role"] != nil && item["type"] == "message" {
			delete(item, "type")
		}
	}
	return withoutNulls(input).([]any)
}

// decodeJSON is a value as its JSON encoding decodes.
func decodeJSON(t *testing.T, value any) any {
	t.Helper()
	var decoded any
	if err := json.Unmarshal([]byte(encodeJSON(t, value)), &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

// A client that keeps each part of a streamed detail as a detail of its own sends the parts back:
// the text in pieces and then the signature, each with the detail's index. Claude gets each
// thinking block whole, as from the joined details, and an open model gets none of Claude's
// thinking as plain reasoning. Parts of different details stay apart.
func TestStreamedReasoningPartsJoinBeforeTheHistoryIsRead(t *testing.T) {
	const calls = `"tool_calls":[{"id":"toolu_01","type":"function","function":{"name":"lookup","arguments":"{}"}},` +
		`{"id":"toolu_02","type":"function","function":{"name":"lookup","arguments":"{}"}}]`
	parts := `{"role":"assistant","reasoning":"Found the config.","reasoning_details":[` +
		`{"type":"reasoning.text","index":0,"signature":"c2lnLXJlYXNvbg=="},` +
		`{"type":"reasoning.text","index":1,"text":"Found the "},{"type":"reasoning.text","index":1,"text":"config."},` +
		`{"type":"reasoning.text","index":1,"signature":"c2lnLXVwZGF0ZTE="}],` + calls + `}`
	if got := claudeHistoryAfter(t, parts); got != claudeProgressUpdateHistory {
		t.Fatalf("Claude gets\n%s\nwant\n%s", got, claudeProgressUpdateHistory)
	}
	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:chutes-glm-5.2",`+claudeProgressUpdateTool+`,"messages":[{"role":"user","content":"hi"},`+parts+
		`,{"role":"tool","tool_call_id":"toolu_01","content":"a"},{"role":"tool","tool_call_id":"toolu_02","content":"b"}]}`)
	if sent := string(body["messages"]); strings.Contains(sent, "config") {
		t.Fatalf("an open model got Claude's thinking: %s", sent)
	}

	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:chutes-glm-5.2","messages":[` +
		`{"role":"user","content":"hi"},{"role":"assistant","content":"ok","reasoning_details":[` +
		`{"type":"reasoning.text","index":0,"text":"A","signature":"s0"},{"type":"reasoning.text","index":0,"text":"B"},` +
		`{"type":"reasoning.text","index":1,"text":"C","format":"anthropic-claude-v1"},{"type":"reasoning.text","index":1,"text":"D"},` +
		`{"type":"reasoning.text","text":"E"},{"type":"reasoning.text","text":"F"}]},{"role":"user","content":"again"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	var messages []struct {
		ReasoningDetails []struct{ Text string } `json:"reasoning_details"`
	}
	if err := json.Unmarshal(resolution.RawBody()["messages"], &messages); err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, detail := range messages[1].ReasoningDetails {
		texts = append(texts, detail.Text)
	}
	if got := strings.Join(texts, "|"); got != "A|B|C|D|E|F" {
		t.Fatalf("details joined as %s", got)
	}
}

// Redaction runs before the request's checks, which compare a message's reasoning text with its
// details and with its other name. A Claude reply that comes back unchanged keeps its signed
// thinking and passes, and reasoning without a signature reaches its provider redacted.
func TestRedactionScansOnlyReasoningHistoryWithoutASignature(t *testing.T) {
	policy, err := redaction.CompilePolicy(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}})
	if err != nil {
		t.Fatal(err)
	}
	request := func(model, assistant string) catalog.RequestInput {
		return catalog.RequestInput{Path: "/v1/chat/completions", RedactionPolicy: policy, Body: []byte(`{"model":"` + model + `","messages":[` +
			`{"role":"user","content":"Who owns the repository?"},` + assistant + `,{"role":"user","content":"Thanks."}]}`)}
	}

	body, _, _ := providerBodyOf(t, request("deployment:anthropic-claude-sonnet-5", `{"role":"assistant","content":"The owner.",`+
		`"reasoning":"Mail owner@corp.io.","reasoning_content":"Mail owner@corp.io.",`+
		`"reasoning_details":[{"index":0,"type":"reasoning.text","text":"Mail owner@corp.io.","signature":"sig"}]}`))
	if thinking := rawString(assistantBlocks(t, body)[0][0]["thinking"]); thinking != "Mail owner@corp.io." {
		t.Fatalf("signed thinking = %q", thinking)
	}

	// The parts of a streamed detail that a client sends back as they came join before redaction,
	// so the signature covers the whole text again.
	body, _, _ = providerBodyOf(t, request("deployment:anthropic-claude-sonnet-5", `{"role":"assistant","content":"The owner.","reasoning_details":[`+
		`{"index":0,"type":"reasoning.text","text":"Mail owner@"},{"index":0,"type":"reasoning.text","text":"corp.io."},`+
		`{"index":0,"type":"reasoning.text","signature":"sig"}]}`))
	if blocks := assistantBlocks(t, body)[0]; len(blocks) != 2 || rawString(blocks[0]["thinking"]) != "Mail owner@corp.io." || rawString(blocks[0]["signature"]) != "sig" {
		t.Fatalf("streamed thinking reached Claude as %v", blocks)
	}

	body, _, _ = providerBodyOf(t, request("deployment:chutes-glm-5.2", `{"role":"assistant","content":"The owner.",`+
		`"reasoning":"Mail owner@corp.io.","reasoning_content":"Mail owner@corp.io.",`+
		`"reasoning_details":[{"index":0,"type":"reasoning.text","text":"Mail owner@corp.io."}]}`))
	if messages := string(body["messages"]); strings.Contains(messages, "owner@corp.io") || !strings.Contains(messages, "Mail <EMAIL_ADDRESS>.") {
		t.Fatalf("plain reasoning reached the provider as %s", messages)
	}

	// So does the thinking of a Messages request, whose signature is empty where a model other than Claude wrote it.
	for blocks, want := range map[string]string{
		`{"type":"thinking","thinking":"Mail owner@corp.io.","signature":""}`:    "Mail <EMAIL_ADDRESS>.",
		`{"type":"thinking","thinking":"Mail owner@corp.io."}`:                   "Mail <EMAIL_ADDRESS>.",
		`{"type":"thinking","thinking":"Mail owner@corp.io.","signature":"sig"}`: "",
	} {
		body, _, _ = providerBodyOf(t, catalog.RequestInput{Path: "/v1/messages", RedactionPolicy: policy, Body: []byte(`{"model":"deployment:chutes-glm-5.2","max_tokens":64,"messages":[` +
			`{"role":"user","content":"Who owns the repository?"},{"role":"assistant","content":[` + blocks + `,{"type":"text","text":"The owner."}]},{"role":"user","content":"Thanks."}]}`)})
		if messages := string(body["messages"]); strings.Contains(messages, "owner@corp.io") || !strings.Contains(messages, want) {
			t.Fatalf("the thinking %s reached the provider as %s", blocks, messages)
		}
	}

	// A Responses item with encrypted content or a signature stays as the client sent it: Claude
	// checks its signed thinking, and no provider gets the summary of encrypted reasoning.
	responses := func(model, item string) catalog.RequestInput {
		return catalog.RequestInput{Path: "/v1/responses", RedactionPolicy: policy, Body: []byte(`{"model":"` + model + `","input":[` +
			`{"role":"user","content":"Who owns the repository?"},` + item + `,{"role":"assistant","content":"The owner."},{"role":"user","content":"Thanks."}]}`)}
	}
	body, _, _ = providerBodyOf(t, responses("deployment:anthropic-claude-sonnet-5", `{"type":"reasoning","id":"rs_1","signature":"sig","summary":[],`+
		`"content":[{"type":"reasoning_text","text":"Mail owner@corp.io."}]}`))
	if thinking := rawString(assistantBlocks(t, body)[0][0]["thinking"]); thinking != "Mail owner@corp.io." {
		t.Fatalf("signed thinking = %q", thinking)
	}
	body, _, _ = providerBodyOf(t, responses("provider:openai gpt-5.5", `{"type":"reasoning","id":"rs_1",`+
		`"summary":[{"type":"summary_text","text":"Mail owner@corp.io."}],"encrypted_content":"`+boundReasoning("gAAAAopaque")+`"}`))
	if input := string(body["input"]); strings.Contains(input, "owner@corp.io") || !strings.Contains(input, "gAAAAopaque") {
		t.Fatalf("encrypted reasoning reached the provider as %s", input)
	}

	// Text that redaction left as the client sent it reaches no provider unless that provider checks
	// its signature: reasoning text beyond the signed thinking that starts it, and thinking signed in
	// another provider's format.
	for _, model := range historyDeployments {
		for _, input := range []catalog.RequestInput{
			request(model, `{"role":"assistant","content":"The owner.","reasoning":"Plan. Mail owner@corp.io.",`+
				`"reasoning_details":[{"index":0,"type":"reasoning.text","text":"Plan.","signature":"sig"}]}`),
			request(model, `{"role":"assistant","content":"The owner.","reasoning_details":[`+
				`{"index":0,"type":"reasoning.text","text":"Mail owner@corp.io.","signature":"sig","format":"google-gemini-v1"}]}`),
			responses(model, `{"type":"reasoning","id":"rs_1","signature":"sig","format":"google-gemini-v1","summary":[],`+
				`"content":[{"type":"reasoning_text","text":"Mail owner@corp.io."}]}`),
		} {
			body, _, _ := providerBodyOf(t, input)
			if wire, _ := json.Marshal(body); strings.Contains(string(wire), "owner@corp.io") {
				t.Fatalf("%s got unredacted reasoning: %s", model, wire)
			}
		}
	}
}
