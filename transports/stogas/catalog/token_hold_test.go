package catalog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func inputTokenHoldEstimate(t *testing.T, rawData map[string]json.RawMessage, route Route, maxInputTokens int) int {
	t.Helper()
	stats := requestInputHoldStats(rawData, route)
	result, err := estimateInputContent(stats, maxInputTokens)
	if err != nil {
		t.Fatal(err)
	}
	result += inputHoldFraming(stats)
	if maxInputTokens > 0 {
		result = min(result, maxInputTokens)
	}
	return result
}

func TestRequestInputHoldStatsIncludesToolArgumentsAndAnthropicControls(t *testing.T) {
	arguments := strings.Repeat("A1+/", 2048)
	instructions := strings.Repeat("retain this detail ", 512)
	stopSequence := strings.Repeat("STOP", 256)
	body := []byte(fmt.Sprintf(`{
		"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":%q}}]}],
		"context_management":{"edits":[{"type":"compact_20260112","instructions":%q}]},
		"task_budget":{"type":"tokens","total":20000},
		"stop_sequences":[%q]
	}`, arguments, instructions, stopSequence))
	raw, err := DecodeRequestBody(body, nil)
	if err != nil {
		t.Fatalf("parse request body: %v", err)
	}

	stats := requestInputHoldStats(raw, RouteChat)
	fields := strings.Join(stats.TextFields, "\n")
	if !strings.Contains(fields, arguments) || !strings.Contains(fields, instructions) || !strings.Contains(fields, stopSequence) {
		t.Fatal("provider-visible text was omitted from the input hold")
	}
	if stats.Messages != 1 || stats.ToolEvents != 1 {
		t.Fatalf("unexpected request structure counts: %#v", stats)
	}
}

// An interface without namespaces gets each tool of a namespace with the namespace's name and
// description, so the hold counts them for each tool.
func TestInputHoldCountsEachToolOfANamespace(t *testing.T) {
	description := strings.Repeat("Customer records. ", 64)
	raw, err := DecodeRequestBody([]byte(`{"input":"hi","tools":[{"type":"namespace","name":"crm","description":"`+description+`",`+
		`"tools":[{"type":"function","name":"find","description":"Find a customer."},{"type":"custom","name":"note"}]}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	stats := requestInputHoldStats(raw, RouteResponses)
	fields := strings.Join(stats.TextFields, "\n")
	if stats.ToolDefinitions != 2 || strings.Count(fields, description) != 2 || !strings.Contains(fields, "Find a customer.") || !strings.Contains(fields, `"note"`) {
		t.Fatalf("tools %d, fields %q", stats.ToolDefinitions, fields)
	}
}

// The tools that a tool search loads reach the model as declared tools do, and each step of the
// search is a tool event.
func TestInputHoldCountsToolsThatASearchLoaded(t *testing.T) {
	description := strings.Repeat("Customer records. ", 64)
	raw, err := DecodeRequestBody([]byte(`{"input":[{"role":"user","content":"hi"},`+
		`{"type":"tool_search_call","call_id":"call_1","execution":"client","arguments":{"goal":"crm"}},`+
		`{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[{"type":"namespace","name":"crm","description":"`+description+`",`+
		`"tools":[{"type":"function","name":"find","description":"Find a customer."},{"type":"custom","name":"note"}]}]}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	stats := requestInputHoldStats(raw, RouteResponses)
	fields := strings.Join(stats.TextFields, "\n")
	if stats.ToolDefinitions != 2 || stats.ToolEvents != 2 || strings.Count(fields, description) != 2 || !strings.Contains(fields, "Find a customer.") {
		t.Fatalf("tools %d, events %d, fields %q", stats.ToolDefinitions, stats.ToolEvents, fields)
	}
}

func TestInputHoldSupportsTwoMillionTokenCatalogLimit(t *testing.T) {
	text := strings.Repeat("\ufdd0", 1_000_000)
	body := []byte(fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, text))
	raw, err := DecodeRequestBody(body, nil)
	if err != nil {
		t.Fatalf("parse large request body: %v", err)
	}
	if got := inputTokenHoldEstimate(t, raw, RouteChat, 2_000_000); got != 2_000_000 {
		t.Fatalf("two-million-token hold = %d, want catalog limit", got)
	}
}

func TestInputHoldDoesNotDependOnJSONObjectKeyOrder(t *testing.T) {
	bodies := [][]byte{
		[]byte(`{"messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"lookup","description":"find it","parameters":{"type":"object","properties":{"value":{"type":"string"}}}}}]}`),
		[]byte(`{"tools":[{"function":{"parameters":{"properties":{"value":{"type":"string"}},"type":"object"},"description":"find it","name":"lookup"},"type":"function"}],"messages":[{"content":"hello","role":"user"}]}`),
	}
	want := -1
	for _, body := range bodies {
		raw, err := DecodeRequestBody(body, nil)
		if err != nil {
			t.Fatalf("parse request body: %v", err)
		}
		got := inputTokenHoldEstimate(t, raw, RouteChat, 1_000_000)
		if want < 0 {
			want = got
			continue
		}
		if got != want {
			t.Fatalf("equivalent object order changed hold from %d to %d", want, got)
		}
	}
}

func TestOpaqueReasoningUsesBytesWithoutTokenizingCiphertext(t *testing.T) {
	opaque := strings.Repeat("opaqueCiphertext_", 128)
	for _, tc := range []struct {
		name, body string
		route      Route
	}{
		{"responses", `{"input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"summary"}],"encrypted_content":%q}]}`, RouteResponses},
		{"a message to an agent", `{"input":[{"type":"agent_message","author":"/root","recipient":"/root/a","content":[{"type":"encrypted_content","encrypted_content":%q}]}]}`, RouteResponses},
		{"signed chat", `{"messages":[{"role":"assistant","reasoning_details":[{"type":"reasoning.text","text":"summary","signature":%q}]}]}`, RouteChat},
		{"redacted chat", `{"messages":[{"role":"assistant","reasoning_details":[{"type":"reasoning.encrypted","data":%q}]}]}`, RouteChat},
		{"thinking block", `{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"summary","signature":%q}]}]}`, RouteChat},
		{"redacted block", `{"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":%q}]}]}`, RouteChat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := DecodeRequestBody([]byte(fmt.Sprintf(tc.body, opaque)), nil)
			if err != nil {
				t.Fatal(err)
			}
			stats := requestInputHoldStats(raw, tc.route)
			if stats.OpaqueBytes != len(opaque) || strings.Contains(strings.Join(stats.TextFields, ""), opaque) {
				t.Fatal("reasoning ciphertext was omitted or sent to the text tokenizer")
			}
			if strings.Contains(strings.Join(stats.TextFields, ""), "summary") {
				t.Fatal("a display summary was counted again beside its encrypted thinking")
			}
			estimate, err := estimateInputContent(stats, 100_000)
			if err != nil {
				t.Fatal(err)
			}
			visible := stats
			visible.OpaqueBytes = 0
			textEstimate, err := estimateInputContent(visible, 100_000)
			if err != nil {
				t.Fatal(err)
			}
			if estimate != textEstimate+len(opaque) {
				t.Fatalf("opaque bytes must be counted exactly once: %d versus %d visible", estimate, textEstimate)
			}
			capped, err := estimateInputContent(stats, 1000)
			if err != nil || capped != 1000 {
				t.Fatalf("context cap: %d, %v", capped, err)
			}
		})
	}
}

// Claude's encrypted search results count one token per byte, like encrypted reasoning, and the
// rest of the search counts as text.
func TestEncryptedSearchResultsCountAsOpaqueBytes(t *testing.T) {
	opaque := strings.Repeat("opaqueCiphertext_", 128)
	raw, err := DecodeRequestBody([]byte(fmt.Sprintf(`{"input":[{"type":"web_search_call","id":"srvtoolu_01","status":"completed",`+
		`"action":{"type":"search","query":"gateway news","sources":[{"type":"url","url":"https://example.com","title":"Example title","encrypted_content":%q}]}}]}`, opaque)), nil)
	if err != nil {
		t.Fatal(err)
	}
	stats := requestInputHoldStats(raw, RouteResponses)
	text := strings.Join(stats.TextFields, "")
	if stats.OpaqueBytes != len(opaque) || strings.Contains(text, opaque) || !strings.Contains(text, "gateway news") || !strings.Contains(text, "Example title") {
		t.Fatalf("search hold: %d opaque bytes, text %q", stats.OpaqueBytes, text)
	}
}

func TestSignedReasoningSummaryDoesNotMultiplyTheEstimate(t *testing.T) {
	opaque := strings.Repeat("encoded_", 64)
	var expected int
	for _, summary := range []string{"", "short", strings.Repeat("visible summary ", 4096)} {
		body := fmt.Sprintf(`{"messages":[{"role":"user","content":"question"},{"role":"assistant","content":"answer","reasoning":%q,"reasoning_details":[{"index":0,"type":"reasoning.text","text":%q,"signature":%q}]},{"role":"user","content":"continue"}]}`, summary, summary, opaque)
		raw, err := DecodeRequestBody([]byte(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		estimate, err := estimateInputContent(requestInputHoldStats(raw, RouteChat), 100_000)
		if err != nil {
			t.Fatal(err)
		}
		if expected == 0 {
			expected = estimate
		} else if estimate != expected {
			t.Fatalf("display summary changed the estimate: %d versus %d", estimate, expected)
		}
	}
	// Unsigned reasoning is text on providers that accept it, and must retain
	// its cost. Do not classify arbitrary reasoning-like strings as ciphertext.
	raw, err := DecodeRequestBody([]byte(`{"messages":[{"role":"assistant","content":"answer","reasoning":"actual plaintext thinking"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	stats := requestInputHoldStats(raw, RouteChat)
	if stats.OpaqueBytes != 0 || !strings.Contains(strings.Join(stats.TextFields, ""), "actual plaintext thinking") {
		t.Fatal("unsigned thinking was dropped")
	}
}

func TestReasoningPropertiesInToolInputRemainText(t *testing.T) {
	raw, err := DecodeRequestBody([]byte(`{"messages":[{"role":"tool","content":"{\"type\":\"reasoning\",\"encrypted_content\":\"ordinary user text\"}"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	stats := requestInputHoldStats(raw, RouteChat)
	if stats.OpaqueBytes != 0 || !strings.Contains(strings.Join(stats.TextFields, ""), "ordinary user text") {
		t.Fatal("user text was mistaken for a provider reasoning envelope")
	}
}

func TestRequestEstimatorUsesEachDeploymentsIndependentInputCeiling(t *testing.T) {
	snap := loadTestCatalog(t)
	raw, err := DecodeRequestBody([]byte(`{"input":"`+strings.Repeat("UNCOMMONWORD ", 1000)+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	model := "gpt-5.6-sol"
	small := Deployment{ModelID: model, ContextWindowTokens: 10000, MaxInputTokens: 100, snapshot: snap}
	large := Deployment{ModelID: model, ContextWindowTokens: 10000, MaxInputTokens: 300, snapshot: snap}
	estimate := requestTokenEstimator(raw, inputHoldStats{}, RouteResponses, []routingSelection{{deployment: &small}, {deployment: &large}})
	for _, deployment := range []Deployment{small, large, small} {
		got, err := estimate(deployment)
		if err != nil || got != deployment.MaxInputTokens {
			t.Fatalf("input ceiling %d: got %d, %v", deployment.MaxInputTokens, got, err)
		}
	}
}

type countedExchange struct {
	Name    string `json:"name"`
	Request struct {
		Path string `json:"path"`
		Body struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"body"`
	} `json:"request"`
	Response struct {
		Status int `json:"status"`
		Body   struct {
			InputTokens int `json:"input_tokens"`
		} `json:"body"`
	} `json:"response"`
}

// TestClaudeToolHoldCoversRecordedCounts holds at least what Anthropic and Azure counted for each
// Claude model with no tool, bash, the text editor and both (the captures bash-and-text-editor).
// The tools add 325 and 974 tokens from Claude Opus 4.7 on, and the instructions that any tool
// adds once differ by model, from 286 tokens to 675 on Claude Opus 4.7.
func TestClaudeToolHoldCoversRecordedCounts(t *testing.T) {
	var recorded []countedExchange
	for _, provider := range []string{"anthropic", "azure"} {
		data, err := os.ReadFile(filepath.Join("..", "testdata", "provider", provider, "bash-and-text-editor.json"))
		if err != nil {
			t.Fatal(err)
		}
		var capture struct {
			Exchanges []countedExchange `json:"exchanges"`
		}
		if err := json.Unmarshal(data, &capture); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, capture.Exchanges...)
	}
	checked := 0
	for _, exchange := range recorded {
		counted := false
		for _, suffix := range []string{" without tools", " with bash", " with the text editor", " with both"} {
			counted = counted || strings.HasSuffix(exchange.Name, suffix)
		}
		if !counted || !strings.HasSuffix(exchange.Request.Path, "/count_tokens") {
			continue
		}
		if exchange.Response.Status != 200 || exchange.Response.Body.InputTokens == 0 {
			t.Fatalf("%s: the capture holds no count", exchange.Name)
		}
		request := map[string]any{"input": []map[string]string{{"role": "user", "content": "Hi"}}}
		if len(exchange.Request.Body.Tools) > 0 {
			request["tools"] = exchange.Request.Body.Tools
		}
		body, _ := json.Marshal(request)
		raw, err := DecodeRequestBody(body, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := inputTokenHoldEstimate(t, raw, RouteResponses, 1_000_000); got < exchange.Response.Body.InputTokens {
			t.Errorf("%s: the hold of %d is below the recorded count of %d", exchange.Name, got, exchange.Response.Body.InputTokens)
		}
		checked++
	}
	// Fourteen models on the Claude API and one on Azure, each counted four times.
	if checked != 60 {
		t.Fatalf("checked %d counts, want 60", checked)
	}
}

// request.estimatedTextTokens counts the UTF-8 bytes of the text that the hold counts, four to a
// token, rounded up. Attachments and encrypted content add nothing, because what a model reads of
// them depends on the deployment.
func TestEstimatedTextTokensCountTheRequestsTextAlone(t *testing.T) {
	estimate := func(route Route, body string) int {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &fields); err != nil {
			t.Fatal(err)
		}
		return requestTextTokens(fields, route)
	}
	// 25 bytes: the globe is four.
	if got := estimate(RouteResponses, `{"model":"m","input":"hello 🌍 contact a@b.co"}`); got != 7 {
		t.Fatalf("25 bytes are %d tokens, want 7", got)
	}
	if got := estimate(RouteChat, `{"model":"m","messages":[{"role":"user","content":"hello 🌍 contact a@b.co"}]}`); got != 7 {
		t.Fatalf("25 bytes in a message are %d tokens, want 7", got)
	}
	if got := estimate(RouteResponses, `{"model":"m"}`); got != 0 {
		t.Fatalf("no text is %d tokens", got)
	}
	for _, test := range []struct {
		name  string
		route Route
		text  func(string) string
	}{
		{"chat attachments", RouteChat, func(parts string) string {
			return `{"model":"m","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":[{"type":"text","text":"Read this."}` + parts + `]}]}`
		}},
		{"responses attachments", RouteResponses, func(parts string) string {
			return `{"model":"m","instructions":"Be brief.","input":[{"role":"user","content":[{"type":"input_text","text":"Read this."}` + parts + `]}]}`
		}},
		{"a tool result's attachments", RouteResponses, func(parts string) string {
			return `{"model":"m","input":[{"type":"function_call","call_id":"call_1","name":"read","arguments":"{}"},` +
				`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"Read this."}` + parts + `]}]}`
		}},
	} {
		parts := map[Route]string{
			RouteChat: `,{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}` +
				`,{"type":"file","file":{"filename":"notes.txt","file_data":"data:text/plain;base64,` + strings.Repeat("aGVsbG8g", 500) + `"}}` +
				`,{"type":"input_audio","input_audio":{"data":"` + strings.Repeat("UklGRg==", 500) + `","format":"wav"}}`,
			RouteResponses: `,{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}` +
				`,{"type":"input_file","filename":"notes.txt","file_data":"data:text/plain;base64,` + strings.Repeat("aGVsbG8g", 500) + `"}`,
		}[test.route]
		if without, with := estimate(test.route, test.text("")), estimate(test.route, test.text(parts)); with != without || without == 0 {
			t.Errorf("%s: %d tokens with attachments, %d without", test.name, with, without)
		}
	}
	ciphertext := strings.Repeat("gAAAAA", 2000)
	plain := `{"model":"m","input":[{"role":"user","content":"hi"}]}`
	reasoned := `{"model":"m","input":[{"type":"reasoning","summary":[],"encrypted_content":"` + ciphertext + `"},{"role":"user","content":"hi"}]}`
	if estimate(RouteResponses, reasoned) != estimate(RouteResponses, plain) {
		t.Errorf("encrypted reasoning counts toward the estimate")
	}
	// Each further 4,000 bytes of text, in any script, adds 1,000 tokens.
	for _, unit := range []string{"abcd", "🌍", "é€"} {
		text := func(size int) string {
			return `{"model":"m","input":"` + strings.Repeat(unit, size/len(unit)) + `"}`
		}
		if added := estimate(RouteResponses, text(8000)) - estimate(RouteResponses, text(4000)); added != 1000 {
			t.Errorf("4,000 bytes of %q add %d tokens", unit, added)
		}
	}
}
