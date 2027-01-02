package stogas

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// agentRequest is a request as an agent sent it: the second question of a conversation whose first answer called a
// command and a look at a picture at once.
type agentRequest struct {
	Agent   string            `json:"agent"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body"`
}

// agentSessions are the conversations that the agents' own headers name.
var agentSessions = map[string]string{
	"Codex 0.180.0":       "01a2d4df-85d8-78b3-8815-279e077cf0f9",
	"OpenCode 2.7.0":      "ses_d2b2025daffeL9UY2efm84hPDV",
	"Crush 1.2.1":         "541c3d5b692e295f",
	"Pi 1.12.0":           "01a2d4f8-c755-77f8-85eb-e41594ba6ed9",
	"Hermes 1.1.3":        "gwk_f3f37cf7ce0e62144fa80108",
	"OpenClaw 2026.12.27": "openclaw-de4f853a95279fab9d97836b3b3ff169",
	"omp 19.9.2":          "01a2d4e1-1079-71bd-9dd9-6a9fe4e46a5d",
	"Strix 1.8.1":         "",
}

// Agents run on every author's models: the model gets each text and picture of the conversation, each tool with its
// schema, and each call with its result. testdata/agents/providers.golden lists the reasoning that goes back to the model
// and the fields that the request goes without. go test -update rewrites the file after a change that the review of its
// diff accepts.
func TestAgentsRunOnEveryModel(t *testing.T) {
	catalogtest.UseFallback(t)
	file, err := os.Open(filepath.Join("testdata", "agents", "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var report strings.Builder
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var record agentRequest
		if err := json.Unmarshal(lines.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		var client map[string]any
		decodeExactly(t, record.Body, &fields)
		decodeExactly(t, record.Body, &client)
		header := http.Header{}
		for name, value := range record.Headers {
			header.Set(name, value)
		}
		if session, err := RequestSessionID(fields, header); err != nil || session != agentSessions[record.Agent] {
			t.Errorf("%s: session %q, %v", record.Agent, session, err)
		}
		for _, deployment := range append([]string{"anthropic-claude-opus-5-5", "aws-claude-opus-4-5-anthropic-hosted"}, messagesReaders...) {
			fmt.Fprintf(&report, "== %s on %s\n", record.Agent, deployment)
			state, err := stateOf(t, record.Path, deployment, client)
			if err != nil {
				fmt.Fprintf(&report, "refused: %v\n", err)
				continue
			}
			sent, body, err := sentFields(t, state)
			if err != nil {
				t.Fatalf("%s on %s: %v", record.Agent, deployment, err)
			}
			checkAgentConversation(t, record.Agent+" on "+deployment, string(record.Body), sent, body)
			for _, part := range []struct{ name, text string }{{"reasoning", "I should run it."}, {"signature", "EqQBCkgI"}, {"encrypted reasoning", "gAAAAABencrypted"}} {
				if strings.Contains(string(record.Body), part.text) && strings.Contains(body, part.text) {
					fmt.Fprintf(&report, "with its %s\n", part.name)
				}
			}
			if lost := append(state.Resolution.DroppedParams(), state.Resolution.DroppedFields()...); len(lost) > 0 {
				fmt.Fprintf(&report, "without %s\n", strings.Join(lost, ", "))
			}
		}
	}
	path := filepath.Join("testdata", "agents", "providers.golden")
	if *updateGolden {
		if err := os.WriteFile(path, []byte(report.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(path); err != nil || string(want) != report.String() {
		t.Errorf("providers get other fields than %s lists (%v):\n%s", path, err, report.String())
	}
}

// checkAgentConversation reports what a provider's body lacks of an agent's conversation and tools.
func checkAgentConversation(t *testing.T, name, request string, sent any, body string) {
	t.Helper()
	lacks := func(value any) {
		if !holds(sent, value) {
			t.Errorf("%s: no %.200v in %s", name, value, body)
		}
	}
	items := append(gjson.Get(request, "messages").Array(), gjson.Get(request, "input").Array()...)
	for _, item := range items {
		for _, content := range []gjson.Result{item.Get("content"), item.Get("output")} {
			if content.Type == gjson.String {
				lacks(content.Str)
			}
			for _, part := range content.Array() {
				if text := part.Get("text"); text.Exists() {
					lacks(text.Str)
				}
				picture := part.Get("image_url.url")
				if !picture.Exists() {
					picture = part.Get("image_url")
				}
				if picture.Exists() {
					lacks(picture.Str)
				}
			}
		}
		calls := item.Get("tool_calls").Array()
		if item.Get("type").Str == "function_call" {
			calls = []gjson.Result{item}
		}
		for _, call := range calls {
			function := call
			if call.Get("function").Exists() {
				function = call.Get("function")
			}
			lacks(function.Get("name").Str)
			lacks(exactJSON(function.Get("arguments").Str))
			id := call.Get("call_id")
			if !id.Exists() {
				id = call.Get("id")
			}
			// A call and its result name one ID, where the provider's calls have one.
			if strings.Count(body, `"`+id.Str+`"`) == 1 {
				t.Errorf("%s: only one of the call and its result names %s in %s", name, id.Str, body)
			}
		}
	}
	var tools []gjson.Result
	for _, tool := range gjson.Get(request, "tools").Array() {
		tools = append(tools, tool)
		tools = append(tools, tool.Get("tools").Array()...)
	}
	for _, tool := range tools {
		function := tool
		if tool.Get("function").Exists() {
			function = tool.Get("function")
		}
		if parameters := function.Get("parameters"); parameters.Exists() {
			lacks(function.Get("name").Str)
			schema, _ := exactJSON(parameters.Raw).(map[string]any)
			if required, ok := schema["required"].([]any); ok && len(required) == 0 && strings.Contains(name, "gemini") {
				delete(schema, "required") // Core writes none for Gemini, which reads the same in it.
			}
			lacks(schema)
		}
	}
}
