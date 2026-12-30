package stogas

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// Deployments that take a request's own interface, so that their provider can know what the gateway does not, and others.
var (
	nativeResponses  = []string{"openai-gpt-6-luna", "azure-gpt-5.6-sol", "aws-gpt-6-luna", "google-cloud-gpt-6-luna", "aws-grok-4.7"}
	bridgedResponses = []string{"anthropic-claude-haiku-5-5", "google-cloud-gemini-3.8-flash", "google-cloud-grok-4.7", "azure-deepseek-v4.1-flash-1017"}
	nativeMessages   = []string{"anthropic-claude-haiku-5-5", "aws-claude-sonnet-4-6", "azure-claude-haiku-5-5-v2", "google-cloud-claude-sonnet-5-5"}
)

// sentToProvider returns the body and the anthropic-beta values that the provider of a customer's own credential gets for a
// request, or the gateway's refusal.
func sentToProvider(t *testing.T, input catalog.RequestInput) (gjson.Result, []string, *State, error) {
	t.Helper()
	input.Method = "POST"
	resolution, err := catalog.ResolveRequest(input)
	if err != nil {
		return gjson.Result{}, nil, nil, err
	}
	state := testPair(resolution)
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := ValidateRequest(state); err != nil {
		return gjson.Result{}, nil, nil, resolution.ClientError(err)
	}
	fields, ctx, _ := stateBody(t, state)
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	return gjson.Parse(encodeJSON(t, fields)), headers[anthropicprovider.AnthropicBetaHeader], state, nil
}

func hostedToolsOf(state *State) string {
	var names []string
	for _, tool := range state.Resolution.HostedTools() {
		names = append(names, string(tool))
	}
	return strings.Join(names, " ")
}

// TestOpenAIsProvidersGetWhatTheGatewayDoesNotKnow sends Responses requests with a tool that the gateway does not know,
// its calls and results, its choice, a field to include, and a new word in a tool that it does know. Every deployment that
// takes OpenAI's interface gets them as the client wrote them. A deployment of another interface serves the request
// without them, unless they stand in the conversation or tool_choice asks for them.
func TestOpenAIsProvidersGetWhatTheGatewayDoesNotKnow(t *testing.T) {
	catalogtest.UseFallback(t)
	const clock, lookup = `{"type":"clock","zone":{"name":"UTC","at":[2,1]}}`, `{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}`
	// Bedrock's other models have no namespaces and no list of allowed tools.
	openAIs := nativeResponses[:4]
	for name, test := range map[string]struct {
		// fields are those of the request, and gets the places of the provider's body that hold what the client wrote.
		fields string
		gets   map[string]string
		// lost names what a deployment of another interface serves the request without, or its refusal begins.
		lost, refusal string
		// hosted are the tools that policies see, and on the deployments that take the rest of the request, where not each
		// does.
		hosted string
		on     []string
	}{
		"a tool": {`"input":"hi","tools":[` + lookup + `,` + clock + `]`,
			map[string]string{"tools": `[` + lookup + `,` + clock + `]`}, "tools.clock", "", "unknown", nativeResponses},
		"a tool in a namespace": {`"input":"hi","tools":[{"type":"namespace","name":"crm","description":"The CRM.","tools":[` + lookup + `,` + clock + `]}]`,
			map[string]string{"tools.0.tools": `[` + lookup + `,` + clock + `]`}, "tools.clock", "", "unknown", openAIs},
		"a hosted tool in a namespace": {`"input":"hi","tools":[{"type":"namespace","name":"crm","description":"The CRM.","tools":[{"type":"web_search"}]}]`,
			map[string]string{"tools.0.tools": `[{"type":"web_search"}]`}, "tools.web_search", "", "web_search unknown", openAIs},
		"a tool that an item declares": {`"input":[{"type":"additional_tools","role":"developer","tools":[` + clock + `]},{"role":"user","content":"hi"}]`,
			map[string]string{"tools": `[` + clock + `]`}, "tools.clock", "", "unknown", nativeResponses},
		"a later version of a known tool": {`"input":"hi","tools":[{"type":"web_search_2027_01_01","search_context_size":"low"}]`,
			map[string]string{"tools": `[{"type":"web_search_2027_01_01","search_context_size":"low"}]`}, "tools.web_search_2027_01_01", "", "web_search unknown", nativeResponses},
		"a misspelled tool": {`"input":"hi","tools":[{"type":"web_search_"}]`,
			map[string]string{"tools": `[{"type":"web_search_"}]`}, "tools.web_search_", "", "web_search unknown", nativeResponses},
		"a retired tool": {`"input":"hi","tools":[{"type":"computer_use_preview","display_width":1024,"display_height":768,"environment":"browser"}]`,
			map[string]string{"tools": `[{"type":"computer_use_preview","display_width":1024,"display_height":768,"environment":"browser"}]`}, "tools.computer_use_preview", "", "unknown", nativeResponses},
		"another place for a shell to run": {`"input":"hi","tools":[{"type":"shell","environment":{"type":"container_vm","cores":4}}]`,
			map[string]string{"tools": `[{"type":"shell","environment":{"type":"container_vm","cores":4}}]`}, "tools.shell tools.environment", "", "shell unknown", nativeResponses[:1]},
		"another caller of a function": {`"input":"hi","tools":[{"type":"function","name":"lookup","allowed_callers":["direct","agent"]}]`,
			map[string]string{"tools.0.allowed_callers": `["direct","agent"]`}, "tools.allowed_callers", "", "unknown", nativeResponses},
		"another caller of a server's tools": {`"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never","allowed_callers":["agent"]}]`,
			map[string]string{"tools.0.allowed_callers": `["agent"]`}, "tools.mcp tools.allowed_callers", "", "mcp unknown", nativeResponses[:2]},
		"a chosen tool": {`"input":"hi","tools":[` + clock + `],"tool_choice":{"type":"clock"}`,
			map[string]string{"tool_choice": `{"type":"clock"}`}, "", "No deployment for this request runs clock, which tool_choice asks for.", "unknown", nativeResponses},
		"allowed tools": {`"input":"hi","tools":[` + clock + `,` + lookup + `],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"clock"},{"type":"function","name":"lookup"}]}`,
			map[string]string{"tool_choice": `{"type":"allowed_tools","mode":"required","tools":[{"type":"clock"},{"type":"function","name":"lookup"}]}`}, "tools.clock", "", "unknown", openAIs},
		// Core gives a model whose API takes no such list the allowed tools alone.
		"allowed tools on another model": {`"input":"hi","tools":[{"type":"function","name":"find"},` + clock + `,` + lookup + `],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"clock"},{"type":"function","name":"lookup"}]}`,
			map[string]string{"tools": `[` + clock + `,` + lookup + `]`, "tool_choice": `"required"`}, "tools.clock", "", "unknown", nativeResponses[4:]},
		"a field to include": {`"input":"hi","tools":[` + clock + `],"include":["clock_call.outputs"]`,
			map[string]string{"include.0": `"clock_call.outputs"`}, "tools.clock include.clock_call.outputs", "", "unknown", nativeResponses},
		"the calls of a tool and their results": {`"input":[{"role":"user","content":"What time is it?"},{"type":"clock_reading","id":"cr_1","call_id":"call_1","at":{"b":1,"a":[2,1]}},` +
			`{"type":"clock_reading_output","call_id":"call_1","output":"12:04"},{"role":"user","content":"Thanks."}]`,
			map[string]string{"input": `[{"role":"user","content":"What time is it?"},{"type":"clock_reading","id":"cr_1","call_id":"call_1","at":{"b":1,"a":[2,1]}},` +
				`{"type":"clock_reading_output","call_id":"call_1","output":"12:04"},{"role":"user","content":"Thanks."}]`},
			"", "Invalid value: 'clock_reading'. Supported values are: ", "unknown", nativeResponses},
		"a content part as an item": {`"input":[{"type":"input_text","text":"hi"}]`,
			map[string]string{"input": `[{"type":"input_text","text":"hi"}]`}, "", "Invalid value: 'input_text'. Supported values are: ", "unknown", nativeResponses},
		// The form in which core carries such a tool is one more type and one more field to the gateway.
		"a tool in the form in which core carries one": {`"input":"hi","tools":[{"type":"as_written","as_written":` + lookup + `},{"type":"function","name":"find","as_written":{"name":"other"}}]`,
			map[string]string{"tools.0": `{"type":"as_written","as_written":` + lookup + `}`, "tools.1.as_written": `{"name":"other"}`, "tools.1.name": `"find"`}, "tools.as_written", "", "unknown", nativeResponses},
	} {
		t.Run(name, func(t *testing.T) {
			others := bridgedResponses
			if strings.Contains(test.fields, `"type":"namespace"`) {
				others = slices.Concat(nativeResponses[4:], others)
			}
			for _, deployment := range slices.Concat(test.on, others) {
				body, _, state, err := sentToProvider(t, catalog.RequestInput{Path: "/v1/responses", Body: []byte(`{"model":"deployment:` + deployment + `",` + test.fields + `}`)})
				native := slices.Contains(test.on, deployment)
				if !native && test.refusal != "" {
					if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != 400 || !strings.HasPrefix(refusal.Message, test.refusal) {
						t.Errorf("%s: %v", deployment, err)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: %v", deployment, err)
					continue
				}
				lost := strings.Join(state.Resolution.DroppedFields(), " ")
				if !native {
					// Another provider gets no word that the gateway does not know. Policies still read one of a request whose
					// deployment takes the interface and only no namespaces.
					words := regexp.MustCompile(`clock|agent|container_vm|web_search_|computer_use|as_written|other`)
					reads := slices.Contains(nativeResponses, deployment)
					if sent := encodeJSON(t, body.Value()); !sameNames(lost, test.lost) || words.MatchString(sent) || strings.Contains(hostedToolsOf(state), "unknown") != reads {
						t.Errorf("%s gets %s without %q, want without %q, and policies see %q", deployment, sent, lost, test.lost, hostedToolsOf(state))
					}
					continue
				}
				for place, want := range test.gets {
					if got := body.Get(place).Raw; got != want {
						t.Errorf("%s gets %s at %s, want %s", deployment, got, place, want)
					}
				}
				if lost != "" || hostedToolsOf(state) != test.hosted {
					t.Errorf("%s goes without %q, and policies see %q", deployment, lost, hostedToolsOf(state))
				}
			}
		})
	}
}

// sameNames reports whether two lists of names, apart by blanks, hold the same.
func sameNames(a, b string) bool {
	return slices.Equal(slices.Sorted(strings.FieldsSeq(a)), slices.Sorted(strings.FieldsSeq(b)))
}

// TestClaudesProvidersGetWhatTheGatewayDoesNotKnow is the same for Messages, where every Claude deployment takes Anthropic's
// interface. Core gives each text, call and result of a turn a message of its own, and Claude reads the messages of one
// role that follow each other as one turn.
func TestClaudesProvidersGetWhatTheGatewayDoesNotKnow(t *testing.T) {
	catalogtest.UseFallback(t)
	const oracle, hi = `{"type":"oracle_20270101","name":"oracle","limits":{"b":1,"a":2}}`, `"messages":[{"role":"user","content":"hi"}]`
	turns := func(user, assistant, next string) string {
		return `"messages":[{"role":"user","content":` + user + `},{"role":"assistant","content":` + assistant + `},{"role":"user","content":` + next + `}]`
	}
	for name, test := range map[string]struct {
		fields string
		gets   map[string]string
		hosted string
	}{
		"a tool": {hi + `,"tools":[` + oracle + `]`, map[string]string{"tools": `[` + oracle + `]`}, "unknown"},
		"a later version of a known tool": {hi + `,"tools":[{"type":"web_search_20270101","name":"web_search","max_uses":2}]`,
			map[string]string{"tools": `[{"type":"web_search_20270101","name":"web_search","max_uses":2}]`}, "web_search code_interpreter unknown"},
		"the advisor": {hi + `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}]`,
			map[string]string{"tools": `[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}]`}, "unknown"},
		"a tool beside one of the client": {hi + `,"tools":[{"name":"look","input_schema":{"type":"object"}},` + oracle + `],"tool_choice":{"type":"auto","disable_parallel_tool_use":true}`,
			map[string]string{"tools.0.name": `"look"`, "tools.1": oracle, "tool_choice": `{"type":"auto","disable_parallel_tool_use":true}`}, "unknown"},
		"blocks of the client": {turns(`[{"type":"search_result","source":"s","title":"t","content":[{"type":"text","text":"x"}],"citations":{"enabled":true}},{"type":"text","text":"hi"}]`,
			`"Yes?"`, `[{"type":"container_upload","file_id":"file_1"},{"type":"text","text":"Read it."}]`),
			map[string]string{"messages.0.content.0": `{"type":"search_result","source":"s","title":"t","content":[{"type":"text","text":"x"}],"citations":{"enabled":true}}`,
				"messages.2.content.0": `{"type":"container_upload","file_id":"file_1"}`}, "unknown"},
		"a reply that cites such a block": {turns(`[{"type":"search_result","source":"s","title":"t","content":[{"type":"text","text":"x"}],"citations":{"enabled":true}},{"type":"text","text":"hi"}]`,
			`[{"type":"text","text":"x","citations":[{"type":"search_result_location","source":"s","title":"t","cited_text":"x","search_result_index":0,"start_block_index":0,"end_block_index":1}]}]`, `"Thanks."`),
			map[string]string{"messages.1.content.0.citations.0.search_result_index": "0", "messages.1.content.0.citations.0.end_block_index": "1",
				"messages.1.content.0.citations.0.source": `"s"`, "messages.1.content.0.citations.0.type": `"search_result_location"`}, "unknown"},
		"a block in a tool's result": {turns(`"hi"`, `[{"type":"tool_use","id":"toolu_1","name":"look","input":{}}]`,
			`[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"a"},{"type":"search_result","source":"s","title":"t","content":[]}]}]`) +
			`,"tools":[{"name":"look","input_schema":{"type":"object"}}]`,
			map[string]string{"messages.2.content.0.content.1": `{"type":"search_result","source":"s","title":"t","content":[]}`}, "unknown"},
		"the calls of a tool and their results": {turns(`"hi"`, `[{"type":"text","text":"Asking."},{"type":"server_tool_use","id":"srvtoolu_1","name":"oracle","input":{"b":1,"a":2}},`+
			`{"type":"oracle_tool_result","tool_use_id":"srvtoolu_1","content":{"b":1,"a":2}},{"type":"text","text":"It says yes."}]`, `"Thanks."`) + `,"tools":[` + oracle + `]`,
			map[string]string{"messages.#.role": `["user","assistant","assistant","assistant","assistant","user"]`,
				"messages.#.content.0.type": `["text","text","server_tool_use","oracle_tool_result","text","text"]`,
				"messages.2.content.0":      `{"type":"server_tool_use","id":"srvtoolu_1","name":"oracle","input":{"b":1,"a":2}}`,
				"messages.3.content.0":      `{"type":"oracle_tool_result","tool_use_id":"srvtoolu_1","content":{"b":1,"a":2}}`}, "unknown"},
		"a message that holds only such calls": {turns(`"hi"`, `[{"type":"server_tool_use","id":"srvtoolu_1","name":"oracle","input":{}},{"type":"oracle_tool_result","tool_use_id":"srvtoolu_1","content":{}}]`, `"Go on."`),
			map[string]string{"messages.1.content": `[{"type":"server_tool_use","id":"srvtoolu_1","name":"oracle","input":{}}]`,
				"messages.2.content": `[{"type":"oracle_tool_result","tool_use_id":"srvtoolu_1","content":{}}]`}, "unknown"},
		"a tool in the form in which core carries one": {hi + `,"tools":[{"type":"as_written","as_written":{"name":"other","input_schema":{"type":"object"}}}]`,
			map[string]string{"tools": `[{"type":"as_written","as_written":{"name":"other","input_schema":{"type":"object"}}}]`}, "unknown"},
		"a block in the form in which core carries one": {`"messages":[{"role":"user","content":[{"type":"as_written","as_written":{"type":"text","text":"other"}},{"type":"text","text":"hi"}]}]`,
			map[string]string{"messages.0.content.0": `{"type":"as_written","as_written":{"type":"text","text":"other"}}`}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, deployment := range nativeMessages {
				body, _, state, err := sentToProvider(t, catalog.RequestInput{Path: "/v1/messages", Body: []byte(`{"model":"deployment:` + deployment + `","max_tokens":64,` + test.fields + `}`)})
				if err != nil {
					t.Errorf("%s: %v", deployment, err)
					continue
				}
				for place, want := range test.gets {
					if got := body.Get(place).Raw; got != want {
						t.Errorf("%s gets %s at %s, want %s", deployment, got, place, want)
					}
				}
				if lost := state.Resolution.DroppedParams(); lost != nil || hostedToolsOf(state) != test.hosted {
					t.Errorf("%s goes without %v, and policies see %q", deployment, lost, hostedToolsOf(state))
				}
			}
		})
	}
}

// TestNewFieldsOfAToolGoToTheProviderThatWritesTheInterface sends fields that the gateway does not know in tools that it
// does. OpenAI and Anthropic get them on their own interface, because they take a new field first. A provider that
// serves their models refuses it until it has it, so its request goes on without the field, unless the request holds
// something else that goes as written.
func TestNewFieldsOfAToolGoToTheProviderThatWritesTheInterface(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, test := range []struct {
		path, fields string
		// place holds want where the provider gets the field, and lost names it where it does not.
		place, want, lost string
		keep, drop        []string
	}{
		{path: "/v1/responses", fields: `"input":"hi","tools":[{"type":"web_search","search_context_size":"low","freshness":{"days":7}}]`,
			place: "tools.0.freshness", want: `{"days":7}`, lost: "tools.freshness", keep: []string{"openai-gpt-6-luna"}, drop: []string{"azure-gpt-5.6-sol"}},
		{path: "/v1/responses", fields: `"input":"hi","tools":[{"type":"web_search","freshness":{"days":7}}]`,
			place: "tools.0.freshness", want: `{"days":7}`, lost: "tools.freshness", drop: []string{"anthropic-claude-haiku-5-5", "google-cloud-gemini-3.8-flash"}},
		{path: "/v1/responses", fields: `"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never","retries":2}]`,
			place: "tools.0.retries", want: `2`, lost: "tools.retries", keep: []string{"openai-gpt-6-luna"}, drop: []string{"azure-gpt-5.6-sol"}},
		{path: "/v1/responses", fields: `"input":"hi","tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{}},"priority":1}]`,
			place: "tools.0.priority", want: `1`, lost: "tools.priority", keep: []string{"openai-gpt-6-luna"}, drop: []string{"azure-gpt-5.6-sol", "aws-gpt-6-luna", "google-cloud-gpt-6-luna", "aws-grok-4.7", "anthropic-claude-haiku-5-5", "google-cloud-gemini-3.8-flash", "google-cloud-grok-4.7"}},
		{path: "/v1/responses", fields: `"input":"hi","tools":[{"type":"function","name":"look","priority":1},{"type":"clock"}]`,
			place: "tools.0.priority", want: `1`, keep: nativeResponses},
		{path: "/v1/messages", fields: `"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":{"type":"object"},"priority":1}]`,
			place: "tools.0.priority", want: `1`, lost: "tools.priority", keep: nativeMessages[:1], drop: nativeMessages[1:]},
		{path: "/v1/messages", fields: `"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":{"type":"object"},"priority":1},{"type":"oracle_20270101","name":"oracle"}]`,
			place: "tools.0.priority", want: `1`, keep: nativeMessages},
	} {
		for _, deployment := range append(slices.Clone(test.keep), test.drop...) {
			body, _, state, err := sentToProvider(t, catalog.RequestInput{Path: test.path, Body: []byte(`{"model":"deployment:` + deployment + `",` + map[string]string{"/v1/messages": `"max_tokens":64,`}[test.path] + test.fields + `}`)})
			if err != nil {
				t.Errorf("%s with %s: %v", deployment, test.fields, err)
				continue
			}
			want, lost := test.want, []string(nil)
			if slices.Contains(test.drop, deployment) {
				want, lost = "", []string{test.lost}
			}
			if got := body.Get(test.place).Raw; got != want || strings.Contains(body.Raw, "as_written") || !slices.Equal(state.Resolution.DroppedFields(), lost) {
				t.Errorf("%s gets %q at %s of %s, want %q, and the request goes without %v", deployment, got, test.place, body.Get("tools").Raw, want, state.Resolution.DroppedFields())
			}
		}
	}
}

// TestARetryCarriesTheCreditOfARefusal: a retry on another Claude model costs less with the credit of the refusal, which
// Anthropic takes as a text or together with the way to redeem it. Every host of Claude gets the credit and its beta value
// as the client sent them. A model of another author answers without the credit, and the record says so.
func TestARetryCarriesTheCreditOfARefusal(t *testing.T) {
	catalogtest.UseFallback(t)
	betas := []string{"fallback-credit-2026-07-01"}
	for _, credit := range []string{`"tok_1"`, `{"token":"tok_1","mode":"best_effort"}`} {
		for _, deployment := range []string{"anthropic-claude-haiku-5-5", "aws-claude-opus-4-5-anthropic-hosted", "azure-claude-haiku-5-5-v2",
			"aws-claude-sonnet-4-6", "google-cloud-claude-sonnet-5-5", "openai-gpt-6-luna"} {
			body, sent, state, err := sentToProvider(t, catalog.RequestInput{Path: "/v1/messages", AnthropicBeta: betas,
				Body: []byte(`{"model":"deployment:` + deployment + `","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"fallback_credit_token":` + credit + `}`)})
			if err != nil {
				t.Errorf("%s with %s: %v", deployment, credit, err)
				continue
			}
			want, wantBetas, lost := credit, betas, []string(nil)
			if !state.Resolution.UsesClaudeWire() {
				want, wantBetas, lost = "", nil, []string{"fallback_credit_token"}
			}
			if got := body.Get("fallback_credit_token").Raw; got != want || !slices.Equal(sent, wantBetas) || !slices.Equal(state.Resolution.DroppedParams(), lost) {
				t.Errorf("%s gets the credit %s with %v, want %s, and the record names %v, want %v", deployment, got, sent, want, state.Resolution.DroppedParams(), lost)
			}
		}
	}
}

// TestAnthropicGetsTheBetasThatAClientSends: a client announces in anthropic-beta what its body may hold, and Claude Code
// sends its whole set on every request. Where Anthropic runs Claude, it gets the values as the client sent them, a new one
// and one that asks for something by itself included. Another company's Claude refuses a request over a value that it
// lacks, so it gets only those that ask for something it has. No record says that a request went without a value, and a
// policy that lets no parameter go lets the request through.
func TestAnthropicGetsTheBetasThatAClientSends(t *testing.T) {
	catalogtest.UseFallback(t)
	// What Claude Code 2.1.358 sends from a terminal in auto mode, its default, with a model named with [1m].
	claudeCode := []string{"claude-code-20250219", "context-1m-2025-08-07", "interleaved-thinking-2025-05-14", "context-management-2025-06-27",
		"per-turn-control-2026-07-01", "mid-conversation-tool-changes-2026-07-01", "thinking-token-count-2026-05-13", "advanced-tool-use-2025-11-20",
		"effort-2025-11-24", "dangerous-tool-use-2026-09-03", "thinking-display-updates-2026-08-18", "afk-mode-2026-01-31"}
	others := []string{"oracle-2027-01-01", "redact-thinking-2026-02-12", "skills-2025-10-02", "mcp-client-2026-11-21", "fallback-credit-2026-07-01"}
	asked := append(slices.Clone(claudeCode), others...)
	strict := organizationPolicy(t, `{"routing":{"dropParameters":false}}`)
	for deployment, want := range map[string][]string{
		"anthropic-claude-haiku-5-5":           asked,
		"aws-claude-opus-4-5-anthropic-hosted": asked,
		"azure-claude-haiku-5-5-v2":            {"interleaved-thinking-2025-05-14", "redact-thinking-2026-02-12", "skills-2025-10-02", "mcp-client-2026-11-21", "fallback-credit-2026-07-01"},
		"aws-claude-sonnet-4-6":                {"interleaved-thinking-2025-05-14", "fallback-credit-2026-07-01"},
		"google-cloud-claude-sonnet-5-5":       {"interleaved-thinking-2025-05-14", "fallback-credit-2026-07-01"},
	} {
		_, betas, state, err := sentToProvider(t, catalog.RequestInput{Path: "/v1/messages", AnthropicBeta: asked, Policy: strict,
			Body: []byte(`{"model":"deployment:` + deployment + `","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`)})
		if err != nil {
			t.Errorf("%s: %v", deployment, err)
			continue
		}
		if !slices.Equal(betas, want) || state.Resolution.DroppedFields() != nil {
			t.Errorf("%s gets the values %v, want %v, and the request goes without %v", deployment, betas, want, state.Resolution.DroppedFields())
		}
	}
}
