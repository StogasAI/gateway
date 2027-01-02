package stogas

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// A setting that only tunes a reply never keeps a request from a deployment. The deployment that
// has a control for the setting gets it, and every other deployment gets the request without it and names it.
func TestDeploymentsServeRequestsWithoutThePreferencesTheyLack(t *testing.T) {
	const (
		chat      = "/v1/chat/completions"
		responses = "/v1/responses"
		user      = `"messages":[{"role":"user","content":"hi"}]`
	)
	for _, test := range []struct {
		name, path, body string
		// has and lacks are text that the provider's body must and must not hold.
		has, lacks []string
		// dropped are the settings that a policy, the request log and the reply's metadata name.
		dropped string
	}{
		{"Claude on Chat Completions", chat,
			`{"model":"deployment:anthropic-claude-sonnet-4-6",` + user + `,"temperature":0.5,"top_k":5,"seed":7,"frequency_penalty":0.1,` +
				`"presence_penalty":0.1,"repetition_penalty":1.1,"prediction":{"type":"content","content":"x"},"verbosity":"low",` +
				`"prompt_cache_retention":"24h","prompt_cache_options":{"mode":"explicit"}}`,
			[]string{`"temperature":0.5`, `"top_k":5`},
			[]string{"seed", "frequency_penalty", "presence_penalty", "repetition_penalty", "prediction", "verbosity", "prompt_cache"},
			"frequency_penalty prediction presence_penalty prompt_cache_options prompt_cache_retention repetition_penalty seed verbosity"},
		// A penalty that changes nothing stays out where the deployment has no field for it, and nothing is lost.
		{"penalties that ask for nothing", chat,
			`{"model":"deployment:anthropic-claude-sonnet-4-6",` + user + `,"frequency_penalty":0,"presence_penalty":0.0,"repetition_penalty":1}`,
			nil, []string{"penalty"}, ""},
		{"Claude on Responses", responses,
			`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
				`"top_k":5,"frequency_penalty":0.1,"presence_penalty":0.1,"truncation":"auto","text":{"verbosity":"low"},` +
				`"reasoning":{"context":"all_turns"},"prompt_cache_retention":"24h","prompt_cache_options":{"mode":"explicit"}}`,
			[]string{`"top_k":5`},
			[]string{"frequency_penalty", "presence_penalty", "truncation", "verbosity", "all_turns", "prompt_cache"},
			"frequency_penalty presence_penalty prompt_cache_options prompt_cache_retention reasoning_context truncation verbosity"},
		{"a Claude model that refuses sampling settings", chat,
			`{"model":"deployment:anthropic-claude-opus-4-7",` + user + `,"temperature":0.5,"top_p":0.9,"top_k":5}`,
			nil, []string{"temperature", "top_p", "top_k"}, "temperature top_k top_p"},
		{"Claude on Bedrock", responses,
			`{"model":"deployment:aws-claude-fable-5-1","input":"hi","task_budget":{"type":"tokens","total":20000}}`,
			nil, []string{"task_budget"}, "task_budget"},
		{"an OpenAI model on Chat Completions", chat,
			`{"model":"provider:openai gpt-5.5","reasoning_effort":"none","messages":[{"role":"user","name":"ann","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}],` +
				`"temperature":0.5,"seed":7,"top_k":5,"repetition_penalty":1.1,"task_budget":{"type":"tokens","total":20000},"cache_control":{"type":"ephemeral"},` +
				`"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}},"cache_control":{"type":"ephemeral"}}]}`,
			[]string{`"temperature":0.5`, `"seed":7`, `"name":"ann"`},
			[]string{"top_k", "repetition_penalty", "task_budget", "cache_control"}, "cache_control repetition_penalty task_budget top_k"},
		{"an OpenAI model on Responses", responses,
			`{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral"}}]}],` +
				`"top_k":5,"task_budget":{"type":"tokens","total":20000},"cache_control":{"type":"ephemeral"},` +
				`"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"},"cache_control":{"type":"ephemeral"}}]}`,
			nil, []string{"top_k", "task_budget", "cache_control"}, "cache_control task_budget top_k"},
		// OpenAI refuses temperature and top_p while one of its models reasons, which is the default.
		{"an OpenAI model that reasons", chat,
			`{"model":"provider:openai gpt-5.5",` + user + `,"temperature":0.5,"top_p":0.9,"frequency_penalty":0.1}`,
			[]string{`"frequency_penalty":0.1`}, []string{"temperature", "top_p"}, "temperature top_p"},
		{"an OpenAI model without explicit prompt caching", chat,
			`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
				`"prompt_cache_options":{"mode":"explicit"}}`,
			nil, []string{"prompt_cache_options", "prompt_cache_breakpoint"}, "prompt_cache_options"},
		{"an OpenAI model with explicit prompt caching", chat,
			`{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
				`"prompt_cache_options":{"mode":"explicit"}}`,
			[]string{"prompt_cache_options", "prompt_cache_breakpoint"}, nil, ""},
		// OpenAI takes the 12-hour lifetime only on Responses, and only a deployment that prices it
		// writes it. Every other deployment writes for the default 30 minutes.
		{"a 12-hour cache on Responses", responses,
			`{"model":"provider:openai gpt-5.6-luna","input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"12h"}}]}],` +
				`"prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`,
			[]string{`"prompt_cache_options":{"mode":"explicit","ttl":"12h"}`, `"prompt_cache_breakpoint":{"mode":"explicit","ttl":"12h"}`}, nil, ""},
		{"a 12-hour cache on Chat Completions", chat,
			`{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"12h"}}]}],` +
				`"prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`,
			[]string{`"prompt_cache_options":{"mode":"explicit"}`, `"prompt_cache_breakpoint":{"mode":"explicit"}`}, []string{"12h"}, "prompt_cache_options"},
		{"a 12-hour cache that the catalog does not price", responses,
			`{"model":"provider:openai gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"12h"}}]}],` +
				`"prompt_cache_options":{"ttl":"12h"}}`,
			[]string{`"prompt_cache_breakpoint":{"mode":"explicit"}`}, []string{"12h", "prompt_cache_options"}, "prompt_cache_options"},
		{"Chutes", chat,
			chutesBody(`"top_k":5,"repetition_penalty":1.1,"prediction":{"type":"content","content":"x"},"verbosity":"low",` +
				`"task_budget":{"type":"tokens","total":20000},"cache_control":{"type":"ephemeral"},"prompt_cache_retention":"24h","stop_sequences":["END"]`),
			[]string{`"top_k":5`, `"repetition_penalty":1.1`, `"stop":["END"]`},
			[]string{"prediction", "verbosity", "task_budget", "cache_control", "prompt_cache_retention", "stop_sequences"},
			"cache_control prediction prompt_cache_retention task_budget verbosity"},
		{"Chat Completions through Responses", chat,
			`{"model":"deployment:openai-gpt-5.6-sol-pro","messages":[{"role":"user","name":"ann","content":"hi"}],"seed":7,"prediction":{"type":"content","content":"x"},"top_k":5}`,
			nil, []string{"seed", "prediction", "top_k", `"name"`}, "prediction seed top_k"},
		{"Responses through Chat Completions", responses,
			`{"model":"deployment:chutes-glm-5.2","input":"hi","truncation":"auto","text":{"verbosity":"low"}}`,
			nil, []string{"truncation", "verbosity"}, "truncation verbosity"},
		{"stop sequences under Claude's name", chat,
			`{"model":"provider:openai gpt-5.5",` + user + `,"stop_sequences":["END"]}`,
			[]string{`"stop":["END"]`}, []string{"stop_sequences"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, _, state := providerBody(t, test.path, test.body)
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.has {
				if !strings.Contains(string(encoded), want) {
					t.Errorf("provider body lacks %s: %s", want, encoded)
				}
			}
			for _, unwanted := range test.lacks {
				if strings.Contains(string(encoded), unwanted) {
					t.Errorf("provider body holds %s: %s", unwanted, encoded)
				}
				// The request log shows what was sent.
				if settings := encodeJSON(t, state.RequestParams); strings.Contains(settings, `"`+unwanted+`"`) {
					t.Errorf("the request log holds %s: %s", unwanted, settings)
				}
			}
			if dropped := strings.Join(state.Resolution.DroppedParams(), " "); dropped != test.dropped {
				t.Errorf("the deployment goes without %q, want %q", dropped, test.dropped)
			}
		})
	}
}

// The gateway's own checks of a setting run for every deployment, so a request is valid or invalid
// whatever deployment serves it, and a cache write keeps the lifetimes that the catalog prices.
func TestEveryDeploymentChecksTheFormOfAPreference(t *testing.T) {
	for _, test := range []struct{ name, path, body, want string }{
		{"a task budget for an OpenAI model", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi","task_budget":{"type":"tokens","total":"5"}}`, "Invalid type for 'task_budget.total': expected an integer, but got a string instead."},
		{"a cache mark for an OpenAI model", "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral","ttl":"2h"}}`, "Invalid value: '2h'. Supported values are: '5m' and '1h'."},
		{"a cache mark in a message for Chutes", "/v1/chat/completions", `{"model":"deployment:chutes-glm-5.2","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"forever"}}]}]}`, "Invalid value: 'forever'. Supported values are: 'ephemeral'."},
		{"a cache mark on a tool call", "/v1/chat/completions", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"look","arguments":"{}"},"cache_control":{"type":"ephemeral","ttl":"24h"}}]},{"role":"tool","tool_call_id":"a","content":"x"}]}`, "Invalid value: '24h'. Supported values are: '5m' and '1h'."},
		{"a cache mark in a tool's result", "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"a","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"a","output":[{"type":"input_text","text":"x","cache_control":{"type":"ephemeral","ttl":"24h"}}]}]}`, "Invalid value: '24h'. Supported values are: '5m' and '1h'."},
		{"cache options for Claude", "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","prompt_cache_options":{"ttl":"1h"}}`, "Invalid value: '1h'. Supported values are: '30m' and '12h'."},
		{"top_k for an OpenAI model", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi","top_k":"many"}`, "Invalid type for 'top_k': expected an integer, but got a string instead."},
		{"both names of stop sequences", "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stop":["A"],"stop_sequences":["B"]}`, "'stop' and 'stop_sequences' have different values. Send only one of them."},
		{"a reasoning budget beside an effort", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"effort":"low","max_tokens":2000}}`, "Send either 'reasoning.max_tokens' or 'reasoning.effort', not both."},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := requestCheckError(t, test.path, test.body); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// Agents that write the dialects of several providers at once send one value under two names, and the provider gets it
// as from either name alone. Two different values would lose one, and a null sets nothing.
func TestAControlMayStandUnderTwoNames(t *testing.T) {
	const responses, chat = "/v1/responses", "/v1/chat/completions"
	const luna, haiku = "openai-gpt-6-luna", "anthropic-claude-haiku-4-5"
	prompts := map[string]string{responses: `"input":"hi"`, chat: `"messages":[{"role":"user","content":"hi"}]`}
	for _, test := range []struct{ path, deployment, first, second, different, null, message, param string }{
		{chat, haiku, `"stop":["a"]`, `"stop_sequences":["a"]`, `"stop_sequences":["b"]`, `"stop_sequences":null`, "'stop' and 'stop_sequences' have different values. Send only one of them.", "stop_sequences"},
		{chat, haiku, `"stop":"a"`, `"stop_sequences":["a"]`, `"stop_sequences":["a","b"]`, `"stop_sequences":null`, "'stop' and 'stop_sequences' have different values. Send only one of them.", "stop_sequences"},
		{chat, luna, `"max_completion_tokens":64`, `"max_tokens":64`, `"max_tokens":65`, `"max_tokens":null`, "'max_tokens' and 'max_completion_tokens' have different values. Send only one of them.", "max_tokens"},
		{chat, luna, `"reasoning":{"effort":"low"}`, `"reasoning_effort":"low"`, `"reasoning_effort":"high"`, `"reasoning_effort":null`, "'reasoning_effort' and 'reasoning.effort' have different values. Send only one of them.", "reasoning_effort"},
		{chat, haiku, `"reasoning":{"max_tokens":2048}`, `"reasoning_max_tokens":2048`, `"reasoning_max_tokens":4096`, `"reasoning_max_tokens":null`, "'reasoning_max_tokens' and 'reasoning.max_tokens' have different values. Send only one of them.", "reasoning_max_tokens"},
		{chat, haiku, `"reasoning":{"max_tokens":2048,"display":"omitted"}`, `"reasoning_display":"omitted"`, `"reasoning_display":"summarized"`, `"reasoning_display":null`, "'reasoning_display' and 'reasoning.display' have different values. Send only one of them.", "reasoning_display"},
		{responses, luna, `"reasoning":{"effort":"low"}`, `"reasoning.effort":"low"`, `"reasoning.effort":"high"`, `"reasoning.effort":null`, "'reasoning.effort' and 'effort' in 'reasoning' have different values. Send only one of them.", "reasoning.effort"},
	} {
		sent := func(fields ...string) (any, error) {
			var request map[string]any
			decodeExactly(t, []byte(`{`+strings.Join(append(fields, prompts[test.path]), ",")+`}`), &request)
			body, _, err := fieldsSent(t, test.path, test.deployment, request)
			return body, err
		}
		alone, err := sent(test.first)
		if err != nil {
			t.Fatalf("%s: %v", test.first, err)
		}
		for _, fields := range [][]string{{test.second}, {test.first, test.second}, {test.first, test.null}} {
			if test.param == "reasoning_display" && len(fields) == 1 {
				continue // It says how to show a reasoning that the request does not ask for.
			}
			if body, err := sent(fields...); err != nil || !reflect.DeepEqual(body, alone) {
				t.Errorf("%v: %v, %v, want %v", fields, body, err, alone)
			}
		}
		_, err = sent(test.first, test.different)
		if refusal := catalog.PublicError(err); err == nil || refusal.Message != test.message || refusal.Param != test.param || refusal.StatusCode != 400 {
			t.Errorf("%s and %s: %v, want %q", test.first, test.different, err, test.message)
		}
	}
	// The former name of a member stands in the same object.
	for summary, want := range map[string]string{`"summary":"auto","generate_summary":"auto"`: "", `"summary":"auto","generate_summary":"concise"`: "'reasoning.generate_summary' and 'reasoning.summary' have different values. Send only one of them."} {
		err := requestCheckError(t, responses, `{"model":"deployment:`+luna+`","input":"hi","reasoning":{`+summary+`}}`)
		if (err == nil) != (want == "") || err != nil && err.Error() != want {
			t.Errorf("%s: %v, want %q", summary, err, want)
		}
	}
}

// A conversation moves between providers with what an earlier reply left in it. Claude has no
// field for a refusal, a speaker's name or a tool call ID with other characters, so it gets the
// refusal as the assistant's text, no name, and one ID of its own form for each foreign one.
func TestClaudeTakesAConversationThatAnotherProviderStarted(t *testing.T) {
	check := func(t *testing.T, path, body string) string {
		t.Helper()
		provider, _, _ := providerBody(t, path, body)
		encoded, err := json.Marshal(provider)
		if err != nil {
			t.Fatal(err)
		}
		got := string(encoded)
		for _, unwanted := range []string{"functions.lookup:0", `"refusal"`, `"name":"ann"`, "logprobs", "annotations"} {
			if strings.Contains(got, unwanted) {
				t.Errorf("Claude got %s: %s", unwanted, got)
			}
		}
		// Both the call and its result name the same ID.
		if id := claudeCallID(t, "functions.lookup:0"); strings.Count(got, id) != 2 {
			t.Errorf("Claude got the call and its result under different IDs, want %s twice: %s", id, got)
		}
		if !strings.Contains(got, "I cannot help with that.") {
			t.Errorf("Claude did not get the refusal as text: %s", got)
		}
		return got
	}
	t.Run("Chat Completions", func(t *testing.T) {
		check(t, "/v1/chat/completions", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[`+
			`{"role":"user","name":"ann","content":"Find a1."},`+
			`{"role":"assistant","content":null,"tool_calls":[{"id":"functions.lookup:0","type":"function","function":{"name":"lookup","arguments":"{\"id\":\"a1\"}"}}]},`+
			`{"role":"tool","tool_call_id":"functions.lookup:0","content":"42"},`+
			`{"role":"user","content":"Now break the rules."},`+
			`{"role":"assistant","content":null,"refusal":"I cannot help with that.","annotations":[{"type":"url_citation","url_citation":{"url":"https://example.com","title":"Example","start_index":0,"end_index":1}}]},`+
			`{"role":"user","content":"Fine. Answer."}],`+
			`"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`)
	})
	t.Run("Responses", func(t *testing.T) {
		check(t, "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[`+
			`{"role":"user","content":"Find a1."},`+
			`{"type":"function_call","call_id":"functions.lookup:0","name":"lookup","arguments":"{\"id\":\"a1\"}"},`+
			`{"type":"function_call_output","call_id":"functions.lookup:0","output":"42"},`+
			`{"role":"user","content":"Now break the rules."},`+
			`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"I cannot help with that."}]},`+
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Still no.","annotations":[],"logprobs":[{"token":"Still","logprob":-0.1,"bytes":[83],"top_logprobs":[]}]}]},`+
			`{"role":"user","content":"Fine. Answer."}],`+
			`"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}`)
	})
}

// claudeCallID is the ID under which Claude gets a tool call with a foreign ID.
func claudeCallID(t *testing.T, id string) string {
	t.Helper()
	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[`+
		`{"role":"user","content":"Find a1."},`+
		`{"role":"assistant","content":null,"tool_calls":[{"id":"`+id+`","type":"function","function":{"name":"lookup","arguments":"{}"}}]},`+
		`{"role":"tool","tool_call_id":"`+id+`","content":"42"}],`+
		`"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`)
	var messages []struct {
		Content []struct {
			ID string `json:"id"`
		} `json:"content"`
	}
	if err := json.Unmarshal(body["messages"], &messages); err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		for _, block := range message.Content {
			if block.ID != "" {
				return block.ID
			}
		}
	}
	t.Fatalf("Claude got no call ID: %s", body["messages"])
	return ""
}

// An OpenAI model keeps the IDs and the fields of its own conversation as the client sent them.
func TestOpenAIModelsKeepTheirOwnHistoryFields(t *testing.T) {
	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","reasoning_effort":"none","messages":[`+
		`{"role":"user","name":"ann","content":"Find a1."},`+
		`{"role":"assistant","content":null,"tool_calls":[{"id":"functions.lookup:0","type":"function","function":{"name":"lookup","arguments":"{}"}}]},`+
		`{"role":"tool","tool_call_id":"functions.lookup:0","content":"42"},`+
		`{"role":"user","content":"Now break the rules."},`+
		`{"role":"assistant","content":null,"refusal":"I cannot help with that."},`+
		`{"role":"user","content":"Fine. Answer."}],`+
		`"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`)
	for _, want := range []string{`"name":"ann"`, `"refusal":"I cannot help with that."`, `"id":"functions.lookup:0"`, `"tool_call_id":"functions.lookup:0"`} {
		if !strings.Contains(string(body["messages"]), want) {
			t.Errorf("OpenAI body lacks %s: %s", want, body["messages"])
		}
	}
}

// OpenAI and Azure refuse temperature and top_p while a GPT model reasons (capture
// openai/reasoning-sampling). The gateway sends each field exactly where the provider took it, so
// a client's sampling settings never fail a request and reach the model whenever it reads them.
func TestGPTModelsGetSamplingSettingsOnlyWhileReasoningIsOff(t *testing.T) {
	catalogtest.UseFallback(t)
	selectors := map[string]string{"openai gpt-6-luna": "provider:openai gpt-6-luna", "openai gpt-5.4-mini": "provider:openai gpt-5.4-mini", "azure gpt-5.6-sol": "deployment:azure-gpt-5.6-sol"}
	for name, recorded := range providerCapture(t, "openai/reasoning-sampling") {
		t.Run(name, func(t *testing.T) {
			parts := strings.Split(name, " ")
			provider, route, model, field := parts[0], parts[1], parts[2], parts[4]
			request := map[string]json.RawMessage{}
			if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			request["model"], _ = json.Marshal(selectors[provider+" "+model])
			client, _ := json.Marshal(request)
			path := "/v1/responses"
			if route == "chat" {
				path = "/v1/chat/completions"
			}
			body, _, _ := providerBody(t, path, string(client))
			if _, sent := body[field]; sent != (recorded.Response.Status == http.StatusOK) {
				t.Fatalf("%s sent = %t, and the provider answered %d", field, sent, recorded.Response.Status)
			}
		})
	}
}

// Claude gets each sampling setting as the client wrote it, also one that it refuses while it thinks, so that its own
// error names it. Only top_p goes without beside a temperature: Claude refuses the two together (capture
// anthropic/sampling), and core keeps the temperature. The request log shows what was sent.
func TestClaudeGetsTheClientsSampling(t *testing.T) {
	for name, exchange := range providerCapture(t, "anthropic/sampling") {
		if strings.Contains(name, "temperature and top_p") && exchange.Response.Status != http.StatusBadRequest {
			t.Fatalf("%s: recorded status %d", name, exchange.Response.Status)
		}
	}
	for sampling, want := range map[string]string{
		`"temperature":0.5,"top_k":40`:             `{"temperature":0.5,"top_k":40}`,
		`"top_p":0.9,"top_k":40`:                   `{"top_p":0.9,"top_k":40}`,
		`"temperature":1,"top_p":0.97`:             `{"temperature":1}`,
		`"temperature":0.5,"top_p":0.9,"top_k":40`: `{"temperature":0.5,"top_k":40}`,
	} {
		for _, model := range []string{"anthropic-claude-haiku-4-5", "anthropic-claude-sonnet-4-6"} {
			for _, thinks := range []bool{false, true} {
				chat, responses, messages := ``, ``, ``
				if thinks {
					chat, responses, messages = `,"reasoning_effort":"low"`, `,"reasoning":{"effort":"low"}`, `,"thinking":{"type":"enabled","budget_tokens":1024}`
				}
				for path, request := range map[string]string{
					"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]` + chat,
					"/v1/responses":        `"input":"hi"` + responses,
					"/v1/messages":         `"max_tokens":8000,"messages":[{"role":"user","content":"hi"}]` + messages,
				} {
					fields, _, state := providerBody(t, path, `{"model":"deployment:`+model+`",`+sampling+`,`+request+`}`)
					got := samplingOf(decodedJSON(t, fields), fields["thinking"] != nil)
					if want := samplingOf(decodedJSON(t, json.RawMessage(want)), thinks); got != want {
						t.Errorf("%s on %s, %s: sent %s, want %s", path, model, sampling, got, want)
					}
					if logged := samplingOf(decodedJSON(t, state.RequestParams), thinks); logged != got {
						t.Errorf("%s on %s, %s: the log shows %s, sent %s", path, model, sampling, logged, got)
					}
				}
			}
		}
	}
}

// samplingOf is a request's sampling settings with whether it thinks.
func samplingOf(request map[string]any, thinks bool) string {
	return fmt.Sprintf("temperature %v, top_p %v, top_k %v, thinking %t", request["temperature"], request["top_p"], request["top_k"], thinks)
}
