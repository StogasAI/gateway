package catalog

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// TestEveryParameterHasOneName reads the names that policies see in requests to each interface. Together the requests hold
// every field that a request can send beside its prompt, so a new field needs a name, and every name belongs to a field.
func TestEveryParameterHasOneName(t *testing.T) {
	useFallback(t)
	const (
		gpt, claude = "openai-gpt-6-luna", "anthropic-claude-sonnet-5-5"
		// The gateway's own fields have one name everywhere.
		own      = `"policy":{"routing":{"filter":"true"}},"provider":{"order":["openai","anthropic"]},"session_id":"s-1","labels":{"team":"a"},"encryption_keys":{"providers":"AAAA"},"models":["deployment:openai-gpt-6-sol"]`
		ownNames = "encryption_keys labels model models policy provider session_id"
	)
	sent, named := map[Route]map[string]bool{RouteChat: {}, RouteResponses: {}, RouteMessages: {}}, map[string]bool{}
	for _, test := range []struct {
		route                       Route
		deployment, settings, names string
	}{
		{RouteChat, gpt, own, ownNames},
		{RouteResponses, gpt, own, ownNames},
		{RouteMessages, claude, `"max_tokens":100,` + own, "encryption_keys labels max_output_tokens model models policy provider session_id"},
		{RouteChat, gpt, `"fallbacks":["deployment:openai-gpt-6-sol"]`, "model models"},
		{RouteResponses, gpt, `"fallbacks":["deployment:openai-gpt-6-sol"],"models":["deployment:openai-gpt-6-sol"]`, "model models"},
		{RouteResponses, gpt, `"fallbacks":[],"models":null`, "model"},
		{RouteMessages, claude, `"max_tokens":100,"fallbacks":[{"model":"deployment:anthropic-claude-opus-5-5","max_tokens":50}]`, "max_output_tokens model models unknown_fields"},
		{RouteMessages, claude, `"max_tokens":100,"fallbacks":"default"`, "max_output_tokens model unknown_fields"},

		{RouteChat, gpt, `"max_tokens":100,"temperature":0,"top_p":1,"top_k":40,"seed":0,"stop":"END"`,
			"max_output_tokens model seed stop_sequences temperature top_k top_p"},
		{RouteChat, gpt, `"max_completion_tokens":100,"frequency_penalty":0.5,"presence_penalty":-0.5,"repetition_penalty":1.1,"stop_sequences":["END"]`,
			"frequency_penalty max_output_tokens model presence_penalty repetition_penalty stop_sequences"},
		{RouteChat, "aws-glm-5.4", `"logit_bias":{"50256":-91}`, "logit_bias model"},
		{RouteChat, gpt, `"logprobs":true,"top_logprobs":2`, "logprobs model top_logprobs"},
		{RouteChat, gpt, `"reasoning_effort":"low","reasoning_display":"omitted","verbosity":"low"`, "model reasoning_effort reasoning_summary verbosity"},
		{RouteChat, gpt, `"reasoning_max_tokens":2000`, "model reasoning_max_tokens"},
		{RouteChat, gpt, `"reasoning":{"effort":"low","display":"omitted"}`, "model reasoning_effort reasoning_summary"},
		{RouteChat, gpt, `"reasoning":{"max_tokens":2000}`, "model reasoning_max_tokens"},
		{RouteChat, gpt, `"reasoning":{"enabled":false}`, "model reasoning_enabled"},
		{RouteChat, "openai-gpt-5.6-sol-pro", `"reasoning":{"mode":"pro"}`, "model reasoning_mode"},
		{RouteChat, gpt, `"stream":true,"stream_options":{"include_usage":true},"store":true,"metadata":{"run":"1"},"user":"u-1","safety_identifier":"s-1","service_tier":"default"`,
			"metadata model safety_identifier service_tier store stream stream_options user"},
		{RouteChat, gpt, `"tools":[{"type":"function","function":{"name":"look"}}],"tool_choice":"none","parallel_tool_calls":false`, "model parallel_tool_calls tool_choice tools"},
		{RouteChat, gpt, `"response_format":{"type":"json_object"},"plugins":[{"id":"response-healing"}],"prediction":{"type":"content","content":"y"}`, "model plugins prediction response_format"},
		{RouteChat, gpt, `"prompt_cache_key":"k","prompt_cache_retention":"24h","prompt_cache_options":{"mode":"explicit"}`, "model prompt_cache_key prompt_cache_options prompt_cache_retention"},
		{RouteChat, claude, `"max_tokens":100,"cache_control":{"type":"ephemeral"},"task_budget":{"type":"tokens","total":50000},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`,
			"cache_control context_management max_output_tokens model task_budget"},
		{RouteChat, gpt, `"tools":[{"type":"custom","custom":{"name":"f","format":{"type":"grammar","grammar":{"syntax":"regex","definition":"[a-z]+"}}}}]`, "model tool_settings tools"},
		{RouteChat, gpt, `"tools":[{"type":"custom","custom":{"name":"grammar","format":{"type":"text"}}}]`, "model tools"},
		{RouteChat, gpt, `"future_field":1,"stream":true,"stream_options":{"future_field":1}`, "model stream unknown_fields"},
		{RouteChat, gpt, `"future_field":null`, "model"},
		// A web search is a tool on the other interfaces.
		{RouteChat, "openai-gpt-5-search-api-2025-10-14", `"web_search_options":{"search_context_size":"low"}`, "model tools"},

		{RouteResponses, gpt, `"max_output_tokens":100,"temperature":0.2,"top_p":0.9,"top_k":40,"frequency_penalty":0.5,"presence_penalty":0.5,"truncation":"auto"`,
			"frequency_penalty max_output_tokens model presence_penalty temperature top_k top_p truncation"},
		{RouteResponses, claude, `"stop_sequences":["END"],"cache_control":{"type":"ephemeral"},"task_budget":{"type":"tokens","total":50000},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`,
			"cache_control context_management model stop_sequences task_budget"},
		{RouteResponses, gpt, `"reasoning":{"effort":"low","summary":"auto","context":"all_turns","mode":"standard"},"text":{"verbosity":"low","format":{"type":"json_object"}}`,
			"model reasoning_context reasoning_effort reasoning_mode reasoning_summary response_format verbosity"},
		{RouteResponses, gpt, `"reasoning.effort":"low","reasoning":{"generate_summary":"auto"}`, "model reasoning_effort reasoning_summary"},
		{RouteResponses, gpt, `"reasoning":{"max_tokens":2000}`, "model reasoning_max_tokens"},
		{RouteResponses, gpt, `"include":["reasoning.encrypted_content"]`, "include model"},
		{RouteResponses, gpt, `"include":["message.output_text.logprobs"],"top_logprobs":2`, "include logprobs model top_logprobs"},
		// The gateway pads a stream itself, so what stream_options say about it concerns no deployment.
		{RouteResponses, gpt, `"stream":true,"stream_options":{"include_obfuscation":false},"store":true,"metadata":{"run":"1"},"user":"u-1","safety_identifier":"s-1","service_tier":"default"`,
			"metadata model safety_identifier service_tier store stream user"},
		{RouteResponses, gpt, `"tools":[{"type":"function","name":"look"}],"tool_choice":"required","parallel_tool_calls":false,"max_tool_calls":3`, "max_tool_calls model parallel_tool_calls tool_choice tools"},
		{RouteResponses, gpt, `"tools":[{"type":"namespace","name":"n","description":"d","tools":[{"type":"custom","name":"f","format":{"type":"grammar","syntax":"lark","definition":"start: /a/"}}]}]`,
			"model tool_settings tools"},
		{RouteResponses, gpt, `"reasoning":{"future_field":1}`, "model unknown_fields"},
		{RouteResponses, gpt, `"previous_response_id":"resp_1"`, "model previous_response_id"},
		{RouteResponses, gpt, `"conversation":"conv_1"`, "conversation model"},
		{RouteResponses, gpt, `"prompt_cache_key":"k","prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"30m"},"image":{"context_compression":"disabled"}`,
			"image model prompt_cache_key prompt_cache_options prompt_cache_retention"},
		{RouteResponses, gpt, `"access_programs":{"cyber":"none"},"client_metadata":{"a":"b"},"request_country":"FR","plugins":[{"id":"response-healing"}]`,
			"access_programs client_metadata model plugins request_country"},

		{RouteMessages, claude, `"max_tokens":100,"temperature":0.2,"top_p":0.9,"top_k":40,"stop_sequences":["END"],"stream":true,"metadata":{"user_id":"u-1"}`,
			"max_output_tokens model safety_identifier stop_sequences stream temperature top_k top_p"},
		{RouteMessages, claude, `"max_tokens":9000,"thinking":{"type":"adaptive","display":"omitted"},"output_config":{"effort":"low"}`,
			"max_output_tokens model reasoning_effort reasoning_enabled reasoning_summary"},
		{RouteMessages, claude, `"max_tokens":9000,"thinking":{"type":"enabled","budget_tokens":2000}`, "max_output_tokens model reasoning_enabled reasoning_max_tokens"},
		{RouteMessages, claude, `"max_tokens":9000,"thinking":{"type":"disabled"}`, "max_output_tokens model reasoning_enabled"},
		{RouteMessages, claude, `"max_tokens":9000,"thinking":{"type":"between_tools"}`, "max_output_tokens model reasoning_enabled"},
		{RouteMessages, claude, `"max_tokens":9000,"output_config":{"task_budget":{"type":"tokens","total":50000},"format":{"type":"json_schema","schema":{"type":"object"}}}`,
			"max_output_tokens model response_format task_budget"},
		{RouteMessages, claude, `"max_tokens":9000,"output_format":{"type":"json_schema","schema":{"type":"object"}}`, "max_output_tokens model response_format"},
		{RouteMessages, "anthropic-claude-haiku-4-5", `"max_tokens":9000,"tools":[{"name":"look","input_schema":{"type":"object"}}],"tool_choice":{"type":"any","disable_parallel_tool_use":true}`,
			"max_output_tokens model parallel_tool_calls tool_choice tools"},
		{RouteMessages, claude, `"max_tokens":9000,"tools":[{"type":"mcp_toolset","mcp_server_name":"w"}],"mcp_servers":[{"type":"url","name":"w","url":"https://w.example/mcp"}]`,
			"max_output_tokens model tools"},
		{RouteMessages, claude, `"max_tokens":9000,"cache_control":{"type":"ephemeral"},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`,
			"cache_control context_management max_output_tokens model"},
		{RouteMessages, claude, `"max_tokens":9000,"diagnostics":{"previous_message_id":null},"safeguards":[{"type":"dangerous_tool_use"}]`, "diagnostics max_output_tokens model safeguards"},
		{RouteMessages, claude, `"max_tokens":9000,"fallback_credit_token":"tok_1"`, "fallback_credit_token max_output_tokens model"},
		{RouteMessages, claude, `"max_tokens":9000,"container":"container_1","tools":[{"type":"code_execution_20260120","name":"code_execution"}]`, "max_output_tokens model tools"},
		{RouteMessages, "anthropic-claude-opus-5-fast", `"max_tokens":9000,"speed":"fast"`, "max_output_tokens model service_tier"},
		{RouteMessages, claude, `"max_tokens":9000,"service_tier":"standard_only"`, "max_output_tokens model service_tier"},
		{RouteMessages, claude, `"max_tokens":9000,"future_field":1`, "max_output_tokens model unknown_fields"},
	} {
		if got := settingsOf(t, test.route, test.deployment, test.settings); got != test.names {
			t.Errorf("%s with %s sets %s, want %s", test.route, test.settings, got, test.names)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(requestBody("", test.settings), &body); err != nil {
			t.Fatal(err)
		}
		for field := range body {
			sent[test.route][field] = true
		}
		for name := range strings.FieldsSeq(test.names) {
			named[name] = true
		}
	}
	for route, body := range map[Route]fields{RouteChat: chatBody, RouteResponses: responsesBody, RouteMessages: messagesBody} {
		for field, shape := range body {
			if _, refused := shape.(refusedShape); !refused && field != "model" && !sent[route][field] && !slices.Contains(promptFields[route], field) {
				t.Errorf("no %s request here sends %s", route, field)
			}
		}
	}
	for name, canLack := range policy.RequestParams {
		if _, preference := preferences[name]; preference != canLack || !named[name] {
			t.Errorf("%s: a request here sets it %t, a deployment can lack it %t, and the gateway knows when %t", name, named[name], canLack, preference)
		}
	}
	for name := range preferences {
		if _, ok := policy.RequestParams[name]; !ok {
			t.Errorf("policies have no name for %s", name)
		}
	}
}

// TestAValueThatAsksForNothingIsNoSetting sends what clients and frameworks send by default.
func TestAValueThatAsksForNothingIsNoSetting(t *testing.T) {
	useFallback(t)
	for _, test := range []struct {
		route           Route
		settings, names string
	}{
		{RouteChat, ``, "model"},
		{RouteChat, `"stream":false,"store":false,"logprobs":false,"service_tier":"auto","n":1,"modalities":["text"]`, "model"},
		{RouteChat, `"frequency_penalty":0,"presence_penalty":0.0,"repetition_penalty":1.0`, "model"},
		{RouteChat, `"frequency_penalty":null,"repetition_penalty":null,"temperature":null,"user":null,"stop":null,"max_tokens":null`, "model"},
		{RouteChat, `"metadata":{},"stop":[],"prompt_cache_key":"","reasoning":{},"tools":[],"response_format":{"type":"text"}`, "model"},
		{RouteChat, `"tools":[{"type":"function","function":{"name":"look"}}],"tool_choice":"auto","parallel_tool_calls":true`, "model tools"},
		{RouteResponses, `"truncation":"disabled","text":{"format":{"type":"text"}},"include":[],"previous_response_id":null,"reasoning":{"effort":null}`, "model"},
		{RouteMessages, `"max_tokens":100,"service_tier":"auto","stop_sequences":[],"metadata":{}`, "max_output_tokens model"},
		{RouteMessages, `"max_tokens":100,"tools":[{"name":"look","input_schema":{"type":"object"}}],"tool_choice":{"type":"auto","disable_parallel_tool_use":false}`,
			"max_output_tokens model tools"},
		// A sampling value has no default that every model shares, so a neutral one counts.
		{RouteChat, `"temperature":1,"top_p":1,"seed":0`, "model seed temperature top_p"},
	} {
		deployment := "openai-gpt-6-luna"
		if test.route == RouteMessages {
			deployment = "anthropic-claude-sonnet-5-5"
		}
		if got := settingsOf(t, test.route, deployment, test.settings); got != test.names {
			t.Errorf("%s with %s sets %s, want %s", test.route, test.settings, got, test.names)
		}
	}
	// A request that names no model does not set one, and one that sends auto does.
	for model, want := range map[string]string{"": "", "auto": "model"} {
		plan, err := planned(RequestInput{Policy: composedPolicy(t, `{"routing":{"sort":[{"by":"deployment.id"}]}}`)}, RouteChat, model, "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(plan.variants.params.names, " "); got != want {
			t.Errorf("model %q sets %q, want %q", model, got, want)
		}
	}
}

// settingsOf names, as policies do, what a request to a deployment sets.
func settingsOf(t *testing.T, route Route, deployment, settings string) string {
	t.Helper()
	plan, err := planned(RequestInput{Policy: composedPolicy(t, `{"delegation":{"requests":{"allow":["routing"]}}}`)}, route, "deployment:"+deployment, settings, time.Now())
	if err != nil {
		t.Errorf("%s with %s: %v", route, settings, err)
		return ""
	}
	return strings.Join(plan.variants.params.names, " ")
}

// TestDroppedParamsDependOnTheWholeRequest covers what a deployment goes without because of another setting or of the
// conversation. TestEveryRequestFieldReachesEachProvider covers each field alone.
func TestDroppedParamsDependOnTheWholeRequest(t *testing.T) {
	useFallback(t)
	const (
		claude      = "anthropic-claude-sonnet-5-5"
		grammarTool = `{"type":"custom","name":"f","format":{"type":"grammar","syntax":"regex","definition":"[a-z]+"}}`
	)
	turnedOff := `"reasoning":{"effort":"low"},"input":[{"role":"user","content":"hi"},{"role":"assistant","content":"Hello."},{"type":"configuration_update","reasoning":{"effort":"none"}},{"role":"user","content":"Again."}]`
	for _, test := range []struct {
		name                      string
		route                     Route
		deployment, body, dropped string
	}{
		{name: "nothing", route: RouteChat, deployment: "openai-gpt-6-luna", body: `"store":false,"temperature":null`},
		{name: "fields that nobody knows, under one name", route: RouteChat, deployment: "openai-gpt-6-luna",
			body: `"future_field":1,"messages":[{"role":"user","content":"hi","rank":1}]`, dropped: "unknown_fields"},
		{name: "a grammar on Responses", route: RouteResponses, deployment: "openai-gpt-6-luna", body: `"tools":[` + grammarTool + `]`},
		{name: "a grammar for a model that calls functions", route: RouteResponses, deployment: claude, body: `"tools":[` + grammarTool + `]`, dropped: "tool_settings"},
		{name: "a custom tool without a grammar for such a model", route: RouteResponses, deployment: claude, body: `"tools":[{"type":"custom","name":"f"}]`},
		{name: "Fast on a Fast deployment", route: RouteChat, deployment: "openai-gpt-6-luna-fast", body: `"service_tier":"fast"`},
		{name: "Fast on a Standard deployment", route: RouteChat, deployment: "openai-gpt-6-luna", body: `"service_tier":"fast"`, dropped: "service_tier"},
		{name: "Ultrafast at Fast", route: RouteChat, deployment: "openai-gpt-6-luna-fast", body: `"service_tier":"ultrafast"`, dropped: "service_tier"},
		{name: "a temperature while GPT reasons", route: RouteChat, deployment: "openai-gpt-6-luna", body: `"temperature":0.2,"top_p":0.9,"reasoning_effort":"low"`, dropped: "temperature top_p"},
		{name: "a temperature while GPT does not reason", route: RouteChat, deployment: "openai-gpt-6-luna", body: `"temperature":0.2,"top_p":0.9,"reasoning_effort":"none"`},
		{name: "top_p alone for Claude", route: RouteChat, deployment: "anthropic-claude-haiku-4-5", body: `"top_p":0.9`},
		{name: "top_p beside a temperature for Claude", route: RouteChat, deployment: "anthropic-claude-haiku-4-5", body: `"top_p":0.9,"temperature":0.2`, dropped: "top_p"},
		{name: "a cache of 12 hours on Responses", route: RouteResponses, deployment: "openai-gpt-6-luna", body: `"prompt_cache_options":{"ttl":"12h"}`},
		{name: "a cache of 12 hours on Chat Completions", route: RouteResponses, deployment: "aws-kimi-k3", body: `"prompt_cache_options":{"mode":"explicit","ttl":"12h"}`, dropped: "prompt_cache_options"},
		{name: "a cache of 30 minutes on Chat Completions", route: RouteResponses, deployment: "aws-kimi-k3", body: `"prompt_cache_options":{"mode":"explicit","ttl":"30m"}`},
		{name: "no cache write for Gemini", route: RouteChat, deployment: "google-cloud-gemini-4-neon", body: `"prompt_cache_options":{"mode":"explicit"}`},
		{name: "a cache write for Gemini", route: RouteChat, deployment: "google-cloud-gemini-4-neon",
			body: `"prompt_cache_options":{"mode":"explicit"},"messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`, dropped: "prompt_cache_options"},
		{name: "two names of an end user for Claude", route: RouteChat, deployment: claude, body: `"user":"u-1","safety_identifier":"s-1"`, dropped: "user"},
		{name: "one name of an end user for Claude", route: RouteChat, deployment: claude, body: `"user":"u-1"`},
		{name: "an end user as a label", route: RouteChat, deployment: "google-ai-studio-gemini-4-neon", body: `"user":"u-1","labels":{"team":"a"}`},
		{name: "a label that the client wrote for the end user", route: RouteChat, deployment: "google-ai-studio-gemini-4-neon", body: `"user":"u-1","labels":{"safety_identifier":"mine"}`, dropped: "user"},
		{name: "an update that turns reasoning off for GPT", route: RouteResponses, deployment: "openai-gpt-6-luna", body: turnedOff},
		{name: "an update that turns reasoning off for Claude", route: RouteResponses, deployment: claude, body: turnedOff},
		{name: "a display that Responses has no word for", route: RouteChat, deployment: "openai-gpt-6-luna", body: `"reasoning_effort":"low","reasoning_display":"updates"`, dropped: "reasoning_summary"},
		{name: "an effort beside thinking that is off", route: RouteMessages, deployment: "anthropic-claude-haiku-4-5",
			body: `"max_tokens":9000,"thinking":{"type":"disabled"},"output_config":{"effort":"low"}`, dropped: "reasoning_effort"},
		{name: "an effort beside thinking that is off for a model with efforts", route: RouteMessages, deployment: "anthropic-claude-opus-4-5",
			body: `"max_tokens":9000,"thinking":{"type":"disabled"},"output_config":{"effort":"low"}`},
		{name: "a budget for a model that chooses it itself", route: RouteMessages, deployment: claude, body: `"max_tokens":9000,"thinking":{"type":"enabled","budget_tokens":2000}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := droppedFrom(t, RequestInput{}, test.route, test.deployment, test.body); got != test.dropped {
				t.Errorf("the request goes without %q, want %q", got, test.dropped)
			}
		})
	}
}

// TestOnlyACustomersAccountGetsItsEndUsersAndLabels: what a client writes there would act on Stogas's own accounts.
func TestOnlyACustomersAccountGetsItsEndUsersAndLabels(t *testing.T) {
	snap := loadTestCatalog(t)
	for deployment, test := range map[string]struct{ provider, body, dropped string }{
		"openai-gpt-5.6-sol":            {"openai", `"user":"u-1","safety_identifier":"s-1"`, "safety_identifier user"},
		"google-cloud-gemini-3.8-flash": {"google-cloud", `"labels":{"team":"a"}`, "labels"},
	} {
		snap.graph.Deployments[deployment].StogasManaged = true
		for kind, dropped := range map[string]string{CredentialStored: "", "encrypted": "", CredentialManaged: test.dropped} {
			input := RequestInput{AvailableCredentials: map[string][]int{test.provider: {0}}, CredentialKind: func(schemas.ModelProvider, int) string { return kind }}
			if got := droppedFrom(t, input, RouteChat, deployment, test.body); got != dropped {
				t.Errorf("a %s credential of %s goes without %q, want %q", kind, test.provider, got, dropped)
			}
		}
	}
}

// droppedFrom names what a deployment serves a request without. A body without a prompt gets one.
func droppedFrom(t *testing.T, input RequestInput, route Route, deployment, body string) string {
	t.Helper()
	if prompt := promptFields[route][0]; !strings.Contains(body, `"`+prompt+`":`) {
		body += `,"` + prompt + `":[{"role":"user","content":"hi"}]`
	}
	input.Path = map[Route]string{RouteChat: "/v1/chat/completions", RouteResponses: "/v1/responses", RouteMessages: "/v1/messages"}[route]
	input.Body = requestBody("deployment:"+deployment, body)
	resolved, err := ResolveRequest(input)
	if err != nil {
		t.Fatalf("%s with %s: %v", deployment, body, err)
	}
	return strings.Join(resolved.DroppedParams(), " ")
}

// TestPoliciesDecideByTheParamsOfARequest routes a model that Azure and Chutes serve. Azure's deployment takes no
// top_k or repetition penalty and writes up to 1,048,576 tokens. Chutes' takes both and writes up to 65,535. Neither
// takes a verbosity, and each reasons at high or max.
func TestPoliciesDecideByTheParamsOfARequest(t *testing.T) {
	loadTestCatalog(t)
	const azure, chutes = "azure-glm-5.2-v1-fireworks-hosted-us", "chutes-glm-5.2"
	for _, test := range []struct{ name, filter, settings, served string }{
		{name: "without a policy", settings: `"top_k":5,"verbosity":"low"`, served: azure},
		{name: "an output cap without a limit", filter: `request.maxOutputTokens <= 100000`, served: chutes},
		{name: "an output cap with a limit", filter: `request.maxOutputTokens <= 100000`, settings: `"max_tokens":4096`, served: azure},
		{name: "a limit above the output cap", filter: `request.maxOutputTokens <= 4096`, settings: `"max_completion_tokens":4097`},
		{name: "the effort that the model runs at", filter: `request.reasoningEffort == 'high'`, settings: `"reasoning_effort":"low"`, served: azure},
		{name: "a cap on the effort", filter: `request.reasoningEffort in ['none', 'low', 'medium']`, settings: `"reasoning_effort":"low"`},
		{name: "no reasoning", filter: `request.reasoningEffort in ['none', 'low', 'medium']`, settings: `"reasoning_effort":"none"`, served: azure},
		{name: "only some parameters", filter: `request.params.all(p, p in ['model', 'max_output_tokens', 'stream'])`, settings: `"max_tokens":100,"stream":true`, served: azure},
		{name: "a parameter beside them", filter: `request.params.all(p, p in ['model', 'max_output_tokens', 'stream'])`, settings: `"max_tokens":100,"temperature":0.2`},
		{name: "a required parameter", filter: `'user' in request.params`, settings: `"user":"u-1"`, served: azure},
		{name: "a required parameter that is empty", filter: `'user' in request.params`, settings: `"user":""`},
		{name: "an unknown field", filter: `!('unknown_fields' in request.params)`, settings: `"future_field":1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			filter := ""
			if test.filter != "" {
				filter = `"filter":` + strconv.Quote(test.filter)
			}
			settings := test.settings
			if settings != "" {
				settings += ","
			}
			// A rule that applies to each request decides as the filter of the policy itself does.
			for by, document := range map[string]string{
				"The routing settings of the organization policy allow": `{"routing":{` + strings.TrimPrefix(filter+`,`, ",") + `"sort":[{"by":"deployment.id"}]}}`,
				`Rule "r" of the organization policy allows`:            `{"routing":{"sort":[{"by":"deployment.id"}]},"rules":{"r":{"routing":{` + filter + `}}}}`,
			} {
				if filter == "" && strings.HasPrefix(by, "Rule") {
					continue
				}
				resolved, err := ResolveRequest(RequestInput{Path: "/v1/chat/completions", Policy: composedPolicy(t, document),
					Body: requestBody("glm-5.2", settings+`"messages":[{"role":"user","content":"hi"}]`)})
				switch {
				case test.served == "" && (err == nil || !strings.HasPrefix(PublicError(err).Message, by)):
					t.Errorf("%v serves: %v, want %s", resolved, err, by)
				case test.served != "" && (err != nil || resolved.Deployment.ID != test.served):
					t.Errorf("%v: %v, want %s", resolved, err, test.served)
				}
			}
		})
	}
}
