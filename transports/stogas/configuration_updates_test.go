package stogas

import (
	"cmp"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const (
	greetingFormat = `{"type":"json_schema","name":"greeting","strict":true,"schema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"],"additionalProperties":false}}`
	greetingUpdate = `{"type":"configuration_update","text":{"format":` + greetingFormat + `}}`
	lookTool       = `"tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{}}}]`
)

func effortUpdate(effort string) string {
	return `{"type":"configuration_update","reasoning":{"effort":"` + effort + `"}}`
}

// settingsOutline writes the effort and the reply format at the top of a body and then its
// conversation as one line: the role or type of each item, with the effort and format that it sets
// in brackets.
func settingsOutline(t *testing.T, body map[string]json.RawMessage) string {
	t.Helper()
	type format struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	type settings struct {
		Role      string `json:"role"`
		Type      string `json:"type"`
		Reasoning struct {
			Effort string `json:"effort"`
		} `json:"reasoning"`
		ReasoningEffort string `json:"reasoning_effort"`
		Text            struct {
			Format format `json:"format"`
		} `json:"text"`
		ResponseFormat format `json:"response_format"`
		OutputConfig   struct {
			Effort string `json:"effort"`
			Format format `json:"format"`
		} `json:"output_config"`
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var top struct {
		settings
		Input    []settings `json:"input"`
		Messages []settings `json:"messages"`
	}
	if err := json.Unmarshal(encoded, &top); err != nil {
		t.Fatalf("%v: %s", err, encoded)
	}
	var outline []string
	for _, each := range append(append([]settings{top.settings}, top.Input...), top.Messages...) {
		effort := cmp.Or(each.Reasoning.Effort, each.ReasoningEffort, each.OutputConfig.Effort)
		format := cmp.Or(each.Text.Format.Name, each.Text.Format.Type, each.ResponseFormat.Type, each.OutputConfig.Format.Type)
		kind := strings.ReplaceAll(cmp.Or(each.Role, each.Type), "configuration_update", "update")
		if set := strings.TrimSpace(effort + " " + format); set != "" || kind == "" {
			kind += "[" + set + "]"
		}
		outline = append(outline, kind)
	}
	return strings.Join(outline, " ")
}

// updateExchange returns an exchange of the capture openai/configuration-update and its request as a
// client sends it to the deployment of the test catalog that runs the same model there.
func updateExchange(t *testing.T, name string) (providerExchange, string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, "openai/configuration-update"), name)
	return recorded, changedRequest(t, string(recorded.Request.Body), func(body map[string]any) {
		prefix := "provider:openai "
		if strings.HasPrefix(name, "azure ") {
			prefix = "deployment:azure-"
		}
		body["model"] = prefix + body["model"].(string)
		for _, item := range body["input"].([]any) {
			// A client sends a compaction back as the gateway returned it: bound to the account.
			if item := item.(map[string]any); item["type"] == "compaction" {
				item["encrypted_content"] = boundCompaction(item["encrypted_content"].(string))
			}
		}
	})
}

// GPT-5.6 and OpenAI's later models take configuration updates inside the conversation, on OpenAI
// and Azure. The gateway sends each recorded request as the provider took it, so that its prompt
// cache still matches, and passes the reply on, with the updates that automatic compaction repeats
// in it. The reply names the request's own settings, as the provider's does, and the request record
// those that the reply ran with.
func TestRecordedConfigurationUpdatesStayInTheInput(t *testing.T) {
	for _, test := range []struct{ name, effort, format string }{
		{"none to max", "max", ""},
		{"high to none", "none", ""},
		{"gpt-5.6-luna", "high", ""},
		{"gpt-6-sol", "high", ""},
		{"gpt-6-astra", "high", ""},
		{"gpt-6.1-sol", "high", ""},
		{"azure gpt-5.6-sol", "high", ""},
		{"first", "high", ""},
		{"last", "high", ""},
		{"two in a row", "high", ""},
		{"a JSON schema", "low", "json_schema"},
		{"lowered with a temperature", "none", ""},
		{"automatic compaction", "none", "json_schema"},
		{"automatic compaction streamed", "none", "json_schema"},
		{"automatic compaction of an effort", "none", ""},
		{"azure automatic compaction of an effort", "none", ""},
		{"after the compaction", "none", "json_schema"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := updateExchange(t, test.name)
			sent, _, called := providerBody(t, "/v1/responses", request)
			var took struct {
				Input     []map[string]any `json:"input"`
				Reasoning struct {
					Effort string `json:"effort"`
				} `json:"reasoning"`
				Temperature json.RawMessage `json:"temperature"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
				t.Fatal(err)
			}
			for _, item := range took.Input {
				if item["type"] == "configuration_update" {
					// OpenAI takes the updates of a reply back without the IDs that it gave them.
					delete(item, "id")
				}
			}
			var input []map[string]any
			if err := json.Unmarshal(sent["input"], &input); err != nil || !reflect.DeepEqual(input, took.Input) {
				t.Fatalf("the gateway sends %s, and the provider took %v", sent["input"], took.Input)
			}
			if !strings.HasPrefix(settingsOutline(t, sent), "["+took.Reasoning.Effort+"] ") || string(sent["temperature"]) != string(took.Temperature) {
				t.Fatalf("the gateway sends other settings than the provider took: %s", settingsOutline(t, sent))
			}
			if settings := called.RequestSettings; settings.ReasoningEffort != test.effort || settings.ResponseFormat != test.format {
				t.Fatalf("the record names the effort %q and the format %q, want %q and %q", settings.ReasoningEffort, settings.ResponseFormat, test.effort, test.format)
			}

			state, err := compactionState(t, "/v1/responses", request)
			if err != nil {
				t.Fatal(err)
			}
			var reply, own *schemas.BifrostResponsesResponse
			if events := recorded.responsesStream(t); len(events) > 0 {
				own = recorded.responsesStream(t)[len(events)-1].Response
				if err := replayLocalToolStream(state, events); err != nil {
					t.Fatalf("recorded stream refused: %v", err)
				}
				reply = events[len(events)-1].Response
			} else {
				reply, own = recorded.responsesReply(t), recorded.responsesReply(t)
				if err := observeResponsesReply(state, reply); err != nil {
					t.Fatalf("recorded reply refused: %v", err)
				}
			}
			if *reply.Reasoning.Effort != *own.Reasoning.Effort || !reflect.DeepEqual(reply.Text, own.Text) {
				t.Fatalf("the reply names %+v and %+v, and the provider's names %+v and %+v", reply.Reasoning, reply.Text, own.Reasoning, own.Text)
			}
			updates := func(response *schemas.BifrostResponsesResponse) (items []string) {
				for _, item := range response.WithDefaults().Output {
					if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeConfigurationUpdate {
						encoded, err := json.Marshal(item)
						if err != nil {
							t.Fatal(err)
						}
						items = append(items, string(encoded))
					}
				}
				return items
			}
			if got, want := updates(reply), updates(own); !reflect.DeepEqual(got, want) || (len(want) == 2) != strings.Contains(test.name, "automatic") {
				t.Fatalf("the reply passes the updates %v on, and the provider sent %v", got, want)
			}
		})
	}
}

// OpenAI and Azure refuse some updates. The gateway applies those to the request itself, so that the
// reply is the one that the client asked for and only the prompt cache misses. An effort that the
// model lacks goes out as its nearest, and a temperature stays behind when the effort in effect
// refuses it.
func TestRefusedConfigurationUpdatesApplyToTheRequest(t *testing.T) {
	for name, want := range map[string]string{
		"GPT-5.5":                        "[high] user assistant user",
		"pro mode":                       "[high] user assistant user",
		"automatic truncation":           "[high] user assistant user",
		"a JSON object":                  "[low json_object] user assistant user",
		"azure a JSON schema":            "[low greeting] user assistant user",
		"an effort that the model lacks": "[low] user assistant update[low] user",
		"raised with a temperature":      "[none] user assistant update[high] user",
	} {
		recorded, request := updateExchange(t, name)
		if recorded.Response.Status != 400 {
			t.Fatalf("%s: the provider answered %d", name, recorded.Response.Status)
		}
		sent, _, state := providerBody(t, "/v1/responses", request)
		if got := settingsOutline(t, sent); got != want || len(sent["temperature"]) > 0 {
			t.Errorf("%s: the gateway sends %s with the temperature %s, want %s", name, got, sent["temperature"], want)
		}
		reply := recorded.responsesReply(t)
		if err := echoRequest(state, reply); err != nil || *reply.Reasoning.Effort != map[bool]string{true: "none", false: "low"}[name == "raised with a temperature"] || reply.Text != nil {
			t.Errorf("%s: the reply names %+v and %+v instead of the request's own settings: %v", name, reply.Reasoning, reply.Text, err)
		}
	}
}

// Claude's newer models take an update of the effort as a system message without content, wherever it
// stands in the conversation, and keep the effort when a compaction replaces the messages around it
// (the captures message-effort).
func TestConfigurationUpdatesReachClaudeAsMessages(t *testing.T) {
	const (
		user, call, result = `{"role":"user","content":"Say OK."}`, `{"type":"function_call","call_id":"a","name":"look","arguments":"{}"}`, `{"type":"function_call_output","call_id":"a","output":"OK"}`
		second, last       = `{"type":"function_call","call_id":"b","name":"look","arguments":"{}"}`, `{"type":"function_call_output","call_id":"b","output":"OK"}`
		compaction         = `{"role":"assistant","content":[{"type":"compaction","summary":"The user said hi."}]}`
		compacts           = `"reasoning":{"effort":"low"},"context_management":{"edits":[{"type":"compact_20260112"}]}`
	)
	low, high, maximum := effortUpdate("low"), effortUpdate("high"), effortUpdate("max")
	for _, test := range []struct {
		name, fields string
		input        []string
	}{
		{"two in a row", lookTool, []string{user, low, high}},
		{"before an instruction", lookTool, []string{user, low, `{"role":"developer","content":"Answer in one word."}`}},
		{"after a tool's result", lookTool, []string{user, call, result, high}},
		{"between a call and its result", lookTool, []string{user, call, high, result}},
		{"between two results", lookTool, []string{user, call, second, result, high, last}},
		{"between two calls", lookTool, []string{user, call, high, second, result, last}},
		{"before a compaction", compacts, []string{user, maximum, compaction, user}},
		{"after a compaction", compacts, []string{user, compaction, maximum, user}},
	} {
		for capture, deployment := range recordedClaudeHaiku("message-effort") {
			recorded := exchange(t, providerCapture(t, capture), test.name)
			var took map[string]json.RawMessage
			if err := json.Unmarshal(recorded.Request.Body, &took); err != nil || recorded.Response.Status != 200 {
				t.Fatalf("%s, %s: Claude answered %d: %v", capture, test.name, recorded.Response.Status, err)
			}
			sent, ctx, _ := providerBody(t, "/v1/responses", `{"model":"deployment:`+deployment+`",`+test.fields+`,"input":[`+strings.Join(test.input, ",")+`]}`)
			got, want := settingsOutline(t, sent), settingsOutline(t, took)
			// The results of two calls go out as two messages of one turn there.
			if test.name == "between two calls" {
				want += " user"
			}
			if got != want {
				t.Errorf("%s, %s: the gateway sends %s, and Claude took %s", capture, test.name, got, want)
			}
			headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
			betas := strings.Join(headers["anthropic-beta"], ",")
			for beta := range strings.SplitSeq(recorded.Request.Headers["anthropic-beta"], ",") {
				if !strings.Contains(betas, beta) {
					t.Errorf("%s, %s: the gateway sends the betas %q without %s", capture, test.name, betas, beta)
				}
			}
		}
	}
}

// Each deployment gets updates in a form that it takes, and the reply runs with the settings that
// they leave in effect, which the request record names.
func TestConfigurationUpdatesOnEachDeployment(t *testing.T) {
	const low, none = `"reasoning":{"effort":"low"}`, `"reasoning":{"effort":"none"}`
	const user, assistant = `{"role":"user","content":"Say hi."}`, `{"role":"assistant","content":"Hi."}`
	for _, test := range []struct {
		name, model, fields string
		updates             []string
		want, effort        string
	}{
		{"OpenAI without a setting of its own", "provider:openai gpt-6-luna", `"store":false`, []string{effortUpdate("high")}, "[] user assistant update[high] user", "high"},
		{"both settings in one item", "provider:openai gpt-6-luna", low, []string{`{"type":"configuration_update","reasoning":{"effort":"high"},"text":{"format":{"type":"text"}}}`}, "[low] user assistant update[high text] user", "high"},
		{"null is no setting", "provider:openai gpt-6-luna", low, []string{`{"type":"configuration_update","id":null,"reasoning":null,"text":{"format":{"type":"text"}}}`}, "[low] user assistant update[text] user", "low"},
		{"an own format that OpenAI's items refuse", "provider:openai gpt-6-luna", low + `,"text":{"format":{"type":"json_object"},"verbosity":"low"}`, []string{greetingUpdate, effortUpdate("high")}, "[low greeting] user assistant update[high] user", "high"},
		{"an own format in place", "provider:openai gpt-6-luna", low + `,"text":{"format":` + greetingFormat + `}`, []string{`{"type":"configuration_update","text":{"format":{"type":"text"}}}`}, "[low greeting] user assistant update[text] user", "low"},
		{"a model that always reasons", "deployment:openai-gpt-6.1-sol", low, []string{effortUpdate("none")}, "[low] user assistant update[low] user", "low"},
		{"an own budget", "provider:openai gpt-6-luna", `"max_output_tokens":10000,"reasoning":{"max_tokens":9000}`, []string{effortUpdate("low")}, "[high] user assistant update[low] user", "low"},
		{"an own effort as an alias", "provider:openai gpt-6-luna", `"reasoning.effort":"xhigh"`, []string{effortUpdate("low")}, "[xhigh] user assistant update[low] user", "low"},
		{"Azure's formats at the top", "deployment:azure-gpt-5.6-luna", low, []string{greetingUpdate, effortUpdate("high")}, "[low greeting] user assistant update[high] user", "high"},
		{"an open model on Chat Completions", "deployment:azure-deepseek-v4-flash-0423", none, []string{effortUpdate("high"), greetingUpdate}, "[high json_schema] user assistant user", "high"},
		{"reasoning turned off on an open model", "deployment:azure-deepseek-v4-flash-0423", low, []string{effortUpdate("none")}, "[none] user assistant user", "none"},
		{"Claude", "deployment:anthropic-claude-opus-5-5", low, []string{effortUpdate("max")}, "[low] user assistant system[max] user", "max"},
		{"Claude without a setting of its own", "deployment:anthropic-claude-opus-5-5", `"store":false`, []string{effortUpdate("low")}, "[] user assistant system[low] user", "low"},
		{"Claude on AWS", "deployment:aws-claude-fable-5-1", low, []string{effortUpdate("high")}, "[low] user assistant system[high] user", "high"},
		{"an effort that Claude lacks", "deployment:anthropic-claude-opus-5-5", low, []string{effortUpdate("minimal"), effortUpdate("medium")}, "[low] user assistant system[low] system[medium] user", "medium"},
		// A message cannot turn thinking off.
		{"none on Claude", "deployment:anthropic-claude-haiku-5-5", `"reasoning":{"effort":"high"}`, []string{effortUpdate("none")}, "[high] user assistant system[low] user", "low"},
		{"a format on Claude", "deployment:anthropic-claude-opus-5-5", low, []string{greetingUpdate, effortUpdate("high")}, "[low json_schema] user assistant system[high] user", "high"},
		// Claude takes no other effort while thinking is off.
		{"a request that turns Claude's thinking off", "deployment:anthropic-claude-haiku-5-5", none, []string{effortUpdate("high")}, "[high] user assistant user", "high"},
		{"none where Claude always thinks", "deployment:anthropic-claude-opus-5-5", none, []string{effortUpdate("high")}, "[low] user assistant system[high] user", "high"},
		{"a Claude model that takes no such message", "deployment:anthropic-claude-sonnet-4-6", low, []string{effortUpdate("max")}, "[max] user assistant user", "max"},
		{"a Claude model that takes none on AWS", "deployment:aws-claude-haiku-5-5", low, []string{effortUpdate("high")}, "[high] user assistant user", "high"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := `{"model":"` + test.model + `",` + test.fields + `,"input":[` + strings.Join(append(append([]string{user, assistant}, test.updates...), user), ",") + `]}`
			sent, _, state := providerBody(t, "/v1/responses", request)
			if got := settingsOutline(t, sent); got != test.want {
				t.Errorf("the gateway sends %s, want %s", got, test.want)
			}
			if got := state.RequestSettings.ReasoningEffort; got != test.effort {
				t.Errorf("the record names the effort %q, want %q", got, test.effort)
			}
			// The reply names what the client's request says at its top, also once the input is gone.
			var own struct {
				Reasoning struct {
					Effort    *string `json:"effort"`
					MaxTokens *int    `json:"max_tokens"`
				} `json:"reasoning"`
				Alias *string `json:"reasoning.effort"`
				Text  struct {
					Format    *struct{ Type string } `json:"format"`
					Verbosity *string                `json:"verbosity"`
				} `json:"text"`
			}
			if err := json.Unmarshal([]byte(request), &own); err != nil {
				t.Fatal(err)
			}
			state.Resolution.ReleaseInput()
			reply := &schemas.BifrostResponsesResponse{}
			if err := echoRequest(state, reply); err != nil {
				t.Fatal(err)
			}
			reasoning, text := schemas.ResponsesParametersReasoning{}, schemas.ResponsesTextConfig{}
			if reply.Reasoning != nil {
				reasoning = *reply.Reasoning
			}
			if reply.Text != nil {
				text = *reply.Text
			}
			format := ""
			if text.Format != nil {
				format = text.Format.Type
			}
			wantFormat := ""
			if own.Text.Format != nil {
				wantFormat = own.Text.Format.Type
			}
			if !reflect.DeepEqual(reasoning.Effort, cmp.Or(own.Alias, own.Reasoning.Effort)) || !reflect.DeepEqual(reasoning.MaxTokens, own.Reasoning.MaxTokens) ||
				format != wantFormat || !reflect.DeepEqual(text.Verbosity, own.Text.Verbosity) {
				t.Errorf("the reply names %+v and %+v instead of the request's own settings", reply.Reasoning, reply.Text)
			}
		})
	}
	sent, _, _ := providerBody(t, "/v1/responses", `{"model":"deployment:google-cloud-gemini-3.8-flash",`+low+`,"input":[`+user+`,`+assistant+`,`+effortUpdate("high")+`,`+user+`]}`)
	if config := string(sent["generationConfig"]); !strings.Contains(config, `"thinkingLevel":"high"`) || strings.Count(string(sent["contents"]), `"role"`) != 3 {
		t.Errorf("Gemini gets %s and %s", config, sent["contents"])
	}
}

// A reply that OpenAI compacts by itself, or that a customer's account stores, continues without the
// input that held the updates. A deployment that cannot keep them there would lose their settings
// with the reply, so it does not serve the request.
func TestContinuedRepliesKeepTheirConfigurationUpdates(t *testing.T) {
	const compacts, stores, continues, own = `"context_management":[{"type":"compaction","compact_threshold":1000}]`, `"store":true`, `"previous_response_id":"resp_1"`, `"reasoning":{"effort":"low"}`
	const refusal = "The selected deployment cannot keep configuration_update items in place, so a request that continues from this reply would lose their settings. Set them at the top of the request instead."
	for _, test := range []struct{ name, model, fields, update, want string }{
		{"an effort", "provider:openai gpt-6-luna", compacts, effortUpdate("high"), "openai-gpt-6-luna"},
		{"a format", "provider:openai gpt-6-luna", compacts, greetingUpdate, "openai-gpt-6-luna"},
		{"a format on Azure", "deployment:azure-gpt-5.6-luna", compacts, greetingUpdate, ""},
		{"an effort on Azure", "deployment:azure-gpt-5.6-luna", compacts, effortUpdate("high"), "azure-gpt-5.6-luna"},
		{"a JSON object", "provider:openai gpt-6-luna", compacts, `{"type":"configuration_update","text":{"format":{"type":"json_object"}}}`, ""},
		{"an older model", "provider:openai gpt-5.5", compacts, effortUpdate("high"), ""},
		{"pro mode", "deployment:openai-gpt-6-luna-pro", compacts, effortUpdate("high"), ""},
		{"automatic truncation", "provider:openai gpt-6-luna", compacts + `,"truncation":"auto"`, effortUpdate("high"), ""},
		{"a compaction on request", "provider:openai gpt-5.5", own, effortUpdate("high") + `,{"type":"compaction_trigger"}`, "openai-gpt-5.5-2026-04-23"},
		{"a stored reply", "provider:openai gpt-6-luna", stores, effortUpdate("high"), "openai-gpt-6-luna"},
		{"a stored reply of an older model", "provider:openai gpt-5.5", stores, effortUpdate("high"), ""},
		{"a continued reply of an older model", "provider:openai gpt-5.5", continues, effortUpdate("high"), ""},
		{"a continued reply that stores nothing", "provider:openai gpt-5.5", continues + `,"store":false`, effortUpdate("high"), "openai-gpt-5.5-2026-04-23"},
		// Another deployment of the model serves the request.
		{"another provider's deployment", "gpt-5.6-luna", compacts + `,"provider":{"order":["azure","openai"]}`, greetingUpdate, "openai-gpt-5.6-luna"},
	} {
		body := `{"model":"` + test.model + `",` + test.fields + `,"input":[{"role":"user","content":"Say hi."},` + test.update + `]}`
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
		if test.want == "" {
			if public := catalog.PublicError(err); err == nil || public.StatusCode != 400 || public.Message != refusal || public.Param != "input" {
				t.Errorf("%s: error %v, want the refusal", test.name, err)
			}
		} else if err != nil || resolved.Deployment.ID != test.want {
			t.Errorf("%s: %v serves the request, want %s: %v", test.name, resolved, test.want, err)
		}
	}
}

// A policy that reads the request's text reads the format in effect, which then stands at the top of
// the request, where the policy's change reaches it. The effort stays in the conversation.
func TestPoliciesReadTheFormatOfAConfigurationUpdate(t *testing.T) {
	described := strings.Replace(greetingUpdate, `"name":"greeting"`, `"name":"greeting","description":"For PROJECT_ATLAS."`, 1)
	sent, _, _ := providerBodyOf(t, catalog.RequestInput{Method: "POST", Path: "/v1/responses",
		Policy: organizationPolicy(t, `{"plugins":{"redaction":{"literals":[{"values":["PROJECT_ATLAS"]}]}}}`),
		Body:   []byte(`{"model":"provider:openai gpt-6-luna","input":[{"role":"user","content":"Say hi."},` + described + `,` + effortUpdate("high") + `]}`)})
	if got, text := settingsOutline(t, sent), string(sent["text"]); got != "[greeting] user update[high]" || strings.Contains(text, "ATLAS") || !strings.Contains(text, `"description":"For `) {
		t.Fatalf("the gateway sends %s with the format %s", got, text)
	}
}

// A failed pair's next one takes the updates in its own form.
func TestTheNextPairTakesConfigurationUpdatesInItsOwnForm(t *testing.T) {
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses",
		AvailableCredentials: map[string][]int{"openai": {0}, "azure": {1}},
		Policy:               organizationPolicy(t, `{"routing":{"fallbacks":1,"filter":"deployment.id in ['azure-gpt-5.6-luna', 'openai-gpt-5.6-luna']","sort":[{"by":"deployment.id"}]}}`),
		Body:                 []byte(`{"model":"gpt-5.6-luna","reasoning":{"effort":"low"},"input":[{"role":"user","content":"Say hi."},` + greetingUpdate + `,` + effortUpdate("high") + `]}`)})
	for _, want := range []string{"[low greeting] user update[high]", "[low] user update[greeting] update[high]"} {
		if err != nil || resolved == nil {
			t.Fatalf("no pair for %s: %v", want, err)
		}
		// A repeated call of a pair sends the same.
		for range 2 {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.WireRequestType())
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, testPair(resolved), request); err != nil {
				t.Fatal(err)
			}
			var sent map[string]json.RawMessage
			if err := json.Unmarshal(preparedProviderBody(t, ctx), &sent); err != nil {
				t.Fatal(err)
			}
			if got := settingsOutline(t, sent); got != want {
				t.Fatalf("%s gets %s, want %s", resolved.Deployment.ID, got, want)
			}
		}
		resolved, err = resolved.NextPair(nil, catalog.DeploymentFailure)
	}
}

// The hold counts a format that an update replaced, because the provider still reads it.
func TestTheHoldCountsReplacedFormats(t *testing.T) {
	estimate := func(fields, updates string) int {
		t.Helper()
		_, _, state := providerBody(t, "/v1/responses", `{"model":"provider:openai gpt-6-luna",`+fields+`"input":[{"role":"user","content":"Say hi."}`+updates+`]}`)
		tokens, _ := state.Resolution.EstimatedInputTokens()
		return tokens
	}
	large := strings.Replace(greetingFormat, `"greeting"`, `"greeting","description":"`+strings.Repeat("one two three ", 2000)+`"`, 1)
	const text = `,{"type":"configuration_update","text":{"format":{"type":"text"}}}`
	none, own, updated := estimate(``, ``), estimate(`"text":{"format":`+large+`},`, text), estimate(``, `,{"type":"configuration_update","text":{"format":`+large+`}}`+text)
	if own < none+6000 || updated < none+6000 {
		t.Fatalf("the hold is %d tokens without a format, %d with a large one of the request and %d with one of an update", none, own, updated)
	}
}

// A malformed update is refused by its place in the client's input, whatever the gateway takes out
// of the input before it. The request's own settings must be valid too, though none stays in effect.
func TestMalformedConfigurationUpdatesAreRefused(t *testing.T) {
	const efforts = " must be one of: none, minimal, low, medium, high, xhigh, max"
	for _, test := range []struct{ item, fields, want string }{
		{item: ``, want: "input[2] must set reasoning.effort or text.format"},
		{item: `,"reasoning":{"effort":null},"text":{}`, want: "input[2] must set reasoning.effort or text.format"},
		{item: `,"reasoning":"high"`, want: "input[2].reasoning has an invalid type or value"},
		{item: `,"text":"json"`, want: "input[2].text has an invalid type or value"},
		{item: `,"reasoning":{"effort":"ultra"}`, want: "input[2].reasoning.effort" + efforts},
		{item: `,"reasoning":{"effort":3}`, want: "input[2].reasoning.effort" + efforts},
		{item: `,"reasoning":{"max_tokens":2000}`, want: "Unknown parameter: 'input[2].reasoning.max_tokens'."},
		{item: `,"reasoning":{"effort":"high","summary":"auto"}`, want: "Unknown parameter: 'input[2].reasoning.summary'."},
		{item: `,"text":{"format":"json"}`, want: "input[2].text.format has an invalid type or value"},
		{item: `,"text":{"format":{"type":"text"},"verbosity":"low"}`, want: "Unknown parameter: 'input[2].text.verbosity'."},
		{item: `,"reasoning":{"effort":"high"},"tools":[]`, want: "Unknown parameter: 'input[2].tools'."},
		{item: `,"reasoning":{"effort":"high"}`, fields: `"reasoning":{"effort":"ultra"},`, want: "reasoning.effort" + efforts},
		{item: `,"reasoning":{"effort":"high"}`, fields: `"reasoning":"low",`, want: "reasoning has an invalid type or value"},
		{item: `,"reasoning":{"effort":"high"}`, fields: `"reasoning":{"effort":"low","max_tokens":2000},`, want: "reasoning effort conflicts with a manual reasoning token limit"},
		{item: `,"text":{"format":{"type":"text"}}`, fields: `"text":"json",`, want: "text has an invalid type or value"},
	} {
		for _, model := range []string{"provider:openai gpt-6-luna", "deployment:azure-deepseek-v4-flash-0423", "deployment:anthropic-claude-opus-5-5"} {
			err := requestCheckError(t, "/v1/responses", `{"model":"`+model+`",`+test.fields+`"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"look"}]},`+
				`{"role":"user","content":"Say hi."},{"type":"configuration_update"`+test.item+`}]}`)
			if err == nil || catalog.PublicError(err).Message != test.want || catalog.PublicError(err).StatusCode != 400 {
				t.Errorf("%s with %s and the item%s: error %v, want %q", model, test.fields, test.item, err, test.want)
			}
		}
	}
	// OpenAI answers for a format that it does not know. Other interfaces have no place for one, and the
	// error names where the client wrote it.
	xml := `{"format":{"type":"xml"}}`
	for _, test := range []struct{ model, fields, item, want string }{
		{"provider:openai gpt-6-luna", ``, xml, ""},
		{"deployment:azure-deepseek-v4-flash-0423", ``, xml, "input[1].text.format.type is not supported on deployment azure-deepseek-v4-flash-0423. Remove it or choose another deployment."},
		{"deployment:anthropic-claude-opus-5-5", ``, xml, "input[1].text.format.type is not supported on deployment anthropic-claude-opus-5-5. Remove it or choose another deployment."},
		{"deployment:anthropic-claude-opus-5-5", `"text":` + xml + `,`, `{"format":{"type":"text"}}`, "text.format.type is not supported on deployment anthropic-claude-opus-5-5. Remove it or choose another deployment."},
	} {
		got := ""
		if err := requestCheckError(t, "/v1/responses", `{"model":"`+test.model+`",`+test.fields+`"input":[{"role":"user","content":"Say hi."},{"type":"configuration_update","text":`+test.item+`}]}`); err != nil {
			got = catalog.PublicError(err).Message
		}
		if got != test.want {
			t.Errorf("%s with %s and the format %s: error %q, want %q", test.model, test.fields, test.item, got, test.want)
		}
	}
	// Tools and settings that items change apply together.
	sent, _, _ := providerBody(t, "/v1/responses", `{"model":"provider:openai gpt-6-luna","input":[`+effortUpdate("low")+`,{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"look"}]},`+
		`{"role":"user","content":"Say hi."},{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"find"}]},`+effortUpdate("high")+`,{"role":"user","content":"Look."}]}`)
	if got := settingsOutline(t, sent); got != "[] update[low] user update[high] user" || strings.Count(string(sent["tools"]), `"name"`) != 2 {
		t.Errorf("the gateway sends %s with the tools %s", got, sent["tools"])
	}
	for _, items := range []string{effortUpdate("low"), `{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"look"}]}`} {
		err := requestCheckError(t, "/v1/responses", `{"model":"provider:openai gpt-6-luna","input":[`+items+`]}`)
		if err == nil || catalog.PublicError(err).Message != "input must contain at least one item besides additional_tools and configuration_update" {
			t.Errorf("an input of %s alone: error %v", items, err)
		}
	}
}
