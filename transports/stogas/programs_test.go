package stogas

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

const (
	programsCapture = "openai/programmatic-tool-calling"
	programTool     = `{"type":"programmatic_tool_calling"}`
)

// stockTool is a function that states what it returns, with the callers that a request gives it.
func stockTool(callers string) string {
	if callers != "" {
		callers = `,"allowed_callers":` + callers
	}
	return `{"type":"function","name":"get_stock","parameters":{"type":"object","properties":{"sku":{"type":"string"}}},"output_schema":{"type":"object","properties":{"units":{"type":"integer"}}}` + callers + `}`
}

// programsRequest is a request of the Responses API with tools, for one deployment.
func programsRequest(deployment, tools, input string) map[string]json.RawMessage {
	return map[string]json.RawMessage{"model": json.RawMessage(`"deployment:` + deployment + `"`), "tools": json.RawMessage(tools), "input": json.RawMessage(input)}
}

// sentBody is the body that the deployment of a checked request gets.
func sentBody(t *testing.T, state *State) gjson.Result {
	t.Helper()
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	prepared, err := state.Resolution.ToBifrost(ctx)
	if err == nil {
		err = PrepareProviderRequest(ctx, state, prepared)
	}
	if err != nil {
		t.Fatal(err)
	}
	return gjson.ParseBytes(preparedProviderBody(t, ctx))
}

// TestTheCatalogSaysWhichModelsRunPrograms compares the catalog with what OpenAI answered each model, because OpenAI's
// guide does not name them.
func TestTheCatalogSaysWhichModelsRunPrograms(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := gjson.ParseBytes(activeCatalogRecords(t, "deployments"))
	asked := 0
	for name, exchange := range providerCapture(t, programsCapture) {
		if model, one := strings.CutSuffix(name, ": a program"); one {
			compareCapability(t, deployments, "openai", model, "programmaticToolCalling", exchange.Response.Status == 200)
			asked++
		}
	}
	if asked < 20 {
		t.Fatalf("the capture asked %d models", asked)
	}
}

// A tool that only programs may call needs a model that runs programs. Any other tool goes to every model, without what
// only a program reads and without the tool that runs programs.
func TestProgramsRunWhereTheyCan(t *testing.T) {
	catalogtest.UseFallback(t)
	runs := map[string]bool{
		"openai-gpt-6-luna": true, "openai-gpt-5.6-sol": true, "azure-gpt-5.6-luna": true, "openai-gpt-5.5-2026-04-23": false,
		"azure-gpt-5.5-2026-04-23": false, "aws-gpt-6-luna": false, "google-cloud-gpt-6-luna": false, "anthropic-claude-haiku-5-5": false,
		"google-cloud-gemini-3.8-flash": false, "aws-kimi-k3": false,
	}
	for _, test := range []struct {
		name, tools string
		needs       bool
	}{
		{"a program", stockTool("") + `,` + programTool, false},
		{"a tool of programs", stockTool(`["programmatic"]`), true},
		{"a tool of programs in a namespace", `{"type":"namespace","name":"shop","description":"A shop.","tools":[` + stockTool(`["programmatic"]`) + `]}`, true},
		{"a tool of the model and programs", stockTool(`["direct","programmatic"]`), false},
		{"a tool of the model", stockTool(`["direct"]`), false},
	} {
		for deployment, capable := range runs {
			where := test.name + " on " + deployment
			state, err := recordedState(t, "/v1/responses", programsRequest(deployment, `[`+test.tools+`]`, `"How many A1 are in stock?"`))
			if test.needs && !capable {
				if refusal := catalog.PublicError(err); err == nil || refusal.Param != "allowed_callers" || !strings.Contains(refusal.Message, "programmatic_tool_calling") {
					t.Errorf("%s: error = %v", where, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			switch sent := sentBody(t, state).Get("tools"); {
			case capable && !sameJSON(t, []byte(sent.Raw), []byte(`[`+test.tools+`]`)):
				t.Errorf("%s: sent %s, asked for %s", where, sent.Raw, test.tools)
			case capable:
			case !strings.Contains(sent.Raw, "get_stock"), strings.Contains(sent.Raw, "programmatic"), strings.Contains(sent.Raw, "output_schema"), strings.Contains(sent.Raw, "code_execution"):
				t.Errorf("%s: sent %s", where, sent.Raw)
			}
		}
	}
}

const callerOfPrograms = `"programmatic"`

// Claude's own caller, the code that it runs in its container, is no value of this API, so Claude gets a tool without it,
// and OpenAI says itself what it makes of the word.
func TestAToolNamesNoCallerOfClaude(t *testing.T) {
	catalogtest.UseFallback(t)
	for tool, lost := range map[string]string{
		stockTool(`["direct","code_execution_20260120"]`):                               "tools.allowed_callers",
		stockTool(`["code_execution_20260120"]`):                                        "tools.allowed_callers",
		`{"type":"custom","name":"note","allowed_callers":["code_execution_20260120"]}`: "tools.allowed_callers",
		`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never","allowed_callers":["code_execution_20260120"]}`: "tools.mcp tools.allowed_callers",
	} {
		sent, named, err := servedRequest(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"hi","tools":[`+tool+`]}`)
		if err != nil || strings.Join(named, " ") != lost || strings.Contains(sent, "code_execution") || gjson.Get(sent, "tools.0").Exists() == strings.Contains(lost, "mcp") {
			t.Errorf("Claude gets %s without %v for %s: %v", sent, named, tool, err)
		}
		state, err := recordedState(t, "/v1/responses", programsRequest("openai-gpt-6-luna", `[`+tool+`]`, `"hi"`))
		if err != nil {
			t.Fatal(err)
		}
		if sent := sentBody(t, state).Get("tools").Raw; !sameJSON(t, []byte(sent), []byte(`[`+tool+`]`)) {
			t.Errorf("OpenAI gets %s for %s", sent, tool)
		}
	}
}

// OpenAI gets a setting that the program tool may gain, and Azure the tool without it, which a dry run says.
func TestAProgramToolGoesOnWithAnUnknownSetting(t *testing.T) {
	catalogtest.UseFallback(t)
	const newer = `{"type":"programmatic_tool_calling","runtime":"v9"}`
	for deployment, want := range map[string]struct {
		tool  string
		names []string
	}{"openai-gpt-6-luna": {newer, nil}, "azure-gpt-5.6-luna": {programTool, []string{"tools.runtime"}}} {
		state, err := recordedState(t, "/v1/responses", programsRequest(deployment, `[`+newer+`]`, `"hi"`))
		if err != nil {
			t.Fatal(err)
		}
		if named := state.Resolution.DroppedFields(); !slices.Equal(named, want.names) {
			t.Errorf("%s: the gateway names %v", deployment, named)
		}
		if sent := sentBody(t, state).Get("tools").Raw; !sameJSON(t, []byte(sent), []byte(`[`+want.tool+`]`)) {
			t.Errorf("%s gets %s", deployment, sent)
		}
	}
}

// TestAProgramGoesOnWithTheAccountThatRanIt sends a program with the results of its calls to other models. The account
// that ran it goes on with it on each of its models that runs programs, as long as the request declares the tool. Every
// other model reads the program as a note, and its calls as its own. So does one whose code a redaction changed, which
// OpenAI refuses.
func TestAProgramGoesOnWithTheAccountThatRanIt(t *testing.T) {
	catalogtest.UseFallback(t)
	declared := `[` + stockTool(`["direct","programmatic"]`) + `,` + programTool + `]`
	plain := `[` + stockTool("") + `]`
	own, err := recordedState(t, "/v1/responses", programsRequest("openai-gpt-6-luna", plain, `"hi"`))
	if err != nil {
		t.Fatal(err)
	}
	ran := gjson.GetBytes(exchange(t, providerCapture(t, programsCapture), "a program, reply 3").Request.Body, "input")
	mine := boundPrograms(t, ran.Raw, own.Resolution.BindProgram)
	another := strings.Replace(mine, "openai:"+testAccount, "openai:acct-other", 1)
	redacted := strings.Replace(mine, "{A1:a.units", "{<CUSTOM_PII_1>:a.units", 1)
	if mine == ran.Raw || another == mine || redacted == mine {
		t.Fatalf("the client gets %s", mine)
	}
	for _, test := range []struct {
		name, deployment, tools, input string
		goesOn                         bool
	}{
		{"the same model", "openai-gpt-6-luna", declared, mine, true},
		{"another model of the account", "openai-gpt-5.6-sol", declared, mine, true},
		{"a model without programs", "openai-gpt-5.4-mini-2026-03-17", plain, mine, false},
		{"a request without the tool", "openai-gpt-6-luna", plain, mine, false},
		{"another account", "openai-gpt-6-luna", declared, another, false},
		{"other code", "openai-gpt-6-luna", declared, redacted, false},
		{"another provider that runs programs", "azure-gpt-5.6-luna", declared, another, false},
		{"Claude", "anthropic-claude-haiku-5-5", plain, mine, false},
		{"Gemini", "google-cloud-gemini-3.8-flash", plain, mine, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, err := recordedState(t, "/v1/responses", programsRequest(test.deployment, test.tools, test.input))
			if err != nil {
				t.Fatal(err)
			}
			body := sentBody(t, state)
			if test.goesOn {
				for index, item := range body.Get("input").Array() {
					for _, field := range []string{"type", "call_id", "code", "fingerprint", "caller.type", "caller.caller_id", "arguments", "output"} {
						if sent, took := item.Get(field).Str, ran.Get(strconv.Itoa(index)+"."+field).Str; sent != took {
							t.Errorf("item %d goes with %s %q, and OpenAI went on from %q", index, field, sent, took)
						}
					}
				}
				return
			}
			for _, said := range []string{"tools.get_stock({sku:", `{\"units\":7}`, `{\"units\":9}`} {
				if !strings.Contains(body.Raw, said) && !strings.Contains(body.Raw, strings.ReplaceAll(said, `\`, "")) {
					t.Errorf("lost %s: %s", said, body.Raw)
				}
			}
			for _, left := range []string{`"fingerprint"`, `"caller"`, "openai:acct", `"type":"program"`} {
				if strings.Contains(body.Raw, left) {
					t.Errorf("sent %s: %s", left, body.Raw)
				}
			}
		})
	}
}

// A client gets the state of a program bound to the account that ran it, whole and streamed, and its log holds the calls
// that the program made.
func TestAProgramsStateNamesItsAccount(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, programsCapture)
	for _, name := range []string{"a program, reply 1", "a streamed program, reply 1"} {
		t.Run(name, func(t *testing.T) {
			answer := exchange(t, recorded, name)
			var request map[string]json.RawMessage
			if err := json.Unmarshal(answer.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			request["model"] = json.RawMessage(`"deployment:openai-gpt-6-luna"`)
			state, err := recordedState(t, "/v1/responses", request)
			if err != nil {
				t.Fatal(err)
			}
			call, err := runCall(t, state, answerWithEventNames(answer))
			if err != nil || call.failure != nil {
				t.Fatalf("reply refused: %v, %+v", err, call.failure)
			}
			bound := 0
			check := func(item *schemas.ResponsesMessage) {
				if item == nil || item.ProgramFingerprint() == "" {
					return
				}
				bound++
				if !strings.HasPrefix(item.ProgramFingerprint(), "openai:"+testAccount+":") {
					t.Errorf("the client gets the fingerprint %.40s", item.ProgramFingerprint())
				}
			}
			for _, chunk := range call.chunks {
				check(chunk.BifrostResponsesStreamResponse.Item)
			}
			reply := call.responses(t)
			for index := range reply.Output {
				check(&reply.Output[index])
			}
			if bound == 0 {
				t.Fatal("the reply holds no program")
			}
			kinds := map[string]int{}
			for _, logged := range state.reply.loggedToolCalls() {
				kinds[logged.Type]++
			}
			if kinds["program"] != 1 || kinds["function_call"] != 1 {
				t.Errorf("the log holds %v", kinds)
			}
		})
	}
}

// A model without programs refuses the output of a search that loaded a tool for them, and Claude would run its own
// code for such a tool. So a conversation goes on with the tool as one that the model calls.
func TestALoadedToolOfProgramsGoesToEveryModel(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, callers := range []string{`["programmatic"]`, `["direct","programmatic"]`} {
		loaded := strings.Replace(codexSearched, loadedWeather, strings.Replace(loadedWeather, `"name":"get_weather"`, `"name":"get_weather","allowed_callers":`+callers, 1), 1)
		if !strings.Contains(loaded, callers) {
			t.Fatalf("the search loaded %s", loaded)
		}
		input := `[{"role":"user","content":"What is the weather in Paris?"},` + loaded + `,{"role":"user","content":"And now?"}]`
		for _, deployment := range switchTargets {
			state, err := recordedState(t, "/v1/responses", programsRequest(deployment, `[`+codexExecCommand+`]`, input))
			if err != nil {
				t.Errorf("%s: %v", deployment, err)
				continue
			}
			body := sentBody(t, state).Raw
			if !strings.Contains(body, "get_weather") || strings.Contains(body, "code_execution") {
				t.Errorf("%s: sent %s", deployment, body)
			}
			served := state.Resolution.Deployment
			runs := served.Capabilities.ProgrammaticToolCalling && strings.HasSuffix(served.RouteID, "-responses")
			if names := strings.Contains(body, callerOfPrograms); names != runs {
				t.Errorf("%s runs programs: %t, and the tool's callers go on: %t", deployment, runs, names)
			}
		}
	}
}

// After a program the model reads the request once more, with all that the program returned, so a
// request holds that pass and one result.
func TestAProgramHoldsItsResultAndAnotherPass(t *testing.T) {
	catalogtest.UseFallback(t)
	for choice, runs := range map[string]bool{`"auto"`: true, `"none"`: false, `{"type":"function","name":"get_stock"}`: false, programTool: true} {
		request := programsRequest("openai-gpt-6-luna", `[`+stockTool("")+`,`+programTool+`]`, `"How many A1 are in stock?"`)
		request["tool_choice"] = json.RawMessage(choice)
		state, err := recordedState(t, "/v1/responses", request)
		if err != nil {
			t.Fatal(err)
		}
		if err := state.Adapter.EstimateHold(state); err != nil {
			t.Fatal(err)
		}
		// The model writes the request's own input to its cache, which has a meter of its own.
		for meter, tokens := range map[string]int{
			billing.MeterInputTokens:       hostedCallContentTokens,
			billing.MeterCachedInputTokens: state.Resolution.EstimatedInputTokens(),
		} {
			held := findMeterEstimate(state.Hold.Meters, meter)
			if runs != (held != nil) || runs && held.Quantity != strconv.Itoa(tokens) {
				t.Errorf("with the choice %s the hold of %s is %+v, and a program runs: %t, which takes %d tokens", choice, meter, held, runs, tokens)
			}
		}
	}
}

// Nothing shortens what a program returns, so its reply costs all of it as input.
func TestAProgramsResultIsReadWhole(t *testing.T) {
	catalogtest.UseFallback(t)
	answer := exchange(t, providerCapture(t, "openai/program-results"), "a long result")
	var request map[string]json.RawMessage
	if err := json.Unmarshal(answer.Request.Body, &request); err != nil {
		t.Fatal(err)
	}
	request["model"] = json.RawMessage(`"deployment:openai-gpt-6-luna"`)
	state, err := recordedState(t, "/v1/responses", request)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatal(err)
	}
	call, err := runCall(t, state, answerWithEventNames(answer))
	if err != nil || call.failure != nil {
		t.Fatalf("reply refused: %v, %+v", err, call.failure)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	read := findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)
	if read == nil || read.Quantity != "20897" {
		t.Errorf("the reply's charge covers %+v, want all 20,897 input tokens", read)
	}
}

// TestSearchesCostWhatTheProviderCounts runs recorded searches to their final charge. OpenAI and Azure say how many
// searches they bill, and leave out the pages that the model opened. Azure's have a price of their own.
func TestSearchesCostWhatTheProviderCounts(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "azure/web-search")
	for name, searches := range map[string]string{"a search": "1", "a streamed preview search": "1", "an opened page": "", "earlier searches of another provider": ""} {
		for deployment, meter := range map[string]string{"azure-gpt-5.6-luna": catalog.MeterAzureWebSearchCalls, "openai-gpt-6-luna": MeterOpenAIResponsesWebSearchCalls} {
			t.Run(name+" on "+deployment, func(t *testing.T) {
				answer := exchange(t, recorded, name)
				var request map[string]json.RawMessage
				if err := json.Unmarshal(answer.Request.Body, &request); err != nil {
					t.Fatal(err)
				}
				request["model"] = json.RawMessage(`"deployment:` + deployment + `"`)
				state, err := recordedState(t, "/v1/responses", request)
				if err != nil {
					t.Fatal(err)
				}
				if err := state.Adapter.EstimateHold(state); err != nil {
					t.Fatal(err)
				}
				declares := request["tools"] != nil
				if held := findMeterEstimate(state.Hold.Meters, meter); meter == catalog.MeterAzureWebSearchCalls && declares != (held != nil && held.HoldRequired) {
					t.Errorf("a request that declares a search: %t, holds %+v", declares, state.Hold.Meters)
				}
				call, err := runCall(t, state, answerWithEventNames(answer))
				if err != nil || call.failure != nil {
					t.Fatalf("reply refused: %v, %+v", err, call.failure)
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatal(err)
				}
				counted := ""
				for _, final := range state.FinalMeters {
					if strings.Contains(final.MeterKey, "web_search") {
						counted += final.Quantity
						if final.MeterKey != meter && !strings.HasPrefix(final.MeterKey, "openai_responses_web_search_preview") {
							t.Errorf("a search is charged as %s", final.MeterKey)
						}
					}
				}
				if counted != searches {
					t.Errorf("charged %q searches, and the provider counts %q", counted, searches)
				}
			})
		}
	}
}
