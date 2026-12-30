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

// hostedToolExchange returns an exchange of a provider capture of OpenAI's hosted tools
// (gpt-6-luna, November 22, 2026), such as openai/code-interpreter, and its request, sent to an
// OpenAI deployment of the test catalog, whose model takes other reasoning efforts.
func hostedToolExchange(t *testing.T, capture, name string) (providerExchange, string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, "openai/"+capture), name)
	var body map[string]any
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	body["model"] = "provider:openai gpt-5.5"
	delete(body, "reasoning")
	request, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return recorded, string(request)
}

// ingestHostedToolReply checks a recorded reply against the state of its request.
func ingestHostedToolReply(state *State, reply *schemas.BifrostResponsesResponse) error {
	// The test deployment runs another model than the recording.
	reply.Model = state.Resolution.Deployment.Upstream.Model
	state.Signals = &StandardSignals{Prompt: 10, Completion: 10}
	return state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil)
}

// Each recorded reply passes. OpenAI runs every call, so the log keeps none for the client to
// answer, and no call bills anything of its own: OpenAI bills containers by session.
func TestOpenAIContainerRepliesPass(t *testing.T) {
	for _, test := range []struct {
		capture, name string
		calls         []string
	}{
		{"code-interpreter", "a run", []string{"code_interpreter_call"}},
		{"code-interpreter", "a run without its outputs", []string{"code_interpreter_call"}},
		{"code-interpreter", "a forced run", []string{"code_interpreter_call"}},
		{"code-interpreter", "a container by its ID", []string{"code_interpreter_call"}},
		{"code-interpreter", "a file in the container", []string{"code_interpreter_call", "code_interpreter_call"}},
		{"code-interpreter", "a file that the code writes", []string{"code_interpreter_call"}},
		{"code-interpreter", "a run sent back", []string{"code_interpreter_call"}},
		{"container-tool-calls", "two runs", []string{"code_interpreter_call", "code_interpreter_call"}},
		// The second call, which max_tool_calls stops, ends interpreting.
		{"container-tool-calls", "two runs under max_tool_calls 1", []string{"code_interpreter_call", "code_interpreter_call"}},
		{"hosted-shell", "a hosted run", []string{"shell_call"}},
		{"hosted-shell", "a forced hosted run", []string{"shell_call"}},
		{"hosted-shell", "a container by reference", []string{"shell_call"}},
		{"hosted-shell", "an inline skill", []string{"shell_call"}},
		// The model runs its next command in the container of the call sent back.
		{"hosted-shell", "a hosted run sent back", []string{"shell_call"}},
		{"container-tool-calls", "two hosted runs", []string{"shell_call", "shell_call"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := hostedToolExchange(t, test.capture, test.name)
			state := customerFileSearchState(t, request)
			if err := ingestHostedToolReply(state, recorded.responsesReply(t)); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			var logged []string
			for _, call := range state.reply.loggedToolCalls() {
				if call.CallID != "" {
					t.Fatalf("logged %+v as a call that the client answers", call)
				}
				logged = append(logged, call.Type)
			}
			if !slices.Equal(logged, test.calls) {
				t.Fatalf("logged calls %v, want %v", logged, test.calls)
			}
			// The log's data handling counts the container whose calls the reply shows.
			tool := catalog.HostedToolCodeInterpreter
			if test.calls[0] == "shell_call" {
				tool = catalog.HostedToolShell
			}
			if !state.reply.hostedTools[tool] || len(state.reply.hostedTools) != 1 {
				t.Fatalf("called hosted tools %v, want %s", state.reply.hostedTools, tool)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			for _, meter := range state.FinalMeters {
				if strings.HasPrefix(meter.MeterKey, "openai_responses_") {
					t.Fatalf("a container call billed %+v", meter)
				}
			}
		})
	}
}

// A stream passes with the events that OpenAI sent, and with code interpreter's lifecycle events
// left out, which a call that max_tool_calls stops never finishes.
func TestOpenAIContainerStreamsAsRecorded(t *testing.T) {
	for _, test := range []struct{ capture, name, call string }{
		{"code-interpreter", "a streamed run", "code_interpreter_call"},
		{"hosted-shell", "a streamed hosted run", "shell_call"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := hostedToolExchange(t, test.capture, test.name)
			state := customerFileSearchState(t, request)
			state.Signals = &StandardSignals{Prompt: 10, Completion: 10}
			for sequence, event := range recorded.responsesStream(t) {
				event.SequenceNumber = sequence
				if event.Response != nil {
					event.Response.Model = state.Resolution.Deployment.Upstream.Model
				}
				if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}); err != nil {
					t.Fatalf("recorded event %s refused: %v", event.Type, err)
				}
			}
			calls := state.reply.loggedToolCalls()
			if len(calls) != 1 || calls[0].Type != test.call || calls[0].CallID != "" || calls[0].DoneAt.Before(calls[0].StartedAt) {
				t.Fatalf("logged calls = %+v, want one timed %s that OpenAI ran", calls, test.call)
			}
		})
	}

	recorded, request := hostedToolExchange(t, "code-interpreter", "a streamed run")
	replay := func(change func([]*schemas.BifrostResponsesStreamResponse) []*schemas.BifrostResponsesStreamResponse) error {
		return replayLocalToolStream(customerFileSearchState(t, request), change(recorded.responsesStream(t)))
	}
	withoutLifecycle := func(events []*schemas.BifrostResponsesStreamResponse) []*schemas.BifrostResponsesStreamResponse {
		return slices.DeleteFunc(events, func(event *schemas.BifrostResponsesStreamResponse) bool {
			return event.Type == schemas.ResponsesStreamResponseTypeCodeInterpreterCallInProgress ||
				event.Type == schemas.ResponsesStreamResponseTypeCodeInterpreterCallInterpreting
		})
	}
	if err := replay(withoutLifecycle); err != nil {
		t.Fatalf("a stream without the lifecycle events got %v", err)
	}
}

// Calls sent back reach OpenAI as the reply gave them, without their status, which core leaves out
// and OpenAI takes back without (capture openai/container-replay), and without the images that
// code interpreter showed, which OpenAI ignores in input. Claude reads none of them, so it gets
// none.
func TestOpenAIContainerCallsSentBack(t *testing.T) {
	for _, test := range []struct{ capture, name string }{
		{"code-interpreter", "a run sent back"},
		{"hosted-shell", "a hosted run sent back"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, request := hostedToolExchange(t, test.capture, test.name)
			var sent, wire struct {
				Input []json.RawMessage `json:"input"`
			}
			if err := json.Unmarshal([]byte(request), &sent); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(fileSearchProviderBody(t, customerFileSearchState(t, request)), &wire); err != nil {
				t.Fatal(err)
			}
			if len(wire.Input) != len(sent.Input) {
				t.Fatalf("OpenAI got %d items of %d", len(wire.Input), len(sent.Input))
			}
			for index := range sent.Input {
				if want := withoutStatus(t, sent.Input[index]); !sameJSON(t, withoutStatus(t, wire.Input[index]), want) {
					t.Fatalf("input[%d] sent as %s, want %s", index, wire.Input[index], want)
				}
			}
			claude := changedRequest(t, request, func(body map[string]any) {
				body["model"] = "deployment:anthropic-claude-sonnet-4-6"
				delete(body, "tools")
				delete(body, "include")
			})
			body := string(fileSearchProviderBody(t, resolvedResponseValidationState(t, claude)))
			if strings.Contains(body, "cntr_") || strings.Contains(body, "tool_use") || strings.Contains(body, "tool_result") {
				t.Fatalf("Claude got a call that it does not read: %s", body)
			}
		})
	}

	_, request := hostedToolExchange(t, "container-replay", "an image output sent back")
	body := string(fileSearchProviderBody(t, customerFileSearchState(t, request)))
	if strings.Contains(body, "data:image/png") || !strings.Contains(body, `"outputs":null`) {
		t.Fatalf("OpenAI got %s", body)
	}
}

// The tools reach OpenAI as the client sent them, with every option of a container.
func TestOpenAIContainerToolsReachOpenAIExactly(t *testing.T) {
	const tools = `[{"type":"code_interpreter","container":{"type":"auto","file_ids":["file-1"],"memory_limit":"4g",` +
		`"network_policy":{"type":"allowlist","allowed_domains":["example.com"],"domain_secrets":[{"domain":"example.com","name":"TOKEN","value":"secret-value-1"}]}}},` +
		`{"type":"shell","environment":{"type":"container_auto","file_ids":["file-2"],"memory_limit":"1g","network_policy":{"type":"disabled"},` +
		`"skills":[{"type":"skill_reference","skill_id":"skill_1","version":"2"},{"type":"inline","name":"greet","description":"Greets","source":{"type":"base64","media_type":"application/zip","data":"UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA=="}}]}}]`
	state := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":`+tools+`}`)
	var wire struct {
		Tools json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(fileSearchProviderBody(t, state), &wire); err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, wire.Tools, []byte(tools)) {
		t.Fatalf("OpenAI got tools %s", wire.Tools)
	}
	named := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":"cntr_1"}]}`)
	if err := json.Unmarshal(fileSearchProviderBody(t, named), &wire); err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, wire.Tools, []byte(`[{"type":"code_interpreter","container":"cntr_1"}]`)) {
		t.Fatalf("OpenAI got tools %s", wire.Tools)
	}
}

// A skill that a hosted shell loads names its kind, which decides what its other fields mean, and only the model calls
// these tools.
func TestOpenAIContainerToolShapes(t *testing.T) {
	for _, test := range []struct{ name, tool, want string }{
		{"a skill of another kind", `{"type":"shell","environment":{"type":"container_auto","skills":[{"name":"lint","description":"Lint","path":"/skills/lint"}]}}`, "Missing required parameter: 'tools[0].environment.skills[0].type'."},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := customerRequestError(t, []byte(`{"model":"provider:openai gpt-5.5","input":"hi","tools":[`+test.tool+`]}`))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want %q", err, test.want)
			}
		})
	}
	for _, tool := range []string{
		`{"type":"code_interpreter","container":{"type":"auto"},"allowed_callers":["direct"]}`,
		`{"type":"shell","environment":{"type":"container_auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}`,
	} {
		customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":[`+tool+`]}`)
	}
}

// Claude runs code in a container of Anthropic's, which each request gets anew unless it names one: a Responses request
// in its tool, and a Messages request beside its tools (capture anthropic/code-execution). Every run reaches the client
// with its container, so that a later request can go on there, and only the tokens of the reply are billed.
func TestClaudeRunsCodeInTheContainerThatARequestNames(t *testing.T) {
	catalogtest.UseFallback(t)
	const first, second, earlier = "container_01QRJduAdV671EPTypKU2H82", "container_01Jb7CVccvZUWExnWsYs96q2", "the container named again"
	request := func(tool string, more string) string {
		return `{"input":"Add the numbers.","max_output_tokens":1000,"tools":[` + tool + `]` + more + `}`
	}
	for _, test := range []struct{ name, api, body, version, named, runs string }{
		{"a run", "/v1/responses", request(`{"type":"code_interpreter","container":{"type":"auto"}}`, ""), "code_execution_20250825", "",
			"text_editor_code_execution in " + first + ", bash_code_execution in " + first + ` printed "15\n"`},
		{"a run streamed", "/v1/responses", request(`{"type":"code_execution_20260521","name":"code_execution"}`, `,"stream":true`), "code_execution_20260521", "",
			"text_editor_code_execution in " + second + ", bash_code_execution in " + second + ` printed "15\n"`},
		{earlier, "/v1/responses", request(`{"type":"code_interpreter","container":"`+first+`"}`, ""), "code_execution_20250825", first,
			"bash_code_execution in " + first + ` printed "3 5 7\n"`},
		{earlier, "/v1/messages", string(exchange(t, providerCapture(t, "anthropic/code-execution"), earlier).Request.Body), "code_execution_20260521", first,
			"bash_code_execution in " + first + ` printed "3 5 7\n"`},
	} {
		var body map[string]json.RawMessage
		decodeExactly(t, []byte(test.body), &body)
		body["model"] = json.RawMessage(`"deployment:anthropic-claude-haiku-5-5"`)
		state, err := recordedState(t, test.api, body)
		if err != nil {
			t.Fatalf("%s on %s: %v", test.name, test.api, err)
		}
		call, err := runCall(t, state, answerWithEventNames(exchange(t, providerCapture(t, "anthropic/code-execution"), test.name)))
		if err != nil || call.failure != nil {
			t.Fatalf("%s on %s: %v, %+v", test.name, test.api, err, call.failure)
		}
		if named, tool := gjson.GetBytes(call.sent, "container").String(), gjson.GetBytes(call.sent, "tools.0").Raw; named != test.named ||
			!sameJSON(t, []byte(tool), []byte(`{"type":"`+test.version+`","name":"code_execution"}`)) {
			t.Errorf("%s on %s: Anthropic gets %s in the container %q", test.name, test.api, tool, named)
		}
		var runs []string
		for _, item := range call.responses(t).Output {
			if *item.Type != schemas.ResponsesMessageTypeCodeInterpreterCall {
				continue
			}
			run := item.ResponsesCodeExecutionCall.ToolName + " in " + item.ContainerID
			for _, output := range item.ResponsesCodeInterpreterToolCall.Outputs {
				run += " printed " + strconv.Quote(output.ResponsesCodeInterpreterOutputLogs.Logs)
			}
			runs = append(runs, run)
		}
		if got := strings.Join(runs, ", "); got != test.runs || len(state.reply.loggedToolCalls()) != len(runs) {
			t.Errorf("%s on %s: the client gets %s, want %s", test.name, test.api, got, test.runs)
		}
		if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
			t.Fatal(err)
		}
		for _, meter := range state.FinalMeters {
			if meter.MeterKey != billing.MeterInputTokens && meter.MeterKey != billing.MeterOutputTokens {
				t.Errorf("%s on %s: a run bills %+v", test.name, test.api, meter)
			}
		}
	}
}

// A Messages request lists skills in container, whose files Anthropic copies into the container of Claude's code and
// whose descriptions Claude reads (capture anthropic/agent-skills). Claude gets the container as the client wrote it where
// Anthropic runs it, and another company's Claude, which runs no code, gets neither the tool nor the container.
func TestClaudeLoadsTheSkillsThatARequestNames(t *testing.T) {
	catalogtest.UseFallback(t)
	const code, skills = "tools.code_execution_20260521", `{"id":"container_1","skills":[{"type":"anthropic","skill_id":"xlsx","version":"latest"},{"type":"custom","skill_id":"skill_1"}]}`
	for deployment, taken := range map[string]bool{
		"anthropic-claude-haiku-5-5": true, "aws-claude-opus-4-5-anthropic-hosted": true,
		"azure-claude-haiku-5-5-v2": false, "aws-claude-sonnet-4-6": false, "google-cloud-claude-sonnet-5-5": false,
	} {
		sent, lost, err := servedRequest(t, "/v1/messages", `{"model":"deployment:`+deployment+`","max_tokens":64,"messages":[{"role":"user","content":"hi"}],`+
			`"tools":[{"type":"code_execution_20260521","name":"code_execution"}],"container":`+skills+`}`)
		if err != nil {
			t.Fatalf("%s: %v", deployment, err)
		}
		container, tools := gjson.Get(sent, "container").Raw, gjson.Get(sent, "tools.#").Int()
		if taken && (!sameJSON(t, []byte(container), []byte(skills)) || tools != 1 || lost != nil) ||
			!taken && (container != "" || tools != 0 || !slices.Equal(lost, []string{code})) {
			t.Errorf("%s gets %d tools and the container %q, and the request goes without %v", deployment, tools, container, lost)
		}
	}

	// The hold covers what Claude read of the descriptions.
	held, counted := map[string]int64{}, map[string]int64{}
	for _, name := range []string{"no skill", "one skill", "all of Anthropic's skills"} {
		recorded := exchange(t, providerCapture(t, "anthropic/agent-skills"), name)
		var body map[string]json.RawMessage
		decodeExactly(t, recorded.Request.Body, &body)
		body["model"] = json.RawMessage(`"deployment:anthropic-claude-haiku-5-5"`)
		state, err := recordedState(t, "/v1/messages", body)
		if err != nil {
			t.Fatal(err)
		}
		held[name], counted[name] = heldInputTokensOf(t, state), gjson.GetBytes(recorded.Response.Body, "usage.input_tokens").Int()
		if counted[name] == 0 || held[name] < counted[name] || held[name]-held["no skill"] < counted[name]-counted["no skill"] {
			t.Errorf("%s: held %d, Claude read %d", name, held[name], counted[name])
		}
	}
}

// A container's code that can reach the network sends content where the catalog knows nothing,
// as a remote MCP server does: through an allowlist, from a container that the request names,
// whose policy no request shows, or from a container of a call sent back while a container tool
// is listed, which OpenAI runs the next calls in. A hosted shell runs where OpenAI does not say.
func TestAContainersNetworkReadsAsUnknownDestination(t *testing.T) {
	_, sentBack := hostedToolExchange(t, "code-interpreter", "a run sent back")
	_, withoutTool := hostedToolExchange(t, "container-replay", "a run sent back without the tool")
	for _, test := range []struct {
		name, request   string
		location, share bool
	}{
		{"a container that the request makes", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`, false, false},
		{"a disabled network", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"disabled"}}}]}`, false, false},
		{"an allowlist", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}]}`, true, true},
		{"a named container", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":"cntr_1"}]}`, true, true},
		{"a call sent back with the tool", sentBack, true, true},
		{"a call sent back without the tool", withoutTool, false, false},
		{"a hosted shell", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto"}}]}`, true, false},
		// No container of Azure's reaches the network.
		{"a named container on Azure", `{"model":"deployment:azure-gpt-5.6-sol","input":"hi","tools":[{"type":"code_interpreter","container":"cntr_1"}]}`, false, false},
		{"an allowlist on Azure", `{"model":"deployment:azure-gpt-5.6-sol","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}]}`, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			handling := customerFileSearchState(t, test.request).Resolution.EffectiveDataHandling()
			unknown := handling.ProcessingLocation == "unknown" && handling.StorageLocation == "unknown"
			shared := slices.Contains(handling.SharedWith, "unknown") && handling.RetentionDays == nil && handling.TrainingUse == nil &&
				len(handling.Certifications) == 0
			if unknown != test.location || shared != test.share {
				t.Fatalf("data handling %+v", handling)
			}
		})
	}
}

// Each container tool keeps state in the customer's account, so only the account's owner can use
// it, and a container, a file or a stored skill that the request names is content that no input
// check reads.
func TestOpenAIContainerProviderState(t *testing.T) {
	_, sentBack := hostedToolExchange(t, "code-interpreter", "a run sent back")
	for _, test := range []struct{ name, request, reads string }{
		{"a container that the request makes", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`, ""},
		{"a named container", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":"cntr_1"}]}`, "tools[0].container"},
		{"files", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto","file_ids":["file-1"]}}]}`, "tools[0].container.file_ids"},
		{"a stored skill", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"skill_reference","skill_id":"skill_1"}]}}]}`, "tools[0].environment.skills"},
		{"a container reference", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_reference","container_id":"cntr_1"}}]}`, "tools[0].environment.container_id"},
		{"a call sent back", sentBack, "input[1]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolution := customerFileSearchState(t, test.request).Resolution
			provider := resolution.ProviderState()
			if !slices.Contains(provider.Fields, "container") || !strings.HasPrefix(provider.Reads, test.reads) || (test.reads == "") != (provider.Reads == "") {
				t.Fatalf("provider state %+v, want reads %q", provider, test.reads)
			}
			// The model may run code, so the container keeps what its tool mounts and the code writes.
			if handling := resolution.EffectiveDataHandling(); handling.RetentionDays != nil || handling.ZeroDataRetention {
				t.Fatalf("data handling %+v of a request whose container keeps content", handling)
			}
		})
	}
}

// OpenAI adds its own instructions for each tool to the input, under tool_choice none too, and the
// hold takes them whatever tool_choice says. The hold also covers the output of each call that
// the model reads: a hosted shell's calls, which no cap limits, and code interpreter's.
func TestOpenAIContainerHold(t *testing.T) {
	for _, test := range []struct {
		capture      string
		instructions int64
	}{
		{"code-interpreter", 1211},
		{"hosted-shell", 655},
	} {
		t.Run(test.capture, func(t *testing.T) {
			recorded, declared := hostedToolExchange(t, test.capture, "the tool under tool_choice none")
			_, bare := hostedToolExchange(t, test.capture, "without the tool")
			held := heldInputTokensOf(t, customerFileSearchState(t, declared))
			without := heldInputTokensOf(t, customerFileSearchState(t, bare))
			var usage struct {
				Usage struct {
					InputTokens int64 `json:"input_tokens"`
				} `json:"usage"`
			}
			if err := json.Unmarshal(recorded.Response.Body, &usage); err != nil {
				t.Fatal(err)
			}
			if held < usage.Usage.InputTokens || held-without < test.instructions {
				t.Fatalf("held %d with the tool and %d without it; OpenAI counted %d", held, without, usage.Usage.InputTokens)
			}
		})
	}
	for _, test := range []struct {
		name, tools string
		reads       int
	}{
		{"code interpreter", `[{"type":"code_interpreter","container":{"type":"auto"}}],"max_tool_calls":3`, 3},
		{"a hosted shell", `[{"type":"shell","environment":{"type":"container_auto"}}]`, defaultResponsesHostedToolCalls},
		{"both", `[{"type":"shell","environment":{"type":"container_auto"}},{"type":"code_interpreter","container":{"type":"auto"}}],"max_tool_calls":2`, defaultResponsesHostedToolCalls + 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			bare := heldInputTokensOf(t, customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":`+test.tools+`,"tool_choice":"none"}`))
			held := heldInputTokensOf(t, customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":`+test.tools+`}`))
			if held-bare != int64(test.reads*hostedCallContentTokens) {
				t.Fatalf("held %d more than under tool_choice none, want %d reads", held-bare, test.reads)
			}
		})
	}
}

// A domain secret is a credential that only the container needs: the reply's copy of the tools
// redacts it as OpenAI redacts an MCP server's, and failures and exports leave it out.
func TestContainerDomainSecretsStayOut(t *testing.T) {
	const request = `{"model":"provider:openai gpt-5.5","input":"hi","tools":[` +
		`{"type":"shell","environment":{"type":"container_auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"],"domain_secrets":[{"domain":"example.com","name":"TOKEN","value":"shell-secret-value"}]}}},` +
		`{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"],"domain_secrets":[{"domain":"example.com","name":"TOKEN","value":"code-secret-value"}]}}}]}`
	state := customerFileSearchState(t, request)
	secrets := ToolSecrets(state.Resolution.RawTools())
	if !slices.Contains(secrets, "shell-secret-value") || !slices.Contains(secrets, "code-secret-value") {
		t.Fatalf("secrets %q", secrets)
	}
	reply := &schemas.BifrostResponsesResponse{}
	if err := echoRequest(state.Resolution, reply); err != nil {
		t.Fatal(err)
	}
	echo, err := json.Marshal(reply.Tools)
	if err != nil {
		t.Fatal(err)
	}
	var tools []struct {
		Environment, Container struct {
			NetworkPolicy struct {
				DomainSecrets []struct{ Name, Value string } `json:"domain_secrets"`
			} `json:"network_policy"`
		}
	}
	if err := json.Unmarshal(echo, &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || strings.Contains(string(echo), "secret-value") {
		t.Fatalf("the reply's tools are %s", echo)
	}
	for _, secrets := range [][]struct{ Name, Value string }{tools[0].Environment.NetworkPolicy.DomainSecrets, tools[1].Container.NetworkPolicy.DomainSecrets} {
		if len(secrets) != 1 || secrets[0].Name != "TOKEN" || secrets[0].Value != "<redacted>" {
			t.Fatalf("the reply's tools are %s", echo)
		}
	}
	// The request keeps its secrets for OpenAI.
	if !strings.Contains(string(fileSearchProviderBody(t, state)), "shell-secret-value") {
		t.Fatal("OpenAI got no domain secret")
	}
}

// TestWhatNobodyKnowsOfAToolStaysOut: a field or a tool that the gateway does not know can hold a credential. The
// reply's copy of the tools leaves it out and says which tools there were, errors omit the fields in which tools
// carry one, and OpenAI gets all of it.
func TestWhatNobodyKnowsOfAToolStaysOut(t *testing.T) {
	state := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":[`+
		`{"type":"mcp_2027_01_01","server_label":"s","authorization":"token-secret","headers":{"X-Key":"header-secret"},"key":"new-secret"},`+
		`{"type":"web_search","headers":{"X-Key":"search-secret"}},{"type":"function","name":"look","parameters":{"type":"object","properties":{}},"key":"field-secret"},`+
		`{"type":"namespace","name":"crm","description":"The CRM.","tools":[{"type":"clock","name":"tick","authorization":"nested-secret"}]}]}`)
	secrets := ToolSecrets(state.Resolution.RawTools())
	for _, secret := range []string{"token-secret", "header-secret", "search-secret", "nested-secret"} {
		if !slices.Contains(secrets, secret) {
			t.Errorf("an error can hold %s", secret)
		}
	}
	reply := &schemas.BifrostResponsesResponse{}
	if err := echoRequest(state.Resolution, reply); err != nil {
		t.Fatal(err)
	}
	echo, err := json.Marshal(reply.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if tools := gjson.ParseBytes(echo); strings.Contains(string(echo), "secret") || tools.Get("#.type").Raw != `["mcp_2027_01_01","web_search","function","namespace"]` ||
		tools.Get("2.name").String() != "look" || tools.Get("3.tools").Raw != `[{"type":"clock","name":"tick"}]` {
		t.Errorf("the reply's tools are %s", echo)
	}
	sent := string(fileSearchProviderBody(t, state))
	for _, secret := range []string{"token-secret", "header-secret", "new-secret", "search-secret", "field-secret", "nested-secret"} {
		if !strings.Contains(sent, secret) {
			t.Errorf("OpenAI gets no %s", secret)
		}
	}
}

// A container's file citation reaches only OpenAI's own Responses API, as a file search's does.
func TestContainerFileCitationsReachOnlyOpenAI(t *testing.T) {
	const citation = `{"type":"container_file_citation","container_id":"cntr_1","file_id":"cfile_1","filename":"chart.png","start_index":77,"end_index":104}`
	reply := `"input":[{"role":"user","content":"Plot it."},{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text",` +
		`"text":"The chart is saved as chart.png.","annotations":[` + citation + `],"logprobs":[]}]},{"role":"user","content":"Thanks."}]`
	body := string(fileSearchProviderBody(t, resolvedResponseValidationState(t, `{"model":"deployment:anthropic-claude-sonnet-4-6",`+reply+`}`)))
	if !strings.Contains(body, "The chart is saved as chart.png.") || strings.Contains(body, "cfile_1") {
		t.Fatalf("Claude got %s", body)
	}
	body = string(fileSearchProviderBody(t, resolvedResponseValidationState(t, `{"model":"provider:openai gpt-5.5",`+reply+`}`)))
	if !strings.Contains(body, `"container_id":"cntr_1"`) || !strings.Contains(body, `"file_id":"cfile_1"`) {
		t.Fatalf("OpenAI got %s", body)
	}
}

// The containers that code interpreter and hosted shells run in hold the request's content, so
// policy can refuse them by name.
func TestContainerToolsInPolicy(t *testing.T) {
	for tool, want := range map[string]catalog.HostedTool{
		`{"type":"code_interpreter","container":{"type":"auto"}}`:  catalog.HostedToolCodeInterpreter,
		`{"type":"shell","environment":{"type":"container_auto"}}`: catalog.HostedToolShell,
	} {
		state := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":[`+tool+`]}`)
		if got := state.Resolution.HostedTools(); !slices.Equal(got, []catalog.HostedTool{want}) {
			t.Fatalf("hosted tools of %s = %v", tool, got)
		}
	}
	local := customerFileSearchState(t, `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"local"}}]}`)
	if got := local.Resolution.HostedTools(); len(got) != 0 {
		t.Fatalf("a local shell reads as hosted tools %v", got)
	}
}

// withoutStatus returns an item without its status and the members whose value is null, which
// OpenAI reads as absent.
func withoutStatus(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil {
		t.Fatal(err)
	}
	delete(item, "status")
	var drop func(any)
	drop = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, member := range value {
				if member == nil {
					delete(value, key)
				}
				drop(member)
			}
		case []any:
			for _, member := range value {
				drop(member)
			}
		}
	}
	drop(item)
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
