package stogas

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// agentAccount is an account tag as long as those that the gateway makes, which the binding of an
// argument needs.
const agentAccount = "acct-of-16-chars"

// agentExchange returns an exchange of capture openai/agent-messages (December 24, 2026) of a provider
// and its request, sent to a deployment of that provider in the test catalog.
func agentExchange(t *testing.T, provider, name string) (providerExchange, string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, "openai/agent-messages"), provider+": "+name)
	deployment := `"provider:openai gpt-6-luna"`
	if provider == "azure" {
		deployment = `"azure-gpt-5.6-sol"`
	}
	return recorded, setJSON(t, string(recorded.Request.Body), "model", deployment)
}

// agentState passes a request through the checks of a pair that reaches agentAccount.
func agentState(t *testing.T, body string) *State {
	t.Helper()
	state, err := agentCheck(t, agentAccount, body)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// agentCheck is agentState for a pair that reaches an account, with the error of the checks.
func agentCheck(t *testing.T, account, body string) (*State, error) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		return nil, err
	}
	resolution.SetAccountTag(account)
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if resolution.Provider == catalog.ProviderAWS || resolution.Provider == catalog.ProviderGoogleCloud {
		_, state.PreparedCredential = customerOpenAICredential(t)
	}
	if err := state.Adapter.ValidateRequest(state); err != nil {
		return state, resolution.ClientError(err)
	}
	return state, state.Adapter.SanitizeRequest(state)
}

// agentBody is the body that the provider of a pair that reaches agentAccount gets.
func agentBody(t *testing.T, body string) string {
	t.Helper()
	state := agentState(t, body)
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	return string(preparedProviderBody(t, ctx))
}

// recordedMessage is the ciphertext that a recorded call holds in its message argument.
func recordedMessage(t *testing.T, arguments string) string {
	t.Helper()
	message := gjson.Get(arguments, "message").String()
	if !strings.HasPrefix(message, "gAAAA") {
		t.Fatalf("the recorded message is %q", message)
	}
	return message
}

// OpenAI and Azure return an argument whose parameter asks for it as ciphertext, which a stream gives
// whole, without a delta. The client gets it bound to the account that wrote it, in every place of the
// reply, and learns which argument it is.
func TestMarkedArgumentsReturnBoundToTheirAccount(t *testing.T) {
	for _, provider := range []string{"openai", "azure"} {
		check := func(t *testing.T, where string, item *schemas.ResponsesMessage, recorded string) {
			t.Helper()
			message := recordedMessage(t, recorded)
			want := strings.Replace(recorded, message, "openai:"+agentAccount+":"+message, 1)
			got := marshalled(t, item)
			if arguments := gjson.GetBytes(got, "arguments").String(); arguments != want {
				t.Errorf("%s holds the arguments %s, want %s", where, arguments, want)
			}
			if names := gjson.GetBytes(got, "encrypted_function_args").Raw; names != `["message"]` {
				t.Errorf("%s names the encrypted arguments %s", where, names)
			}
		}
		t.Run(provider, func(t *testing.T) {
			recorded, request := agentExchange(t, provider, "a marked argument")
			state := agentState(t, request)
			if body := agentBody(t, request); !sameJSON(t, []byte(gjson.Get(body, "tools").Raw), []byte(gjson.GetBytes(recorded.Request.Body, "tools").Raw)) {
				t.Fatalf("the provider gets the tools %s", gjson.Get(body, "tools").Raw)
			}
			reply := recorded.responsesReply(t)
			arguments := *reply.Output[0].Arguments
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			check(t, "the reply", &reply.Output[0], arguments)
		})
		t.Run(provider+" in a stream", func(t *testing.T) {
			recorded, request := agentExchange(t, provider, "a marked argument in a stream")
			state := agentState(t, request)
			var arguments string
			for _, event := range recorded.responsesStream(t) {
				if event.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone {
					arguments = *event.Arguments
				}
				if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}); err != nil {
					t.Fatalf("%s: %v", event.Type, err)
				}
				switch event.Type {
				case schemas.ResponsesStreamResponseTypeOutputItemAdded:
					if item := marshalled(t, event.Item); gjson.GetBytes(item, "arguments").String() != "" || gjson.GetBytes(item, "encrypted_function_args").Exists() {
						t.Errorf("the call starts as %s", item)
					}
				case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone:
					message := recordedMessage(t, arguments)
					if want := strings.Replace(arguments, message, "openai:"+agentAccount+":"+message, 1); *event.Arguments != want {
						t.Errorf("the arguments end as %s, want %s", *event.Arguments, want)
					}
				case schemas.ResponsesStreamResponseTypeOutputItemDone:
					check(t, "the item", event.Item, arguments)
				case schemas.ResponsesStreamResponseTypeCompleted:
					check(t, "the response", &event.Response.Output[0], arguments)
				}
			}
			if arguments == "" || !ProviderStreamTerminal(state) {
				t.Fatal("the stream did not end")
			}
		})
	}
}

// What the client sends back of such a reply reaches the provider as the capture shows that it takes it:
// the call without the binding and without the list of its arguments, and the message to the agent with
// the provider's own ciphertext, which alone changes when the provider refuses it.
func TestEncryptedMessagesGoBackAsTheProviderTookThem(t *testing.T) {
	for _, provider := range []string{"openai", "azure"} {
		t.Run(provider, func(t *testing.T) {
			sent, request := agentExchange(t, provider, "a marked argument")
			state := agentState(t, request)
			reply := sent.responsesReply(t)
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			call := string(marshalled(t, &reply.Output[0]))
			bound := gjson.Get(gjson.Get(call, "arguments").String(), "message").Raw

			recorded, request := agentExchange(t, provider, "the ciphertext in an earlier call")
			// The recorded request left out the item's own ID, and core leaves out its status.
			own, err := sjson.Delete(call, "id")
			if err != nil {
				t.Fatal(err)
			}
			took, err := sjson.Delete(gjson.GetBytes(recorded.Request.Body, "input").Raw, "1.status")
			if err != nil {
				t.Fatal(err)
			}
			body := agentBody(t, setJSON(t, request, "input.1", own))
			if input := gjson.Get(body, "input").Raw; !sameJSON(t, []byte(input), []byte(took)) {
				t.Errorf("the earlier call goes back as %s, want %s", input, took)
			}

			recorded, request = agentExchange(t, provider, "the ciphertext in the task of a helper")
			took = gjson.GetBytes(recorded.Request.Body, "input").Raw
			body = agentBody(t, setJSON(t, request, "input.0.content.1.encrypted_content", bound))
			if input := gjson.Get(body, "input").Raw; !sameJSON(t, []byte(input), []byte(took)) {
				t.Errorf("the task goes to the helper as %s, want %s", input, took)
			}
			// The same ciphertext as the provider wrote it is no message of this account's.
			if _, err := agentCheck(t, agentAccount, request); !errors.As(err, new(catalog.OtherAccountError)) {
				t.Errorf("ciphertext without its account: %v", err)
			}
		})
	}
}

// Codex 0.180.0 starts a helper with GPT-6.1 Sol through a custom provider. codexAgentTools is how it
// declares its tools, and codexAgentHistory the conversation that the helper inherits, both shortened.
// codexTask is the helper's task, and codexReport what the helper answers its parent.
const (
	codexAgentTools = `{"type":"additional_tools","role":"developer","tools":[` +
		`{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"wait","description":"Waits on a cell.","strict":false,"parameters":{"type":"object","properties":{"cell_id":{"type":"string"}},"required":["cell_id"],"additionalProperties":false}}]},` +
		`{"type":"namespace","name":"collaboration","description":"Tools for spawning and managing sub-agents.","tools":[` +
		`{"type":"function","name":"spawn_agent","description":"Spawns an agent.","strict":false,"parameters":{"type":"object","properties":{"message":{"type":"string","description":"Initial plain-text task for the new agent.","encrypted":true},"task_name":{"type":"string"}},"required":["task_name","message"],"additionalProperties":false}},` +
		`{"type":"function","name":"wait_agent","description":"Waits for an agent.","strict":false,"parameters":{"type":"object","properties":{"timeout_ms":{"type":"number"}},"additionalProperties":false}}]}]}`
	codexAgentHistory = `{"type":"message","id":"msg_1","role":"user","content":[{"type":"input_text","text":"Start a helper that finds the number."}]},` +
		`{"type":"function_call","status":"completed","id":"fc_spawn","name":"spawn_agent","namespace":"collaboration","arguments":"{\"task_name\":\"worker\",\"message\":\"MESSAGE\"}","call_id":"call_spawn"},`
	codexTask = `{"type":"function_call_output","id":"fco_1","call_id":"call_spawn","output":"aborted"},` +
		`{"type":"message","id":"msg_2","role":"developer","content":[{"type":"input_text","text":"You are now a newly spawned child agent."}]},` +
		`{"type":"agent_message","id":"amsg_1","author":"/root","recipient":"/root/worker","content":`
	codexTaskText = `Message Type: NEW_TASK\nTask name: /root/worker\nSender: /root\nPayload:\n`
	codexReport   = `{"type":"function_call_output","id":"fco_1","call_id":"call_spawn","output":"{\"task_name\":\"/root/worker\"}"},` +
		`{"type":"agent_message","id":"amsg_2","author":"/root/worker","recipient":"/root","content":[{"type":"input_text","text":"Message Type: FINAL_ANSWER\nPayload:\nThe helper found 42."}]}`
	// agentCiphertext is a ciphertext of OpenAI's, from the capture.
	agentCiphertext = "gAAAAABrLJoiF34DZToBwp-ooBJmJBILMNchv9_1vkQpNLdXf6wUZQ-o2OosTjv3J04o5DAw08djSitrwN2hilgoetjWYuwvmEmeW4akEI1FcrF1D6vG8CfOFSmXOT5hAZS31wK9pEz2"
)

// codexRequest is a request of Codex to a model whose conversation holds a call that starts a helper
// with a message, and then the given items.
func codexRequest(model, message, items string) string {
	return `{"model":"` + model + `","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":false,"input":[` +
		codexAgentTools + `,` + strings.ReplaceAll(codexAgentHistory, "MESSAGE", message) + items + `]}`
}

// agentDeployments are a deployment of each kind that reads what one agent writes to another
// differently. native says that a message in text keeps its form, and binding is the prefix with which
// a reply of the deployment binds ciphertext, or "" where the model cannot read any.
var agentDeployments = []struct {
	model    string
	fallback bool
	native   bool
	binding  string
}{
	{model: "provider:openai gpt-6.1-sol", native: true, binding: "openai:" + agentAccount + ":"},
	{model: "azure-gpt-5.6-sol", native: true, binding: "openai:" + agentAccount + ":"},
	{model: "aws-gpt-6.1-sol", binding: "model:" + agentAccount + ".global.openai.gpt-6.1-sol:"},
	{model: "aws-gpt-6.1-sol-us-east-1", binding: "model:" + agentAccount + ".openai.gpt-6.1-sol:"},
	{model: "google-cloud-gpt-6.2-sol", fallback: true, binding: "openai:" + agentAccount + ":"},
	{model: "google-cloud-muse-ember-1.1", fallback: true},
	{model: "azure-grok-4.7-v1", fallback: true},
	{model: "anthropic-claude-sonnet-4-6"},
	{model: "google-cloud-gemini-3.8-flash"},
	{model: "chutes-glm-5.2"},
}

// agentTexts are the texts of the user's messages in a provider's body, in order.
func agentTexts(body string) (texts []string) {
	for _, message := range append(append(gjson.Get(body, "input").Array(), gjson.Get(body, "messages").Array()...), gjson.Get(body, "contents").Array()...) {
		if message.Get("role").String() != "user" {
			continue
		}
		parts := message.Get("content")
		if parts.Type == gjson.String {
			texts = append(texts, parts.String())
			continue
		}
		for _, part := range append(parts.Array(), message.Get("parts").Array()...) {
			if text := part.Get("text"); text.Exists() {
				texts = append(texts, text.String())
			}
		}
	}
	return texts
}

// A helper of Codex works with every model. OpenAI and Azure read a message of an agent in text as it
// is, and every other deployment gets it as a user's. A message in ciphertext reaches the models that
// can read it unchanged, and rules out every other.
func TestCodexHelpersWorkWithEveryModel(t *testing.T) {
	const task = codexTaskText + "Find the number."
	inText := codexTask + `[{"type":"input_text","text":"` + task + `"}]}`
	decoded := strings.ReplaceAll(task, `\n`, "\n")
	for _, test := range agentDeployments {
		t.Run(test.model, func(t *testing.T) {
			if test.fallback {
				catalogtest.UseFallback(t)
			}
			body := agentBody(t, codexRequest(test.model, "Find the number.", inText))
			native := gjson.Get(body, `input.#(type=="agent_message")`)
			switch texts := agentTexts(body); {
			case test.native:
				if want := gjson.Get("["+inText+"]", "2").Raw; !sameJSON(t, []byte(native.Raw), []byte(want)) {
					t.Errorf("the task goes out as %s, want %s", native.Raw, want)
				}
			case native.Exists() || len(texts) == 0 || texts[len(texts)-1] != decoded || strings.Contains(body, "amsg_"):
				t.Errorf("the task goes out in %s", body)
			}
			if !strings.Contains(body, `Find the number.`) || strings.Contains(body, "encrypted_function_args") {
				t.Errorf("the earlier call goes out in %s", body)
			}

			body = agentBody(t, codexRequest(test.model, "Find the number.", codexReport))
			if native := gjson.Get(body, `input.#(type=="agent_message")`); native.Exists() != test.native || !strings.Contains(body, "The helper found 42.") {
				t.Errorf("the report goes out in %s", body)
			}

			encrypted := codexTask + `[{"type":"input_text","text":"` + codexTaskText + `"},{"type":"encrypted_content","encrypted_content":"` + test.binding + agentCiphertext + `"}]}`
			request := codexRequest(test.model, test.binding+agentCiphertext, encrypted)
			if test.binding == "" {
				_, err := agentCheck(t, agentAccount, request)
				var refusal catalog.APIError
				if !errors.As(err, &refusal) || refusal.StatusCode != 400 || refusal.Param != "input" ||
					refusal.Message != "An agent_message with encrypted_content is supported only for OpenAI's models on OpenAI, Azure, AWS and Google Cloud" {
					t.Fatalf("ciphertext: %v", err)
				}
				return
			}
			body = agentBody(t, request)
			want := gjson.Get("["+codexTask+`[{"type":"input_text","text":"`+codexTaskText+`"},{"type":"encrypted_content","encrypted_content":"`+agentCiphertext+`"}]}]`, "2").Raw
			if native := gjson.Get(body, `input.#(type=="agent_message")`).Raw; !sameJSON(t, []byte(native), []byte(want)) {
				t.Errorf("the encrypted task goes out as %s, want %s", native, want)
			}
			if arguments := gjson.Get(body, `input.#(type=="function_call").arguments`).String(); gjson.Get(arguments, "message").String() != agentCiphertext {
				t.Errorf("the earlier call goes out with %s", arguments)
			}
			if strings.Contains(body, agentAccount) {
				t.Errorf("the provider gets the account's tag: %s", body)
			}
		})
	}
}

// The parameters that a function's schema marks reach OpenAI's models with the mark, without which
// OpenAI refuses the tools of Codex (capture openai/agent-messages).
func TestTheMarkOfAnEncryptedParameterGoesOut(t *testing.T) {
	for _, test := range agentDeployments {
		if test.binding == "" {
			continue
		}
		t.Run(test.model, func(t *testing.T) {
			if test.fallback {
				catalogtest.UseFallback(t)
			}
			body := agentBody(t, codexRequest(test.model, "Find the number.", codexReport))
			namespace := gjson.Get(body, `@this.tools.#(name=="collaboration")`)
			if !namespace.Exists() {
				namespace = gjson.Get(body, `input.#(type=="additional_tools").tools.#(name=="collaboration")`)
			}
			if !namespace.Get(`tools.#(name=="spawn_agent").parameters.properties.message.encrypted`).Bool() {
				t.Fatalf("the tools go out as %s", body)
			}
		})
	}
}

// Ciphertext goes back only to the account that wrote it, and on Bedrock only to its model and
// endpoint, whose names differ. The refusal rules out the pair alone, so another credential can serve.
func TestEncryptedMessagesStayWithTheirAccount(t *testing.T) {
	message := func(content string) string {
		return codexTask + `[{"type":"encrypted_content","encrypted_content":"` + content + `"}]}`
	}
	for _, test := range []struct{ name, model, account, content string }{
		{"another account", "provider:openai gpt-6.1-sol", "acct-of-somebody", "openai:" + agentAccount + ":" + agentCiphertext},
		{"no account", "provider:openai gpt-6.1-sol", agentAccount, agentCiphertext},
		{"plain text", "provider:openai gpt-6.1-sol", agentAccount, "Find the number."},
		{"an account without ciphertext", "provider:openai gpt-6.1-sol", agentAccount, "openai:" + agentAccount + ":"},
		{"Bedrock's at OpenAI", "provider:openai gpt-6.1-sol", agentAccount, "model:" + agentAccount + ".global.openai.gpt-6.1-sol:" + agentCiphertext},
		{"OpenAI's at Bedrock", "aws-gpt-6.1-sol", agentAccount, "openai:" + agentAccount + ":" + agentCiphertext},
		{"the other endpoint's at Bedrock", "aws-gpt-6.1-sol", agentAccount, "model:" + agentAccount + ".openai.gpt-6.1-sol:" + agentCiphertext},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := agentCheck(t, test.account, codexRequest(test.model, "Find the number.", message(test.content)))
			if !errors.As(err, new(catalog.OtherAccountError)) {
				t.Fatalf("error = %v, want the refusal of another account's", err)
			}
			const path = "input[5].content[0].encrypted_content"
			if refusal, want := catalog.PublicError(err), path+" is not a message that this deployment's provider account returned. Send it back unchanged with the credential that returned it."; refusal.StatusCode != 400 || refusal.Param != path || refusal.Message != want {
				t.Fatalf("refusal = %+v", refusal)
			}
		})
	}
}

// A key can hold credentials of several providers, and one AWS account runs a model in several
// deployments that do not read each other's ciphertext. A request with a message to an agent or a
// compaction goes to the deployment that wrote it, whatever its policies prefer among the rest.
func TestCiphertextChoosesItsDeployment(t *testing.T) {
	binding := azureTestBinding()
	binding.ModelName, binding.ModelVersion = "gpt-6.1-sol", "2026-09-29"
	available := map[string][]int{}
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{}}
	for provider, credential := range map[string]billing.CachedCredential{
		"openai": {},
		"azure":  {Bindings: []billing.AzureCredentialBinding{{AzureBinding: binding}}},
		"aws":    {Target: &billing.CloudTarget{Hosting: []string{"amazon"}, Region: "us-east-1"}},
	} {
		credential.ID, credential.EncryptedSecret = provider+"-credential", "sealed"
		snapshot.Credentials[provider] = []billing.CredentialSelection{{Mode: "stored", Credential: &credential}}
		available[provider] = []int{0}
	}
	resolve := func(model, item, document string) (*catalog.ResolvedRequest, error) {
		return catalog.ResolveRequest(catalog.RequestInput{
			Method: "POST", Path: "/v1/responses", AvailableCredentials: available, Policy: organizationPolicy(t, document),
			CredentialTarget: CredentialTarget(snapshot), CredentialAccount: CredentialAccount(snapshot),
			Body: []byte(`{"model":"` + model + `","input":[{"role":"user","content":"hi"}` + item + `]}`),
		})
	}
	const byID = `{"routing":{"sort":[{"by":"deployment.id"}],"fallbacks":2}}`
	items := map[string]string{
		"message":    `{"type":"agent_message","author":"/root","recipient":"/root/worker","content":[{"type":"encrypted_content","encrypted_content":"%s"}]}`,
		"compaction": `{"type":"compaction","encrypted_content":"%s"}`,
	}
	for _, id := range []string{"openai-gpt-6.1-sol", "azure-gpt-6.1-sol", "aws-gpt-6.1-sol", "aws-gpt-6.1-sol-us", "aws-gpt-6.1-sol-us-east-1"} {
		writer, err := resolve("deployment:"+id, "", `{}`)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		BindAccount(snapshot, writer)
		for kind, item := range items {
			item = "," + fmt.Sprintf(item, writer.BindCiphertext(agentCiphertext))
			resolution, err := resolve("gpt-6.1-sol", item, byID)
			if err != nil {
				t.Fatalf("%s of %s: %v", kind, id, err)
			}
			if resolution.Deployment.ID != id {
				t.Errorf("%s of %s goes to %s", kind, id, resolution.Deployment.ID)
			}
			BindAccount(snapshot, resolution)
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Errorf("%s of %s: %v", kind, id, err)
			}
			// No other deployment reads it, so a failure ends the request.
			if next, err := resolution.NextPair(errors.New("failed"), catalog.DeploymentFailure); next != nil {
				t.Errorf("%s of %s goes on to %s, %v", kind, id, next.Deployment.ID, err)
			}
			// A policy that excludes the writer is why nothing serves the request.
			_, err = resolve("gpt-6.1-sol", item, `{"routing":{"filter":"deployment.id != '`+id+`'","sort":[{"by":"deployment.id"}]}}`)
			if refusal := catalog.PublicError(err); err == nil || refusal.Code != catalog.ErrModelUnavailable.Code || refusal.RefusedBy == (billing.RefusedBy{}) {
				t.Errorf("%s of %s without it: %+v", kind, id, refusal)
			}
		}
	}
}

// A redaction whose pattern matches every long word leaves the ciphertext of a message as it is: in the
// parent's reply, whole or streamed, and in the request of the agent that gets it. Around it, the
// provider gets placeholders and the client its own values.
func TestARedactionLeavesTheMessagesToAgents(t *testing.T) {
	config := organizationPolicy(t, `{"plugins":{"redaction":{"presets":["email_address"],"action":"restore"}},"rules":{"tokens":{"plugins":{"redaction":{"customPattern":"[A-Za-z0-9_=:-]{32,}","parts":["user","assistant","toolResults","response"]}}}}}`)
	request := func(body string) (*State, string) {
		t.Helper()
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body), Policy: config})
		if err != nil {
			t.Fatal(err)
		}
		resolution.SetAccountTag(agentAccount)
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		if err := errors.Join(state.Adapter.ValidateRequest(state), state.Adapter.SanitizeRequest(state)); err != nil {
			t.Fatal(err)
		}
		ctx := testCallContext(t, state)
		ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
		sent, err := resolution.ToBifrost(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := PrepareProviderRequest(ctx, state, sent); err != nil {
			t.Fatal(err)
		}
		return state, string(preparedProviderBody(t, ctx))
	}
	const token = "sk_live_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	whole, body := agentExchange(t, "openai", "a marked argument")
	streamed, _ := agentExchange(t, "openai", "a marked argument in a stream")
	body = setJSON(t, body, "input", `[{"role":"user","content":"Ask a helper to write to a@corp.io with `+token+`."}]`)
	for name, reply := range map[string]func(*State) *schemas.ResponsesMessage{
		"a whole reply": func(state *State) *schemas.ResponsesMessage {
			reply := whole.responsesReply(t)
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			changed, err := NewReplyRedaction(state, nil).Response(marshalled(t, reply))
			if err != nil {
				t.Fatal(err)
			}
			var read schemas.BifrostResponsesResponse
			if err := json.Unmarshal(changed, &read); err != nil {
				t.Fatal(err)
			}
			return &read.Output[0]
		},
		"a stream": func(state *State) (item *schemas.ResponsesMessage) {
			redaction := NewReplyRedaction(state, nil)
			for _, event := range streamed.responsesStream(t) {
				chunk := &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					t.Fatal(err)
				}
				if _, err := redaction.Add([]*schemas.BifrostStreamChunk{chunk}); err != nil {
					t.Fatal(err)
				}
				changed, err := redaction.Event(event, marshalled(t, event))
				if err != nil {
					t.Fatal(err)
				}
				if event.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone && !strings.Contains(string(changed), "openai:"+agentAccount+":gAAAA") {
					t.Errorf("the arguments end as %s", changed)
				}
				if event.Type == schemas.ResponsesStreamResponseTypeCompleted {
					var read schemas.BifrostResponsesStreamResponse
					if err := json.Unmarshal(changed, &read); err != nil {
						t.Fatal(err)
					}
					item = &read.Response.Output[0]
				}
			}
			return item
		},
	} {
		parent, sent := request(body)
		if task := gjson.Get(sent, "input.0.content").String(); task != "Ask a helper to write to <EMAIL_ADDRESS_1> with <CUSTOM_PII>." {
			t.Fatalf("%s: the provider gets %s", name, task)
		}
		call := reply(parent)
		message := recordedMessage(t, strings.Replace(*call.Arguments, "openai:"+agentAccount+":", "", 1))
		if !strings.Contains(*call.Arguments, `"openai:`+agentAccount+":"+message+`"`) {
			t.Fatalf("%s: the client gets the arguments %s", name, *call.Arguments)
		}
		// The provider takes any text in an earlier call, so a rule reads its arguments as text.
		_, again := request(setJSON(t, body, "input", `[{"role":"user","content":"Go on."},`+string(marshalled(t, call))+`,{"type":"function_call_output","call_id":"`+*call.CallID+`","output":"started"}]`))
		if got := gjson.Get(gjson.Get(again, "input.1.arguments").String(), "message").String(); got != "<CUSTOM_PII>" {
			t.Errorf("%s: the earlier call goes back with the message %s", name, got)
		}
		helper, task := request(setJSON(t, body, "input", `[{"type":"agent_message","author":"/root","recipient":"/root/worker","content":[{"type":"input_text","text":"From b@corp.io with `+token+`."},{"type":"encrypted_content","encrypted_content":"openai:`+agentAccount+":"+message+`"}]}]`))
		if got := gjson.Get(task, "input.0.content.1.encrypted_content").String(); got != message {
			t.Errorf("%s: the helper gets the message %s, want %s", name, got, message)
		}
		text := gjson.Get(task, "input.0.content.0.text").String()
		if strings.Contains(text, "corp.io") || strings.Contains(text, token) {
			t.Errorf("%s: the helper gets the text %q", name, text)
		}
		placeholder := text[strings.IndexByte(text, '<') : strings.IndexByte(text, '>')+1]
		changed, err := NewReplyRedaction(helper, nil).Response([]byte(`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"` + placeholder + ` asked."}]}]}`))
		if err != nil || gjson.GetBytes(changed, "output.0.content.0.text").String() != "b@corp.io asked." {
			t.Errorf("%s: the helper answers %s, %v", name, changed, err)
		}
	}
}

// An earlier call goes out without the binding of its ciphertext, whatever the account and the model,
// because the provider takes any text there. The gateway removes no other text.
func TestEarlierCallsLoseOnlyTheirBindings(t *testing.T) {
	for _, test := range []struct{ name, arguments, want string }{
		{"another account's", `{"message":"openai:acct-of-somebody:` + agentCiphertext + `"}`, `{"message":"` + agentCiphertext + `"}`},
		{"Bedrock's", `{"message":"model:` + agentAccount + `.global.openai.gpt-6.1-sol:` + agentCiphertext + `"}`, `{"message":"` + agentCiphertext + `"}`},
		{"white space and another member", `{ "message" : "openai:` + agentAccount + `:` + agentCiphertext + `", "task_name":"a\u0062" }`, `{ "message" : "` + agentCiphertext + `", "task_name":"a\u0062" }`},
		{"two messages", `{"message":"openai:` + agentAccount + `:` + agentCiphertext + `","note":"openai:` + agentAccount + `:` + agentCiphertext + `"}`, `{"message":"` + agentCiphertext + `","note":"` + agentCiphertext + `"}`},
		{"a short word", `{"message":"openai:` + agentAccount + `:gAAAA"}`, ""},
		{"a sentence", `{"message":"openai:` + agentAccount + `:` + strings.Repeat("Find the number. ", 8) + `"}`, ""},
		{"another prefix", `{"message":"gemini:` + agentAccount + `:` + agentCiphertext + `"}`, ""},
		{"a tag of another length", `{"message":"openai:acct:` + agentCiphertext + `"}`, ""},
		{"text around it", `{"message":"Send openai:` + agentAccount + `:` + agentCiphertext + `"}`, ""},
		{"an array", `["openai:` + agentAccount + `:` + agentCiphertext + `"]`, `["` + agentCiphertext + `"]`},
		{"no JSON", `{"message":"openai:` + agentAccount + `:` + agentCiphertext, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			models := []string{"provider:openai gpt-6.1-sol", "chutes-glm-5.2"}
			if !gjson.Valid(test.arguments) || !gjson.Parse(test.arguments).IsObject() {
				models = models[:1] // An open model gets such arguments inside an object.
			}
			for _, model := range models {
				request := codexRequest(model, "", codexReport)
				quoted, err := json.Marshal(test.arguments)
				if err != nil {
					t.Fatal(err)
				}
				request = setJSON(t, request, "input.2.arguments", string(quoted))
				request = setJSON(t, request, "input.2.encrypted_function_args", `["message"]`)
				body := agentBody(t, request)
				call := gjson.Get(body, `input.#(type=="function_call")`)
				if !call.Exists() {
					call = gjson.Get(body, `messages.#(role=="assistant").tool_calls.0.function`)
				}
				want := test.want
				if want == "" {
					want = test.arguments
				}
				if got := call.Get("arguments").String(); got != want || call.Get("encrypted_function_args").Exists() {
					t.Errorf("%s gets %s, want the arguments %s", model, call.Raw, want)
				}
			}
		})
	}
}

// agentCall is a call that starts a helper with a message, as a model writes it.
func agentCall(arguments string) *schemas.ResponsesMessage {
	return &schemas.ResponsesMessage{
		ID: schemas.Ptr("fc_1"), Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), Status: schemas.Ptr("completed"),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{
			CallID: schemas.Ptr("call_1"), Name: schemas.Ptr("spawn_agent"), Namespace: schemas.Ptr("collaboration"), Arguments: &arguments,
		},
	}
}

// Only a long word in a parameter that the schema marks is ciphertext. Any other text stays as the model
// wrote it, and the list of the encrypted arguments is empty then, without which Codex would hand the
// text to its helper as ciphertext.
func TestArgumentsThatAreNoCiphertextStayText(t *testing.T) {
	bound := "openai:" + agentAccount + ":" + agentCiphertext
	for _, test := range []struct{ name, arguments, want, names string }{
		{"a sentence", `{"task_name":"worker","message":"Find the number."}`, "", `[]`},
		{"a long sentence", `{"message":"` + strings.Repeat("Find the number. ", 8) + `"}`, "", `[]`},
		{"a short word", `{"message":"` + agentCiphertext[:63] + `"}`, "", `[]`},
		{"a long word", `{"message":"` + agentCiphertext[:64] + `"}`, `{"message":"openai:` + agentAccount + ":" + agentCiphertext[:64] + `"}`, `["message"]`},
		{"an escape", `{"message":"` + agentCiphertext + `\n"}`, "", `[]`},
		{"letters of another script", `{"message":"` + strings.Repeat("é", 64) + `"}`, "", `[]`},
		{"another parameter", `{"task_name":"` + agentCiphertext + `","message":"Find it."}`, "", `[]`},
		{"no string", `{"message":["` + agentCiphertext + `"]}`, "", `[]`},
		{"no JSON", `{"message":"` + agentCiphertext, "", `[]`},
		{"an array", `["` + agentCiphertext + `"]`, "", `[]`},
		{"white space", " {\n\t\"message\" : \"" + agentCiphertext + "\" } ", " {\n\t\"message\" : \"" + bound + "\" } ", `["message"]`},
		{"the same key twice", `{"message":"` + agentCiphertext + `","message":"` + agentCiphertext + `"}`, `{"message":"` + bound + `","message":"` + bound + `"}`, `["message"]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := agentState(t, codexRequest("provider:openai gpt-6.1-sol", "Find the number.", codexReport))
			call := agentCall(test.arguments)
			got := marshalled(t, bindCiphertext(state, call))
			want := test.want
			if want == "" {
				want = test.arguments
			}
			if arguments := gjson.GetBytes(got, "arguments").String(); arguments != want {
				t.Errorf("arguments = %s, want %s", arguments, want)
			}
			if names := gjson.GetBytes(got, "encrypted_function_args").Raw; names != test.names {
				t.Errorf("encrypted_function_args = %s, want %s", names, test.names)
			}
			if *call.Arguments != test.arguments || call.EncryptedFunctionArgs != nil {
				t.Errorf("the provider's item changed: %s", marshalled(t, call))
			}
		})
	}
	t.Run("a function without a marked parameter", func(t *testing.T) {
		state := agentState(t, codexRequest("provider:openai gpt-6.1-sol", "Find the number.", codexReport))
		call := agentCall(`{"message":"` + agentCiphertext + `"}`)
		call.Name = schemas.Ptr("wait_agent")
		if got := bindCiphertext(state, call); got != call {
			t.Fatalf("the call became %s", marshalled(t, got))
		}
	})
}

// A model that does not encrypt writes its message to an agent as text, whatever the schema says, and
// the reply names no encrypted argument, so that Codex gives its helper the text. The client can send the
// item back unchanged.
func TestOtherModelsWriteTheirMessagesInText(t *testing.T) {
	const message = `{"task_name":"worker","message":"Find the number."}`
	check := func(t *testing.T, model string, item *schemas.ResponsesMessage) {
		t.Helper()
		got := string(marshalled(t, item))
		if gjson.Get(got, "namespace").String() != "collaboration" || gjson.Get(got, "name").String() != "spawn_agent" ||
			gjson.Get(got, "arguments").String() != message || gjson.Get(got, "encrypted_function_args").Raw != `[]` {
			t.Fatalf("the client gets %s", got)
		}
		next := codexRequest(model, "", `{"type":"function_call_output","call_id":`+gjson.Get(got, "call_id").Raw+`,"output":"done"}`)
		if body := agentBody(t, setJSON(t, next, "input.2", got)); strings.Contains(body, "encrypted_function_args") || !strings.Contains(body, "Find the number.") {
			t.Fatalf("the item goes back in %s", body)
		}
	}
	// The name of the function on an interface without namespaces.
	const spawn = "collaboration__spawn_agent"
	const chat = "chutes-glm-5.2"
	t.Run("Chat Completions", func(t *testing.T) {
		state := bridgedState(t, setJSON(t, codexRequest(chat, "", codexReport), "stream", "false"))
		reply := ingestBridgedReply(t, state, bridgedChatReply(state, "tool_calls", &schemas.ChatMessage{
			Role: schemas.ChatMessageRoleAssistant,
			ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{{
				ID: schemas.Ptr("call_1"), Type: schemas.Ptr("function"),
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr(spawn), Arguments: message},
			}}},
		}))
		check(t, chat, &reply.Output[0])
	})
	t.Run("a Chat Completions stream", func(t *testing.T) {
		s := newBridgedStream(t, codexRequest(chat, "", codexReport))
		s.send(callDelta(0, "call_1", spawn, message[:20]), "", false)
		s.send(callDelta(0, "", "", message[20:]), "", false)
		s.send(schemas.ChatStreamResponseChoiceDelta{}, "tool_calls", true)
		checked := 0
		for _, event := range s.events {
			switch event.Type {
			case schemas.ResponsesStreamResponseTypeOutputItemDone:
				check(t, chat, event.Item)
				checked++
			case schemas.ResponsesStreamResponseTypeCompleted:
				check(t, chat, &event.Response.Output[0])
				checked++
			}
		}
		if checked != 2 {
			t.Fatalf("the events are %s", s.types())
		}
	})
	const claude = "anthropic-claude-sonnet-4-6"
	for name, stream := range map[string]string{"Claude": "false", "a Claude stream": "true"} {
		t.Run(name, func(t *testing.T) {
			request := setJSON(t, codexRequest(claude, "", codexReport), "stream", stream)
			for _, item := range claudeAgentCalls(t, request, spawn, message) {
				check(t, claude, item)
			}
			// Core lists the encrypted arguments of every call in a namespace, also where the function marks
			// none, and the client sends that item back too.
			const timeout = `{"timeout_ms":10000}`
			for _, item := range claudeAgentCalls(t, request, "collaboration__wait_agent", timeout) {
				got := string(marshalled(t, item))
				if gjson.Get(got, "name").String() != "wait_agent" || gjson.Get(got, "arguments").String() != timeout {
					t.Fatalf("the client gets %s", got)
				}
				next := codexRequest(claude, "", `{"type":"function_call_output","call_id":`+gjson.Get(got, "call_id").Raw+`,"output":"done"}`)
				if _, err := agentCheck(t, agentAccount, setJSON(t, next, "input.2", got)); err != nil {
					t.Fatalf("the client's own item is refused: %v", err)
				}
			}
		})
	}
}

// claudeAgentCalls runs a request to Claude, which answers with one call of a function, whole or streamed,
// and returns the call from each place of the reply that holds it whole.
func claudeAgentCalls(t *testing.T, client, name, input string) []*schemas.ResponsesMessage {
	t.Helper()
	const start = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":`
	const usage = `"usage":{"input_tokens":10,"output_tokens":5}}`
	streaming := gjson.Get(client, "stream").Bool()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if body, _ := io.ReadAll(request.Body); gjson.GetBytes(body, `tools.#(name=="`+name+`")`).Raw == "" {
			t.Errorf("Claude gets no tool %s: %s", name, body)
		}
		if !streaming {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, start+`[{"type":"tool_use","id":"toolu_1","name":"`+name+`","input":`+input+`}],"stop_reason":"tool_use","stop_sequence":null,`+usage)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		part, _ := json.Marshal(input)
		for _, event := range []string{
			`{"type":"message_start","message":` + start + `[],"stop_reason":null,"stop_sequence":null,` + usage + `}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"` + name + `","input":{}}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":` + string(part) + `}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":5}}`,
			`{"type":"message_stop"}`,
		} {
			_, _ = io.WriteString(w, "event: "+gjson.Get(event, "type").String()+"\ndata: "+event+"\n\n")
		}
	}))
	t.Cleanup(server.Close)
	implementation, err := newCoreProvider(schemas.Anthropic, schemas.Anthropic, server.URL, &providerTransport{newProviderClients(nil, false, true)})
	if err != nil {
		t.Fatal(err)
	}
	gateway := providers{schemas.Anthropic: {implementation, schemas.Key{Value: literalSecret("test-key")}}}
	state := agentState(t, client)
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	if !streaming {
		response, failure := gateway.Call(ctx, request)
		if failure != nil {
			t.Fatalf("call: %+v", failure.Error)
		}
		if err := state.Adapter.IngestResponse(state, response, nil); err != nil {
			t.Fatal(err)
		}
		return []*schemas.ResponsesMessage{&response.ResponsesResponse.Output[0]}
	}
	stream, failure := gateway.Stream(ctx, request)
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	var calls []*schemas.ResponsesMessage
	for _, chunk := range streamChunks(t, stream) {
		event := chunk.BifrostResponsesStreamResponse
		if err := state.Adapter.IngestChunk(state, chunk); err != nil {
			t.Fatalf("%s: %v", event.Type, err)
		}
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			calls = append(calls, event.Item)
		case schemas.ResponsesStreamResponseTypeCompleted:
			calls = append(calls, &event.Response.Output[0])
		}
	}
	if len(calls) != 2 {
		t.Fatalf("the stream holds the call %d times", len(calls))
	}
	return calls
}

// A provider can send a value whole when it ends, but then the item must hold the same value, and a value
// that came in deltas must be theirs.
func TestAValueThatEndsWholeMustBeTheItems(t *testing.T) {
	recorded, request := agentExchange(t, "openai", "a marked argument in a stream")
	replay := func(change func(event map[string]any)) error {
		events := slices.Clone(recorded.Response.Events)
		for index, data := range events {
			var event map[string]any
			if err := json.Unmarshal(data, &event); err != nil {
				t.Fatal(err)
			}
			change(event)
			events[index] = marshalled(t, event)
		}
		changed := recorded
		changed.Response.Events = events
		return replayLocalToolStream(agentState(t, request), changed.responsesStream(t))
	}
	if err := replay(func(map[string]any) {}); err != nil {
		t.Fatalf("the recorded stream: %v", err)
	}
	for name, change := range map[string]func(event map[string]any){
		"another value at the end": func(event map[string]any) {
			if event["type"] == "response.function_call_arguments.done" {
				event["arguments"] = `{"task_name":"other","message":"Another."}`
			}
		},
		"no value at the end": func(event map[string]any) {
			if event["type"] == "response.function_call_arguments.done" {
				delete(event, "arguments")
			}
		},
		"an empty value at the end": func(event map[string]any) {
			if event["type"] == "response.function_call_arguments.done" {
				event["arguments"] = ""
			}
		},
	} {
		if err := replay(change); !errors.Is(err, ErrProviderResponseMalformed) {
			t.Errorf("%s: error = %v, want malformed provider response", name, err)
		}
	}
}

// The gateway checks the form of an agent's message, because another model gets it as a user's message.
func TestAgentMessageChecks(t *testing.T) {
	const openAI, claude = "provider:openai gpt-6.1-sol", "anthropic-claude-sonnet-4-6"
	request := func(model, item string) string {
		return `{"model":"` + model + `","input":[{"role":"user","content":"hi"},` + item + `]}`
	}
	text := `"content":[{"type":"input_text","text":"hi"}]`
	for _, test := range []struct{ name, model, item, want string }{
		{"no names", openAI, `{"type":"agent_message",` + text + `}`, ""},
		{"null names", openAI, `{"type":"agent_message","author":null,"recipient":null,` + text + `}`, ""},
		{"no names, for Claude", claude, `{"type":"agent_message",` + text + `}`, ""},
		{"an empty text", openAI, `{"type":"agent_message","content":[{"type":"input_text","text":""}]}`, ""},
		{"a blank text, for Claude", claude, `{"type":"agent_message","content":[{"type":"input_text","text":" "}]}`, "input[1].content must contain text or an attachment for Claude"},
		{"no content", openAI, `{"type":"agent_message"}`, "input[1].content must be a non-empty array of content parts"},
		{"content in text", openAI, `{"type":"agent_message","content":"hi"}`, "input[1].content must be a non-empty array of content parts"},
		{"empty content", openAI, `{"type":"agent_message","content":[]}`, "input[1].content must be a non-empty array of content parts"},
		{"a part that is no object", openAI, `{"type":"agent_message","content":["hi"]}`, "input[1].content[0] has an invalid type or value"},
		{"an image", openAI, `{"type":"agent_message","content":[{"type":"input_image","image_url":"data:image/png;base64,AA=="}]}`, "input[1].content[0].type must be input_text or encrypted_content"},
		{"a part without text", openAI, `{"type":"agent_message","content":[{"type":"input_text"}]}`, "input[1].content[0].text must be a string"},
		{"a part with another key", openAI, `{"type":"agent_message","content":[{"type":"input_text","text":"hi","detail":"low"}]}`, "input[1].content[0].detail is not supported"},
		{"ciphertext with another key", openAI, `{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"a","text":"hi"}]}`, "input[1].content[0].text is not supported"},
		{"no ciphertext", openAI, `{"type":"agent_message","content":[{"type":"encrypted_content"}]}`, "input[1].content[0].encrypted_content"},
		{"a name that is no string", openAI, `{"type":"agent_message","author":1,` + text + `}`, "input[1].author must be a string"},
		{"another key", openAI, `{"type":"agent_message","agent":"/root",` + text + `}`, "input[1].agent is not supported"},
		{"an ID that is no string", openAI, `{"type":"agent_message","id":1,` + text + `}`, "input[1].id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := agentCheck(t, agentAccount, request(test.model, test.item))
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// A client sends the list of a call's encrypted arguments back as it got it. The gateway refuses another
// type, and the list where no reply holds it: on a custom call.
func TestEncryptedFunctionArgsInARequest(t *testing.T) {
	const tools = `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}},{"type":"custom","name":"run"}]`
	request := func(call string) string {
		return `{"model":"provider:openai gpt-6.1-sol","input":[{"role":"user","content":"hi"},` + call + `],` + tools + `}`
	}
	function := func(names string) string {
		return `{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}","encrypted_function_args":` + names + `},{"type":"function_call_output","call_id":"call_1","output":"1"}`
	}
	for names, valid := range map[string]bool{`[]`: true, `["message"]`: true, `null`: true, `"message"`: false, `[1]`: false, `{}`: false} {
		_, err := agentCheck(t, agentAccount, request(function(names)))
		if valid && err != nil || !valid && (err == nil || !strings.Contains(err.Error(), "has an invalid type or value")) {
			t.Errorf("%s: error = %v", names, err)
		}
	}
	custom := `{"type":"custom_tool_call","call_id":"call_1","name":"run","input":"a","encrypted_function_args":[]},{"type":"custom_tool_call_output","call_id":"call_1","output":"1"}`
	if _, err := agentCheck(t, agentAccount, request(custom)); err == nil || !strings.Contains(err.Error(), "input[1].encrypted_function_args is not supported") {
		t.Errorf("a custom call: error = %v", err)
	}
}

// Claude runs a call of its own tool that waits for the client's results only while its turn goes on. A
// message to an agent starts a turn as a user's does, so the call is lost, and Claude gets the message
// after the results of the client's tools.
func TestAnAgentMessageEndsTheTurn(t *testing.T) {
	catalogtest.UseFallback(t)
	const turn = `{"role":"user","content":"hi"},{"type":"function_call","call_id":"toolu_1","name":"look","arguments":"{}"},` +
		`{"type":"web_search_call","id":"srvtoolu_1","status":"in_progress","action":{"type":"search","query":"Paris"}},{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}`
	const message = `{"type":"agent_message","author":"/root/worker","recipient":"/root","content":[{"type":"input_text","text":"It is 18 C."}]}`
	body := func(items string) string {
		return `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":64,"tools":[{"type":"web_search_20250305"},{"type":"function","name":"look","parameters":{"type":"object"}}],"input":[` + items + `]}`
	}
	for name, test := range map[string]struct {
		items, last string
		waits       int
	}{
		"the results alone":        {turn, "18 C", 1},
		"a message after them":     {turn + "," + message, "It is 18 C.", 0},
		"a user's text after them": {turn + `,{"role":"user","content":"It is 18 C."}`, "It is 18 C.", 0},
	} {
		fields, _, state := providerBody(t, "/v1/responses", body(test.items))
		if waiting := state.Resolution.WaitingCalls(); len(waiting) != test.waits {
			t.Errorf("%s: the calls %v wait, want %d", name, waiting, test.waits)
		}
		messages := gjson.ParseBytes(fields["messages"]).Array()
		last := messages[len(messages)-1]
		if searches := strings.Count(string(fields["messages"]), `"server_tool_use"`); searches != test.waits || last.Get("role").String() != "user" || !strings.HasSuffix(last.Get("content.@reverse.0").Raw, test.last+`"}`) && test.waits == 0 {
			t.Errorf("%s: Claude gets %s", name, fields["messages"])
		}
	}
}
