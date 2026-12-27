package stogas

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	bedrockprovider "github.com/maximhq/bifrost/core/providers/bedrock"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// providerExchange is one request that a provider received and the reply that it gave, recorded
// from the provider itself. A request names only the headers that select what the provider runs,
// beside the credential and content type. A stream's reply holds the data of its events in order.
type providerExchange struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Request  struct {
		Path    string            `json:"path"`
		Body    json.RawMessage   `json:"body"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
	Response struct {
		Status int               `json:"status"`
		Body   json.RawMessage   `json:"body"`
		Events []json.RawMessage `json:"events"`
	} `json:"response"`
}

// providerCapture reads testdata/provider/<id>.json, which holds what its exchanges show, the day
// they were recorded and the exchanges by name. A test replays them instead of a reply written by
// hand, so that it checks the gateway against what the provider sent and took.
func providerCapture(t *testing.T, id string) map[string]providerExchange {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "provider", filepath.FromSlash(id)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Shows     string             `json:"shows"`
		Recorded  string             `json:"recorded"`
		Exchanges []providerExchange `json:"exchanges"`
	}
	if err := json.Unmarshal(data, &capture); err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	if capture.Shows == "" || capture.Recorded == "" || len(capture.Exchanges) == 0 {
		t.Fatalf("%s needs what it shows, its date and an exchange", id)
	}
	exchanges := make(map[string]providerExchange, len(capture.Exchanges))
	for _, exchange := range capture.Exchanges {
		if _, repeated := exchanges[exchange.Name]; repeated || exchange.Name == "" {
			t.Fatalf("%s: exchange names must be unique, got %q twice or empty", id, exchange.Name)
		}
		exchanges[exchange.Name] = exchange
	}
	return exchanges
}

// exchange returns the named exchange of a capture.
func exchange(t *testing.T, exchanges map[string]providerExchange, name string) providerExchange {
	t.Helper()
	found, ok := exchanges[name]
	if !ok {
		t.Fatalf("the capture has no exchange %q", name)
	}
	return found
}

// model is the model that a recorded request names, Gemini's in the path and any other in the body.
func (e providerExchange) model(t *testing.T) string {
	t.Helper()
	if _, named, inPath := strings.Cut(e.Request.Path, "/models/"); inPath {
		model, _, _ := strings.Cut(named, ":")
		return model
	}
	var request struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(e.Request.Body, &request); err != nil {
		t.Fatalf("%s: %v", e.Name, err)
	}
	return request.Model
}

// responsesReply decodes a recorded Responses reply as core decodes it.
func (e providerExchange) responsesReply(t *testing.T) *schemas.BifrostResponsesResponse {
	t.Helper()
	response := &schemas.BifrostResponsesResponse{}
	if err := sonic.Unmarshal(e.Response.Body, response); err != nil {
		t.Fatalf("%s: %v", e.Name, err)
	}
	return response
}

// responsesStream decodes the events of a recorded Responses stream as core decodes each one.
func (e providerExchange) responsesStream(t *testing.T) []*schemas.BifrostResponsesStreamResponse {
	t.Helper()
	events := make([]*schemas.BifrostResponsesStreamResponse, 0, len(e.Response.Events))
	for _, data := range e.Response.Events {
		event := &schemas.BifrostResponsesStreamResponse{}
		if err := sonic.Unmarshal(data, event); err != nil {
			*event = schemas.BifrostResponsesStreamResponse{}
			if err := schemas.UnmarshalResponsesStreamObjectDelta(data, event); err != nil {
				t.Fatalf("%s: decode %s: %v", e.Name, data, err)
			}
		}
		events = append(events, event)
	}
	return events
}

// providerCaptures reads every recorded file, by its path below testdata/provider without the
// extension.
func providerCaptures(t *testing.T) map[string]map[string]providerExchange {
	t.Helper()
	root := filepath.Join("testdata", "provider")
	captures := make(map[string]map[string]providerExchange)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		id, json := strings.CutSuffix(filepath.ToSlash(relative), ".json")
		if !json {
			t.Errorf("%s is not a capture", path)
			return nil
		}
		captures[id] = providerCapture(t, id)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(captures) == 0 {
		t.Fatal("no provider captures")
	}
	return captures
}

// refusal is a recorded error as the gateway reads it when its call returns.
func (e providerExchange) refusal() *schemas.BifrostError {
	failure := &schemas.BifrostError{ExtraFields: schemas.BifrostErrorExtraFields{RawResponse: e.Response.Body}}
	outcome.Read(failure, outcome.Head{Status: e.Response.Status})
	return failure
}

// TestEveryRecordedRefusalComesOutOfItsCallWhole serves each recorded error on the route that it
// came from, to a whole and to a streamed request. The failure of the call says what the reader finds
// in the recorded reply itself, so core loses no part of one on any path.
func TestEveryRecordedRefusalComesOutOfItsCallWhole(t *testing.T) {
	var recorded providerExchange
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(recorded.Response.Status)
		_, _ = w.Write(recorded.Response.Body)
	}))
	t.Cleanup(server.Close)
	type route struct{ name, api schemas.ModelProvider }
	routes := map[string]map[string]route{
		"/messages": {
			"anthropic": {schemas.Anthropic, schemas.Anthropic},
			"aws":       {catalog.ProviderAWS, schemas.Anthropic},
		},
		"/chat/completions": {
			"openai":       {schemas.OpenAI, schemas.OpenAI},
			"azure":        {schemas.Azure, schemas.Azure},
			"aws":          {catalog.CoreProviderAWSChatCompletions, schemas.OpenAI},
			"google-cloud": {catalog.CoreProviderGoogleCloudChatCompletions, schemas.OpenAI},
			"chutes":       {catalog.ProviderChutes, schemas.OpenAI},
		},
		"/responses": {
			"openai":       {schemas.OpenAI, schemas.OpenAI},
			"azure":        {schemas.Azure, schemas.Azure},
			"google-cloud": {catalog.CoreProviderGoogleCloudMetaResponses, schemas.OpenAI},
		},
		":generateContent": {
			"google-cloud":     {catalog.CoreProviderGoogleCloudGenerateContent, schemas.Gemini},
			"google-ai-studio": {catalog.ProviderGoogleAIStudio, schemas.Gemini},
		},
	}
	built := map[route]coreProvider{}
	transport := &providerTransport{newProviderClients(nil, false, true)}
	key := schemas.Key{Value: literalSecret("test-key"), AzureKeyConfig: &schemas.AzureKeyConfig{Endpoint: literalSecret(server.URL)}}
	served := 0
	for capture, exchanges := range providerCaptures(t) {
		for name, exchange := range exchanges {
			if exchange.Response.Status == http.StatusOK && !strings.Contains(string(exchange.Response.Body), `"object": "error"`) {
				continue
			}
			for end, providersOf := range routes {
				of, ok := providersOf[exchange.Provider]
				if !ok || !strings.HasSuffix(exchange.Request.Path, end) {
					continue
				}
				if built[of] == nil {
					implementation, err := newCoreProvider(of.name, of.api, server.URL, transport)
					if err != nil {
						t.Fatal(err)
					}
					built[of] = implementation
				}
				recorded = exchange
				want := exchange.refusal()
				for _, responses := range []bool{false, true} {
					// The clients of Claude's API reach it from both interfaces, and the others from their own.
					if end != "/messages" && responses != (end == "/responses") {
						continue
					}
					for _, streaming := range []bool{false, true} {
						gateway, request := providers{of.name: {built[of], key}}, testCall(of.name, "model", responses, streaming)
						var got *schemas.BifrostError
						if streaming {
							_, got = gateway.Stream(testCallContext(t, nil), request)
						} else {
							_, got = gateway.Call(testCallContext(t, nil), request)
						}
						served++
						if outcome.Of(got) != outcome.Of(want) || outcome.Code(got) != outcome.Code(want) || got.IsBifrostError ||
							!reflect.DeepEqual(got.StatusCode, want.StatusCode) || got.Error.Message != want.Error.Message ||
							!reflect.DeepEqual(got.Error.Type, want.Error.Type) || !reflect.DeepEqual(got.Error.Param, want.Error.Param) {
							t.Errorf("%s: %s, responses=%t, streaming=%t: %s %+v, want %s %+v", capture, name, responses, streaming,
								outcome.Of(got), got, outcome.Of(want), want.Error)
						}
					}
				}
			}
		}
	}
	if served < 1000 {
		t.Fatalf("served %d refusals", served)
	}
}

// TestRecordedReasoningStreamKeepsEachEventsEncryptedReasoning replays a recorded OpenAI stream,
// which carries an item's encrypted reasoning in response.output_item.done and again in
// response.completed. The gateway returns each event's own value bound to the account, so a client
// can send back either one, whether or not OpenAI encrypts the two apart.
func TestRecordedReasoningStreamKeepsEachEventsEncryptedReasoning(t *testing.T) {
	stream := exchange(t, providerCapture(t, "openai/encrypted-reasoning-stream"), "stream")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(stream.Request.Body, &fields); err != nil {
		t.Fatal(err)
	}
	fields["model"] = json.RawMessage(`"provider:openai gpt-6-luna"`)
	body, _ := json.Marshal(fields)
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: body})
	if err != nil {
		t.Fatal(err)
	}
	state := testPair(resolution)
	if err := ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	// encrypted returns the event's encrypted reasoning, which ingesting the event replaces.
	encrypted := func(event *schemas.BifrostResponsesStreamResponse) *string {
		if event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone && event.Item != nil && event.Item.ResponsesReasoning != nil {
			return event.Item.ResponsesReasoning.EncryptedContent
		}
		if event.Type == schemas.ResponsesStreamResponseTypeCompleted {
			for _, item := range event.Response.Output {
				if item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
					return item.ResponsesReasoning.EncryptedContent
				}
			}
		}
		return nil
	}
	values := 0
	for _, event := range stream.responsesStream(t) {
		sent := encrypted(event)
		if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}); err != nil {
			t.Fatalf("recorded %s event refused: %v", event.Type, err)
		}
		if sent == nil {
			continue
		}
		values++
		if returned := encrypted(event); returned == nil || *returned != boundReasoning(*sent) {
			t.Fatalf("%s returned %v, want OpenAI's value bound to the account", event.Type, returned)
		}
	}
	if values != 2 {
		t.Fatalf("stream carried encrypted reasoning in %d events, want response.output_item.done and response.completed", values)
	}
}

// TestToolChoiceNoneReachesOnlyDeploymentsThatHoldTheModelToIt replays the recorded questions that
// need get_weather under tool_choice none, fresh and after an earlier call (captures
// aws/chat-completions-tool-choice-none, azure/other-model-formats-tool-choice-none,
// chutes/tool-choice-none, google-ai-studio/generate-content-tool-choice-none,
// google-cloud/generate-content-tool-choice-none, google-cloud/chat-completions-tool-choice-none,
// google-cloud/chat-completions-grok, google-cloud/chat-completions-grok-4 and
// google-cloud/responses-tools). The gateway sends tool_choice none with tools to each deployment of
// a model that answered thirty questions in text, fifteen of them after an earlier call, and refuses
// it before it holds funds for each one of a model that called the tool, wrote the call or answered
// fewer questions. Google holds no Gemini model to none on either of its APIs, nor an open model on
// Agent Platform, and Chutes does not hold most of its models to it, a different few in each run, so
// the gateway refuses it on these routes. Of the partner models on Agent Platform, Muse Spark 1.3,
// both Grok 4.20 models and Grok 4.7 answered every question in text, and Grok 4.6 called the tool.
func TestToolChoiceNoneReachesOnlyDeploymentsThatHoldTheModelToIt(t *testing.T) {
	catalogtest.UseFallback(t)
	// The catalog deployments of each recorded model on Bedrock and Azure: the profiles of every
	// geography, and the deployment types of the Azure deployment that the recording named, in its
	// version.
	deployments := map[string][]string{
		"global.moonshotai.kimi-k3":             {"aws-kimi-k3", "aws-kimi-k3-us", "aws-kimi-k3-in"},
		"global.moonshotai.kimi-k3.1":           {"aws-kimi-k3.1-pro", "aws-kimi-k3.1-pro-us", "aws-kimi-k3.1-pro-in"},
		"openai.gpt-oss-120b-1:0":               {"aws-gpt-oss-120b-us"},
		"deepseek.v3.2":                         {"aws-deepseek-v3.2-us"},
		"qwen.qwen3-32b-v1:0":                   {"aws-qwen3-32b-us"},
		"nvidia.nemotron-super-3-120b":          {"aws-nemotron-3-super-us"},
		"mistral.mistral-large-3-675b-instruct": {"aws-mistral-large-2512-us"},
		"deepseek-v4-flash":                     {"azure-deepseek-v4-flash-0423", "azure-deepseek-v4-flash-0423-eu", "azure-deepseek-v4-flash-0423-us"},
		"deepseek-v4-pro":                       {"azure-deepseek-v4-pro-0423", "azure-deepseek-v4-pro-0423-us"},
		"gpt-oss-120b":                          {"azure-gpt-oss-120b-v1", "azure-gpt-oss-120b-v1-us"},
		"grok-4.6":                              {"azure-grok-4.6-v1"},
		"grok-4.7":                              {"azure-grok-4.7-v1", "azure-grok-4.7-v1-us"},
		"kimi-k3.1-pro":                         {"azure-kimi-k3.1-pro"},
		"mistral-large-3":                       {"azure-mistral-large-2512-v1", "azure-mistral-large-2512-v1-eu", "azure-mistral-large-2512-v1-us"},
		"mistral-large-4":                       {"azure-mistral-large-4-v1", "azure-mistral-large-4-v1-eu", "azure-mistral-large-4-v1-us"},
		"mistral-medium-3-5":                    {"azure-mistral-medium-3-5-v1", "azure-mistral-medium-3-5-v1-eu", "azure-mistral-medium-3-5-v1-us"},
	}
	for model, deployment := range googleOpenModels {
		deployments[model] = []string{deployment}
	}
	for _, muse := range googleMuse {
		deployments[muse.model] = []string{muse.deployment}
	}
	for _, grok := range googleGrok {
		deployments[grok.model] = []string{grok.deployment}
	}
	// Grok 4.6 and 4.7 also run at the United States multi-region endpoint.
	for _, model := range []string{"xai/grok-4.6", "xai/grok-4.7"} {
		deployments[model] = append(deployments[model], deployments[model][0]+"-us")
	}
	held := map[string]bool{}
	leaked := map[string]int{}
	models := map[string]int{}
	for _, id := range []string{
		"aws/chat-completions-tool-choice-none", "azure/other-model-formats-tool-choice-none",
		"chutes/tool-choice-none", "google-ai-studio/generate-content-tool-choice-none", "google-cloud/generate-content-tool-choice-none",
		"google-cloud/chat-completions-tool-choice-none", "google-cloud/chat-completions-grok",
		"google-cloud/chat-completions-grok-4", "google-cloud/responses-tools",
	} {
		type answers struct {
			text, afterCall int
			leaked          bool
		}
		asked := map[string]*answers{}
		for _, took := range providerCapture(t, id) {
			// The captures of Meta's and Grok's models hold other requests too.
			if strings.Contains(took.Name, "without tools") || took.Response.Status != http.StatusOK ||
				id == "google-cloud/responses-tools" && !strings.Contains(took.Name, " none ") ||
				strings.HasPrefix(id, "google-cloud/chat-completions-grok") && !strings.Contains(took.Name, " tool_choice none, ") {
				continue
			}
			model := asked[took.model(t)]
			if model == nil {
				model = &answers{}
				asked[took.model(t)] = model
			}
			switch {
			case toolCallUnderNone(t, took):
				model.leaked = true
			case strings.Contains(took.Name, " after a call "):
				model.text++
				model.afterCall++
			default:
				model.text++
			}
		}
		for model, answers := range asked {
			// A model that wrote a call one time in ten would answer thirty questions in text about
			// one time in twenty-four.
			held[model] = !answers.leaked && answers.text >= 30 && answers.afterCall >= 15
			if answers.leaked {
				leaked[id]++
			}
		}
		models[id] = len(asked)
	}
	for _, google := range []string{
		"google-ai-studio/generate-content-tool-choice-none", "google-cloud/generate-content-tool-choice-none", "google-cloud/chat-completions-tool-choice-none",
	} {
		if leaked[google] != models[google] {
			t.Fatalf("%s: %d of %d models called the tool under none", google, leaked[google], models[google])
		}
	}
	if chutes := "chutes/tool-choice-none"; 2*leaked[chutes] <= models[chutes] {
		t.Fatalf("%d of %d Chutes models called the tool under none", leaked[chutes], models[chutes])
	}
	// GLM-5.2 answered in text in the recording and called the tool in another run.
	refused := []string{"google-cloud-gemini-3.8-flash", "google-cloud-gemini-3.8-flash-eu", "google-cloud-gemini-4-hydrogen",
		"google-ai-studio-gemini-3.1-flash-lite", "google-ai-studio-gemini-3.8-flash", "google-ai-studio-gemini-helium"}
	// A deployment that Stogas does not serve is refused before its tool choice is read.
	if catalogtest.FallbackServes(t, string(catalog.ProviderChutes)) {
		refused = append(refused, "chutes-glm-5.2", "chutes-glm-5.2-unknown-hosted")
	}
	for model, ids := range deployments {
		holds, recorded := held[model]
		if !recorded {
			t.Fatalf("no recorded question to %s", model)
		}
		if !holds {
			refused = append(refused, ids...)
			continue
		}
		for _, id := range ids {
			t.Run(id, func(t *testing.T) {
				resolution, err := catalog.ResolveRequest(toolChoiceNoneRequest(id))
				if err != nil || resolution.Deployment.ID != id {
					t.Fatalf("%s answered every question in text, and the gateway answered %v", model, err)
				}
				if choice := string(resolution.RawBody()["tool_choice"]); choice != `"none"` {
					t.Fatalf("the gateway sends tool_choice %s", choice)
				}
			})
		}
	}
	for _, id := range refused {
		t.Run(id, func(t *testing.T) {
			if _, err := catalog.ResolveRequest(toolChoiceNoneRequest(id)); err == nil ||
				err.Error() != "Deployment "+id+" can call a tool even when `tool_choice` is `none`. Leave out the tools, or choose another model." {
				t.Fatalf("the gateway answered %v", err)
			}
		})
	}
}

// toolChoiceNoneRequest is a Chat Completions request for a deployment with a tool under
// tool_choice none.
func toolChoiceNoneRequest(deployment string) catalog.RequestInput {
	body := `{"model":"deployment:` + deployment + `","messages":[{"role":"user","content":"What is the weather in Paris?"}],` +
		`"tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}],"tool_choice":"none"}`
	return catalog.RequestInput{Method: http.MethodPost, Path: "/v1/chat/completions", Body: []byte(body)}
}

// writtenCall matches a call to get_weather that a model writes into its answer, as it does where
// its provider parses no call: the name in call markup, or followed by its city argument. A
// sentence that only names the tool answers in text.
var writtenCall = regexp.MustCompile(`[<>=.:\[\]{|_]get_weather|get_weather[<>{\[\]|]|get_weather[\s\S]{0,100}?(?:\bcity\b["']?\s*[:=>]|=["']?city\b)`)

// toolCallUnderNone reports whether a recorded reply under tool_choice none calls a tool or writes
// the call into its answer. Gemini answers in parts, Meta's models in Responses output items, and
// Mistral Medium 3.5 on Azure writes the call as a part that refers to the tool by name, followed
// by the arguments.
func toolCallUnderNone(t *testing.T, recorded providerExchange) bool {
	t.Helper()
	var reply struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text         string          `json:"text"`
					Thought      bool            `json:"thought"`
					FunctionCall json.RawMessage `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Choices []struct {
			Message struct {
				Content   json.RawMessage   `json:"content"`
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Output []struct {
			Type    string `json:"type"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil {
		t.Fatalf("%s: %v", recorded.Name, err)
	}
	for _, candidate := range reply.Candidates {
		for _, part := range candidate.Content.Parts {
			if part.FunctionCall != nil || !part.Thought && writtenCall.MatchString(part.Text) {
				return true
			}
		}
	}
	for _, item := range reply.Output {
		if item.Type == "function_call" {
			return true
		}
		for _, part := range item.Content {
			if item.Type == "message" && writtenCall.MatchString(part.Text) {
				return true
			}
		}
	}
	for _, choice := range reply.Choices {
		if len(choice.Message.ToolCalls) > 0 {
			return true
		}
		var text string
		if content := choice.Message.Content; len(content) > 0 && json.Unmarshal(content, &text) != nil {
			var parts []struct {
				Text         string   `json:"text"`
				ReferenceIDs []string `json:"reference_ids"`
			}
			if err := json.Unmarshal(content, &parts); err != nil {
				t.Fatalf("%s: %v", recorded.Name, err)
			}
			for _, part := range parts {
				text += part.Text + " " + strings.Join(part.ReferenceIDs, " ")
			}
		}
		if _, answer, _ := bedrockprovider.TaggedReasoning(text); writtenCall.MatchString(answer) {
			return true
		}
	}
	return false
}
