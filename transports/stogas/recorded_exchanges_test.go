package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/tidwall/gjson"
)

// TestRecordedExchangesPassThrough sends each recorded request of a client's interface that a provider answered with
// 200 through the gateway, as a customer would, and answers it as the provider did. The provider gets what the client
// wrote, the client gets what the provider wrote, and the client can send the answer back as its next turn. A receipt
// can sign every stream, and it signs the reply that an export holds. Each difference that the gateway or core makes on
// purpose stands in intendedDifferences with its reason. A difference that is not there fails, and so does an entry that
// no exchange shows.
func TestRecordedExchangesPassThrough(t *testing.T) {
	seen := make([]int, len(intendedDifferences))
	patterns := make([]*regexp.Regexp, len(intendedDifferences))
	for i, intended := range intendedDifferences {
		patterns[i] = regexp.MustCompile(`^(?:` + intended.pattern + `)$`)
	}
	matched := map[string]bool{}
	replayed := 0
	replay := func(t *testing.T, serves func(id string) bool) {
		deployments := deploymentsByModel(t)
		for id, exchanges := range providerCaptures(t) {
			if !serves(id) {
				continue
			}
			for name, recorded := range exchanges {
				api := recordedInterface(recorded.Request.Path)
				if recorded.Response.Status != http.StatusOK || api == "" {
					continue
				}
				provider := strings.TrimSuffix(recorded.Provider, "-claude")
				deployment := deployments[provider+" "+recorded.model(t)]
				if deployment == "" {
					continue
				}
				replayed++
				for _, difference := range replayExchange(t, api, deployment, recorded) {
					known, ok := matched[id+" "+difference]
					if !ok {
						for i, pattern := range patterns {
							if strings.HasPrefix(id, intendedDifferences[i].contract) && pattern.MatchString(difference) {
								seen[i]++
								known = true
							}
						}
						matched[id+" "+difference] = known
					}
					if !known {
						t.Errorf("%s, %s, on %s: %s", id, name, deployment, difference)
					}
				}
			}
		}
	}
	// The catalog in the gateway leaves Chutes out, and the test catalog holds its deployments.
	t.Run("Chutes", func(t *testing.T) {
		replay(t, func(id string) bool { return strings.HasPrefix(id, "chutes/") })
	})
	t.Run("the other providers", func(t *testing.T) {
		catalogtest.UseFallback(t)
		replay(t, func(id string) bool { return !strings.HasPrefix(id, "chutes/") })
	})
	if replayed < 2000 {
		t.Errorf("only %d recorded exchanges have a deployment of their model", replayed)
	}
	for i, intended := range intendedDifferences {
		if seen[i] == 0 {
			t.Errorf("no exchange shows %s: %s", intended.pattern, intended.reason)
		}
	}
}

// OpenAI answers a field that it does not know with the field's path. The gateway sends such a field on, goes on without it,
// or refuses it in the same words, so a client that reads a refusal reads the same text either way.
func TestUnknownFieldsReadAsOpenAIWritesThem(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := deploymentsByModel(t)
	refused := 0
	for id, exchanges := range providerCaptures(t) {
		for name, recorded := range exchanges {
			want := gjson.GetBytes(recorded.Response.Body, "error.message").Str
			if recorded.Provider != "openai" || !strings.HasPrefix(want, "Unknown parameter: ") {
				continue
			}
			// The gateway's Chat Completions takes Claude's context edits in this field, which are no list, and its
			// Responses takes back the citations of a file that Gemini wrote.
			if name == "chat context_management" || name == "a citation with the start of its words" {
				continue
			}
			var request map[string]json.RawMessage
			if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployments["openai "+recorded.model(t)]))
			// OpenAI counts the tokens of the same requests.
			err := requestCheckError(t, recordedInterface(strings.TrimSuffix(recorded.Request.Path, "/input_tokens")), encodeJSON(t, request))
			if err == nil {
				continue
			}
			if refused++; !strings.Contains(err.Error(), want) {
				t.Errorf("%s, %s: the gateway says %q, OpenAI %q", id, name, err, want)
			}
		}
	}
	if refused == 0 {
		t.Error("the gateway refused no recorded field")
	}
}

// intendedDifferences are what the gateway and core change on purpose. A pattern matches the whole text of a difference,
// in which [] stands for every index and a text ends after 80 characters. An entry with a contract holds for the
// contracts whose ID starts with it.
var intendedDifferences = []struct{ contract, pattern, reason string }{
	// Settings that the request gets.
	{"", `(chat|responses) request adds \.store: false`, "a provider keeps a reply only when the client asks for it"},
	{"openai/stored-responses", `responses request adds \.store: true`, "a request that continues a stored reply stores its own"},
	{"", `\w+ request adds \.(service_tier|inference_geo): (default|auto|global)`, "the tier and the region that the client pays for are stated"},
	{"", `responses request( adds)? \.include: .*`, "reasoning always comes back encrypted, so that the client can send it back"},
	{"", `chat request adds \.stream_options\.include_usage: true`, "every stream states the usage that is billed"},
	{"", `responses request \.stream_options\.include_obfuscation: <nil>, not false`, "no request turns off the padding of a provider's events on their way to the gateway"},
	{"", `chat request( adds)? \.chat_template_kwargs\.(enable_thinking|thinking): .*`, "open models read there whether they reason, which the client says in reasoning"},
	{"", `chat request \.stogas_unknown_field: <nil>, not .*`, "a field that the gateway does not know goes to no provider"},
	{"", `messages request adds \.tools\[\]\.eager_input_streaming: true`, "core streams a call's arguments while the model writes them"},

	// Settings that a deployment has no control for, or that change nothing.
	{"", `chat request \.reasoning_effort: (<nil>|\w+), not \w+`, "a model gets the nearest effort that it has, and one that never reasons gets none"},
	{"", `(chat|responses) request \.(frequency_penalty|presence_penalty|repetition_penalty|seed|top_p|top_k): <nil>, not \S+`, "the catalog says that the model has no control for it"},
	{"", `chat request \.max_completion_tokens: <nil>, not \S+`, "a limit above the deployment's own limits nothing"},
	{"azure/prompt-cache-key-other-models", `chat request \.prompt_cache_key: <nil>, not .*`, "Azure refuses the key on models without a prompt cache"},
	{"azure/prompt-cache-diagnostics", `responses request \.prompt_cache_options\.comparison_response_id: <nil>, not .*`, "Azure compares nothing"},
	{"openai/prompt-cache-prewarm", `responses request \.prompt_cache_options\.prewarm: <nil>, not false`, "a prewarm that is off is the default"},
	{"anthropic/tool-choice", `messages request \.tool_choice\.type: <nil>, not (auto|none)`, "a choice without tools chooses nothing"},
	{"anthropic/tool-choice", `messages request \.tool_choice\.disable_parallel_tool_use: <nil>, not false`, "calls side by side are the default"},
	{"", `responses request( adds)? \.(text\.format|tools\[\])\.strict: false.*`, "OpenAI reads a null strict as false"},

	// Tools.
	{"openai/tool-schema-root-choice", `chat request( adds)? \.tools\[\]\.function\.parameters\..*`, "Chat Completions refuses a choice at the root of a function's schema, so core merges its branches"},
	{"google-cloud/responses-tools", `responses request( adds)? \.tools\[\]\..*`, "Muse has no namespaces, so each function carries its namespace in its name"},

	{"openai/undeclared-calls", `chat request \.messages\[\]\.tool_calls\[\]\.function\.name: (container_exec, not container\.exec|google_search, not google:search)`, "only Google's interface for Gemini documents dots and colons in names, so another one gets the name without them"},
	{"openai/undeclared-calls", `responses request \.input\[\]\.name: (container_exec, not container\.exec|google_search, not google:search)`, "as on Chat Completions"},

	// Earlier turns.
	{"", `(chat|messages) request \.messages: \d entries, not \d`, "a blank assistant message says nothing, and providers refuse it"},
	{"", `chat request adds \.messages\[\]\.tool_calls\[\]\.(index: \d|function\.arguments:)`, "core's type of a call always has both, which providers take"},
	{"aws/chat-completions-in-region-tool-call-ids", `chat request \.messages\[\]\.tool_call(s\[\]\.|_)id: \w{9}, not .*`, "Mistral Large 3 takes only IDs of nine letters and digits"},
	{"", `messages request \.messages\[\]\.content\[\]\.caller\.type: <nil>, not direct`, "a call without a caller is the model's own"},
	{"anthropic/hosted-call-cache-marks", `messages request \.messages\[\]\.content\[\]\.cache_control\.type: <nil>, not ephemeral`, "a hosted call and its result are one item with one mark"},
	{"", `messages request \.messages\[\]\.content: 1 entries, not 2`, "a compaction without a summary holds nothing"},
	{"", `responses request \.input: \[map\[content:.* role:user\]\], not .*`, "a text alone is a message of the user"},
	{"", `responses request \.input: \d+ entries, not \d+`, "a provider gets only the reasoning that its account can read, and no blank message"},
	{"", `responses request \.input\[\]\.status: <nil>, not (completed|in_progress)`, "OpenAI takes an earlier call without its status, a program's too, and refuses some with it"},
	{"openai/outputs-without-calls", `responses request \.input\[\]\.(name|namespace): <nil>, not .*`, "the call that an output answers names the function"},
	{"openai/tool-result-", `responses request \.input\[\]\.output: 0 entries, not \d+`, "core sends a tool's result of texts alone as one text"},
	{"", `responses request adds \.input\[\]\.(content|output)\[\]\.detail: auto`, "core states the default detail of an image"},
	{"openai/call-arguments-forms", `responses request \.input\[\]\.arguments: {}, not`, "a call without arguments has an empty object"},
	{"openai/agent-messages", `responses request \.input\[\]\.encrypted_function_args: 0 entries, not 1`, "the list tells only the client which arguments are ciphertext"},
	{"openai/mcp-history-without-server", `responses request( adds)? \.input\[\]\.(id: <nil>, not mcptoolu_\S+|(arguments|name|output|server_label): <nil>, not .*|type: message, not mcp_call|content: An earlier model called .*|role: user)`, "OpenAI shows its models no earlier MCP call, so they read one of Claude's as a note"},
	{"azure/mcp-history-without-server", `responses request( adds)? \.input\[\]\.(id: <nil>, not mcptoolu_\S+|(arguments|name|output|server_label): <nil>, not .*|type: message, not mcp_call|content: An earlier model called .*|role: user)`, "as at OpenAI"},
	{"openai/container-replay", `responses request \.input\[\]\.outputs: 0 entries, not 1`, "OpenAI does not read the images of an earlier run"},
	{"openai/image-generation-replay", `responses request \.input\[\]\.(action|background|output_format|quality|result|revised_prompt|size): <nil>, not .*`, "OpenAI reads an earlier image by its ID alone"},

	// Requests that the gateway refuses, because the client would miss what it asked for or reach another account.
	{"azure/mistral-reasoning-history", `chat refusal Invalid value: 'thinking'\..*`, "a client sends reasoning back in the field in which it got it"},
	{"", `chat refusal messages\[\]\.content\[\] (documents are|image input is) not supported by any deployment.*`, "the provider answers without reading the file"},
	{"", `chat refusal Deployment \S+ (cannot be forced to call a tool|does not hold its output to a JSON schema)\..*`, "the provider takes the field and the model does not keep to it"},
	{"aws/chat-completions-request-fields", `chat refusal logit_bias is not supported .*`, "the provider takes the field and ignores it"},
	{"aws/chat-completions-request-fields", `chat request \.web_search_options\.\S+: <nil>, not .*`, "the provider takes the field and ignores it, so the record names it"},
	{"openai/service-tiers", `responses refusal Your key can use the model only at service_tier standard\.`, "a key buys only the tiers that it allows"},
	{"openai/service-tiers", `responses request \.service_tier: default, not (ultra)?fast`, "Fast and Ultrafast are preferences, which a Standard deployment goes without"},
	{"openai/healthcare-models-fast", `responses request \.service_tier: default, not fast`, "Fast is a preference, which a Standard deployment goes without"},
	{"azure/image-generation", `responses refusal On Azure, the model of an image_generation tool must name your deployment of an image model\.`, "a client names the deployment in the tool, and Azure in a header (TestAzureGetsTheImageDeploymentInAHeader)"},
	{"azure/hosted-tool-models", `responses request \.tools: 0 entries, not 1`, "a tool that names no deployment cannot run there, so the record names it"},
	{"azure/service-tiers", `responses refusal Your key can use the model only at service_tier standard\.`, "a key buys only the tiers that it allows"},
	{"openai/", `responses refusal input\[\]\.\S+ is not a (message|compaction) that this deployment's provider account returned\..*`, "ciphertext goes back only to the account that returned it"},
	{"anthropic/code-execution", `messages refusal tool_choice\.type is not supported .*`, "Claude answers a choice of its code execution with a call that nobody runs"},

	// Replies.
	{"google-cloud/", `chat failure (max_completion_tokens is too large|presence_penalty must be in|Requested token count exceeds).*`, "a 200 whose body is an error is one"},
	{"", `(chat|responses) reply adds \.extra_fields\..*`, "core's own fields, which the public encoding leaves out"},
	{"", `(chat|responses) (reply|stream|event \S+) \.(response\.)?[uU]sage\.\S+: <nil>, not 0`, "a count of nothing is left out"},
	{"", `(chat|responses) reply adds \.usage\.\S+: 0`, "core's count of nothing, which the public encoding leaves out of Chat Completions"},
	{"", `(chat|responses) reply adds \.usage\.\w+_details\.(cached_(read|write)_token\S+|reasoning_tokens): \d+`, "core counts cached and reasoning tokens in one place for every provider"},
	{"", `chat (reply|stream) \.[uU]sage\.completion_tokens: \d+, not \d+`, "Grok's own count leaves its reasoning out"},
	{"", `(chat|responses) (reply|stream|event \S+) \.(response\.)?[uU]sage\.(extra_properties|latency_checkpoint|cost_in_usd_ticks|prompt_tokens_details\.created_cache_tokens|reasoning_tokens)\S*: <nil>, not .*`, "what a provider says of its own servers, prices and counts"},
	{"", `chat reply \.(metadata\.weight_versions?|routing\.serving_pipereplica|choices\[\]\.(matched_stop|stop_reason)): .*`, "what a provider says of its own servers"},
	{"", `responses (reply|event \S+) \.(response\.)?(billing\.payer|generate): <nil>, not .*`, "what OpenAI says of its own account and transport"},
	{"", `chat reply( adds)? \.system_fingerprint:( , not <nil>)?`, "core writes a missing fingerprint as an empty text"},
	{"openai/agent-messages", `responses reply adds \.output\[\]\.encrypted_function_args: \[message\]`, "a call names the arguments that are ciphertext"},
	{"", `chat reply adds \.choices\[\]\.message\.(reasoning|reasoning_content|reasoning_details): .*`, "reasoning has the same fields for every provider"},
	{"", `chat (reply|stream) \.(choices\[\]\.message\.content|Text): .*, not <reasoning>.*`, "Bedrock writes the reasoning of open models into the text, in tags"},
	{"aws/", `chat stream \.Reasoning: .*, not`, "Bedrock writes the reasoning of open models into the text, in tags"},
	{"aws/chat-completions-in-region-fields", `chat stream \.Text: .*, not .*<｜DSML｜.*`, "Bedrock leaves DeepSeek's calls in the text of a stream"},
	{"azure/other-model-formats-", `chat reply \.choices\[\]\.message\.content: 0 entries, not 2`, "Mistral writes its reasoning as a part of the content"},
	{"", `chat reply( adds)? \.choices\[\]\.message\.tool_calls\[\]\.index: \d(, not -?\d)?`, "calls are numbered from 0"},
	{"chutes/tool-choice", `chat (reply \.choices|stream \.Finished)\[\](\.finish_reason)?: tool_calls, not stop`, "a reply that ends with calls says so"},
	{"openai/custom-tools", `chat stream \.Usage: map\[total_tokens:0\], not <nil>`, "the recorded stream did not ask for its usage"},

	// Settings that a Responses reply repeats, which are the client's own words.
	{"", `responses (reply|reply adds|event \S+) (\.response)?\.tools(\[\]\S+)?:.*`, "the tools as the client wrote them"},
	{"", `responses (reply|reply adds|event \S+) (\.response)?\.(include|reasoning\.(effort|summary)|text\.format\.strict|tool_choice\.mode|prompt_cache_retention|safety_identifier): .*`, "the settings as the client wrote them"},
	{"", `responses reply adds \.background: false`, "every reply says that it did not run in the background"},
	{"", `responses event response\.function_call_arguments\.done \.name: <nil>, not (get_weather|dial)`, "OpenAI's stream names a call in its first event"},
	{"openai/end-user-ids", `responses reply \.user: <nil>, not .*`, "OpenAI replaced user in replies with safety_identifier"},
}

// recordedInterface is the path of the client's interface that a recorded request was written for, or empty.
func recordedInterface(path string) string {
	for _, api := range []string{"/chat/completions", "/responses", "/messages"} {
		if strings.HasSuffix(path, api) {
			return "/v1" + api
		}
	}
	return ""
}

// deploymentsByModel gives the first deployment of each provider's model, by the provider and the name that it calls
// the model by.
func deploymentsByModel(t *testing.T) map[string]string {
	t.Helper()
	var records map[string]struct {
		Routes   map[string]json.RawMessage `json:"routes"`
		Upstream struct {
			Model string `json:"model"`
		} `json:"upstream"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &records); err != nil {
		t.Fatal(err)
	}
	var routes map[string]struct {
		Provider string `json:"providerId"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatal(err)
	}
	deployments := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		for route := range records[id].Routes {
			if model := routes[route].Provider + " " + records[id].Upstream.Model; deployments[model] == "" {
				deployments[model] = id
			}
		}
	}
	return deployments
}

// replayExchange runs a recorded exchange on a deployment and lists each difference.
func replayExchange(t *testing.T, api, deployment string, recorded providerExchange) (differences []string) {
	t.Helper()
	name := map[string]string{"/v1/chat/completions": "chat", "/v1/responses": "responses", "/v1/messages": "messages"}[api]
	differ := func(what string) {
		what = strings.Join(strings.Fields(listIndex.ReplaceAllString(what, "[]")), " ")
		differences = append(differences, name+" "+what)
	}
	compare := func(side string, wrote, got any) {
		for _, path := range lost("", wrote, got) {
			differ(side + " " + path)
		}
		for _, path := range lost("", got, wrote) {
			path, _, _ = strings.Cut(path, ": ")
			if added := valueAt(got, path); added != nil && valueAt(wrote, path) == nil {
				differ(fmt.Sprintf("%s adds %s: %.80v", side, path, added))
			}
		}
	}
	var request map[string]json.RawMessage
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
		t.Fatal(err)
	}
	request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployment))
	state, err := recordedState(t, api, request)
	if err == nil && gjson.GetBytes(request["input"], "#(type==program)").Exists() {
		request["input"] = json.RawMessage(boundPrograms(t, string(request["input"]), state.Resolution.BindProgram))
		state, err = recordedState(t, api, request)
	}
	if err != nil {
		differ("refusal " + err.Error())
		return differences
	}
	if state.Resolution.Bridged() {
		return nil
	}
	call, err := runCall(t, state, answerWithEventNames(recorded))
	if err != nil {
		differ("reply refused " + err.Error())
		return differences
	}
	for _, logged := range state.reply.loggedToolCalls() {
		if misfit := loggedCallMisfit(logged); misfit != "" {
			differ("log " + misfit)
		}
	}
	asked, sent := parsedJSON(t, string(recorded.Request.Body)).(map[string]any), parsedJSON(t, string(call.sent)).(map[string]any)
	if limit, named := asked["max_tokens"]; named && api == "/v1/chat/completions" && sent["max_tokens"] == nil {
		delete(asked, "max_tokens")
		asked["max_completion_tokens"] = limit
	}
	if api == "/v1/messages" {
		joinTurns(asked)
		joinTurns(sent)
	}
	compare("request", asked, sent)
	if call.failure != nil {
		differ("failure " + call.failure.Error.Message)
		return differences
	}
	if recorded.Response.Events != nil {
		events := clientEvents(t, api, call)
		for _, difference := range streamDifferences(t, api, recorded.Response.Events, events) {
			differ(difference)
		}
		if fault := receiptFault(state, events); fault != nil {
			differ(fault.Error())
		}
		return differences
	}
	reply := encodeJSON(t, clientReply(api, call))
	compare("reply", parsedJSON(t, string(recorded.Response.Body)), parsedJSON(t, unbound(reply)))
	if next := nextTurn(t, api, request, reply); next != nil {
		if _, err := recordedState(t, api, next); err != nil {
			differ("next turn refused " + err.Error())
		}
	}
	return differences
}

// boundPrograms is an input with each program as the gateway returned it to its client, with a fingerprint that names
// the account.
func boundPrograms(t *testing.T, input string, bind func(schemas.ResponsesMessage) schemas.ResponsesMessage) string {
	t.Helper()
	for _, item := range gjson.Parse(input).Array() {
		if item.Get("type").Str != string(schemas.ResponsesMessageTypeProgram) {
			continue
		}
		var program schemas.ResponsesMessage
		if err := schemas.Unmarshal([]byte(item.Raw), &program); err != nil {
			t.Fatal(err)
		}
		program = bind(program)
		input = strings.ReplaceAll(input, item.Get("fingerprint").Raw, encodeJSON(t, program.ProgramFingerprint()))
	}
	return input
}

// loggedCallMisfit names what a reader of the request log refuses in a call. A function, a custom tool and a call of an
// MCP server have a name, the first two a namespace, and an MCP item a server. The ID is that of a call that the client
// answers, and a shell, a tool search and the tool that reads a video can run on either side.
func loggedCallMisfit(call billing.ToolCallInput) string {
	function := call.Type == "function_call" || call.Type == "custom_tool_call"
	answered := function || call.Type == "apply_patch_call" || call.Type == "computer_call" || call.Type == "mcp_approval_request"
	eitherSide := slices.Contains([]string{"shell_call", "tool_search_call", "video_metadata_call", "video_read_call"}, call.Type)
	switch {
	case call.Name != "" && !function && call.Type != "mcp_call" && call.Type != "mcp_approval_request":
		return call.Type + " has the name " + call.Name
	case call.Namespace != "" && !function:
		return call.Type + " has the namespace " + call.Namespace
	case call.Server != "" && !strings.HasPrefix(call.Type, "mcp_"):
		return call.Type + " has the server " + call.Server
	case !eitherSide && answered != (call.CallID != ""):
		return call.Type + " has the ID " + strconv.Quote(call.CallID)
	}
	return ""
}

// recordedState resolves and checks a client's request, with the account that the recorded ciphertexts are bound to.
func recordedState(t *testing.T, api string, request map[string]json.RawMessage) (*State, error) {
	t.Helper()
	return stateUnder(t, api, request, nil)
}

// stateUnder is recordedState under a saved policy.
func stateUnder(t *testing.T, api string, request map[string]json.RawMessage, saved *policy.Config) (*State, error) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: api, Body: []byte(encodeJSON(t, request)), Policy: saved})
	if err != nil {
		return nil, err
	}
	state := testPair(resolution)
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := ValidateRequest(state); err != nil {
		return nil, resolution.ClientError(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		return nil, resolution.ClientError(err)
	}
	return state, nil
}

// answerWithEventNames is answerAsGoogle with the name of each event before its data, which Claude's reader needs.
func answerWithEventNames(recorded providerExchange) http.HandlerFunc {
	if recorded.Response.Events == nil {
		return answerAsGoogle(recorded)
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range recorded.Response.Events {
			var line bytes.Buffer
			_ = json.Compact(&line, event)
			if kind := gjson.GetBytes(event, "type").String(); kind != "" {
				_, _ = fmt.Fprintf(w, "event: %s\n", kind)
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", line.Bytes())
		}
		if recordedInterface(recorded.Request.Path) == "/v1/chat/completions" {
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}
}

// clientReply is a whole reply on the client's interface, and Claude's own on Messages.
func clientReply(api string, call geminiCall) any {
	switch {
	case api == "/v1/chat/completions":
		return call.reply.ChatResponse
	case api == "/v1/messages" && call.state.Resolution.RelaysClaude():
		return call.reply.ResponsesResponse.ExtraFields.RawResponse
	case api == "/v1/messages":
		return ClaudeReply(call.state, call.reply.ResponsesResponse)
	}
	return call.reply.ResponsesResponse
}

// nextTurn is the request with the reply as an earlier turn, a result for each call that the client runs, and the
// user's next question. It is nil for a reply whose next turn needs more than that.
func nextTurn(t *testing.T, api string, request map[string]json.RawMessage, reply string) map[string]json.RawMessage {
	t.Helper()
	const thanks = `"Thanks. Reply with OK."`
	field, turn := "messages", []string{}
	switch api {
	case "/v1/chat/completions":
		message := gjson.Get(reply, "choices.0.message")
		if !message.Exists() {
			return nil
		}
		turn = append(turn, message.Raw)
		for _, call := range message.Get("tool_calls").Array() {
			turn = append(turn, `{"role":"tool","tool_call_id":`+call.Get("id").Raw+`,"content":"OK"}`)
		}
		turn = append(turn, `{"role":"user","content":`+thanks+`}`)
	case "/v1/messages":
		var results strings.Builder
		content := gjson.Get(reply, "content")
		for _, block := range content.Array() {
			if block.Get("type").String() == "tool_use" {
				results.WriteString(`{"type":"tool_result","tool_use_id":` + block.Get("id").Raw + `,"content":"OK"},`)
			}
		}
		if content.Get("#").Int() == 0 {
			return nil
		}
		turn = append(turn, `{"role":"assistant","content":`+content.Raw+`}`,
			`{"role":"user","content":[`+results.String()+`{"type":"text","text":`+thanks+`}]}`)
	default:
		field = "input"
		var results []string
		for _, item := range gjson.Get(reply, "output").Array() {
			turn = append(turn, item.Raw)
			switch kind := item.Get("type").String(); kind {
			case "function_call", "custom_tool_call":
				results = append(results, `{"type":"`+kind+`_output","call_id":`+item.Get("call_id").Raw+`,"output":"OK"}`)
			case "shell_call":
				if !item.Get("environment.container_id").Exists() {
					results = append(results, `{"type":"shell_call_output","call_id":`+item.Get("call_id").Raw+
						`,"output":[{"stdout":"OK","stderr":"","outcome":{"type":"exit","exit_code":0}}]}`)
				}
			case "apply_patch_call", "computer_call", "mcp_approval_request", "video_metadata_call", "video_read_call":
				return nil
			}
		}
		turn = append(append(turn, results...), `{"role":"user","content":`+thanks+`}`)
	}
	next := maps.Clone(request)
	var earlier []json.RawMessage
	if err := json.Unmarshal(request[field], &earlier); err != nil {
		earlier = []json.RawMessage{json.RawMessage(`{"role":"user","content":` + string(request[field]) + `}`)}
	}
	for _, item := range turn {
		earlier = append(earlier, json.RawMessage(item))
	}
	next[field] = json.RawMessage(encodeJSON(t, earlier))
	return next
}

// streamDifferences compares a recorded stream with the events that the client gets: event by event on Responses and
// Messages, and joined on Chat Completions, whose chunks core divides anew.
func streamDifferences(t *testing.T, api string, wrote, got []json.RawMessage) (differences []string) {
	t.Helper()
	if api == "/v1/chat/completions" {
		for _, path := range lost("", parsedJSON(t, encodeJSON(t, joinedChat(wrote))), parsedJSON(t, encodeJSON(t, joinedChat(got)))) {
			differences = append(differences, "stream "+path)
		}
		return differences
	}
	if len(got) != len(wrote) {
		return []string{fmt.Sprintf("stream of %d events, not %d", len(got), len(wrote))}
	}
	for index, event := range wrote {
		for _, path := range lost("", parsedJSON(t, string(event)), parsedJSON(t, unbound(string(got[index])))) {
			differences = append(differences, "event "+gjson.GetBytes(event, "type").String()+" "+path)
		}
	}
	return differences
}

// chatStream is what the chunks of a Chat Completions stream say together.
type chatStream struct {
	Text, Reasoning, Refusal string
	Calls                    map[string]*chatStreamCall
	Annotations, LogProbs    int
	Finished                 []string
	Usage                    json.RawMessage
}

type chatStreamCall struct{ ID, Name, Arguments string }

// joinedChat numbers the calls from 0 in the order in which they start. A call starts at an index that no call has,
// and where another ID takes an index, as Gemma's calls on Google Cloud all have the index 0.
func joinedChat(chunks []json.RawMessage) chatStream {
	stream := chatStream{Calls: map[string]*chatStreamCall{}}
	at := map[string]string{}
	for _, chunk := range chunks {
		if usage := gjson.GetBytes(chunk, "usage"); usage.IsObject() {
			stream.Usage = json.RawMessage(usage.Raw)
		}
		for _, choice := range gjson.GetBytes(chunk, "choices").Array() {
			delta := choice.Get("delta")
			content := delta.Get("content")
			stream.Text += content.Str
			// Mistral's models write a list of parts, and their reasoning among them.
			for _, part := range content.Array() {
				stream.Text += part.Get("text").Str
				for _, piece := range part.Get("thinking").Array() {
					stream.Reasoning += piece.Get("text").Str
				}
			}
			if reasoning := delta.Get("reasoning").String(); reasoning != "" {
				stream.Reasoning += reasoning
			} else {
				stream.Reasoning += delta.Get("reasoning_content").String()
			}
			stream.Refusal += delta.Get("refusal").String()
			stream.Annotations += len(delta.Get("annotations").Array())
			stream.LogProbs += len(choice.Get("logprobs.content").Array())
			for position, part := range delta.Get("tool_calls").Array() {
				index, id := part.Get("index").Raw, part.Get("id").Str
				if index == "" {
					index = strconv.Itoa(position)
				}
				call := stream.Calls[at[index]]
				if call == nil || id != "" && call.ID != "" && call.ID != id {
					call = &chatStreamCall{}
					at[index] = strconv.Itoa(len(stream.Calls))
					stream.Calls[at[index]] = call
				}
				call.ID = cmp.Or(call.ID, id)
				call.Name += part.Get("function.name").String() + part.Get("custom.name").String()
				call.Arguments += part.Get("function.arguments").String() + part.Get("custom.input").String()
			}
			if reason := choice.Get("finish_reason").String(); reason != "" {
				stream.Finished = append(stream.Finished, reason)
			}
		}
	}
	return stream
}

// joinTurns writes a Messages body with one message for each turn, which Anthropic makes of messages of one role in a
// row, and each text as a block.
func joinTurns(body map[string]any) {
	messages, _ := body["messages"].([]any)
	var turns []any
	for _, message := range messages {
		message := maps.Clone(message.(map[string]any))
		if text, ok := message["content"].(string); ok {
			message["content"] = []any{map[string]any{"type": "text", "text": text}}
		}
		if len(turns) > 0 && message["output_config"] == nil {
			if last := turns[len(turns)-1].(map[string]any); last["role"] == message["role"] && last["output_config"] == nil {
				last["content"] = slices.Concat(last["content"].([]any), message["content"].([]any))
				continue
			}
		}
		turns = append(turns, message)
	}
	body["messages"] = turns
}

// unbound is a reply without the account, and the code of a program, that the gateway binds a provider's ciphertext to.
func unbound(reply string) string {
	return boundCiphertext.ReplaceAllString(reply, "")
}

var (
	boundCiphertext = regexp.MustCompile(`[a-z]+:` + testAccount + `(?:\.[a-z0-9.-]+)?:(?:[0-9a-f]{16}:)?`)
	listIndex       = regexp.MustCompile(`\[\d+\]`)
)

// valueAt is the value at a path of lost's, or nil.
func valueAt(value any, path string) any {
	for _, step := range strings.FieldsFunc(strings.ReplaceAll(path, "[", ".["), func(r rune) bool { return r == '.' }) {
		switch object := value.(type) {
		case map[string]any:
			value = object[step]
		case []any:
			var index int
			if _, err := fmt.Sscanf(step, "[%d]", &index); err != nil || index >= len(object) {
				return nil
			}
			value = object[index]
		default:
			return nil
		}
	}
	return value
}
