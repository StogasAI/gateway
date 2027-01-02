package stogas

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// switchTargets are a deployment of each form that providers read, and of each kind of model that reads its own
// reasoning alone.
var switchTargets = slices.DeleteFunc(strings.Split(everyone+"|google-ai-studio-gemini-3.1-flash-lite|azure-claude-haiku-5-5-v2", "|"),
	func(deployment string) bool { return strings.HasPrefix(deployment, "chutes-") }) // The fallback catalog has none of Chutes.

// earlierReply is a recorded reply as a client got it from the gateway and sends it back.
type earlierReply struct {
	from, api, name string
	// turns are the question, the reply, the results of its calls and the next question.
	turns json.RawMessage
}

// TestEveryRecordedReplyGoesOnWithEveryModel sends the recorded replies of every provider back as an earlier turn, on
// each interface, to a deployment of each form, as a client does that changes the model within a conversation. Each
// model gets every text, every call and result of a tool, and what code and MCP servers returned. It gets its own
// author's reasoning and no other's, and a model that reasons in plain text gets any that nothing signed. Only a
// compaction holds a conversation back, because nothing else says what came before it.
// TestEveryModelGoesOnFromEarlierHostedCalls says which other calls of hosted tools a model gets.
func TestEveryRecordedReplyGoesOnWithEveryModel(t *testing.T) {
	catalogtest.UseFallback(t)
	replies := earlierReplies(t)
	if len(replies) < 500 {
		t.Fatalf("only %d kinds of recorded replies", len(replies))
	}
	for _, target := range switchTargets {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			for _, reply := range replies {
				checkSwitch(t, reply, target)
			}
		})
	}
}

func checkSwitch(t *testing.T, reply earlierReply, target string) {
	t.Helper()
	where := reply.name + ", a reply of " + reply.from + " on " + reply.api + ", to " + target
	field, limit := "messages", "max_tokens"
	if reply.api == "/v1/responses" {
		field, limit = "input", "max_output_tokens"
	}
	reader := readerOf(target)
	state, err := switchState(t, reply.api, map[string]json.RawMessage{
		field: reply.turns, "model": json.RawMessage(`"deployment:` + target + `"`), limit: json.RawMessage(`4096`)})
	if err != nil {
		if reader == readerOf(reply.from) || !strings.Contains(string(reply.turns), `"type":"compaction"`) {
			t.Errorf("%s is refused: %v", where, err)
		}
		return
	}
	body, err := switchBody(t, state)
	if err != nil {
		t.Errorf("%s fails: %v", where, err)
		return
	}
	if strings.Contains(body, accountTagPrefix) {
		t.Errorf("%s tells the provider its account: %.300s", where, body)
	}
	var sent any
	decodeExactly(t, []byte(body), &sent)
	reasons, reads, hosted := false, false, false
	for _, part := range partsOf(reply) {
		arrives := slices.ContainsFunc(append([]string{part.text}, part.asText...), func(text string) bool { return holds(sent, text) })
		hosted = hosted || part.hosted
		switch {
		case part.kind == reasoningPart:
			arrives = arrives || strings.Contains(body, part.text)
			reasons, reads = reasons || part.reader == reader, reads || arrives
			if arrives && part.reader != reader {
				t.Errorf("%s shows it the reasoning of another author: %.120q", where, part.text)
			}
		case !arrives && part.kind == "":
			t.Errorf("%s lost %.120q", where, part.text)
		}
	}
	// Claude does not take the thinking back that is bound to a call which it does not get as it was.
	if reasons && !reads && !hosted {
		t.Errorf("%s lost the reply's reasoning", where)
	}
}

// TestEveryModelGoesOnFromCallsOfOpenAIsTools sends a conversation with calls of OpenAI's shell, apply_patch and computer
// to a deployment of each form. OpenAI's models on Responses get them by their type. Every other model reads the
// commands, patches and actions, and all that came back, as calls of functions, and a screenshot as an image.
func TestEveryModelGoesOnFromCallsOfOpenAIsTools(t *testing.T) {
	catalogtest.UseFallback(t)
	conversations := map[string]struct {
		calls string
		says  []string
	}{
		"shell": {`{"type":"shell_call","id":"sh_1","status":"completed","call_id":"call_1","action":{"commands":["ls docs","rm docs"]},"environment":null},` +
			`{"type":"shell_call_output","call_id":"call_1","output":[{"stdout":"guide.md","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"denied","outcome":{"type":"exit","exit_code":3}}]}`,
			[]string{"ls docs", "rm docs", "guide.md", "denied"}},
		"apply_patch": {`{"type":"apply_patch_call","id":"apc_1","status":"completed","call_id":"call_1","operation":{"type":"update_file","path":"guide.md","diff":"@@ -old +new"}},` +
			`{"type":"apply_patch_call_output","call_id":"call_1","status":"failed","output":"no such line"}`,
			[]string{"update_file", "guide.md", "@@ -old +new", "failed", "no such line"}},
		"computer": {`{"type":"computer_call","id":"cu_1","status":"completed","call_id":"call_1","actions":[{"type":"type","text":"some words"}]},` +
			`{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==","detail":"original"}}`,
			[]string{"some words", "iVBORw0KGgoAAAANSUhEUg=="}},
	}
	for _, target := range switchTargets {
		t.Run(target, func(t *testing.T) {
			byType := slices.Contains(strings.Split(openAIFields, "|"), target)
			for tool, conversation := range conversations {
				state, err := switchState(t, "/v1/responses", map[string]json.RawMessage{"model": json.RawMessage(`"deployment:` + target + `"`),
					"input": json.RawMessage(`[{"role":"user","content":"Do it."},` + conversation.calls + `,{"role":"user","content":"Go on."}]`)})
				if err != nil {
					t.Errorf("a call of %s is refused: %v", tool, err)
					continue
				}
				body, err := switchBody(t, state)
				if err != nil {
					t.Errorf("a call of %s fails: %v", tool, err)
					continue
				}
				if strings.Contains(body, tool+"_call") != byType || !holds(parsedJSON(t, body), tool) && !byType {
					t.Errorf("a call of %s goes as %s", tool, body)
				}
				for _, text := range conversation.says {
					if !holds(parsedJSON(t, body), text) {
						t.Errorf("a call of %s lost %q: %s", tool, text, body)
					}
				}
			}
		})
	}
}

// replyPart is something that a reply says.
type replyPart struct {
	// kind is reasoning or the hosted tool of a call, which a model can go without, or "" for a part that each one gets.
	kind, text string
	// hosted reports a call that the provider ran, and asText what the call reads as in the place of its ID.
	hosted bool
	asText []string
	// reader names what reads a part of the reasoning, as readerOf does, or is empty for a summary, which no model reads.
	reader string
}

const (
	reasoningPart    = "reasoning"
	accountTagPrefix = "account-of-"
)

// ownReasoning is a provider's own content of reasoning, without the item and the account to which the gateway bound it.
func ownReasoning(content string) string {
	_, content, _ = providerutils.ExtractReasoningItemID(schemas.ReasoningTokenPayload(content))
	for _, prefix := range []string{"openai:", "gemini:", "model:"} {
		if bound, ok := strings.CutPrefix(content, prefix); ok {
			_, content, _ = strings.Cut(bound, ":")
		}
	}
	if signature := gjson.Get(content, "0.thoughtSignature").Str; signature != "" {
		return signature
	}
	return content
}

func partsOf(reply earlierReply) (parts []replyPart) {
	add := func(kind, text string) {
		if strings.TrimSpace(text) != "" {
			parts = append(parts, replyPart{kind: kind, text: text, reader: readerOf(reply.from)})
		}
	}
	for _, item := range gjson.ParseBytes(reply.turns).Array() {
		switch kind := item.Get("type").Str; {
		case reply.api == "/v1/messages":
			sealed := item.Get(`content.#(type=="redacted_thinking")`).Exists() || item.Get(`content.#(signature!="").signature`).Exists()
			for _, block := range item.Get("content").Array() {
				name, id := block.Get("name").Str, block.Get("id").Str
				switch block.Get("type").Str {
				case "text":
					add("", block.Get("text").Str)
				case "thinking":
					if signature := block.Get("signature").Str; signature != "" {
						add(reasoningPart, signature)
						continue
					}
					// A block names no author.
					part := replyPart{kind: reasoningPart, text: block.Get("thinking").Str, reader: "text"}
					if sealed {
						part.reader = ""
					}
					parts = append(parts, part)
				case "redacted_thinking":
					add(reasoningPart, ownReasoning(block.Get("data").Str))
				case "tool_use":
					add("", name)
				case "server_tool_use":
					var asText []string
					switch input := block.Get("input"); {
					case strings.HasSuffix(name, "code_execution"):
						// Claude's code, its shell commands and its work on files.
						asText = []string{map[string]string{"code_execution": "```python\n" + input.Get("code").Str,
							"bash_code_execution": "```shell\n" + input.Get("command").Str, "text_editor_code_execution": "```json\n" + input.Raw}[name]}
						name = "code_interpreter"
					case strings.HasPrefix(name, "tool_search_tool_"):
						name = "tool_search"
					}
					parts = append(parts, replyPart{kind: name, text: id, hosted: true, asText: asText})
				case "mcp_tool_use":
					parts = append(parts, replyPart{kind: "mcp", text: id, hosted: true, asText: []string{" called " + name + " of the MCP server " + block.Get("server_name").Str}})
				case "web_fetch_tool_result", "web_search_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result",
					"text_editor_code_execution_tool_result", "mcp_tool_result", "tool_search_tool_result":
					// Its call can stand in an earlier reply, which this conversation lacks.
					parts = append(parts, replyPart{kind: "", text: "Do it.", hosted: true})
				}
			}
		case kind == "reasoning":
			add(reasoningPart, ownReasoning(item.Get("encrypted_content").Str))
			if item.Get("encrypted_content").Str == "" {
				add(reasoningPart, item.Get("content.0.text").Str)
			}
		case kind == "function_call", kind == "custom_tool_call":
			add("", item.Get("name").Str)
			add("", item.Get("arguments").Str)
			if input := item.Get("input"); input.Str != "" {
				// A model without custom tools gets the text as an argument of a function.
				parts = append(parts, replyPart{text: input.Str, asText: []string{strings.Trim(input.Raw, `"`)}})
			}
		case kind == "shell_call" && !item.Get("environment.container_id").Exists():
			add("", "shell")
			add("", item.Get("action.commands.0").Str)
		case strings.HasSuffix(kind, "_call"):
			call := replyPart{kind: strings.TrimSuffix(kind, "_call"), text: item.Get("id").Str, hosted: true}
			for _, path := range []string{"code", "code_execution_input", "action.commands.0", "outputs.#(type==logs).logs", "output", "output.0.text", "error.message", "error.content"} {
				if text := strings.TrimSpace(item.Get(path).String()); text != "" {
					call.asText = append(call.asText, "\n"+text+"\n```")
				}
			}
			parts = append(parts, call)
		case kind == "message", kind == "":
			add("", item.Get("refusal").Str)
			if content := item.Get("content"); content.Type == gjson.String {
				add("", content.Str)
			}
			for _, part := range item.Get("content").Array() {
				add("", part.Get("text").Str+part.Get("refusal").Str)
			}
			for _, detail := range item.Get("reasoning_details").Array() {
				add(reasoningPart, ownReasoning(detail.Get("data").Str))
				add(reasoningPart, detail.Get("signature").Str)
				if detail.Get("signature").Str == "" {
					add(reasoningPart, detail.Get("text").Str)
				}
			}
			for _, call := range item.Get("tool_calls").Array() {
				for _, path := range []string{"function.name", "function.arguments", "custom.name", "custom.input"} {
					add("", call.Get(path).Str)
				}
			}
		}
	}
	return parts
}

// readerOf names what reads the reasoning that a deployment returns: every Claude model, the Gemini models or OpenAI's
// models of one account, the model alone, or every model that reasons in plain text.
func readerOf(deployment string) string {
	provider, model := "", deployment
	for _, name := range []string{"openai", "azure", "aws", "google-cloud", "google-ai-studio"} {
		if rest, ok := strings.CutPrefix(deployment, name+"-"); ok {
			provider, model = name, rest
		}
	}
	switch {
	case strings.Contains(model, "claude"):
		return "claude"
	case strings.HasPrefix(model, "gpt-oss"):
		return "text"
	case strings.HasPrefix(model, "muse"), provider == "aws" && (strings.HasPrefix(model, "gpt") || strings.HasPrefix(model, "grok")):
		return deployment
	case strings.HasPrefix(model, "gemini"), strings.HasPrefix(model, "gpt"):
		family, _, _ := strings.Cut(model, "-")
		return provider + " " + family
	}
	return "text"
}

// switchState is recordedState with an account of the deployment's own provider.
func switchState(t *testing.T, api string, request map[string]json.RawMessage) (*State, error) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: api, Body: []byte(encodeJSON(t, request))})
	if err != nil {
		return nil, err
	}
	state := testPair(resolution)
	resolution.SetAccountTag(accountTagPrefix + string(resolution.Provider))
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := ValidateRequest(state); err != nil {
		return nil, resolution.ClientError(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		return nil, resolution.ClientError(err)
	}
	return state, nil
}

// switchBody is the body that the provider of a checked request gets.
func switchBody(t *testing.T, state *State) (string, error) {
	t.Helper()
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	prepared, err := state.Resolution.ToBifrost(ctx)
	if err == nil {
		err = PrepareProviderRequest(ctx, state, prepared)
	}
	if err != nil {
		return "", err
	}
	return string(preparedProviderBody(t, ctx)), nil
}

// earlierReplies runs each whole recorded reply through the gateway on each interface that its provider's format can
// answer, and keeps one for each deployment, interface and set of items, parts and fields.
func earlierReplies(t *testing.T) []earlierReply {
	t.Helper()
	deployments := deploymentsByModel(t)
	captures := providerCaptures(t)
	kinds := map[string]earlierReply{}
	for _, id := range slices.Sorted(maps.Keys(captures)) {
		for _, name := range slices.Sorted(maps.Keys(captures[id])) {
			recorded := captures[id][name]
			path, _, _ := strings.Cut(recorded.Request.Path, "?")
			format := path[strings.LastIndexAny(path, "/:")+1:]
			if recorded.Response.Status != http.StatusOK || recorded.Response.Events != nil ||
				!slices.Contains([]string{"completions", "responses", "messages", "generateContent"}, format) {
				continue
			}
			deployment := deployments[strings.TrimSuffix(recorded.Provider, "-claude")+" "+recorded.model(t)]
			if deployment == "" {
				continue // A model that the fallback catalog lacks.
			}
			for api, field := range map[string]string{"/v1/chat/completions": "messages", "/v1/responses": "input", "/v1/messages": "messages"} {
				request := map[string]json.RawMessage{"model": json.RawMessage(`"deployment:` + deployment + `"`), field: json.RawMessage(`[{"role":"user","content":"Do it."}]`)}
				if api == "/v1/messages" {
					request["max_tokens"] = json.RawMessage("1024")
				}
				state, err := switchState(t, api, request)
				if err != nil {
					t.Fatalf("%s on %s: %v", deployment, api, err)
				}
				if wire := state.Resolution.WireRequestType() == schemas.ResponsesRequest; wire && format == "completions" || !wire && format == "responses" {
					continue
				}
				call, err := runCall(t, state, answerAsGoogle(recorded))
				if err != nil || call.failure != nil {
					continue // A reply that fails, or whose request needs more than this one says.
				}
				next := nextTurn(t, api, request, encodeJSON(t, clientReply(api, call)))
				if next == nil {
					continue
				}
				kind := deployment + api
				for _, item := range gjson.ParseBytes(next[field]).Array() {
					kind += " " + strings.Join(slices.Sorted(maps.Keys(item.Map())), ".") + item.Get("type").Str + item.Get("content.#.type").Raw
				}
				if _, known := kinds[kind]; !known {
					kinds[kind] = earlierReply{deployment, api, id + ", " + name, next[field]}
				}
			}
		}
	}
	return slices.SortedFunc(maps.Values(kinds), func(a, b earlierReply) int { return strings.Compare(a.name+a.api, b.name+b.api) })
}
