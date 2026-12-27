package stogas

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/providers/anthropic"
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
// author's reasoning and no other's, and the record names everything that it did not get. Only a compaction holds a
// conversation back, because nothing else says what came before it.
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
				if reply.api != "/v1/messages" || strings.Contains(target, "claude") {
					checkSwitch(t, reply, target)
				}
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
	sameReader := readerOf(reply.from) == readerOf(target)
	state, err := switchState(t, reply.api, map[string]json.RawMessage{
		field: reply.turns, "model": json.RawMessage(`"deployment:` + target + `"`), limit: json.RawMessage(`4096`)})
	if err != nil {
		if sameReader || !strings.Contains(string(reply.turns), `"type":"compaction"`) {
			t.Errorf("%s is refused: %v", where, err)
		}
		return
	}
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	prepared, err := state.Resolution.ToBifrost(ctx)
	if err == nil {
		err = PrepareProviderRequest(ctx, state, prepared)
	}
	if err != nil {
		t.Errorf("%s fails: %v", where, err)
		return
	}
	body := string(preparedProviderBody(t, ctx))
	if strings.Contains(body, accountTagPrefix) {
		t.Errorf("%s tells the provider its account: %.300s", where, body)
	}
	var sent any
	decodeExactly(t, []byte(body), &sent)
	dropped := state.Resolution.DroppedHistory()
	reasons, reads, hosted := false, false, false
	for _, part := range partsOf(reply) {
		arrives := slices.ContainsFunc(append([]string{part.text}, part.asText...), func(text string) bool { return holds(sent, text) })
		hosted = hosted || part.hosted
		switch {
		case part.kind == reasoningPart:
			arrives = arrives || strings.Contains(body, part.text)
			reasons, reads = true, reads || arrives
			if arrives && !sameReader {
				t.Errorf("%s shows it the reasoning of another author: %.120q", where, part.text)
			}
			// Gemini goes on from the last signature of a reply, so an earlier one is no loss.
			if !arrives && !slices.Contains(dropped, part.kind) && !strings.Contains(reply.from, "gemini") {
				t.Errorf("%s left out reasoning without a word: %.120q", where, part.text)
			}
		case !arrives && part.kind == "":
			t.Errorf("%s lost %.120q", where, part.text)
		case !arrives && !slices.Contains(dropped, part.kind):
			t.Errorf("%s left out %s without a word: %.120q, names %v", where, part.kind, part.text, dropped)
		}
	}
	// Claude does not take the thinking back that is bound to a call which it does not get as it was.
	if reasons && !reads && (!slices.Contains(dropped, reasoningPart) || sameReader && !hosted) {
		t.Errorf("%s lost the reply's reasoning, names %v", where, dropped)
	}
}

// replyPart is something that a reply says.
type replyPart struct {
	// kind is what the record names where the deployment does not get the part, or "" for a part that each one gets.
	kind, text string
	// hosted reports a call that the provider ran, and asText what the call reads as in the place of its ID.
	hosted bool
	asText []string
}

const (
	reasoningPart    = "reasoning"
	accountTagPrefix = "account-of-"
)

// ownReasoning is a provider's own content of reasoning, without the account to which the gateway bound it.
func ownReasoning(content string) string {
	if block, ok := anthropic.DecodeThinkingBlock(content); ok {
		if block.Signature != nil && *block.Signature != "" {
			return *block.Signature
		}
		return *block.Data
	}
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
			parts = append(parts, replyPart{kind: kind, text: text})
		}
	}
	for _, item := range gjson.ParseBytes(reply.turns).Array() {
		switch kind := item.Get("type").Str; {
		case reply.api == "/v1/messages":
			for _, block := range item.Get("content").Array() {
				name, id := block.Get("name").Str, block.Get("id").Str
				switch block.Get("type").Str {
				case "text":
					add("", block.Get("text").Str)
				case "thinking":
					add(reasoningPart, block.Get("signature").Str)
				case "tool_use":
					add("", name)
				case "server_tool_use":
					switch {
					case strings.HasSuffix(name, "code_execution"):
						name = "code_interpreter"
					case strings.HasPrefix(name, "tool_search_tool_"):
						name = "tool_search"
					}
					parts = append(parts, replyPart{name, id, true, []string{"```python\n" + block.Get("input.code").Str}})
				case "mcp_tool_use":
					parts = append(parts, replyPart{"mcp", id, true, []string{"```" + block.Get("server_name").Str + "." + name}})
				case "web_fetch_tool_result", "web_search_tool_result", "code_execution_tool_result", "mcp_tool_result", "tool_search_tool_result":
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
			add("", item.Get("arguments").Str+item.Get("input").Str)
		case strings.HasSuffix(kind, "_call"):
			call := replyPart{strings.TrimSuffix(kind, "_call"), item.Get("id").Str, true, nil}
			for _, path := range []string{"code", "outputs.#(type==logs).logs", "output", "output.0.text", "error.message", "error.content"} {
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
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: api, Body: []byte(encodeJSON(t, request))})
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

// earlierReplies runs each whole recorded reply through the gateway on each interface that its provider's format can
// answer, and keeps one for each deployment, interface and set of items, parts and fields.
func earlierReplies(t *testing.T) []earlierReply {
	t.Helper()
	deployments := deploymentsByModel(t)
	captures := providerCaptures(t)
	kinds := map[string]earlierReply{}
	for _, id := range slices.Sorted(maps.Keys(captures)) {
		if id == "anthropic/text-editor-failure" {
			continue // The files of Claude's code execution, which the gateway does not run.
		}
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
					if format != "messages" {
						continue
					}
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
