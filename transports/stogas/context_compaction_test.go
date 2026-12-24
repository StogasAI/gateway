package stogas

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// compactionExchange returns an exchange of a provider's compaction capture and its request, sent
// to a deployment of that provider in the test catalog (captures openai/context-compaction and
// azure/context-compaction, December 17, 2026).
func compactionExchange(t *testing.T, provider, name string) (providerExchange, string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, provider+"/context-compaction"), name)
	var body map[string]json.RawMessage
	err := json.Unmarshal(recorded.Request.Body, &body)
	if err != nil {
		t.Fatal(err)
	}
	body["model"] = json.RawMessage(`"provider:openai gpt-5.6-luna"`)
	if provider == "azure" {
		body["model"] = json.RawMessage(`"azure-gpt-5.6-luna"`)
	}
	// A client sends a compaction back as the gateway returned it: bound to the account.
	var input []map[string]any
	if json.Unmarshal(body["input"], &input) == nil {
		for _, item := range input {
			if content, _ := item["encrypted_content"].(string); item["type"] == "compaction" {
				item["encrypted_content"] = boundCompaction(content)
			}
		}
		if body["input"], err = json.Marshal(input); err != nil {
			t.Fatal(err)
		}
	}
	request, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return recorded, string(request)
}

// boundCompaction is a compaction's content as a reply of the test account returns it.
func boundCompaction(content string) string {
	return "openai:" + testAccount + ":" + content
}

// compactionState passes a request through the checks of a pair that reaches the test account.
func compactionState(t *testing.T, path, body string) (*State, error) {
	t.Helper()
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body)})
	if err != nil {
		return nil, err
	}
	state := testPair(resolved)
	return state, state.Adapter.ValidateRequest(state)
}

// OpenAI and Azure compact a conversation on the Responses API without stored state. The gateway
// sends the compaction fields and items on as the client wrote them and passes the reply's
// compaction items back, whole and streamed.
func TestRecordedCompactionsPassThrough(t *testing.T) {
	for _, test := range []struct {
		provider, name string
		// compactions is the number of compaction items in the reply.
		compactions int
	}{
		{"openai", "compaction above the threshold", 2},
		{"openai", "compaction above the threshold streamed", 2},
		{"openai", "compaction below the threshold", 0},
		{"openai", "compaction cut at the output limit", 1},
		{"openai", "compaction trigger", 1},
		{"openai", "compaction trigger streamed", 1},
		{"openai", "after a compaction", 0},
		{"openai", "after a compaction without its id", 0},
		{"azure", "compaction above the threshold", 2},
		{"azure", "compaction trigger", 1},
	} {
		t.Run(test.provider+"/"+test.name, func(t *testing.T) {
			recorded, request := compactionExchange(t, test.provider, test.name)
			sent, _, _ := providerBody(t, "/v1/responses", request)
			var took map[string]json.RawMessage
			if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"input", "context_management"} {
				var got, want any
				if len(took[field]) == 0 && len(sent[field]) == 0 {
					continue
				}
				if json.Unmarshal(sent[field], &got) != nil || json.Unmarshal(took[field], &want) != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("the gateway sends %s %s, and the provider took %s", field, sent[field], took[field])
				}
			}
			state, err := compactionState(t, "/v1/responses", request)
			if err != nil {
				t.Fatal(err)
			}
			var reply *schemas.BifrostResponsesResponse
			if events := recorded.responsesStream(t); len(events) > 0 {
				if err := replayLocalToolStream(state, events); err != nil {
					t.Fatalf("recorded stream refused: %v", err)
				}
				reply = events[len(events)-1].Response
			} else {
				reply = recorded.responsesReply(t)
				if err := validateProviderResponsesResponse(state, reply); err != nil {
					t.Fatalf("recorded reply refused: %v", err)
				}
			}
			var passed []map[string]any
			encoded, err := json.Marshal(reply.WithDefaults().Output)
			if err != nil || json.Unmarshal(encoded, &passed) != nil {
				t.Fatal(err)
			}
			compactions := 0
			for _, item := range passed {
				if item["type"] != "compaction" {
					continue
				}
				compactions++
				// The client gets what OpenAI's item holds and nothing else.
				content, _ := item["encrypted_content"].(string)
				if _, id := item["id"].(string); !id || content == "" || len(item) != 3 {
					t.Fatalf("the gateway passes on the compaction item %v", item)
				}
			}
			if compactions != test.compactions || len(passed) != len(reply.Output) {
				t.Fatalf("the reply holds %d compaction items in %s, want %d", compactions, encoded, test.compactions)
			}
			setSignalsFromUsage(state, reply.Usage.ToBifrostLLMUsage())
			signals, _ := state.Signals.(*StandardSignals)
			// OpenAI reports a usage of zero for a compaction that its output limit cut, which
			// settles as a reply without usage does.
			if reply.Usage.TotalTokens == 0 {
				if signals != nil {
					t.Fatalf("signals = %#v for a usage of zero", signals)
				}
				return
			}
			if signals == nil || signals.Prompt != reply.Usage.InputTokens || signals.Completion != reply.Usage.OutputTokens {
				t.Fatalf("signals = %#v, want usage %#v", signals, reply.Usage)
			}
		})
	}
}

// Only OpenAI's own models compact this way. Another deployment would answer without compacting
// or could not read a compaction item, so the fields and items rule it out.
func TestCompactionReachesOnlyOpenAIResponses(t *testing.T) {
	const turns = `{"role":"user","content":"hi"},{"role":"assistant","content":"hello"}`
	const refusedField = "OpenAI's compaction in context_management is supported only for OpenAI's models on OpenAI, Azure and Google Cloud"
	const refusedItem = "OpenAI's compaction is supported only for OpenAI's models on OpenAI, Azure, AWS and Google Cloud"
	const otherAccount = "input[0].encrypted_content is not a compaction that this deployment's provider account returned. Send it back unchanged with the credential that returned it."
	for _, test := range []struct {
		name, path, model, fields, err string
	}{
		{name: "OpenAI", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"compaction","compact_threshold":1000}]`},
		{name: "OpenAI without a threshold", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"compaction"}]`},
		{name: "Azure", model: "azure-gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"compaction","compact_threshold":1000}]`},
		{name: "a trigger", model: "provider:openai gpt-5.6-luna", fields: `"input":[` + turns + `,{"type":"compaction_trigger"}]`},
		{name: "a compaction item alone", model: "azure-gpt-5.6-luna", fields: `"input":[{"type":"compaction","encrypted_content":"` + boundCompaction("abc") + `"}]`},
		{name: "skips other providers for OpenAI", model: "gpt-5.6-luna", fields: `"provider":{"only":["openai"]},"input":[{"type":"compaction","id":"cmp_1","encrypted_content":"` + boundCompaction("abc") + `"},{"role":"user","content":"hi"}]`},
		{name: "Claude refuses the field", model: "anthropic-claude-opus-4-8", fields: `"input":"hi","context_management":[{"type":"compaction","compact_threshold":1000}]`, err: refusedField},
		{name: "Claude refuses a trigger", model: "anthropic-claude-opus-4-8", fields: `"input":[` + turns + `,{"type":"compaction_trigger"}]`, err: refusedItem},
		{name: "Claude refuses an item", model: "anthropic-claude-opus-4-8", fields: `"input":[{"type":"compaction","encrypted_content":"` + boundCompaction("abc") + `"},{"role":"user","content":"hi"}]`, err: refusedItem},
		{name: "Claude's edits on OpenAI", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":{"edits":[{"type":"compact_20260112"}]}`, err: "context_management.edits is supported only for Claude"},
		{name: "another type", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"clear"}]`, err: "context_management[0].type must be compaction"},
		{name: "another member", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"compaction","keep":1}]`, err: "context_management[0].keep is not supported"},
		{name: "a threshold that is no count", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[{"type":"compaction","compact_threshold":"1000"}]`, err: "context_management[0].compact_threshold must be a positive integer"},
		{name: "an empty list", model: "provider:openai gpt-5.6-luna", fields: `"input":"hi","context_management":[]`, err: "context_management must hold at least one entry"},
		{name: "another account's item", model: "provider:openai gpt-5.6-luna", fields: `"input":[{"type":"compaction","encrypted_content":"openai:other:abc"},{"role":"user","content":"hi"}]`, err: otherAccount},
		{name: "an item that no reply of the gateway returned", model: "provider:openai gpt-5.6-luna", fields: `"input":[{"type":"compaction","encrypted_content":"abc"},{"role":"user","content":"hi"}]`, err: otherAccount},
		{name: "an item without content", model: "provider:openai gpt-5.6-luna", fields: `"input":[{"type":"compaction","id":"cmp_1"},{"role":"user","content":"hi"}]`, err: "input[0].encrypted_content is required"},
		{name: "an item with another member", model: "provider:openai gpt-5.6-luna", fields: `"input":[{"type":"compaction","encrypted_content":"` + boundCompaction("abc") + `","name":"x"},{"role":"user","content":"hi"}]`, err: "input[0].name is not supported"},
		{name: "a trigger with content", model: "provider:openai gpt-5.6-luna", fields: `"input":[` + turns + `,{"type":"compaction_trigger","content":"x"}]`, err: "input[2].content is not supported"},
		{name: "Chat Completions", path: "/v1/chat/completions", model: "provider:openai gpt-5.6-luna", fields: `"messages":[{"role":"user","content":"hi"}],"context_management":[{"type":"compaction"}]`, err: "context_management is supported only for Claude"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := test.path
			if path == "" {
				path = "/v1/responses"
			}
			state, err := compactionState(t, path, `{"model":"`+test.model+`",`+test.fields+`}`)
			if test.err != "" {
				if err == nil || err.Error() != test.err || catalog.PublicError(err).StatusCode != 400 {
					t.Fatalf("expected %q, got %v", test.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if provider := state.Resolution.Provider; provider != schemas.OpenAI && provider != schemas.Azure {
				t.Fatalf("a compaction went to %s", provider)
			}
		})
	}
}

// A reply holds compaction items only when the request asked for compaction, and each holds its
// content.
func TestCompactionReplyChecks(t *testing.T) {
	for _, test := range []struct {
		name, exchange string
		request        func(map[string]any)
		item           func(map[string]any)
	}{
		{name: "a compaction that the request did not ask for", exchange: "compaction above the threshold streamed",
			request: func(body map[string]any) { delete(body, "context_management") }},
		{name: "a compaction item without content", exchange: "compaction trigger streamed",
			item: func(item map[string]any) {
				if item["type"] == "compaction" {
					delete(item, "encrypted_content")
				}
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := compactionExchange(t, "openai", test.exchange)
			if test.request != nil {
				request = changedRequest(t, request, test.request)
			}
			events := recorded.responsesStream(t)
			if test.item != nil {
				events = changedStream(t, recorded, test.item)
			}
			state, err := compactionState(t, "/v1/responses", request)
			if err != nil {
				t.Fatal(err)
			}
			if err := replayLocalToolStream(state, events); !errors.Is(err, ErrProviderResponseMalformed) {
				t.Fatalf("error = %v, want malformed provider response", err)
			}
		})
	}
}

// A reply's compaction goes back only to the provider account that produced it: the gateway binds
// its content to the account, as it binds encrypted reasoning, and the request's checks refuse it
// for a pair that reaches another one.
func TestCompactionBindsToItsAccount(t *testing.T) {
	recorded, request := compactionExchange(t, "openai", "compaction trigger")
	state, err := compactionState(t, "/v1/responses", request)
	if err != nil {
		t.Fatal(err)
	}
	item := recorded.responsesReply(t).Output[0]
	provider := *item.ResponsesReasoning.EncryptedContent
	item = *bindCiphertext(state, &item)
	bound := *item.ResponsesReasoning.EncryptedContent
	if bound != boundCompaction(provider) {
		t.Fatalf("the reply's compaction is %.40q, want it bound to the account", bound)
	}
	own, ok := state.Resolution.OwnCiphertext(bound)
	if !ok || own != provider {
		t.Fatalf("the account does not take back its own compaction: %.40q", own)
	}
	other, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(request)})
	if err != nil {
		t.Fatal(err)
	}
	other.SetAccountTag("acct-other")
	if _, ok := other.OwnCiphertext(bound); ok {
		t.Fatal("another account takes the compaction")
	}
	next := `{"model":"provider:openai gpt-5.6-luna","input":[{"type":"compaction","encrypted_content":"` + bound + `"},{"role":"user","content":"hi"}]}`
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(next)})
	if err != nil {
		t.Fatal(err)
	}
	resolved.SetAccountTag("acct-other")
	pair := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
	var refusal catalog.OtherAccountError
	if err := pair.Adapter.ValidateRequest(pair); !errors.As(err, &refusal) || catalog.PublicError(err).StatusCode != 400 {
		t.Fatalf("error = %v, want the refusal that rules out the pair's account", err)
	}
}
