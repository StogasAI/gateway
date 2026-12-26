package stogas

import (
	"fmt"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// toolScaleBodies declares count tools on each interface. chatFields go first in the Chat body.
func toolScaleBodies(count int, chatFields string) (chat, responses string) {
	chatTools := make([]string, count)
	responsesTools := make([]string, count)
	allowed := make([]string, count)
	for index := range count {
		chatTools[index] = fmt.Sprintf(`{"type":"function","function":{"name":"tool_%d","parameters":{"type":"object"}}}`, index)
		responsesTools[index] = fmt.Sprintf(`{"type":"function","name":"tool_%d","parameters":{"type":"object"}}`, index)
		allowed[index] = fmt.Sprintf(`{"type":"function","name":"tool_%d"}`, index)
	}
	chat = `{"model":"provider:openai gpt-5.6-luna",` + chatFields + `"messages":[{"role":"user","content":"hi"}],"tools":[` + strings.Join(chatTools, ",") + `]}`
	responses = `{"model":"provider:openai gpt-5.6-luna","input":"hi","tools":[` + strings.Join(responsesTools, ",") +
		`],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + strings.Join(allowed, ",") + `]}}`
	return chat, responses
}

func admitToolScaleRequest(b *testing.B, path, body string) *State {
	b.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body)})
	if err != nil {
		b.Fatal(err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		b.Fatal(err)
	}
	return state
}

// Tools cost about as much per byte to admit as messages, so the body and JSON-value
// bounds also bound tool work.
func BenchmarkToolRequestAdmission(b *testing.B) {
	// With reasoning on, Chat tools go through Responses, the costlier path.
	chat, responses := toolScaleBodies(4_096, "")
	messages := `{"model":"provider:openai gpt-5.6-luna","messages":[` +
		strings.Repeat(`{"role":"user","content":"hi"},`, 99_999) + `{"role":"user","content":"hi"}]}`
	for _, request := range []struct{ name, path, body string }{
		{"chat_4096_tools", "/v1/chat/completions", chat},
		{"responses_4096_tools", "/v1/responses", responses},
		{"chat_100000_messages", "/v1/chat/completions", messages},
	} {
		b.Run(request.name, func(b *testing.B) {
			b.SetBytes(int64(len(request.body)))
			b.ReportAllocs()
			for b.Loop() {
				admitToolScaleRequest(b, request.path, request.body)
			}
		})
	}
}
