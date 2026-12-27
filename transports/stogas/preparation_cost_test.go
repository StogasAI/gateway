package stogas

import (
	"context"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// A step that copies the whole body for each message or tool in it would cost a request of a few
// megabytes many gigabytes. What the gateway allocates to prepare a request grows only as fast as the
// request, whatever it holds many of, in every provider's format.
func TestPreparingARequestCostsWhatItsSizeDoes(t *testing.T) {
	const text = "lorem ipsum dolor sit amet, consectetur adipiscing elit"
	many := func(count int, item func(id string) string) string {
		items := make([]string, count)
		for index := range items {
			items[index] = item(strconv.Itoa(index))
		}
		return strings.Join(items, ",")
	}
	const parameters = `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"],"additionalProperties":false}`
	function := func(id string) string {
		return `{"type":"function","name":"tool_` + id + `","description":"` + text + `","parameters":` + parameters + `}`
	}
	shapes := []struct {
		name, path string
		fields     func(count int) string
	}{
		{"instructions", "chat/completions", func(count int) string {
			return `"messages":[` + many(count, func(string) string { return `{"role":"developer","content":"` + text + `"}` }) + `,{"role":"user","content":"hi"}]`
		}},
		{"content parts", "chat/completions", func(count int) string {
			return `"messages":[{"role":"user","content":[` + many(count, func(string) string { return `{"type":"text","text":"` + text + `"}` }) + `]}]`
		}},
		{"tools", "chat/completions", func(count int) string {
			return `"messages":[{"role":"user","content":"hi"}],"tools":[` + many(count, func(id string) string {
				return `{"type":"function","function":{"name":"tool_` + id + `","description":"` + text + `","parameters":` + parameters + `}}`
			}) + `]`
		}},
		{"tool calls", "chat/completions", func(count int) string {
			return `"messages":[{"role":"user","content":"hi"},` + many(count, func(id string) string {
				return `{"role":"assistant","tool_calls":[{"id":"call_` + id + `","type":"function","function":{"name":"tool_0","arguments":"{\"a\":\"b\"}"}}]},` +
					`{"role":"tool","tool_call_id":"call_` + id + `","content":"` + text + `"}`
			}) + `],"tools":[{"type":"function","function":{"name":"tool_0","parameters":` + parameters + `}}]`
		}},
		{"tools", "responses", func(count int) string { return `"input":"hi","tools":[` + many(count, function) + `]` }},
		{"tools of a namespace", "responses", func(count int) string {
			return `"input":"hi","tools":[{"type":"namespace","name":"crm","description":"Customers","tools":[` + many(count, function) + `]}]`
		}},
		{"tool calls", "responses", func(count int) string {
			return `"input":[{"role":"user","content":"hi"},` + many(count, func(id string) string {
				return `{"type":"function_call","call_id":"call_` + id + `","name":"tool_0","arguments":"{\"a\":\"b\"}"},` +
					`{"type":"function_call_output","call_id":"call_` + id + `","output":"` + text + `"}`
			}) + `],"tools":[` + function("0") + `]`
		}},
		{"tool calls", "messages", func(count int) string {
			return `"max_tokens":64,"messages":[{"role":"user","content":"hi"},` + many(count, func(id string) string {
				return `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_` + id + `","name":"tool_0","input":{"a":"b"}}]},` +
					`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_` + id + `","content":"` + text + `"}]}`
			}) + `],"tools":[{"name":"tool_0","input_schema":` + parameters + `}]`
		}},
	}
	// allocated is how many bytes preparing the request takes for each byte of its body.
	allocated := func(t *testing.T, path, body string) float64 {
		t.Helper()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/" + path, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		for _, step := range []func(*State) error{ValidateRequest, state.Adapter.SanitizeRequest, state.Adapter.EstimateHold} {
			if err := step(state); err != nil {
				t.Fatal(err)
			}
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		defer ctx.Cancel()
		ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
		request, err := resolution.ToBifrost(ctx)
		if err == nil {
			err = PrepareProviderRequest(ctx, state, request)
		}
		if err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	}
	for _, serves := range []struct{ provider, deployment string }{
		{"openai", "openai-gpt-5.6-sol"},
		{"azure", "azure-gpt-5.6-luna"},
		{"anthropic", "anthropic-claude-sonnet-4-6"},
		{"aws", "aws-claude-fable-5-1"},
		{"aws", "aws-mistral-large-2512-us"},
		{"google-cloud", "google-cloud-gemini-3.8-flash"},
		{"google-cloud", "google-cloud-glm-5.2"},
		{"google-cloud", "google-cloud-muse-ember-1.1"},
		{"chutes", "chutes-qwen3.6-27b"},
	} {
		t.Run(serves.deployment, func(t *testing.T) {
			catalogtest.UseFallbackOf(t, serves.provider)
			for _, shape := range shapes {
				if shape.path == "messages" && !strings.Contains(serves.deployment, "claude") {
					continue
				}
				t.Run(shape.path+" "+shape.name, func(t *testing.T) {
					body := func(count int) string {
						return `{"model":"deployment:` + serves.deployment + `",` + shape.fields(count) + `}`
					}
					few, lots := allocated(t, shape.path, body(200)), allocated(t, shape.path, body(1600))
					// A step that copied the whole body for each of them would allocate 1,600 times the body.
					if lots > 1.5*few {
						t.Errorf("%.0f bytes for each byte of a body with 200, and %.0f with 1,600", few, lots)
					}
				})
			}
		})
	}
}
