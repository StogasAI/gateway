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
	"golang.org/x/sys/unix"
)

// longRequest is a request that holds count of something.
type longRequest struct {
	name, path string
	fields     func(count int) string
}

// longRequests hold many of each thing that a request can hold many of.
func longRequests() []longRequest {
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
	return []longRequest{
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
		{"later instructions", "chat/completions", func(count int) string {
			return `"messages":[{"role":"user","content":"hi"},` + many(count, func(string) string { return `{"role":"system","content":"` + text + `"}` }) + `]`
		}},
		{"images", "chat/completions", func(count int) string {
			return `"messages":[{"role":"user","content":[` + many(count, func(string) string {
				return `{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="}}`
			}) + `]}]`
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
		{"later instructions", "responses", func(count int) string {
			return `"input":[{"role":"user","content":"hi"},` + many(count, func(string) string { return `{"role":"system","content":"` + text + `"}` }) + `]`
		}},
		{"a schema's properties", "responses", func(count int) string {
			return `"input":"hi","text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","properties":{` + many(count, func(id string) string {
				return `"property_` + id + `":{"type":["string","null"],"description":"` + text + `"}`
			}) + `}}}}`
		}},
		{"tool calls", "messages", func(count int) string {
			return `"max_tokens":64,"messages":[{"role":"user","content":"hi"},` + many(count, func(id string) string {
				return `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_` + id + `","name":"tool_0","input":{"a":"b"}}]},` +
					`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_` + id + `","content":"` + text + `"}]}`
			}) + `],"tools":[{"name":"tool_0","input_schema":` + parameters + `}]`
		}},
		{"later instructions", "messages", func(count int) string {
			return `"max_tokens":64,"messages":[{"role":"user","content":"hi"},` + many(count, func(string) string { return `{"role":"system","content":"` + text + `"}` }) + `]`
		}},
		{"tools that a tool found", "messages", func(count int) string {
			return `"max_tokens":64,"messages":[{"role":"user","content":"hi"},` + many(count, func(id string) string {
				return `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_` + id + `","name":"tool_1","input":{"a":"b"}}]},` +
					`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_` + id + `","content":[{"type":"tool_reference","tool_name":"tool_1"}]}]}`
			}) + `],"tools":[{"name":"tool_0","input_schema":` + parameters + `},{"name":"tool_1","defer_loading":true,"input_schema":` + parameters + `}]`
		}},
	}
}

// prepare does what the gateway does with a request before it sends it.
func prepare(t *testing.T, path, body string) {
	t.Helper()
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
}

// eachLongRequest runs test for each long request on each deployment that takes it.
func eachLongRequest(t *testing.T, deployments map[string]string, test func(t *testing.T, path string, body func(count int) string)) {
	for deployment, provider := range deployments {
		t.Run(deployment, func(t *testing.T) {
			catalogtest.UseFallbackOf(t, provider)
			for _, request := range longRequests() {
				claude, readsImages := strings.Contains(deployment, "claude"), !strings.Contains(deployment, "glm") && !strings.Contains(deployment, "qwen")
				if request.path == "messages" && !claude || request.name == "images" && !readsImages {
					continue
				}
				t.Run(request.path+" "+request.name, func(t *testing.T) {
					test(t, request.path, func(count int) string {
						return `{"model":"deployment:` + deployment + `",` + request.fields(count) + `}`
					})
				})
			}
		})
	}
}

// A step that copies the whole body for each message or tool in it would cost a request of a few
// megabytes many gigabytes. What the gateway allocates to prepare a request grows only as fast as the
// request, whatever it holds many of, in every provider's format.
func TestPreparingARequestCostsWhatItsSizeDoes(t *testing.T) {
	allocated := func(t *testing.T, path, body string) float64 {
		t.Helper()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		prepare(t, path, body)
		runtime.ReadMemStats(&after)
		return float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	}
	eachLongRequest(t, map[string]string{
		"openai-gpt-5.6-sol":            "openai",
		"azure-gpt-5.6-luna":            "azure",
		"anthropic-claude-sonnet-4-6":   "anthropic",
		"aws-claude-fable-5-1":          "aws",
		"aws-mistral-large-2512-us":     "aws",
		"google-cloud-gemini-3.8-flash": "google-cloud",
		"google-cloud-glm-5.2":          "google-cloud",
		"google-cloud-muse-ember-1.1":   "google-cloud",
		"chutes-qwen3.6-27b":            "chutes",
	}, func(t *testing.T, path string, body func(count int) string) {
		few, lots := allocated(t, path, body(200)), allocated(t, path, body(1600))
		// A step that copied the whole body for each of them would allocate 1,600 times the body.
		if lots > 1.5*few {
			t.Errorf("%.0f bytes for each byte of a body with 200, and %.0f with 1,600", few, lots)
		}
	})
}

// A step that goes through a whole list for each item in it allocates nothing, but one client's request of a few
// megabytes would keep a processor from all others for minutes. The time to prepare a request grows only as fast
// as the request.
func TestPreparingARequestTakesTheTimeOfItsSize(t *testing.T) {
	spent := func(t *testing.T, path, body string) float64 {
		t.Helper()
		runtime.GC()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var before, after unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &before); err != nil {
			t.Fatal(err)
		}
		prepare(t, path, body)
		if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &after); err != nil {
			t.Fatal(err)
		}
		return float64(after.Nano()-before.Nano()) / float64(len(body))
	}
	eachLongRequest(t, map[string]string{
		"openai-gpt-5.6-sol":            "openai",
		"anthropic-claude-sonnet-4-6":   "anthropic",
		"azure-mistral-large-4-v1":      "azure",
		"google-cloud-gemini-3.8-flash": "google-cloud",
	}, func(t *testing.T, path string, body func(count int) string) {
		t.Parallel()
		small, large := body(1_000), body(40_000)
		few, lots := min(spent(t, path, small), spent(t, path, small), spent(t, path, small)), spent(t, path, large)
		if lots > 3*few {
			t.Errorf("%.0f ns for each byte of a body with 1,000, and %.0f with 40,000", few, lots)
		}
	})
}
