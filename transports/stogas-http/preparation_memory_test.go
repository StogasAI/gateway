package stogashttp

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

type object = map[string]any

// conversation is a request that measuredBody writes in the form of each API.
type conversation struct {
	system string
	tools  []conversationTool
	turns  []conversationTurn
	// loaded are tools that a tool search found, which only Responses carries.
	loaded []conversationTool
	last   string
	// image is a JPEG in base64 that takes the place of last and declares another type, so that the gateway
	// writes it again.
	image string
	// answer is the schema of the answer.
	answer json.RawMessage
}

type conversationTool struct {
	name, description string
	schema            json.RawMessage
}

// conversationTurn is a question, the model's words, and its call of a tool with the result.
type conversationTurn struct{ asked, said, arguments, result string }

func measuredBody(t *testing.T, route catalog.Route, model string, c conversation) []byte {
	t.Helper()
	request := object{"model": "deployment:" + model}
	tools := func(list []conversationTool) []object {
		listed := make([]object, len(list))
		for i, tool := range list {
			listed[i] = object{"type": "function", "name": tool.name, "description": tool.description, "parameters": tool.schema}
			switch route {
			case catalog.RouteMessages:
				listed[i] = object{"name": tool.name, "description": tool.description, "input_schema": tool.schema}
			case catalog.RouteChat:
				delete(listed[i], "type")
				listed[i] = object{"type": "function", "function": listed[i]}
			}
		}
		return listed
	}
	if len(c.tools) != 0 {
		request["tools"] = tools(c.tools)
	}
	var items []object
	for i, turn := range c.turns {
		id := fmt.Sprintf("call_%020d", i)
		if turn.asked != "" {
			items = append(items, object{"role": "user", "content": turn.asked})
		}
		switch route {
		case catalog.RouteChat:
			said := object{"role": "assistant", "content": turn.said}
			items = append(items, said)
			if turn.arguments != "" {
				said["tool_calls"] = []object{{"id": id, "type": "function", "function": object{"name": c.tools[0].name, "arguments": turn.arguments}}}
				items = append(items, object{"role": "tool", "tool_call_id": id, "content": turn.result})
			}
		case catalog.RouteResponses:
			items = append(items, object{"role": "assistant", "content": turn.said})
			if turn.arguments != "" {
				items = append(items, object{"type": "function_call", "call_id": id, "name": c.tools[0].name, "arguments": turn.arguments},
					object{"type": "function_call_output", "call_id": id, "output": turn.result})
			}
		case catalog.RouteMessages:
			if turn.arguments == "" {
				items = append(items, object{"role": "assistant", "content": turn.said})
				continue
			}
			items = append(items,
				object{"role": "assistant", "content": []object{{"type": "text", "text": turn.said}, {"type": "tool_use", "id": id, "name": c.tools[0].name, "input": json.RawMessage(turn.arguments)}}},
				object{"role": "user", "content": []object{{"type": "tool_result", "tool_use_id": id, "content": turn.result}}})
		}
	}
	if len(c.loaded) != 0 {
		request["tools"] = []object{{"type": "tool_search", "execution": "client", "description": "Find tools.", "parameters": object{"type": "object"}}}
		items = append(items, object{"type": "tool_search_call", "call_id": "call_search", "execution": "client", "status": "completed", "arguments": object{}},
			object{"type": "tool_search_output", "call_id": "call_search", "execution": "client", "status": "completed", "tools": tools(c.loaded)})
	}
	last := any(c.last)
	if c.image != "" {
		const declared = "image/jpg"
		last = []object{map[catalog.Route]object{
			catalog.RouteChat:      {"type": "image_url", "image_url": object{"url": "data:" + declared + ";base64," + c.image}},
			catalog.RouteResponses: {"type": "input_image", "image_url": "data:" + declared + ";base64," + c.image},
			catalog.RouteMessages:  {"type": "image", "source": object{"type": "base64", "media_type": declared, "data": c.image}},
		}[route]}
	}
	items = append(items, object{"role": "user", "content": last})
	switch route {
	case catalog.RouteChat:
		if c.system != "" {
			items = append([]object{{"role": "system", "content": c.system}}, items...)
		}
		request["messages"], request["max_completion_tokens"] = items, 8000
		if c.answer != nil {
			request["response_format"] = object{"type": "json_schema", "json_schema": object{"name": "answer", "schema": c.answer}}
		}
	case catalog.RouteResponses:
		request["input"], request["max_output_tokens"] = items, 8000
		if c.answer != nil {
			request["text"] = object{"format": object{"type": "json_schema", "name": "answer", "schema": c.answer}}
		}
		if c.system != "" {
			request["instructions"] = c.system
		}
	case catalog.RouteMessages:
		request["messages"], request["max_tokens"] = items, 8000
		request["thinking"], request["output_config"] = object{"type": "adaptive"}, object{"effort": "high"}
		if c.answer != nil {
			request["output_config"] = object{"format": object{"type": "json_schema", "schema": c.answer}}
		}
		if c.system != "" {
			request["system"] = []object{{"type": "text", "text": c.system, "cache_control": object{"type": "ephemeral"}}}
		}
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A request is charged for the live memory of its preparation, and then for twice what stays while
// it waits for its provider, since Go lets the heap grow to twice what lives there. The shapes hold
// the most copies of each part of a request, so a change of a decoder or of Bifrost that adds a copy
// fails here instead of overcommitting the guest's memory. Stop-the-world collection runs at the
// allocation that crosses each trigger, so the samples include short overlaps such as buffer growth.
// The race detector changes allocation, so the test runner measures this in a separate process.
func TestRequestPreparationFitsItsMemoryCharges(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "gcstoptheworld=1") {
		t.Skip("measured separately with GODEBUG=gcstoptheworld=1 and without the race detector")
	}
	const size = 4 << 20
	text := strings.Repeat("hello world ", size/12+1)
	list := func(count int, item func(i int) string) string {
		items := make([]string, count)
		for i := range items {
			items[i] = item(i)
		}
		return strings.Join(items, ",")
	}
	turns := func(count int, turn conversationTurn) []conversationTurn {
		turns := make([]conversationTurn, count)
		for i := range turns {
			turns[i] = turn
		}
		return turns
	}
	tools := func(count int, description, properties string) []conversationTool {
		tools := make([]conversationTool, count)
		for i := range tools {
			tools[i] = conversationTool{fmt.Sprintf("tool_%d", i), description, json.RawMessage(`{"type":"object","properties":{` + properties + `}}`)}
		}
		return tools
	}
	// nested are properties whose objects nest as deep as a request may. They take up to 200 times their bytes.
	nested := func(size int) string {
		const depth = 110
		property := strings.Repeat(`{"a":`, depth) + "{}" + strings.Repeat("}", depth)
		return list(size/len(property), func(i int) string { return fmt.Sprintf(`"p%d":%s`, i, property) })
	}
	compiled := func(options redaction.Options) *redaction.Policy {
		policy, err := redaction.CompilePolicy(options)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	// A redaction writes the body again, which holds one more copy of it.
	replace := compiled(redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: "PRIVATE-[0-9]+"}}})
	restore := compiled(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}, Action: redaction.ActionRestore})
	const private = "PRIVATE-1 "
	shapes := []struct {
		name   string
		policy *redaction.Policy
		of     func(size int) conversation
		only   catalog.Route
	}{
		{name: "one text", policy: replace, of: func(size int) conversation { return conversation{last: private + text[:size]} }},
		{name: "small messages", policy: replace, of: func(size int) conversation {
			return conversation{turns: turns(size/300, conversationTurn{asked: text[:100], said: text[:100]}), last: private}
		}},
		{name: "a system prompt", policy: replace, of: func(size int) conversation { return conversation{system: text[:size], last: private} }},
		{name: "large tools", policy: replace, of: func(size int) conversation {
			part := text[:size/200]
			return conversation{tools: tools(100, part, `"a":{"type":"string","description":"`+part+`"}`), last: private}
		}},
		{name: "small tools", policy: replace, of: func(size int) conversation {
			return conversation{tools: tools(size/150, "A tool.", ""), last: private}
		}},
		{name: "nested schemas", policy: replace, of: func(size int) conversation {
			return conversation{tools: tools(1, "A tool.", nested(size/8)), last: private}
		}},
		{name: "a nested schema of the answer", policy: replace, of: func(size int) conversation {
			return conversation{answer: json.RawMessage(`{"type":"object","properties":{` + nested(size/8) + `}}`), last: private}
		}},
		// Core merges the branches into one object for the models that take no choice there.
		{name: "schemas with a choice at the root", policy: replace, of: func(size int) conversation {
			branches := list(16, func(i int) string {
				return fmt.Sprintf(`{"type":"object","properties":{"a":{"type":"string","maxLength":%d}},"required":["a"]}`, i)
			})
			schema := json.RawMessage(`{"type":"object","oneOf":[` + branches + `]}`)
			listed := tools(size/4/len(schema), "A tool.", "")
			for i := range listed {
				listed[i].schema = schema
			}
			return conversation{tools: listed, last: private}
		}},
		{name: "free-form objects", policy: replace, of: func(size int) conversation {
			const each = 100
			properties := list(each, func(i int) string { return fmt.Sprintf(`"p%d":{"type":"object"}`, i) })
			arguments := "{" + list(each, func(i int) string { return fmt.Sprintf(`"p%d":{"name":"value"}`, i) }) + "}"
			count := size / 2 / len(arguments)
			return conversation{tools: tools(count, "A tool.", properties),
				turns: turns(count, conversationTurn{said: "Working.", arguments: arguments, result: "Done."}), last: private}
		}},
		{name: "loaded tools", policy: replace, only: catalog.RouteResponses, of: func(size int) conversation {
			part := text[:size/200]
			return conversation{loaded: tools(100, part, `"a":{"type":"string","description":"`+part+`"}`), last: private}
		}},
		{name: "a coding agent", policy: replace, of: func(size int) conversation {
			properties := list(9, func(i int) string {
				return fmt.Sprintf(`"p%d":{"type":"string","description":"%s","enum":["a","b","c"]}`, i, text[:70])
			})
			return conversation{system: text[:min(20_000, size)], tools: tools(40, text[:700], properties),
				turns: turns(size/4700, conversationTurn{said: text[:160], arguments: `{"file_path":"/work/src/main.go","offset":10,"limit":200}`, result: text[:4200]}), last: private}
		}},
		{name: "an image of another type", of: func(size int) conversation {
			return conversation{image: "/9j/" + strings.Repeat("AAAA", size/4)}
		}},
		{name: "restored values", policy: restore, of: func(size int) conversation {
			return conversation{last: list(size/40, func(i int) string { return fmt.Sprintf("someone.%020d@stogas.dev", i) })}
		}},
	}

	// measured is a request after one step, as the run keeps it.
	type measured struct {
		lease *requestMemoryLease
		run   *providerRun
	}
	admission := &requestMemoryAdmission{}
	prepare := func(route catalog.Route, policy *redaction.Policy, body []byte) measured {
		t.Helper()
		received := len(body)
		lease, ok := admission.acquire(cap(body))
		if !ok {
			t.Fatal("request was not admitted")
		}
		fields, err := catalog.DecodeRequestBody(body, lease.admitJSON)
		if err == nil {
			err = lease.prepare(len(body), 0)
		}
		if err != nil {
			t.Fatal(err)
		}
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Body: body, Fields: fields, Method: http.MethodPost, Path: mustCatalogPath(t, route), RedactionPolicy: policy,
			ReserveBody: func(changed, beside int) error { return lease.prepare(max(received, changed), beside) },
		})
		if err != nil {
			t.Fatal(err)
		}
		state := stogas.NewState(resolution, "sk-test", nil, stogas.AdapterFor(resolution.Provider))
		for _, step := range []func(*stogas.State) error{stogas.ValidateRequest, state.Adapter.SanitizeRequest, state.Adapter.EstimateHold} {
			if err := step(state); err != nil {
				t.Fatal(err)
			}
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
		request, err := resolution.ToBifrost(ctx)
		if err == nil {
			err = stogas.PrepareProviderRequest(ctx, state, request)
		}
		// Azure learns its deployment name at authorization and prepares again.
		if err == nil && resolution.Provider == schemas.Azure {
			if err = resolution.SetWireModel("deployment"); err == nil {
				request, err = resolution.ToBifrost(ctx)
			}
			if err == nil {
				err = stogas.PrepareProviderRequest(ctx, state, request)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		pair := &providerPair{Pair: state.Pair, ctx: ctx, request: request}
		return measured{lease, &providerRun{
			client: &requestContext{memory: lease}, state: state,
			plan: resolution, planBytes: max(cap(body), resolution.PlanBytes()), pair: pair, attempted: pair,
		}}
	}
	liveHeap := func() int64 {
		sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		metrics.Read(sample)
		return int64(sample[0].Value.Uint64())
	}
	// Collect after every 2% of heap growth.
	defer debug.SetGCPercent(debug.SetGCPercent(2))
	for _, shape := range shapes {
		for _, route := range []catalog.Route{catalog.RouteChat, catalog.RouteResponses, catalog.RouteMessages} {
			for _, model := range []string{"openai-gpt-5.6-sol", "azure-gpt-5.6-luna", "anthropic-claude-sonnet-4-6", "google-cloud-gemini-3.5-flash"} {
				claude := strings.HasPrefix(model, "anthropic-")
				if route == catalog.RouteMessages && !claude || shape.only != "" && (route != shape.only || claude || strings.HasPrefix(model, "google-")) {
					continue
				}
				name := fmt.Sprintf("%s for %s on %s", shape.name, model, route)
				// One-time state, such as tokenizer tables, is not request memory.
				prepare(route, shape.policy, measuredBody(t, route, model, shape.of(1<<16))).lease.release()
				body := measuredBody(t, route, model, shape.of(size))
				bytes := int64(cap(body))
				var request measured
				var base, peak int64
				// A collection the sampler did not read could hide the peak. On a
				// busy machine the sampler can fall behind, so measure again.
				for attempt := 1; ; attempt++ {
					// A pool keeps what it holds, such as the encoder's buffer, for one collection.
					runtime.GC()
					runtime.GC()
					base, peak = liveHeap(), 0
					missed := false
					stop, stopped := make(chan struct{}), make(chan struct{})
					go func() {
						defer close(stopped)
						samples := []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}, {Name: "/gc/heap/live:bytes"}}
						metrics.Read(samples)
						for cycles := samples[0].Value.Uint64(); ; cycles = samples[0].Value.Uint64() {
							metrics.Read(samples)
							missed = missed || samples[0].Value.Uint64() > cycles+1
							peak = max(peak, int64(samples[1].Value.Uint64()))
							select {
							case <-stop:
								return
							default:
							}
						}
					}()
					request = prepare(route, shape.policy, body)
					close(stop)
					<-stopped
					if !missed {
						break
					}
					if attempt == 3 {
						t.Fatalf("%s: the live heap sampler missed a collection in each of %d measurements", name, attempt)
					}
					request.lease.release()
					request = measured{}
				}
				fits := func(what string, cost int64) {
					charge, report := request.lease.weight, t.Logf
					if cost > charge+charge/16 { // The allocator rounds sizes up.
						report = t.Errorf
					}
					report("%s: %s is %.2f times the body, for a charge of %.2f", name, what, float64(cost)/float64(bytes), float64(charge)/float64(bytes))
				}
				fits("the peak of its preparation", peak-base+bytes)
				body = nil
				keeps := func(when string) {
					request.run.hold()
					// What a pool or another goroutine holds for a moment is gone after a few collections.
					var kept int64 = math.MaxInt64
					for range 4 {
						runtime.GC()
						kept = min(kept, liveHeap()-base+bytes)
					}
					fits("twice what it keeps "+when, 2*kept)
				}
				request.run.pair.releaseInput(request.run.plan)
				keeps("while another pair may follow")
				request.run.plan.ReleasePlan()
				request.run.plan = nil
				keeps("for its reply")
				if body, _ := providerutils.PreparedRequestBody(request.run.pair.ctx); len(body) == 0 {
					t.Errorf("%s: no provider body", name)
				}
				request.lease.release()
			}
		}
	}
}
