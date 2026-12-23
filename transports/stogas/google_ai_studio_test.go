package stogas

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// TestGoogleAIStudioGetsEachCallInTheCustomersName sends a customer's request to the version of the
// Gemini Developer API that has every field, with the customer's key in its header and never in the URL,
// and with the name of this gateway, which Google's guide for partners asks of every gateway
// (https://aistudio.google.com/docs/partner-integration). No other header says anything about the client.
func TestGoogleAIStudioGetsEachCallInTheCustomersName(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, test := range []struct{ path, client, called string }{
		{geminiChatPath, `"messages":[{"role":"user","content":"hi"}]`, "/v1beta/models/gemini-3.8-flash:generateContent"},
		{geminiChatPath, `"messages":[{"role":"user","content":"hi"}],"stream":true`, "/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse"},
		{geminiResponsesPath, `"input":"hi"`, "/v1beta/models/gemini-3.8-flash:generateContent"},
		{geminiResponsesPath, `"input":"hi","stream":true`, "/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse"},
	} {
		call, err := runGemini(t, test.path, `{"model":"google-ai-studio-gemini-3.8-flash","user":"ana@example.com","session_id":"conv-1","prompt_cache_key":"docs","metadata":{"plan":"pro"},`+test.client+`}`,
			geminiEvents(geminiEvent(geminiCandidate("STOP", `{"text":"Hi."}`), geminiUsage)))
		if err != nil || call.failure != nil {
			t.Fatalf("%s %s: %v, %+v", test.path, test.client, err, call.failure)
		}
		want := http.Header{
			"Content-Length": {fmt.Sprint(len(call.sent))}, "Content-Type": {"application/json"},
			"X-Goog-Api-Client": {"stogas-gateway/" + strings.TrimPrefix(GatewayVersion, "v")}, "X-Goog-Api-Key": {"customer-key"},
		}
		if strings.Contains(test.client, `"stream"`) {
			want["Accept"], want["Cache-Control"] = []string{"text/event-stream"}, []string{"no-cache"}
		}
		if call.path != test.called || !maps.EqualFunc(call.headers, want, slices.Equal) {
			t.Errorf("%s %s: called %s with %v, want %s with %v", test.path, test.client, call.path, call.headers, test.called, want)
		}
		if sent := string(call.sent); strings.Contains(sent, "ana@") || strings.Contains(sent, "conv-1") || strings.Contains(sent, "docs") || strings.Contains(sent, "pro\"") {
			t.Errorf("%s %s: the body says something of the client: %s", test.path, test.client, sent)
		}
	}
	call, err := runGemini(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"hi"}]}`, geminiEvents(geminiEvent(geminiCandidate("STOP", `{"text":"Hi."}`), geminiUsage)))
	if name := call.headers.Values(googleClientHeader); err != nil || name != nil {
		t.Errorf("Agent Platform, which does not ask for the name, got %q, %v", name, err)
	}
}

// TestGoogleAIStudioSendsWhatGoogleCounted prepares clients' requests in OpenAI's fields for Gemini 4,
// and each body must equal a request that the Developer API checked and counted, without its charge
// (capture google-ai-studio/count-tokens-requests). An effort whose thinking level Google refused goes
// as the nearest one that the model takes. Gemini Helium, whose name states no version, gets the same.
func TestGoogleAIStudioSendsWhatGoogleCounted(t *testing.T) {
	catalogtest.UseFallback(t)
	const question = "What is the weather in Paris and in Rome? Look up each city."
	chat := func(rest string) string {
		return `{"model":"google-ai-studio-gemini-4-hydrogen","messages":[{"role":"user","content":"` + question + `"}` + rest + `}`
	}
	const low = `,"max_completion_tokens":2000,"reasoning_effort":"low"`
	call := func(id, city string) string {
		return `{"id":"` + id + `","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"` + city + `\"}"}}`
	}
	responses := func(deployment, tools, rest string) string {
		return `{"model":"` + deployment + `","input":[{"role":"user","content":"` + question + `"}],"max_output_tokens":2000,"reasoning":{"effort":"low"},"tools":[` + tools + `]` + rest + `}`
	}
	clients := map[string][2]string{
		"gemini-4-hydrogen: every field": {geminiResponsesPath, responses("google-ai-studio-gemini-4-hydrogen-fast",
			strings.Replace(geminiResponsesFunction, `"strict":false`, `"strict":true`, 1)+`,{"type":"web_search"},{"type":"web_fetch"},{"type":"code_interpreter","container":{"type":"auto"}}`,
			`,"instructions":"Answer in one word.","prompt_cache_options":{"mode":"explicit"},"safety_identifier":"user_1","labels":{"team":"search"},"store":false,`+
				`"text":{"format":{"type":"json_schema","name":"weather","strict":true,"schema":{"type":"object","properties":{"sunny":{"type":"boolean"}},"required":["sunny"],"additionalProperties":false}}}`)},
		"gemini-4-hydrogen: stop sequences":                     {geminiChatPath, chat(`],"seed":7,"stop":["END"]` + low)},
		"gemini-4-hydrogen: mode ANY with allowedFunctionNames": {geminiChatPath, chat(`],"tool_choice":{"type":"function","function":{"name":"get_weather"}},` + geminiWeather + low)},
		"gemini-4-hydrogen: Google Maps":                        {geminiResponsesPath, responses("google-ai-studio-gemini-4-hydrogen", `{"type":"google_maps"}`, "")},
		"gemini-4-hydrogen: calls with the placeholder": {geminiChatPath, chat(`,{"role":"assistant","tool_calls":[` + call("call_1", "Paris") + "," + call("call_2", "Rome") + `]},` +
			`{"role":"tool","tool_call_id":"call_1","content":"Sunny, 27 C"},{"role":"tool","tool_call_id":"call_2","content":"Sunny, 27 C"}],` + geminiWeather + low)},
	}
	compared := map[string]int{}
	for name, recorded := range providerCapture(t, "google-ai-studio/count-tokens-requests") {
		var counted struct {
			Request map[string]json.RawMessage `json:"generateContentRequest"`
		}
		if err := json.Unmarshal(recorded.Request.Body, &counted); err != nil {
			t.Fatal(err)
		}
		took := recorded.Response.Status == http.StatusOK
		model, level, thinking := strings.Cut(name, ": thinkingLevel ")
		client := clients[name]
		if thinking {
			client = [2]string{geminiChatPath, `{"model":"google-ai-studio-` + model + `","messages":[{"role":"user","content":"Say OK."}],"max_completion_tokens":2000,"reasoning_effort":"` + strings.ToLower(level) + `"}`}
		}
		if client[0] == "" {
			if took && name != "gemini-4-hydrogen: every field without the calls of its own tools" {
				t.Errorf("no client's request for %s", name)
			}
			continue
		}
		var sent map[string]json.RawMessage
		if err := json.Unmarshal(googleBody(t, client[0], client[1]), &sent); err != nil {
			t.Fatal(err)
		}
		if strings.Replace(string(sent["model"]), `"`, `"models/`, 1) != string(counted.Request["model"]) {
			t.Errorf("%s: sent the model %s", name, sent["model"])
		}
		delete(sent, "model")
		delete(counted.Request, "model")
		got, _ := json.Marshal(sent)
		want, _ := json.Marshal(counted.Request)
		if same := sameJSON(t, got, want); same != took {
			t.Errorf("%s: Google answered %d to %s, the gateway sends %s", name, recorded.Response.Status, want, got)
		}
		if !thinking {
			// A name without a version changes nothing of what a model gets.
			var helium map[string]json.RawMessage
			if err := json.Unmarshal(googleBody(t, client[0], strings.Replace(client[1], "gemini-4-hydrogen", "gemini-helium", 1)), &helium); err != nil {
				t.Fatal(err)
			}
			if delete(helium, "model"); !reflect.DeepEqual(helium, sent) {
				t.Errorf("%s: Gemini Helium gets %s, Gemini Hydrogen %s", name, helium, sent)
			}
		}
		if thinking && !took && !strings.Contains(string(got), `"thinkingLevel":"`+map[string]string{"MINIMAL": "LOW", "XHIGH": "HIGH"}[level]+`"`) {
			t.Errorf("%s: the gateway sends %s", name, got)
		}
		compared[fmt.Sprintf("thinking=%t took=%t", thinking, took)]++
	}
	if compared["thinking=false took=true"] != len(clients) || compared["thinking=true took=true"] != 16 || compared["thinking=true took=false"] != 4 {
		t.Errorf("compared %v", compared)
	}
}

// TestASignatureOfGoogleCloudStaysThere moves a conversation from Google Cloud to Google AI Studio, which
// refused the signatures that Agent Platform made. So the calls go with Google's placeholder, and the body
// must equal the request that the Developer API took.
func TestASignatureOfGoogleCloudStaysThere(t *testing.T) {
	catalogtest.UseFallback(t)
	signatures := providerCapture(t, "google-ai-studio/count-tokens-foreign-signatures")
	for _, from := range []string{"gemini-3.1-flash-lite", "gemini-3.8-flash"} {
		if refused := exchange(t, signatures, from+": the signatures of Agent Platform").Response; refused.Status != http.StatusBadRequest {
			t.Fatalf("%s: the Developer API answered %d to a signature of Agent Platform", from, refused.Status)
		}
		took := exchange(t, signatures, from+": the placeholder")
		if took.Response.Status != http.StatusOK {
			t.Fatalf("%s: the Developer API answered %d to the placeholder", from, took.Response.Status)
		}
		reply := geminiClientReply(t, strings.Replace(geminiAsk, "gemini-3.8-flash", from, 1)+`}`, exchange(t, signatures, from+": calls at mode AUTO"))
		client := strings.NewReplacer("google-cloud-", "google-ai-studio-", "gemini:"+testAccount+":", "gemini:acct-cloud:").Replace(geminiCallsBack(t, "gemini-4-hydrogen", reply.Choices[0].Message))
		if !strings.Contains(client, "gemini:acct-cloud:") {
			t.Fatalf("%s: the client got no signature: %s", from, client)
		}
		var counted struct {
			Request map[string]json.RawMessage `json:"generateContentRequest"`
		}
		var sent map[string]json.RawMessage
		if err := errors.Join(json.Unmarshal(took.Request.Body, &counted), json.Unmarshal(googleBody(t, geminiChatPath, client), &sent)); err != nil {
			t.Fatal(err)
		}
		delete(sent, "model")
		delete(counted.Request, "model")
		got, _ := json.Marshal(sent)
		if want, _ := json.Marshal(counted.Request); !sameJSON(t, got, want) {
			t.Errorf("%s: sent %s, the Developer API took %s", from, got, want)
		}
	}
}

// TestGoogleAIStudioSettlesAtTheTierThatRan sends each deployment's tier in the body, where the Developer
// API takes it and Agent Platform does not, and no header names one. Google runs a Priority request that
// is beyond the project's limits at Standard, and the reply says so, whole and in a stream. The prices
// are those of Google's page for 3.5 Flash-Lite in dollars per million tokens of input and output
// (https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite, December 23, 2026).
func TestGoogleAIStudioSettlesAtTheTierThatRan(t *testing.T) {
	catalogtest.UseFallback(t)
	const model = "google-ai-studio-gemini-3.5-flash-lite"
	for _, test := range []struct{ deployment, asks, reported, settled, cost string }{
		// 1,000,000 tokens of input and 100,000 of output, a tenth of them thoughts.
		{model, ``, `,"serviceTier":"standard"`, model, "0.55"},
		{model, ``, ``, model, "0.55"},
		{model + "-flex", `"flex"`, `,"serviceTier":"flex"`, model + "-flex", "0.275"},
		{model + "-fast", `"priority"`, `,"serviceTier":"priority"`, model + "-fast", "0.99"},
		{model + "-fast", `"priority"`, `,"serviceTier":"standard"`, model, "0.55"},
		{model + "-fast", `"priority"`, ``, model + "-fast", "0.99"},
	} {
		for _, stream := range []bool{false, true} {
			name := fmt.Sprintf("%s reported%s stream=%t", test.deployment, test.reported, stream)
			usage := `"usageMetadata":{"promptTokenCount":1000000,"candidatesTokenCount":90000,"thoughtsTokenCount":10000,"totalTokenCount":1100000` + test.reported + `}`
			client := `{"model":"` + test.deployment + `","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":65000`
			if stream {
				client += `,"stream":true`
			}
			call, err := runGemini(t, geminiChatPath, client+`}`, geminiEvents(strings.Replace(geminiEvent(geminiCandidate("STOP", `{"text":"Hi."}`), usage), "gemini-3.8-flash", "gemini-3.5-flash-lite", 1)))
			if err != nil || call.failure != nil {
				t.Fatalf("%s: %v, %+v", name, err, call.failure)
			}
			var sent struct {
				ServiceTier json.RawMessage `json:"serviceTier"`
			}
			if err := json.Unmarshal(call.sent, &sent); err != nil || string(sent.ServiceTier) != test.asks {
				t.Errorf("%s: sent %s", name, call.sent)
			}
			if tier := call.headers.Get("X-Vertex-AI-LLM-Shared-Request-Type"); tier != "" {
				t.Errorf("%s: sent the tier %s in a header", name, tier)
			}
			if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if settled := ExecutionDeployment(call.state).ID; settled != test.settled || mustMoney(call.state.UpstreamCostUSD).Cmp(mustMoney(test.cost)) != 0 {
				t.Errorf("%s: settled at %s for %s, want %s for %s", name, settled, call.state.UpstreamCostUSD, test.settled, test.cost)
			}
		}
	}
}

// TestGoogleAIStudioGetsTheEndUserAsALabel gives the Developer API the client's identifier of an end user
// as the label that its guide names for a gateway, in the form that a label can have, beside the
// request's own labels. Google Cloud gets none (TestGoogleCloudLabelsReachOnlyACustomersGeminiAndClaude).
func TestGoogleAIStudioGetsTheEndUserAsALabel(t *testing.T) {
	catalogtest.UseFallback(t)
	hash := func(identifier string) string {
		sum := sha256.Sum256([]byte(identifier))
		return hex.EncodeToString(sum[:])[:63]
	}
	long := strings.Repeat("0123456789abcdef", 4)
	for _, test := range []struct{ client, labels string }{
		{``, ``},
		{`"user":""`, ``},
		{`"user":"user-1"`, `{"safety_identifier":"user-1"}`},
		{`"safety_identifier":"hash_1"`, `{"safety_identifier":"hash_1"}`},
		{`"user":"user-1","safety_identifier":"hash_1"`, `{"safety_identifier":"hash_1"}`},
		{`"user":"` + long + `"`, `{"safety_identifier":"` + long[:63] + `"}`},
		{`"user":"ana@example.com"`, `{"safety_identifier":"` + hash("ana@example.com") + `"}`},
		{`"user":"User-1"`, `{"safety_identifier":"` + hash("User-1") + `"}`},
		{`"user":"zoë"`, `{"safety_identifier":"` + hash("zoë") + `"}`},
		{`"user":"user-1","labels":{"team":"search"}`, `{"safety_identifier":"user-1","team":"search"}`},
		{`"user":"user-1","labels":{"safety_identifier":"mine"}`, `{"safety_identifier":"mine"}`},
		{`"labels":{"team":"search"}`, `{"team":"search"}`},
	} {
		for path, input := range map[string]string{geminiChatPath: `"messages":[{"role":"user","content":"hi"}]`, geminiResponsesPath: `"input":"hi"`} {
			client := input
			if test.client != "" {
				client += "," + test.client
			}
			var sent struct {
				Labels json.RawMessage `json:"labels"`
			}
			body := googleBody(t, path, `{"model":"google-ai-studio-gemini-3.8-flash",`+client+`}`)
			if err := json.Unmarshal(body, &sent); err != nil || (len(sent.Labels) > 0) != (test.labels != "") ||
				test.labels != "" && !sameJSON(t, sent.Labels, []byte(test.labels)) {
				t.Errorf("%s %s: sent %s, want the labels %s", path, test.client, body, test.labels)
			}
		}
	}
}

// TestGoogleAIStudioStoresNoReply turns off a project's logs for every request, which Google keeps for a
// new project by default, and refuses a request to store its reply, because no client could read it back.
func TestGoogleAIStudioStoresNoReply(t *testing.T) {
	catalogtest.UseFallback(t)
	for path, input := range map[string]string{geminiChatPath: `"messages":[{"role":"user","content":"hi"}]`, geminiResponsesPath: `"input":"hi"`} {
		for _, store := range []string{``, `,"store":false`, `,"store":null`} {
			var sent struct {
				Store *bool `json:"store"`
			}
			body := googleBody(t, path, `{"model":"google-ai-studio-gemini-3.8-flash",`+input+store+`}`)
			if err := json.Unmarshal(body, &sent); err != nil || sent.Store == nil || *sent.Store {
				t.Errorf("%s%s: sent %s", path, store, body)
			}
		}
		if _, err := resolveGoogleState(t, path, `{"model":"google-ai-studio-gemini-3.8-flash",`+input+`,"store":true}`); err == nil || !strings.Contains(err.Error(), "store") {
			t.Errorf("%s: a request to store its reply got %v", path, err)
		}
	}
	// Agent Platform keeps no logs of a project and knows no such field.
	if body := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"hi"}]}`); strings.Contains(string(body), `"store"`) {
		t.Errorf("Agent Platform gets %s", body)
	}
}

// TestGeminiGetsASchemaAsTheClientWroteIt gives a function's parameters and a reply's schema to Gemini
// with every keyword, type and reference that the client wrote, and in the form that Google took where it
// refused the client's own (portableSchemas). Google checks them as JSON Schema and says what it refuses
// (capture google-ai-studio/count-tokens-schemas). Core merges a union at the root of a function's
// parameters, which Gemini takes only at mode AUTO, into one object of its properties.
func TestGeminiGetsASchemaAsTheClientWroteIt(t *testing.T) {
	catalogtest.UseFallback(t)
	const parameters, answer = "tools.0.functionDeclarations.0.parametersJsonSchema", "generationConfig.responseJsonSchema"
	send := func(at, place, schema string) []byte {
		client := map[string]string{
			geminiChatPath + parameters:      `"messages":[{"role":"user","content":"Look."}],"tools":[{"type":"function","function":{"name":"look","parameters":` + schema + `}}]`,
			geminiResponsesPath + parameters: `"input":"Look.","tools":[{"type":"function","name":"look","strict":false,"parameters":` + schema + `}]`,
			geminiChatPath + answer:          `"messages":[{"role":"user","content":"Look."}],"response_format":{"type":"json_schema","json_schema":{"name":"found","schema":` + schema + `}}`,
			geminiResponsesPath + answer:     `"input":"Look.","text":{"format":{"type":"json_schema","name":"found","strict":false,"schema":` + schema + `}}`,
		}[at+place]
		sent := gjson.GetBytes(googleBody(t, at, `{"model":"google-ai-studio-gemini-4-hydrogen",`+client+`}`), place)
		return []byte(sent.Raw)
	}
	recorded := providerCapture(t, "google-ai-studio/count-tokens-schemas")
	schemaOf := func(name string) string {
		request := gjson.GetBytes(exchange(t, recorded, name).Request.Body, "generateContentRequest")
		return cmp.Or(request.Get(parameters).Raw, request.Get(answer).Raw)
	}
	compared := map[string]int{}
	for name, counted := range recorded {
		if strings.HasSuffix(name, ", rewritten") {
			continue
		}
		form, forAnswer := strings.CutPrefix(name, "an answer: ")
		took, rewritten := recorded[name+", rewritten"]
		schema := schemaOf(name)
		want, kind := schema, "as written"
		switch {
		case rewritten && took.Response.Status == http.StatusOK && counted.Response.Status == http.StatusBadRequest:
			want, kind = schemaOf(name+", rewritten"), "rewritten"
		case counted.Response.Status != http.StatusOK:
			continue // TestEveryModelGetsASchemaThatItTakes sends what no form of the schema would change.
		}
		places := []string{parameters, answer}
		switch {
		case forAnswer:
			places = places[1:]
		case rewritten || schema == "{}": // OpenAI wants an object at the root of a reply's schema.
			places = places[:1]
		}
		for _, at := range []string{geminiChatPath, geminiResponsesPath} {
			for _, place := range places {
				if got := send(at, place, schema); !sameJSON(t, got, []byte(want)) {
					t.Errorf("%s: %s sends %s %s, want %s", form, at, place, got, want)
				}
			}
		}
		compared[kind]++
	}
	if compared["as written"] != 33 || compared["rewritten"] != 12 {
		t.Errorf("compared %v schemas", compared)
	}
	const union = `{"anyOf":[{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]},{"type":"object","properties":{"b":{"type":"integer"}},"required":["b"]}]}`
	if got := send(geminiChatPath, parameters, union); !sameJSON(t, got, []byte(`{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}}}`)) {
		t.Errorf("a union at the root goes as %s", got)
	}
	if got := send(geminiChatPath, answer, union); !sameJSON(t, got, []byte(union)) {
		t.Errorf("a reply's union at the root goes as %s", got)
	}
}

// TestGeminiIsBilledEachSearchThatItRuns counts the queries of the search calls of a reply, each once, for
// Gemini Helium too, whose name does not show that Google bills it by the query. A query that only the
// grounding lists ran in an earlier step, which paid for it.
func TestGeminiIsBilledEachSearchThatItRuns(t *testing.T) {
	catalogtest.UseFallback(t)
	search := func(queries string) string {
		return `{"toolCall":{"toolType":"GOOGLE_SEARCH_WEB","args":{"queries":[` + queries + `]},"id":"s"},"thoughtSignature":"c2ln"},`
	}
	const text, stop = `{"text":"Hi."}`, `,"finishReason":"STOP","groundingMetadata":{"webSearchQueries":["a","z"]}`
	for _, model := range []string{"gemini-helium", "gemini-4-hydrogen", "gemini-3.8-flash"} {
		event := func(parts, rest string) string {
			return `{"candidates":[{"content":{"role":"model","parts":[` + parts + `]}` + rest + `}],` + geminiUsage + `,"modelVersion":"` + model + `","responseId":"r1"}`
		}
		for name, test := range map[string]struct {
			events []string
			billed string
		}{
			"three queries":         {[]string{event(search(`"a","b"," a ","","c"`)+text, stop)}, "3"},
			"two calls":             {[]string{event(search(`"a"`)+search(`"a","b"`)+text, stop)}, "2"},
			"two calls in events":   {[]string{event(search(`"a"`)+text, ""), event(search(`"a","b"`)+text, stop)}, "2"},
			"a call without any":    {[]string{event(search("")+text, stop)}, ""},
			"only in the grounding": {[]string{event(text, stop)}, ""},
		} {
			for _, stream := range []string{"", `,"stream":true`} {
				if stream == "" && len(test.events) > 1 {
					continue
				}
				call, err := runGemini(t, geminiResponsesPath, `{"model":"google-ai-studio-`+model+`","input":"hi","tools":[{"type":"web_search"}]`+stream+`}`, geminiEvents(test.events...))
				if err != nil || call.failure != nil {
					t.Fatalf("%s, %s%s: %v, %+v", model, name, stream, err, call.failure)
				}
				if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
					t.Fatal(err)
				}
				if billed := meterQuantity(findMeterEstimate(call.state.FinalMeters, catalog.MeterGoogleSearchCalls)); billed != test.billed {
					t.Errorf("%s, %s%s: billed %q searches, want %q", model, name, stream, billed, test.billed)
				}
			}
		}
	}
}
