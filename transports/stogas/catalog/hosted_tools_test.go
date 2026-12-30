package catalog

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestRequestHostedToolsFollowToolChoice(t *testing.T) {
	const tools = `[{"type":"function","name":"lookup","parameters":{}},{"type":"web_search_20250305"},{"type":"web_fetch"}]`
	all := []HostedTool{HostedToolWebSearch, HostedToolWebFetch}
	for _, test := range []struct {
		name            string
		route           Route
		body            string
		listed, enabled []HostedTool
	}{
		{name: "every listed tool", route: RouteResponses, body: `{"tools":` + tools + `}`, listed: all, enabled: all},
		{name: "auto", route: RouteResponses, body: `{"tools":` + tools + `,"tool_choice":"auto"}`, listed: all, enabled: all},
		{name: "required", route: RouteResponses, body: `{"tools":` + tools + `,"tool_choice":"required"}`, listed: all, enabled: all},
		{name: "none", route: RouteResponses, body: `{"tools":` + tools + `,"tool_choice":"none"}`, listed: all},
		{name: "a forced function", route: RouteResponses, body: `{"tools":` + tools + `,"tool_choice":{"type":"function","name":"lookup"}}`, listed: all},
		// The choice binds only the first call, after which the model can call every other tool.
		{name: "a forced tool", route: RouteResponses, body: `{"tools":` + tools + `,"tool_choice":{"type":"web_fetch"}}`, listed: all, enabled: all},
		{name: "allowed tools", route: RouteResponses,
			body:   `{"tools":` + tools + `,"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"lookup"},{"type":"web_search"}]}}`,
			listed: all, enabled: []HostedTool{HostedToolWebSearch}},
		{name: "a preview search, once", route: RouteResponses, body: `{"tools":[{"type":"web_search_preview"},{"type":"web_search"}]}`,
			listed: []HostedTool{HostedToolWebSearch}, enabled: []HostedTool{HostedToolWebSearch}},
		{name: "function tools alone", route: RouteResponses, body: `{"tools":[{"type":"function","name":"lookup","parameters":{}}]}`},
		// A name states nothing: only a tool's type makes it hosted.
		{name: "client tools named as hosted tools", route: RouteResponses,
			body: `{"tools":[{"type":"function","name":"web_search","parameters":{}},{"type":"custom","name":"web_fetch"},` +
				`{"type":"namespace","name":"web","description":"","tools":[{"type":"function","name":"web_search_preview"}]}]}`},
		{name: "a forced function named as a hosted tool", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"web_search","parameters":{}},{"type":"web_search"}],"tool_choice":{"type":"function","name":"web_search"}}`,
			listed: []HostedTool{HostedToolWebSearch}},
		{name: "tools that do not parse", route: RouteResponses, body: `{"tools":{"type":"web_search"}}`},
		{name: "Chat Completions", route: RouteChat, body: `{"tools":` + tools + `}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(test.body), &raw); err != nil {
				t.Fatal(err)
			}
			use := readRequestTools(test.route, raw).hosted
			if !slices.Equal(use.listed, test.listed) || !slices.Equal(use.enabled, test.enabled) || !slices.Equal(use.reached, test.enabled) {
				t.Fatalf("listed %v, enabled %v and reached %v, want %v and %v", use.listed, use.enabled, use.reached, test.listed, test.enabled)
			}
		})
	}
}

// Policies read every MCP server and container tool as the request's, since the provider contacts
// or starts them whatever tool_choice says, while data handling joins only the tools that request
// content can reach.
func TestRequestContentReachesOnlyToolsThatCanGetIt(t *testing.T) {
	const (
		server      = `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp"}`
		interpreter = `{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}`
		mounted     = `{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`
		skilled     = `{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"inline","name":"s","description":"d","source":{"type":"base64","media_type":"application/zip","data":"UEs="}}]}}`
		approval    = `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`
		declined    = `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":false}`
		deferred    = `{"type":"mcp_call","id":"mcp_1","server_label":"a","name":"lookup","arguments":"{}","status":"in_progress"}`
		finished    = `{"type":"mcp_call","id":"mcp_1","server_label":"a","name":"lookup","arguments":"{}","output":"ok"}`
		paused      = `{"type":"web_search_call","id":"srvtoolu_1","status":"in_progress","action":{"type":"search","query":"q"}}`
		searched    = `{"type":"web_search_call","id":"srvtoolu_1","status":"completed","action":{"type":"search","query":"q"}}`
		cut         = `{"type":"web_search_call","id":"srvtoolu_1","status":"incomplete","action":{"type":"search","query":""}}`
		late        = `{"type":"web_search_call","id":"srvtoolu_1","status":"completed","action":{"type":"search","sources":[]}}`
		codeSearch  = `{"type":"web_search_20260209"}`
		waitingCode = `{"type":"code_interpreter_call","id":"srvtoolu_2","call_id":"srvtoolu_2","status":"in_progress","code":"1","code_execution_tool_name":"code_execution","code_execution_input":"{}"}`
		codeResult  = `{"type":"code_interpreter_call","id":"srvtoolu_2","call_id":"srvtoolu_2","status":"completed","code_execution_tool_name":"code_execution","code_execution_result_type":"code_execution_result"}`
		answer      = `{"type":"function_call_output","call_id":"toolu_1","output":"ok"}`
		text        = `{"role":"assistant","content":"Done"}`
		again       = `{"role":"user","content":"Again"}`
	)
	search := []HostedTool{HostedToolWebSearch}
	mcp := []HostedTool{HostedToolMCP}
	code := []HostedTool{HostedToolCodeInterpreter}
	for _, test := range []struct {
		name, body              string
		enabled, reached, first []HostedTool
		codeRuns                bool
	}{
		{name: "a server the model may call", body: `{"tools":[` + server + `]}`, enabled: mcp, reached: mcp},
		{name: "a server under tool_choice none", body: `{"tools":[` + server + `],"tool_choice":"none"}`, enabled: mcp},
		{name: "an approved call under tool_choice none", body: `{"tools":[` + server + `],"tool_choice":"none","input":[` + approval + `]}`,
			enabled: mcp, reached: mcp, first: mcp},
		{name: "a declined call under tool_choice none", body: `{"tools":[` + server + `],"tool_choice":"none","input":[` + declined + `]}`, enabled: mcp},
		{name: "a deferred call under tool_choice none", body: `{"tools":[` + server + `],"tool_choice":"none","input":[` + deferred + `]}`,
			enabled: mcp, reached: mcp, first: mcp},
		{name: "a finished call under tool_choice none", body: `{"tools":[` + server + `],"tool_choice":"none","input":[` + finished + `]}`, enabled: mcp},
		{name: "a paused search under tool_choice none", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + paused + `]}`,
			enabled: search, reached: search, first: search},
		{name: "a finished search under tool_choice none", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + searched + `]}`},
		{name: "a paused search the model may call again", body: `{"tools":[{"type":"web_search"}],"input":[` + paused + `]}`,
			enabled: search, reached: search, first: search},
		{name: "a search that the output limit cut", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + cut + `]}`},
		{name: "a paused search whose result came", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + paused + `,` + answer + `,` + late + `,` + text + `]}`},
		// Claude runs a call only in the turn that it belongs to.
		{name: "a paused search before another message", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + paused + `,` + again + `]}`},
		{name: "a paused search before another reply", body: `{"tools":[{"type":"web_search"}],"tool_choice":"none","input":[` + paused + `,` + answer + `,` + text + `]}`},
		{name: "waiting code that can search under tool_choice none", body: `{"tools":[` + codeSearch + `],"tool_choice":"none","input":[` + waitingCode + `,` + answer + `]}`,
			enabled: []HostedTool{HostedToolWebSearch, HostedToolCodeInterpreter}, reached: []HostedTool{HostedToolWebSearch, HostedToolCodeInterpreter},
			first: []HostedTool{HostedToolWebSearch, HostedToolCodeInterpreter}},
		{name: "code whose result came under tool_choice none", body: `{"tools":[` + codeSearch + `],"tool_choice":"none","input":[` + waitingCode + `,` + answer + `,` + codeResult + `]}`},
		{name: "a container the model may use", body: `{"tools":[` + interpreter + `]}`, enabled: code, reached: code, codeRuns: true},
		{name: "an empty container under tool_choice none", body: `{"tools":[` + interpreter + `],"tool_choice":"none"}`, enabled: code},
		{name: "mounted files under tool_choice none", body: `{"tools":[` + mounted + `],"tool_choice":"none"}`, enabled: code, reached: code},
		{name: "a skill under tool_choice none", body: `{"tools":[` + skilled + `],"tool_choice":"none"}`,
			enabled: []HostedTool{HostedToolShell}, reached: []HostedTool{HostedToolShell}},
		{name: "a container that allowed_tools leaves out", body: `{"tools":[` + interpreter + `,{"type":"web_search"}],` +
			`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`,
			enabled: []HostedTool{HostedToolWebSearch, HostedToolCodeInterpreter}, reached: []HostedTool{HostedToolWebSearch}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(test.body), &raw); err != nil {
				t.Fatal(err)
			}
			use := readRequestTools(RouteResponses, raw).hosted
			if !slices.Equal(use.enabled, test.enabled) || !slices.Equal(use.reached, test.reached) || !slices.Equal(use.first, test.first) ||
				use.codeRuns != test.codeRuns {
				t.Fatalf("enabled %v, reached %v, first %v and code %t, want %v, %v, %v and %t",
					use.enabled, use.reached, use.first, use.codeRuns, test.enabled, test.reached, test.first, test.codeRuns)
			}
		})
	}
}

func TestEffectiveDataHandlingOnlyWorsens(t *testing.T) {
	loadTestCatalog(t)
	places := activeState().places
	days := func(value int) *int { return &value }
	yes, no := true, false
	deployment := Deployment{
		DataHandling: DataHandling{ProcessingLocation: "US", StorageLocation: "none", RetentionDays: days(0), TrainingUse: &no,
			ZeroDataRetention: true, EndToEndEncrypted: true, TEE: true, TEEVerified: true, SharedWith: []string{"openai"},
			Certifications: []string{"soc2-type2", "iso-27001", "hipaa-eligible"}},
		Locations: places,
		HostedTools: map[HostedTool]HostedToolOffer{
			HostedToolWebSearch: {DataHandling: HostedToolDataHandling{ProcessingLocation: "DE", RetentionDays: Stated[int]{Set: true, Value: days(30)}}},
			HostedToolWebFetch: {DataHandling: HostedToolDataHandling{ProcessingLocation: "unknown", StorageLocation: "unknown",
				RetentionDays: Stated[int]{Set: true}, ZeroDataRetention: &no, TrainingUse: Stated[bool]{Set: true, Value: &yes}, EndToEndEncrypted: &no, TEE: &no, TEEVerified: &no,
				SharedWith: []string{"anthropic", "openai", "unknown"}, Certifications: []string{"soc2-type2", "iso-27001", "fedramp-high"}}},
			HostedToolMCP: {DataHandling: HostedToolDataHandling{TrainingUse: Stated[bool]{Set: true}}},
		},
	}
	if got := deployment.effectiveDataHandling(nil, contentUse{}); !reflect.DeepEqual(got, deployment.DataHandling) {
		t.Fatalf("no tools changed data handling: %+v", got)
	}
	search := deployment.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebSearch}})
	// A tool that keeps content ends zero data retention although its record does not say so, and
	// keeps it in a place that nothing states.
	if search.ProcessingLocation != "world" || search.StorageLocation != "unknown" || search.RetentionDays == nil || *search.RetentionDays != 30 ||
		search.ZeroDataRetention || !search.TEEVerified || !search.EndToEndEncrypted {
		t.Fatalf("web search: %+v", search)
	}
	// A tool that leaves the TEE ends the encryption and the verification that rest on it.
	outside := deployment
	outside.HostedTools = map[HostedTool]HostedToolOffer{HostedToolWebSearch: {DataHandling: HostedToolDataHandling{TEE: &no}}}
	if got := outside.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebSearch}}); got.TEE || got.TEEVerified || got.EndToEndEncrypted ||
		!got.ZeroDataRetention {
		t.Fatalf("a tool outside the TEE: %+v", got)
	}
	fetch := deployment.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebSearch, HostedToolWebFetch}})
	if fetch.ProcessingLocation != "unknown" || fetch.StorageLocation != "unknown" || fetch.RetentionDays != nil || fetch.ZeroDataRetention ||
		fetch.TrainingUse == nil || !*fetch.TrainingUse || fetch.EndToEndEncrypted || fetch.TEE || fetch.TEEVerified ||
		!slices.Equal(fetch.SharedWith, []string{"anthropic", "openai", "unknown"}) || !slices.Equal(search.SharedWith, []string{"openai"}) {
		t.Fatalf("web fetch: %+v", fetch)
	}
	// A request keeps the certifications that cover each tool that it lists, and a tool's list adds
	// none: no list keeps them all, and an empty one keeps none.
	if !slices.Equal(fetch.Certifications, []string{"soc2-type2", "iso-27001"}) ||
		!slices.Equal(search.Certifications, deployment.DataHandling.Certifications) || len(deployment.DataHandling.Certifications) != 3 {
		t.Fatalf("certifications: web fetch %v, web search %v, deployment %v", fetch.Certifications, search.Certifications, deployment.DataHandling.Certifications)
	}
	uncovered := deployment
	uncovered.HostedTools = map[HostedTool]HostedToolOffer{HostedToolWebSearch: {DataHandling: HostedToolDataHandling{Certifications: []string{}}}}
	if got := uncovered.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebSearch}}); len(got.Certifications) != 0 {
		t.Fatalf("a tool that no certification covers kept %v", got.Certifications)
	}
	// Unknown training use replaces false and ends zero data retention, and never replaces true.
	if got := deployment.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolMCP}}); got.TrainingUse != nil || got.ZeroDataRetention {
		t.Fatalf("a tool whose training use is unknown: %+v", got)
	}
	if got := deployment.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebFetch, HostedToolMCP}}); got.TrainingUse == nil || !*got.TrainingUse {
		t.Fatalf("unknown training use replaced true: %+v", got)
	}
	if *deployment.DataHandling.RetentionDays != 0 || deployment.DataHandling.TrainingUse == nil {
		t.Fatal("the join changed the deployment's own facts")
	}
	offered := deployment
	delete(offered.HostedTools, HostedToolWebFetch)
	if got := offered.effectiveDataHandling(nil, contentUse{tools: []HostedTool{HostedToolWebFetch}}); !reflect.DeepEqual(got, deployment.DataHandling) {
		t.Fatalf("a tool that the deployment does not run changed data handling: %+v", got)
	}
}

// TestRoutingPrefersDeploymentsThatTakeEveryTool sends the web tools to a model that Bedrock and Anthropic's hosting on
// AWS serve. Bedrock runs none, so it serves the request without them where nothing else can.
func TestRoutingPrefersDeploymentsThatTakeEveryTool(t *testing.T) {
	loadTestCatalog(t)
	aws := map[string][]int{"aws": {0}}
	simulation := simulate(RequestInput{AvailableCredentials: aws}, RouteResponses, "claude-fable-5-1", toolsOf("function", "web_fetch_20250910"))
	if simulation.Err != nil {
		t.Fatal(simulation.Err)
	}
	var served []string
	for _, pair := range simulation.Pairs {
		served = append(served, pair.Deployment.ID)
	}
	if !slices.Equal(served, []string{"aws-claude-fable-5-1-anthropic-hosted"}) {
		t.Fatalf("pairs %v", served)
	}
	var removed []string
	for _, entry := range simulation.Removed {
		if entry.Reason == RemovedHostedTool && slices.Equal(entry.Tools, []string{"web_fetch_20250910"}) {
			removed = append(removed, entry.Deployment)
		}
	}
	slices.Sort(removed)
	if !slices.Equal(removed, []string{"aws-claude-fable-5-1", "aws-claude-fable-5-1-us"}) {
		t.Fatalf("removed %v from %+v", removed, simulation.Removed)
	}

	for choice, want := range map[string]string{
		"": "", `,"tool_choice":"auto"`: "", `,"tool_choice":"none"`: "",
		`,"tool_choice":"required"`:            "No deployment for this request runs web_fetch or web_search, which tool_choice asks for. Change tool_choice or choose another model.",
		`,"tool_choice":{"type":"web_search"}`: "No deployment for this request runs web_search, which tool_choice asks for. Change tool_choice or choose another model.",
	} {
		simulation = simulate(RequestInput{AvailableCredentials: aws}, RouteResponses, "deployment:aws-claude-fable-5-1", toolsOf("web_fetch", "web_search")+choice)
		if want == "" {
			if simulation.Err != nil || len(simulation.Pairs) != 1 || len(describeRemovals(simulation.Removed)) != 0 {
				t.Errorf("tool_choice %s: %v, pairs %v, removed %v", choice, simulation.Err, simulation.Pairs, describeRemovals(simulation.Removed))
			}
			continue
		}
		if refusal := PublicError(simulation.Err); refusal.Code != "unsupported_tool" || refusal.Param != "tool_choice" || refusal.Message != want {
			t.Errorf("tool_choice %s: %+v", choice, refusal)
		}
	}
}

// Policies judge the request that a deployment gets. A filter that rules out a tool leaves the deployments that lack it,
// which serve the request without the tool, unless a policy keeps every tool of a request.
func TestPoliciesJudgeTheRequestThatADeploymentGets(t *testing.T) {
	loadTestCatalog(t)
	const bedrock, hosted = "aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted"
	for _, test := range []struct{ name, policy, tools, deployment, lost, refused string }{
		{"no policy", `{}`, `{"type":"web_fetch"}`, hosted, "", ""},
		{"a denied tool", `{"routing":{"filter":"!('web_fetch' in request.hostedTools)"}}`, `{"type":"web_fetch"}`, bedrock, "tools.web_fetch", ""},
		{"another tool", `{"routing":{"filter":"!('web_fetch' in request.hostedTools)"}}`, `{"type":"web_search"}`, hosted, "", ""},
		{"a denied tool that must stay", `{"routing":{"filter":"!('web_fetch' in request.hostedTools)","dropParameters":{"deny":["tools"]}}}`, `{"type":"web_fetch"}`, "", "", "model_unavailable"},
		{"a tool that must stay", `{"routing":{"filter":"deployment.id == '` + bedrock + `'","dropParameters":{"deny":["tools"]}}}`, `{"type":"web_fetch"}`, "", "", "model_unavailable"},
		{"a place where no deployment runs the tool", `{"routing":{"filter":"deployment.dataHandling.processingLocation == 'US'"}}`, `{"type":"web_fetch"}`, bedrock + "-us", "tools.web_fetch", ""},
	} {
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", AvailableCredentials: map[string][]int{"aws": {0}},
			Policy: composedPolicies(t, policy.OrganizationScope, byID, policy.KeyScope, test.policy),
			Body:   []byte(`{"model":"claude-fable-5-1","input":"hi","tools":[` + test.tools + `]}`)})
		if test.refused != "" {
			if refusal := PublicError(err); refusal.Code != test.refused {
				t.Errorf("%s: %+v", test.name, refusal)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if lost := strings.Join(resolved.DroppedFields(), " "); resolved.Deployment.ID != test.deployment || lost != test.lost || (len(resolved.HostedTools()) == 0) != (lost != "") {
			t.Errorf("%s: %s runs %v without %q", test.name, resolved.Deployment.ID, resolved.HostedTools(), lost)
		}
	}
}

// OpenAI's search of pages that it holds already sends nothing to the sites of the live web. So it is a tool of its own:
// policies tell it from a live search, and only what its own record says joins the data handling of a request.
func TestASearchOfCachedPagesIsAToolOfItsOwn(t *testing.T) {
	loadTestCatalog(t)
	const cached, live = `{"type":"web_search","external_web_access":false}`, `{"type":"web_search"}`
	resolve := func(tool, document string) (*ResolvedRequest, error) {
		return ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", AvailableCredentials: map[string][]int{"openai": {0}},
			Policy: composedPolicies(t, policy.OrganizationScope, byID, policy.KeyScope, document), Body: []byte(`{"model":"gpt-6-luna","input":"hi","tools":[` + tool + `]}`)})
	}
	missing, err := resolve(cached, `{}`)
	if err != nil || len(missing.HostedTools()) > 0 || !slices.Equal(missing.DroppedFields(), []string{"tools.web_search"}) {
		t.Fatalf("a deployment without the search runs %v without %v: %v", missing.HostedTools(), missing.DroppedFields(), err)
	}
	offers := missing.Deployment.HostedTools
	search := offers[HostedToolWebSearch]
	search.DataHandling = HostedToolDataHandling{}
	offers[HostedToolWebSearchCached] = search
	search.DataHandling = HostedToolDataHandling{ProcessingLocation: "unknown", SharedWith: []string{"unknown"}, Certifications: []string{}}
	offers[HostedToolWebSearch] = search
	alone := missing.Deployment.DataHandling

	for _, test := range []struct {
		tool, policy string
		runs         HostedTool
	}{
		{cached, `{}`, HostedToolWebSearchCached},
		{live, `{}`, HostedToolWebSearch},
		{`{"type":"web_search_preview","external_web_access":false}`, `{}`, HostedToolWebSearch}, // OpenAI's first search is always live.
		{cached, `{"routing":{"filter":"!('web_search' in request.hostedTools)"}}`, HostedToolWebSearchCached},
		{live, `{"routing":{"filter":"!('web_search_cached' in request.hostedTools)"}}`, HostedToolWebSearch},
	} {
		resolved, err := resolve(test.tool, test.policy)
		if err != nil {
			t.Errorf("%s under %s: %v", test.tool, test.policy, err)
			continue
		}
		if tools := resolved.HostedTools(); !slices.Equal(tools, []HostedTool{test.runs}) || len(resolved.DroppedParams()) > 0 {
			t.Errorf("%s under %s runs %v without %v", test.tool, test.policy, tools, resolved.DroppedFields())
		}
		// A reply names a call of either search the same.
		for _, handling := range []DataHandling{resolved.EffectiveDataHandling(), resolved.CalledDataHandling(func(tool HostedTool) bool { return tool == HostedToolWebSearch })} {
			if keeps := reflect.DeepEqual(handling, alone); keeps != (test.runs == HostedToolWebSearchCached) {
				t.Errorf("%s: data handling %+v, of the model alone %+v", test.tool, handling, alone)
			}
		}
	}
	for tool, document := range map[string]string{
		cached: `{"routing":{"filter":"!('web_search_cached' in request.hostedTools)"}}`, live: `{"routing":{"filter":"!('web_search' in request.hostedTools)"}}`,
	} {
		if _, err := resolve(tool, document); PublicError(err).Code != "model_unavailable" {
			t.Errorf("%s under %s: %v", tool, document, err)
		}
	}
}

func TestPoliciesReadHostedToolDataHandling(t *testing.T) {
	loadTestCatalog(t)
	compile := func(document string) *policy.Config {
		t.Helper()
		source, err := policy.CompileSource([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	usOnly := compile(`{"routing":{"filter":"deployment.dataHandling.processingLocation == 'US'"}}`)
	noFetch := compile(`{"routing":{"filter":"!('web_fetch' in request.hostedTools)"}}`)
	anthropic := map[string][]int{"anthropic": {0}}
	for _, test := range []struct {
		name   string
		config *policy.Config
		body   string
		want   string
	}{
		{name: "inference alone", config: usOnly, body: `{"model":"claude-fable-5-1","input":"hi"}`, want: "anthropic-claude-fable-5-1-us"},
		{name: "a search that may run anywhere", config: usOnly,
			body: `{"model":"claude-fable-5-1","input":"hi","tools":[{"type":"web_search"}]}`, want: "model_unavailable"},
		{name: "a search the model cannot call", config: usOnly,
			body: `{"model":"claude-fable-5-1","input":"hi","tools":[{"type":"web_search"}],"tool_choice":"none"}`, want: "anthropic-claude-fable-5-1-us"},
		{name: "a tool the policy denies", config: noFetch,
			body: `{"model":"deployment:anthropic-claude-fable-5-1","input":"hi","tools":[{"type":"web_fetch"}]}`, want: "model_unavailable"},
		{name: "another tool", config: noFetch,
			body: `{"model":"deployment:anthropic-claude-fable-5-1","input":"hi","tools":[{"type":"web_search"}]}`, want: "anthropic-claude-fable-5-1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := ResolveRequest(RequestInput{Body: []byte(test.body), Method: "POST", Path: "/v1/responses",
				Policy: test.config, AvailableCredentials: anthropic})
			got := ""
			if err != nil {
				got = PublicError(err).Code
			} else {
				got = resolved.Deployment.ID
			}
			if got != test.want {
				t.Fatalf("got %s (%v), want %s", got, err, test.want)
			}
		})
	}
}

func TestCredentialsThatReachOnlyRuledOutDeploymentsGetTheRequestNamed(t *testing.T) {
	loadTestCatalog(t)
	credentials := map[string][]int{string(ProviderGoogleCloud): {0}}
	google := func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
		return "", !strings.HasSuffix(deployment.ID, "-anthropic-hosted")
	}
	nothing := func(schemas.ModelProvider, int, Deployment) (string, bool) { return "", false }
	for _, test := range []struct {
		name     string
		eligible func(schemas.ModelProvider, int, Deployment) (string, bool)
		want     string
	}{
		{"a credential that reaches only Google's own hosting", google,
			"No deployment that your credentials reach runs web_fetch, which tool_choice asks for. Change tool_choice or check each credential's Regions, hostings, model access, account options and Azure deployments."},
		{"a credential that reaches no deployment of the model", nothing, ErrByokTargetUnavailable.Message},
	} {
		t.Run(test.name, func(t *testing.T) {
			simulation := simulate(RequestInput{AvailableCredentials: credentials, CredentialTarget: test.eligible}, RouteResponses, "claude-haiku-4-5",
				toolsOf("web_fetch")+`,"tool_choice":{"type":"web_fetch"}`)
			if simulation.Err == nil || PublicError(simulation.Err).Message != test.want {
				t.Fatalf("error %v, want %q", simulation.Err, test.want)
			}
		})
	}

	// A parameter that rules out the only deployment that a credential reaches is named too.
	limit := APIError{Code: "parameter_limit_exceeded", Message: "limit"}
	variants := &requestVariants{ruledOut: []ruledOut{
		{routingSelection{provider: ProviderAWS, deployment: &Deployment{ID: "unreached"}}, errors.New("unreached")},
		{routingSelection{provider: ProviderAWS, deployment: &Deployment{ID: "reached"}}, limit},
	}}
	input := RequestInput{AvailableCredentials: map[string][]int{"aws": {0, 1}},
		CredentialTarget: func(_ schemas.ModelProvider, index int, deployment Deployment) (string, bool) {
			return "", deployment.ID == "reached" && index == 1
		}}
	if err := variants.ruledOutError(input); !reflect.DeepEqual(err, error(limit)) {
		t.Fatalf("error %v", err)
	}
	input.AvailableCredentials["aws"] = []int{0}
	if err := variants.ruledOutError(input); err != nil {
		t.Fatalf("a credential that reaches no ruled-out deployment got %v", err)
	}
}

func TestSnapshotValidationRejectsHostedToolsThatTheRouteCannotRun(t *testing.T) {
	tools := func(route map[string]any) map[string]any { return route["hostedTools"].(map[string]any) }
	effect := func(route map[string]any, tool string) map[string]any {
		return tools(route)[tool].(map[string]any)["dataHandling"].(map[string]any)
	}
	pricing := func(route map[string]any, tool string) map[string]any {
		return tools(route)[tool].(map[string]any)["pricing"].(map[string]any)
	}
	for _, test := range []struct {
		name, deployment, route string
		apply                   func(route map[string]any)
		want                    string
	}{
		{"an unknown tool", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				tools(route)["local_shell"] = map[string]any{"dataHandling": map[string]any{}}
			},
			"offers unknown hosted tool"},
		{"image generation on Claude's wire", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["image_generation"] = map[string]any{"dataHandling": map[string]any{}}
			},
			"offers image generation on Claude's wire, which has none"},
		{"a price on image generation", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				tools(route)["image_generation"] = map[string]any{"dataHandling": map[string]any{},
					"pricing": map[string]any{"openai_responses_file_search_calls": map[string]any{"per_1k_calls": "2.5"}}}
			}, "prices image_generation on a meter that it does not bill"},
		{"zero data retention that the deployment lacks", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) { effect(route, "web_fetch")["zeroDataRetention"] = true }, "would improve the deployment's"},
		{"no training use", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) { effect(route, "web_search")["trainingUse"] = false }, "would improve the deployment's"},
		{"negative retention", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) { effect(route, "web_search")["retentionDays"] = -1 }, "would improve the deployment's"},
		{"a location that the catalog does not list", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) { effect(route, "web_search")["processingLocation"] = "atlantis" },
			"data handling in a location that the catalog does not list"},
		{"web search without its price", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				delete(pricing(route, "web_search"), "openai_responses_web_search_preview_calls")
			},
			"offers web_search without a price for openai_responses_web_search_preview_calls"},
		{"file search without its price", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				delete(pricing(route, "file_search"), "openai_responses_file_search_calls")
			},
			"offers file_search without a price for openai_responses_file_search_calls"},
		{"a web search price on file search", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				pricing(route, "file_search")["openai_responses_web_search_calls"] = pricing(route, "web_search")["openai_responses_web_search_calls"]
			}, "prices file_search on a meter that it does not bill"},
		{"file search on Claude's wire", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["file_search"] = map[string]any{"dataHandling": map[string]any{},
					"pricing": map[string]any{"openai_responses_file_search_calls": map[string]any{"per_1k_calls": "2.5"}}}
			}, "offers file search on Claude's wire, which has none"},
		{"a price on Gemini's file search", "google-cloud-gemini-3.8-flash", "google-cloud-agent-platform-generate-content",
			func(route map[string]any) {
				route["hostedTools"] = map[string]any{"file_search": map[string]any{"dataHandling": map[string]any{},
					"pricing": map[string]any{"openai_responses_file_search_calls": map[string]any{"per_1k_calls": "2.5"}}}}
			}, "prices file_search on a meter that it does not bill"},
		{"a hosted shell on Claude's wire", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["shell"] = map[string]any{"dataHandling": map[string]any{}}
			},
			"offers a hosted shell on Claude's wire, which has none"},
		{"a price on code interpreter", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				tools(route)["code_interpreter"] = map[string]any{"dataHandling": map[string]any{},
					"pricing": map[string]any{"openai_responses_file_search_calls": map[string]any{"per_1k_calls": "2.5"}}}
			}, "prices code_interpreter on a meter that it does not bill"},
		{"a search price on another tool", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				pricing(route, "web_fetch")["anthropic_web_search_calls"] = pricing(route, "web_search")["anthropic_web_search_calls"]
			}, "prices web_fetch on a meter that it does not bill"},
		{"another wire's search price", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				pricing(route, "web_search")["openai_responses_web_search_calls"] = pricing(route, "web_search")["anthropic_web_search_calls"]
			}, "prices web_search on a meter that it does not bill"},
		{"a Claude web tool without its versions", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) { delete(tools(route)["web_search"].(map[string]any), "versions") },
			"lists the versions of web_search that it runs from web_search_20250305"},
		{"versions that start after the basic one", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["web_fetch"].(map[string]any)["versions"] = []string{"web_fetch_20260209"}
			},
			"lists the versions of web_fetch that it runs from web_fetch_20250910"},
		{"versions out of order", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["web_search"].(map[string]any)["versions"] = []string{"web_search_20250305", "web_search_20260318", "web_search_20260209"}
			},
			`lists the versions of web_search out of order or with "web_search_20260209"`},
		{"another tool's version", "anthropic-claude-fable-5-1", "anthropic-messages",
			func(route map[string]any) {
				tools(route)["web_fetch"].(map[string]any)["versions"] = []string{"web_fetch_20250910", "web_search_20260318"}
			},
			`lists the versions of web_fetch out of order or with "web_search_20260318"`},
		{"versions of a tool that a request does not name by version", "openai-gpt-5.5-2026-04-23", "openai-responses",
			func(route map[string]any) {
				tools(route)["web_search"].(map[string]any)["versions"] = []string{"web_search_20250305"}
			},
			"lists versions of web_search, which a request on OpenAI's wire does not name"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[test.deployment].(map[string]any)
			test.apply(deployment["routes"].(map[string]any)[test.route].(map[string]any))
			broken, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(broken); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("catalog was accepted or failed for another reason: %v", err)
			}
		})
	}
}

// A hosted tool's call priced on the deployment would bill on a route that runs no such tool.
func TestSnapshotValidationRejectsCallPricesOutsideHostedTools(t *testing.T) {
	for deployment, meter := range map[string]string{
		"anthropic-claude-fable-5-1": "anthropic_web_search_calls",
		"openai-gpt-5.5-2026-04-23":  "openai_responses_file_search_calls",
	} {
		t.Run(meter, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			record := whole["graph"].(map[string]any)["deployments"].(map[string]any)[deployment].(map[string]any)
			record["pricing"].(map[string]any)[meter] = map[string]any{"per_1k_calls": "10"}
			broken, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(broken); err == nil ||
				!strings.Contains(err.Error(), "prices "+meter+", which only a hosted tool on its wire charges") {
				t.Fatalf("catalog was accepted or failed for another reason: %v", err)
			}
		})
	}
}

// A simulated tool_choice that makes the model call a tool passes over the models that take none,
// as the request does. A list of allowed tools does so only at the mode required.
func TestSimulationsRouteAForcedToolAsRequestsDo(t *testing.T) {
	loadTestCatalog(t)
	input := RequestInput{AvailableCredentials: map[string][]int{"anthropic": {0}}}
	for choice, takes := range map[string]bool{
		`null`: true, `"auto"`: true, `"none"`: true, `"required"`: false, `{"type":"function","name":"look"}`: false,
		`{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`:     true,
		`{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"look"}]}`: false,
	} {
		for model, forced := range map[string]bool{"anthropic-claude-opus-5-5": false, "anthropic-claude-haiku-5-5": true} {
			simulation := simulate(input, RouteResponses, "deployment:"+model, toolsOf("function")+`,"tool_choice":`+choice)
			if (simulation.Err == nil) != (takes || forced) {
				t.Errorf("%s with tool_choice %s: %v", model, choice, simulation.Err)
			}
			if refusal := PublicError(simulation.Err); simulation.Err != nil && refusal.Param != "tool_choice" {
				t.Errorf("%s with tool_choice %s fails with %+v", model, choice, refusal)
			}
		}
	}
}

func TestSimulationsReadHostedToolsAsRequestsDo(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"filter":"deployment.dataHandling.processingLocation == 'US'"}}`))
	if err != nil {
		t.Fatal(err)
	}
	usOnly, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	input := RequestInput{Policy: usOnly, AvailableCredentials: map[string][]int{"anthropic": {0}}}
	for _, test := range []struct{ name, settings, want string }{
		{"a search the model may call", toolsOf("function", "web_search_20250305"), "model_unavailable"},
		{"a search that tool_choice leaves out", toolsOf("function", "web_search_20250305") +
			`,"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`, "anthropic-claude-fable-5-1-us"},
		{"function tools alone", toolsOf("function") + `,"tool_choice":"auto"`, "anthropic-claude-fable-5-1-us"},
	} {
		t.Run(test.name, func(t *testing.T) {
			simulation := simulate(input, RouteResponses, "claude-fable-5-1", test.settings)
			got := ""
			if simulation.Err != nil {
				got = PublicError(simulation.Err).Code
			} else {
				got = simulation.Pairs[0].Deployment.ID
			}
			if got != test.want {
				t.Fatalf("got %s (%v), want %s", got, simulation.Err, test.want)
			}
		})
	}
}

// Whatever options a credential holds and whatever a request does, the facts that policies and
// logs read keep what every catalog record must: a held option and a tool cannot together state
// that a provider trains on content it does not keep, or keeps content nowhere.
func TestEffectiveDataHandlingKeepsARecordsInvariants(t *testing.T) {
	loadTestCatalog(t)
	days := func(value int) *int { return &value }
	yes, no := true, false
	sharing := AccountOption{ID: "data-sharing", Routes: []string{"responses"}, DataHandling: AccountOptionDataHandling{TrainingUse: &yes}}
	zeroRetention := AccountOption{ID: "zero-data-retention", Routes: []string{"responses"},
		DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: Stated[int]{Set: true, Value: days(0)}, ZeroDataRetention: &yes}}
	deployment := Deployment{
		DataHandling:   DataHandling{ProcessingLocation: "US", StorageLocation: "US", RetentionDays: days(30), TrainingUse: &no, Certifications: []string{}},
		Locations:      activeState().places,
		AccountOptions: []AccountOption{zeroRetention, sharing},
	}
	both := deployment.effectiveDataHandling([]string{"zero-data-retention", "data-sharing"}, contentUse{})
	if both.RetentionDays != nil || both.StorageLocation != "US" || both.ZeroDataRetention || !isTrue(both.TrainingUse) {
		t.Fatalf("zero retention with data sharing: %+v", both)
	}
	// Storing ends what zero data retention says of the content, while a business associate
	// agreement also covers what the provider keeps, unless a tool that it leaves out is reached.
	agreement := AccountOption{ID: "business-associate-agreement", Routes: []string{"responses"}, Grants: []string{"hipaa"}}
	eligible := deployment
	eligible.DataHandling.Certifications = []string{"hipaa-eligible"}
	eligible.AccountOptions = []AccountOption{zeroRetention, agreement}
	eligible.HostedTools = map[HostedTool]HostedToolOffer{
		HostedToolWebSearch:       {DataHandling: HostedToolDataHandling{Certifications: []string{}}},
		HostedToolCodeInterpreter: {},
	}
	held := []string{"zero-data-retention", "business-associate-agreement"}
	for _, test := range []struct {
		name string
		use  contentUse
		want []string
	}{
		{name: "processed", want: []string{"hipaa-eligible", "hipaa"}},
		{name: "stored", use: contentUse{keeps: true}, want: []string{"hipaa-eligible", "hipaa"}},
		{name: "kept in a container", use: contentUse{tools: []HostedTool{HostedToolCodeInterpreter}, keeps: true}, want: []string{"hipaa-eligible", "hipaa"}},
		{name: "searched", use: contentUse{tools: []HostedTool{HostedToolWebSearch}, keeps: true}, want: []string{}},
		// What the agreement leaves out is still not kept.
		{name: "outside the agreement", use: contentUse{leavesAgreement: true}, want: []string{}},
	} {
		got := eligible.effectiveDataHandling(held, test.use)
		if !slices.Equal(got.Certifications, test.want) || test.use.keeps && (got.ZeroDataRetention || got.RetentionDays != nil) ||
			!test.use.keeps && !got.ZeroDataRetention {
			t.Fatalf("%s: %+v", test.name, got)
		}
	}
	checked, state, now := 0, activeState(), time.Now()
	for deploymentID, compiled := range state.graph.Deployments {
		for routeID := range compiled.Routes {
			served, ok := state.deploymentFromCompiledAt(deploymentID, state.graph.Routes[routeID], now)
			if !ok {
				continue
			}
			checked += checkEffectiveDataHandling(t, served)
		}
	}
	if checked < 1000 {
		t.Fatalf("checked only %d combinations", checked)
	}
}

// checkEffectiveDataHandling validates the facts of every set of the deployment's options and
// hosted tools, with and without stored content, a container's network and a part that an agreement
// leaves out, and counts the sets.
func checkEffectiveDataHandling(t *testing.T, served Deployment) int {
	t.Helper()
	checked := 0
	tools := slices.Sorted(maps.Keys(served.HostedTools))
	for options := range 1 << len(served.AccountOptions) {
		var held []string
		for index, option := range served.AccountOptions {
			if options&(1<<index) != 0 {
				held = append(held, option.ID)
			}
		}
		for chosen := range 1 << len(tools) {
			var callable []HostedTool
			for index, tool := range tools {
				if chosen&(1<<index) != 0 {
					callable = append(callable, tool)
				}
			}
			for state := range 8 {
				use := contentUse{tools: callable, keeps: state&1 != 0, unknown: state&2 != 0, leavesAgreement: state&4 != 0}
				applied := served.AppliedOptions(held)
				got := served.effectiveDataHandling(applied, use)
				if err := validateDeploymentDataHandling(served.ID, got); err != nil {
					t.Fatalf("options %v, %+v: %v: %+v", held, use, err, got)
				}
				// The tools join in any order to the same facts, and a request with one tool fewer
				// never reads worse, so no combination of tools can hide what one of them does.
				if len(callable) > 1 {
					reversed := use
					reversed.tools = slices.Clone(callable)
					slices.Reverse(reversed.tools)
					if other := served.effectiveDataHandling(applied, reversed); !reflect.DeepEqual(got, other) {
						t.Fatalf("%s, options %v: tools %v give %+v, and in the other order %+v", served.ID, held, callable, got, other)
					}
				}
				for index := range callable {
					fewer := use
					fewer.tools = slices.Delete(slices.Clone(callable), index, index+1)
					if without := served.effectiveDataHandling(applied, fewer); !neverBetter(served.Locations, got, without) {
						t.Fatalf("%s, options %v, %+v reads better with %s: %+v, without it %+v", served.ID, held, use, callable[index], got, without)
					}
				}
				// Kept content, a container's network and a part outside an agreement never read better than their
				// absence either, so the record of a reply, which leaves out each that the reply did not cause
				// (CalledDataHandling), never reads worse than what policies read before the call.
				for cause, clear := range map[string]func(*contentUse){
					"kept content":                 func(use *contentUse) { use.keeps = false },
					"network access":               func(use *contentUse) { use.unknown = false },
					"a part outside the agreement": func(use *contentUse) { use.leavesAgreement = false },
				} {
					less := use
					clear(&less)
					if without := served.effectiveDataHandling(applied, less); !neverBetter(served.Locations, got, without) {
						t.Fatalf("%s, options %v, %+v: %s reads better: %+v, without it %+v", served.ID, held, use, cause, got, without)
					}
				}
				checked++
			}
		}
	}
	return checked
}

// neverBetter reports whether no fact of worse reads better than the same fact of other: each place
// holds the other's, the retention is as long or unknown, training use is as likely, no guarantee
// holds that the other lacks, every company of the other is listed and no certification is added.
func neverBetter(places *location.Places, worse, other DataHandling) bool {
	training := func(value *bool) int {
		switch {
		case isFalse(value):
			return 0
		case value == nil:
			return 1
		}
		return 2
	}
	guarantee := func(worse, other bool) bool { return !worse || other }
	return places.Join(worse.ProcessingLocation, other.ProcessingLocation) == worse.ProcessingLocation &&
		places.Join(worse.StorageLocation, other.StorageLocation) == worse.StorageLocation &&
		(worse.RetentionDays == nil || other.RetentionDays != nil && *worse.RetentionDays >= *other.RetentionDays) &&
		training(worse.TrainingUse) >= training(other.TrainingUse) &&
		guarantee(worse.ZeroDataRetention, other.ZeroDataRetention) && guarantee(worse.EndToEndEncrypted, other.EndToEndEncrypted) &&
		guarantee(worse.TEE, other.TEE) && guarantee(worse.TEEVerified, other.TEEVerified) &&
		allIn(other.SharedWith, worse.SharedWith) && allIn(worse.Certifications, other.Certifications)
}

// A request that names a Claude web tool's version goes only where the hosting runs that version:
// Microsoft's own hosting on Azure runs the basic version alone, so a later version goes to a
// hosting that Anthropic runs. A version that this build does not know goes to any of them, whose
// provider answers for it.
func TestClaudeToolVersionsChooseTheHosting(t *testing.T) {
	loadTestCatalog(t)
	resolve := func(model, version string) (*ResolvedRequest, error) {
		body := `{"model":"` + model + `","max_tokens":100,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"type":"` + version + `","name":"web_fetch","allowed_callers":["direct"]}]}`
		return ResolveRequest(RequestInput{Body: []byte(body), Method: "POST", Path: "/v1/messages",
			AvailableCredentials: map[string][]int{"azure": {0}}})
	}
	if resolved, err := resolve("deployment:azure-claude-haiku-5-5-v2", "web_fetch_20250910"); err != nil || resolved.Deployment.Hosting != "microsoft" {
		t.Fatalf("the basic version did not run on Microsoft's hosting: %v", err)
	}
	if resolved, err := resolve("deployment:azure-claude-haiku-5-5-v2", "web_fetch_20260318"); err != nil || len(resolved.RawTools()) > 0 ||
		!slices.Equal(resolved.DroppedFields(), []string{"tools.web_fetch_20260318"}) {
		t.Fatalf("a later version ran on Microsoft's hosting: %v", err)
	}
	// The model reaches three deployments on Azure, which tie in the routing order unless the
	// version leaves the one that Anthropic hosts.
	if resolved, err := resolve("claude-haiku-5-5", "web_fetch_20260318"); err != nil || resolved.Deployment.ID != "azure-claude-haiku-5-5-v1-anthropic-hosted" {
		t.Fatalf("a later version did not run where Anthropic hosts the model: %v", err)
	}
	if resolved, err := resolve("deployment:azure-claude-haiku-5-5-v2", "web_fetch_20270101"); err != nil || resolved.Deployment.Hosting != "microsoft" {
		t.Fatalf("Microsoft's hosting does not get to answer for a version that nobody knows: %v", err)
	}
}
