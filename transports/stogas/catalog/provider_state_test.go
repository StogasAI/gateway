package catalog

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A request that keeps or reads state in its provider account routes only to OpenAI's own API,
// only through a customer's credential, and, when it reads what one account holds, only where one
// credential can serve it. Its data handling and its policy fields say what the provider keeps.
func TestRoutingSendsProviderStateOnlyThroughCustomerAccounts(t *testing.T) {
	// A file search tool after another, so that the refusal names its place.
	const fileSearch = `"tools":[{"type":"function","name":"lookup"},{"type":"file_search","vector_store_ids":["vs_1"]}]`
	const (
		tunnel     = `"tools":[{"type":"function","name":"lookup"},{"type":"mcp","server_label":"wiki","tunnel_id":"tun_1"}]`
		tunnelless = `"tools":[{"type":"function","name":"lookup"},{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp"}]`
	)
	// Stogas serves this deployment with its own account too, so its credentials reach it.
	loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"].StogasManaged = true
	customer := func(schemas.ModelProvider, int) string { return CredentialStored }
	for _, tc := range []struct {
		name, body, policy string
		credentials        map[string][]int
		kind               func(schemas.ModelProvider, int) string
		// zeroRetention gives the first OpenAI credential an account with zero data retention.
		zeroRetention bool
		want          ProviderState
		wantErr       string
	}{
		{name: "a stored reply", body: `"store":true`, want: ProviderState{Fields: []string{"store"}, Store: true, Keeps: true}},
		{name: "a stored reply on an account with zero data retention", body: `"store":true`, zeroRetention: true,
			want: ProviderState{Fields: []string{"store"}, Store: true, Keeps: true}},
		// A continuation stores its reply, as OpenAI's default does, unless the client says not to.
		{name: "a continued reply", body: `"previous_response_id":"resp_1"`,
			want: ProviderState{Fields: []string{"store", "previous_response_id"}, Store: true, Keeps: true, Held: "previous_response_id", Reads: "previous_response_id"}},
		{name: "a continued reply that stores nothing", body: `"previous_response_id":"resp_1","store":false`,
			want: ProviderState{Fields: []string{"previous_response_id"}, Held: "previous_response_id", Reads: "previous_response_id"}},
		// A conversation keeps each turn, whatever store says.
		{name: "a conversation", body: `"conversation":{"id":"conv_1"},"store":false`,
			want: ProviderState{Fields: []string{"conversation"}, Keeps: true, Held: "conversation", Reads: "conversation"}},
		{name: "null and empty continuations", body: `"previous_response_id":"","conversation":null,"store":null`},
		{name: "Stogas credentials", body: `"store":true`, kind: func(schemas.ModelProvider, int) string { return CredentialManaged },
			wantErr: "store needs your own provider credential, because Stogas's provider accounts keep nothing for a request. Omit store or set it to false."},
		{name: "two customer credentials", body: `"previous_response_id":"resp_1"`, credentials: map[string][]int{"openai": {0, 1}},
			wantErr: "previous_response_id names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "two customer credentials for a stored reply", body: `"store":true`, credentials: map[string][]int{"openai": {0, 1}},
			want: ProviderState{Fields: []string{"store"}, Store: true, Keeps: true}},
		{name: "a policy that checks input", body: `"conversation":"conv_1"`, policy: `{"input":{"asciiOnly":true}}`,
			wantErr: "conversation names content that your provider account holds, which input.asciiOnly cannot check. Send the whole conversation in input."},
		// A refusal names the policy, and the rule in it, whose routing left nothing.
		{name: "a policy that refuses stored content", body: `"store":true`, policy: `{"routing":{"filter":"!request.store"}}`,
			wantErr: "The routing lists and filters of the organization policy leave no deployment for this request. Change the request or the policy."},
		{name: "a rule that refuses stored content", body: `"store":true`, policy: `{"rules":{"no-stored-replies":{"when":"provider.id == 'openai'","routing":{"filter":"!request.store"}}}}`,
			wantErr: `Rule "no-stored-replies" of the organization policy leaves no deployment for this request. Change the request or the rule.`},
		{name: "a policy that refuses held input", body: `"previous_response_id":"resp_1","store":false`, policy: `{"routing":{"filter":"!request.storedInput"}}`,
			wantErr: "The routing lists and filters of the organization policy leave no deployment for this request."},
		{name: "a policy that lets a reply be stored", body: `"store":true`, policy: `{"routing":{"filter":"request.store && !request.storedInput"}}`,
			want: ProviderState{Fields: []string{"store"}, Store: true, Keeps: true}},
		// A file search reads the vector stores of one account and keeps nothing there.
		{name: "a file search", body: fileSearch,
			want: ProviderState{Fields: []string{"vector_store_ids"}, Reads: "tools[1].vector_store_ids"}},
		{name: "a file search that continues a stored reply", body: fileSearch + `,"previous_response_id":"resp_1","store":false`,
			want: ProviderState{Fields: []string{"previous_response_id", "vector_store_ids"}, Held: "previous_response_id", Reads: "previous_response_id"}},
		{name: "a file search on Stogas credentials", body: fileSearch, kind: func(schemas.ModelProvider, int) string { return CredentialManaged },
			wantErr: "tools[1].vector_store_ids needs your own provider credential, because Stogas's provider accounts keep nothing for a request. Remove the tool."},
		{name: "a file search with two customer credentials", body: fileSearch, credentials: map[string][]int{"openai": {0, 1}},
			wantErr: "tools[1].vector_store_ids names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "a file search where a policy checks input", body: fileSearch, policy: `{"input":{"asciiOnly":true}}`,
			wantErr: "tools[1].vector_store_ids names content that your provider account holds, which input.asciiOnly cannot check. Remove the tool."},
		{name: "a policy that refuses stored input refuses a file search", body: fileSearch, policy: `{"routing":{"filter":"!request.storedInput"}}`,
			wantErr: "The routing lists and filters of the organization policy leave no deployment for this request."},
		// A tunnel reaches its server only through the accounts that its owner chose.
		{name: "a tunnel", body: tunnel, want: ProviderState{Tunnel: "tools[1].tunnel_id"}},
		{name: "a tunnel with two customer credentials", body: tunnel, credentials: map[string][]int{"openai": {0, 1}},
			wantErr: "tools[1].tunnel_id names a tunnel that only some provider accounts can use, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "a server by URL with two customer credentials", body: tunnelless, credentials: map[string][]int{"openai": {0, 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := policyConfig(1)
			if tc.policy != "" {
				config = composedPolicy(t, tc.policy)
			}
			credentials, kind := tc.credentials, tc.kind
			if credentials == nil {
				credentials = map[string][]int{"openai": {0}}
			}
			if kind == nil {
				kind = customer
			}
			resolved, err := ResolveRequest(RequestInput{
				Body:   []byte(`{"model":"openai-gpt-5.6-sol","input":"hi",` + tc.body + `}`),
				Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: credentials, CredentialKind: kind,
				CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []HeldOption {
					if tc.zeroRetention && index == 0 {
						return []HeldOption{{ID: "zero-data-retention"}}
					}
					return nil
				},
			})
			if tc.wantErr != "" {
				if public := PublicError(err); public.StatusCode != 400 || !strings.Contains(public.Message, tc.wantErr) {
					t.Fatalf("want %q: %+v", tc.wantErr, public)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			state := resolved.ProviderState()
			if !slices.Equal(state.Fields, tc.want.Fields) || state.Store != tc.want.Store || state.Keeps != tc.want.Keeps || state.Held != tc.want.Held || state.Reads != tc.want.Reads {
				t.Fatalf("provider state %+v, want %+v", state, tc.want)
			}
			// What the provider keeps stays as long as the provider decides, whatever the account.
			if handling := resolved.EffectiveDataHandling(); state.Keeps &&
				(handling.RetentionDays != nil || handling.ZeroDataRetention || handling.StorageLocation == "none") {
				t.Fatalf("data handling %+v of a request that keeps its content", handling)
			}
			// The gateway never sees held content, so the hold covers the whole input.
			if full := resolved.InputTokenLimit() == resolved.Deployment.MaxInputTokens; full != (state.Held != "") {
				t.Fatalf("input hold %d of %d, held content %q", resolved.InputTokenLimit(), resolved.Deployment.MaxInputTokens, state.Held)
			}
		})
	}
}

// Provider state needs OpenAI's own API, which neither another provider nor the translation of
// another interface carries.
func TestRoutingRefusesProviderStateWhereNoDeploymentKeepsIt(t *testing.T) {
	loadTestCatalog(t)
	for _, tc := range []struct{ name, path, body, want string }{
		{"Claude", "/v1/responses", `{"model":"anthropic-claude-sonnet-5-5","input":"hi","previous_response_id":"resp_1"}`,
			"previous_response_id needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account. Send the whole conversation in input."},
		{"Chutes", "/v1/chat/completions", `{"model":"chutes-glm-5.2","messages":[{"role":"user","content":"hi"}],"store":true}`,
			"store needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account. Omit store or set it to false."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveRequest(RequestInput{Body: []byte(tc.body), Method: "POST", Path: tc.path, Policy: policyConfig(1)})
			public := PublicError(err)
			if public.StatusCode != 400 || public.Code != ProviderStateUnsupported || public.Message != tc.want {
				t.Fatalf("want %q: %+v", tc.want, public)
			}
		})
	}
}

// Gemini runs code in a sandbox that lasts for the request, so code execution that brings nothing
// of the account keeps and reads nothing there: Stogas's credentials serve it and a policy that
// refuses stored content allows it.
func TestGeminiCodeExecutionKeepsNothing(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["google-cloud-gemini-3.8-flash"].(map[string]any)
	route := deployment["routes"].(map[string]any)["google-cloud-agent-platform-generate-content"].(map[string]any)
	route["hostedTools"] = map[string]any{"code_interpreter": map[string]any{"dataHandling": map[string]any{}}}
	changed, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotFromCatalogBytes(changed)
	if err != nil {
		t.Fatal(err)
	}
	// Stogas serves the deployment with its own account too, so its credentials reach it.
	snap.graph.Deployments["google-cloud-gemini-3.8-flash"].StogasManaged = true
	active.Store(snap)
	t.Cleanup(func() { loadTestCatalog(t) })
	for _, text := range []string{`{}`, `{"routing":{"filter":"!request.store"}}`} {
		resolved, err := ResolveRequest(RequestInput{
			Body:   []byte(`{"model":"gemini-3.8-flash","input":"Compute 2^100","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`),
			Method: "POST", Path: "/v1/responses", Policy: composedPolicy(t, text),
			AvailableCredentials: map[string][]int{string(ProviderGoogleCloud): {0}},
			CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialManaged },
		})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if state := resolved.ProviderState(); len(state.Fields) > 0 || state.Keeps {
			t.Fatalf("%s: provider state %+v", text, state)
		}
	}
}

// A container keeps request content, and an MCP server gets it, only where content reaches them:
// tool_choice none leaves a container that no file or skill fills, and a server that no call in
// the input runs, out of the request's data handling.
func TestDataHandlingCountsContainersAndServersThatContentReaches(t *testing.T) {
	loadTestCatalog(t)
	const (
		empty    = `{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}`
		mounted  = `{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`
		server   = `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp","require_approval":"always"}`
		approval = `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`
	)
	notStored := `{"routing":{"filter":"!request.store"}}`
	zeroRetention := `{"routing":{"filter":"deployment.dataHandling.zeroDataRetention"}}`
	for _, test := range []struct {
		name, policy, body string
		passes             bool
	}{
		{name: "a container the model may use", policy: notStored, body: `"tools":[` + empty + `]`},
		{name: "an empty container under tool_choice none", policy: notStored, body: `"tools":[` + empty + `],"tool_choice":"none"`, passes: true},
		{name: "an empty container keeps zero retention", policy: zeroRetention, body: `"tools":[` + empty + `],"tool_choice":"none"`, passes: true},
		{name: "mounted files under tool_choice none", policy: zeroRetention, body: `"tools":[` + mounted + `],"tool_choice":"none"`},
		{name: "a server the model may call", policy: zeroRetention, body: `"tools":[` + server + `]`},
		{name: "a server under tool_choice none", policy: zeroRetention, body: `"tools":[` + server + `],"tool_choice":"none"`, passes: true},
		{name: "an approved call under tool_choice none", policy: zeroRetention,
			body: `"tools":[` + server + `],"tool_choice":"none","input":[` + approval + `]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"model":"openai-gpt-5.6-sol",` + test.body + `}`
			if !strings.Contains(test.body, `"input"`) {
				body = `{"model":"openai-gpt-5.6-sol","input":"hi",` + test.body + `}`
			}
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(body), Method: "POST", Path: "/v1/responses", Policy: composedPolicy(t, test.policy),
				AvailableCredentials: map[string][]int{"openai": {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
				CredentialOptions: func(schemas.ModelProvider, int, Deployment) []HeldOption {
					return []HeldOption{{ID: "zero-data-retention"}}
				},
			})
			if passes := err == nil; passes != test.passes {
				t.Fatalf("passes %t, want %t: %v", passes, test.passes, err)
			}
			if err == nil && !slices.Contains(resolved.HostedTools(), resolved.tools.listed[0]) {
				t.Fatalf("policies read %v without the listed %v", resolved.HostedTools(), resolved.tools.listed)
			}
		})
	}
}

// The model call's own data handling leaves the hosted tools out, so a policy can require zero
// data retention of the model and accept a tool by name. A reply that the provider keeps still
// counts, and so does every tool that the policy does not name.
func TestInferenceDataHandlingLeavesOutHostedTools(t *testing.T) {
	loadTestCatalog(t)
	const (
		server    = `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp","require_approval":"always"}`
		container = `{"type":"code_interpreter","container":{"type":"auto"}}`
	)
	acceptsServers := `{"routing":{"filter":"deployment.inferenceDataHandling.zeroDataRetention && request.hostedTools.all(tool, tool == 'mcp')"}}`
	for _, test := range []struct {
		name, policy, body string
		passes             bool
	}{
		{name: "a server that the policy accepts", policy: acceptsServers, body: `"tools":[` + server + `]`, passes: true},
		{name: "a server where the whole request must keep nothing", policy: `{"routing":{"filter":"deployment.dataHandling.zeroDataRetention"}}`,
			body: `"tools":[` + server + `]`},
		{name: "a container that the policy does not name", policy: acceptsServers, body: `"tools":[` + server + `,` + container + `]`},
		{name: "a stored reply", policy: acceptsServers, body: `"tools":[` + server + `],"store":true`},
		{name: "no tools", policy: acceptsServers, body: `"store":false`, passes: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := ResolveRequest(RequestInput{
				Body:   []byte(`{"model":"openai-gpt-5.6-sol","input":"hi",` + test.body + `}`),
				Method: "POST", Path: "/v1/responses", Policy: composedPolicy(t, test.policy),
				AvailableCredentials: map[string][]int{"openai": {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
				CredentialOptions: func(schemas.ModelProvider, int, Deployment) []HeldOption {
					return []HeldOption{{ID: "zero-data-retention"}}
				},
			})
			if passes := err == nil; passes != test.passes {
				t.Fatalf("passes %t, want %t: %v", passes, test.passes, err)
			}
			if err == nil && len(resolved.tools.reached) > 0 && reflect.DeepEqual(resolved.InferenceDataHandling(), resolved.EffectiveDataHandling()) {
				t.Fatalf("the model call's data handling %+v holds the tools %v", resolved.InferenceDataHandling(), resolved.tools.reached)
			}
		})
	}
}

// A whole reply shows which reached tools ran, so the log states the facts of what the request
// did: a container that no code ran in and that got no files keeps nothing, and a server that no
// call reached gets nothing.
func TestCalledDataHandlingCountsOnlyWhatTheReplyCalled(t *testing.T) {
	loadTestCatalog(t)
	resolve := func(tools string) *ResolvedRequest {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{
			Body:   []byte(`{"model":"openai-gpt-5.6-sol","input":"hi","tools":[` + tools + `]}`),
			Method: "POST", Path: "/v1/responses", Policy: policyConfig(1), AvailableCredentials: map[string][]int{"openai": {0}},
			CredentialKind: func(schemas.ModelProvider, int) string { return CredentialStored },
			CredentialOptions: func(schemas.ModelProvider, int, Deployment) []HeldOption {
				return []HeldOption{{ID: "zero-data-retention"}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	none := func(HostedTool) bool { return false }
	called := func(tool HostedTool) func(HostedTool) bool {
		return func(other HostedTool) bool { return other == tool }
	}
	plain := resolve(`{"type":"function","name":"lookup","parameters":{}}`).EffectiveDataHandling()
	if !plain.ZeroDataRetention {
		t.Fatalf("zero data retention without tools: %+v", plain)
	}
	for _, test := range []struct {
		name, tools string
		called      func(HostedTool) bool
		zero        bool
	}{
		{name: "a container that ran no code", tools: `{"type":"code_interpreter","container":{"type":"auto"}}`, called: none, zero: true},
		{name: "a container that ran code", tools: `{"type":"code_interpreter","container":{"type":"auto"}}`, called: called(HostedToolCodeInterpreter)},
		{name: "a container that got files", tools: `{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`, called: none},
		{name: "a server that no call reached", tools: `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp"}`, called: none, zero: true},
		{name: "a server that a call reached", tools: `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp"}`, called: called(HostedToolMCP)},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved := resolve(test.tools)
			if before := resolved.EffectiveDataHandling(); before.ZeroDataRetention {
				t.Fatalf("policies read zero data retention for a tool that may keep content: %+v", before)
			}
			got := resolved.CalledDataHandling(test.called)
			if got.ZeroDataRetention != test.zero || test.zero && !reflect.DeepEqual(got, plain) {
				t.Fatalf("called data handling %+v, want zero data retention %t", got, test.zero)
			}
		})
	}
}
