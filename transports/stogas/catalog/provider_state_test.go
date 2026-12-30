package catalog

import (
	"cmp"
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
				Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hi",` + tc.body + `}`),
				Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: credentials, CredentialKind: kind,
				CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []string {
					if tc.zeroRetention && index == 0 {
						return []string{"zero-data-retention"}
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
			// The gateway never sees held content, so the hold takes the figure of a file of unknown length.
			if unseen := resolved.InputTokenLimit() >= FileHoldTokens; unseen != (state.Held != "") || unseen == resolved.ShowsItsInput() {
				t.Fatalf("input hold %d, held content %q, shows its input: %v", resolved.InputTokenLimit(), state.Held, resolved.ShowsItsInput())
			}
		})
	}
}

// Provider state needs OpenAI's own API, which neither another provider nor the translation of
// another interface carries.
func TestRoutingRefusesProviderStateWhereNoDeploymentKeepsIt(t *testing.T) {
	loadTestCatalog(t)
	for _, tc := range []struct{ name, path, body, want string }{
		{"Claude", "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-5-5","input":"hi","previous_response_id":"resp_1"}`,
			"previous_response_id needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account. Send the whole conversation in input."},
		{"Chutes", "/v1/chat/completions", `{"model":"deployment:chutes-glm-5.2","messages":[{"role":"user","content":"hi"}],"store":true}`,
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

// loadGeminiToolsCatalog loads the test catalog with Gemini 3.8 Flash on a route that runs code and searches
// files and data stores.
func loadGeminiToolsCatalog(t *testing.T) {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["google-cloud-gemini-3.8-flash"].(map[string]any)
	route := deployment["routes"].(map[string]any)["google-cloud-agent-platform-generate-content"].(map[string]any)
	route["hostedTools"] = map[string]any{
		"code_interpreter": map[string]any{"dataHandling": map[string]any{}},
		"file_search":      map[string]any{"dataHandling": map[string]any{}},
		"vertex_ai_search": map[string]any{
			"dataHandling": map[string]any{"processingLocation": "unknown"},
			"pricing":      map[string]any{MeterGoogleVertexAISearchCalls: map[string]any{"per_1k_calls": "2.5"}},
		},
	}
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
	restoreActiveCatalog(t)
	active.Store(snap)
}

// Gemini runs code in a sandbox that lasts for the request, so code execution that brings nothing
// of the account keeps and reads nothing there: Stogas's credentials serve it and a policy that
// refuses stored content allows it.
func TestGeminiCodeExecutionKeepsNothing(t *testing.T) {
	loadGeminiToolsCatalog(t)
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

// Agent Search and File Search read documents in the customer's own project, which the gateway never
// sees. Gemini searches them only through a customer's credential and only where one
// credential can serve the request, and a policy that checks every input refuses them.
func TestGeminiSearchesStoresOnlyThroughCustomerAccounts(t *testing.T) {
	loadGeminiToolsCatalog(t)
	const (
		files  = `{"type":"file_search","vector_store_ids":["fileSearchStores/a"]}`
		store  = `{"type":"vertex_ai_search","datastore":"projects/p/locations/global/collections/default_collection/dataStores/a"}`
		app    = `{"type":"vertex_ai_search","engine":"projects/p/locations/global/collections/default_collection/engines/b"}`
		lookup = `{"type":"function","name":"lookup"}`
		code   = `{"type":"code_interpreter","container":{"type":"auto"}}`
	)
	managed := func(schemas.ModelProvider, int) string { return CredentialManaged }
	for _, tc := range []struct {
		name, model, tools, more, policy string
		credentials                      []int
		kind                             func(schemas.ModelProvider, int) string
		reads, wantErr                   string
		// searched are the fields of the stores, vertex_ai_search where the case names none.
		searched []string
	}{
		{name: "a file store", tools: lookup + "," + files, reads: "tools[1].vector_store_ids", searched: []string{"vector_store_ids"}},
		{name: "a file store beside code execution", tools: code + "," + files, reads: "tools[1].vector_store_ids", searched: []string{"vector_store_ids"}},
		{name: "a file store and a data store", tools: store + "," + files, reads: "tools[0].datastore", searched: []string{"vector_store_ids", "vertex_ai_search"}},
		{name: "a policy that allows stored input of files", tools: files, policy: `{"routing":{"filter":"request.storedInput && !request.store"}}`, reads: "tools[0].vector_store_ids", searched: []string{"vector_store_ids"}},
		{name: "files with Stogas credentials", tools: files, kind: managed,
			wantErr: "tools[0].vector_store_ids needs your own provider credential, because Stogas's provider accounts keep nothing for a request. Remove the tool."},
		{name: "files with two customer credentials", tools: files, credentials: []int{0, 1},
			wantErr: "tools[0].vector_store_ids names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "files and a policy that checks input", model: "deployment:google-cloud-gemini-3.8-flash", tools: files, policy: `{"input":{"asciiOnly":true}}`,
			wantErr: "tools[0].vector_store_ids names content that your provider account holds, which input.asciiOnly cannot check. Remove the tool."},
		{name: "files and a stored reply", tools: files, more: `,"store":true`,
			wantErr: "store needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account. Omit store or set it to false."},
		{name: "a data store", tools: lookup + "," + store, reads: "tools[1].datastore"},
		{name: "a search app", tools: app, reads: "tools[0].engine"},
		{name: "two sources", tools: app + "," + store, reads: "tools[0].engine"},
		// Gemini's sandbox keeps nothing, so only the data store counts.
		{name: "a data store beside code execution", tools: code + "," + store, reads: "tools[1].datastore"},
		{name: "a policy that allows stored input", tools: store, policy: `{"routing":{"filter":"request.storedInput && !request.store"}}`, reads: "tools[0].datastore"},
		{name: "Stogas credentials", tools: lookup + "," + store, kind: managed,
			wantErr: "tools[1].datastore needs your own provider credential, because Stogas's provider accounts keep nothing for a request. Remove the tool."},
		{name: "two customer credentials", tools: store, credentials: []int{0, 1},
			wantErr: "tools[0].datastore names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "a policy that checks input", model: "deployment:google-cloud-gemini-3.8-flash", tools: app, policy: `{"input":{"asciiOnly":true}}`,
			wantErr: "tools[0].engine names content that your provider account holds, which input.asciiOnly cannot check. Remove the tool."},
		{name: "a policy that refuses stored input", model: "deployment:google-cloud-gemini-3.8-flash", tools: store, policy: `{"routing":{"filter":"!request.storedInput"}}`,
			wantErr: "The routing lists and filters of the organization policy leave no deployment for this request."},
		// Gemini keeps no reply, and the refusal names the field that it cannot take.
		{name: "a stored reply", tools: store, more: `,"store":true`,
			wantErr: "store needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account. Omit store or set it to false."},
		{name: "another provider's model that must call it", model: "deployment:anthropic-claude-haiku-5-5", tools: store, more: `,"tool_choice":"required"`,
			wantErr: "No deployment for this request runs vertex_ai_search, which tool_choice asks for. Change tool_choice or choose another model."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := policyConfig(1)
			if tc.policy != "" {
				config = composedPolicy(t, tc.policy)
			}
			model, credentials, kind := tc.model, tc.credentials, tc.kind
			if model == "" {
				model = "gemini-3.8-flash"
			}
			if credentials == nil {
				credentials = []int{0}
			}
			if kind == nil {
				kind = func(schemas.ModelProvider, int) string { return CredentialStored }
			}
			resolved, err := ResolveRequest(RequestInput{
				Body:   []byte(`{"model":"` + model + `","input":"hi","tools":[` + tc.tools + `]` + tc.more + `}`),
				Method: "POST", Path: "/v1/responses", Policy: config,
				AvailableCredentials: map[string][]int{string(ProviderGoogleCloud): credentials, "anthropic": {0}},
				CredentialKind:       kind,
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
			state, searched := resolved.ProviderState(), tc.searched
			if searched == nil {
				searched = []string{string(HostedToolVertexAISearch)}
			}
			if !slices.Equal(state.Fields, searched) || state.Reads != tc.reads || state.Keeps || state.Store || state.Held != "" || state.Container != "" {
				t.Fatalf("provider state %+v, want a search of %s", state, tc.reads)
			}
			// The hold for what a search gives the model is that of the tool (geminiBuiltInToolHoldMeters).
			if held := resolved.InputTokenLimit(); held >= FileHoldTokens || !resolved.ShowsItsInput() {
				t.Fatalf("the request alone holds %d input tokens", held)
			}
		})
	}
}

// A conversation that ran code in OpenAI's container, or that holds an image which OpenAI made, can go on with
// Gemini, which gets the run as text and the rest without the image, and reads nothing in the account for them: any
// credential serves the request, Stogas's own included, a policy that refuses stored content allows it, and one that
// checks input reads the code. The container and the image bind only OpenAI's deployments to one account.
func TestGeminiGoesOnFromWhatOneAccountOfOpenAIHolds(t *testing.T) {
	loadGeminiToolsCatalog(t)
	const either = `{"routing":{"nodes":{"allow":["gemini-3.8-flash","gpt-5.6-sol"]},"sort":[{"by":"deployment.id"}]}}`
	for _, tc := range []struct {
		name, model, tools, code, policy string
		google, openai                   []int
		reads, wantErr                   string
		image, managed                   bool
	}{
		{name: "two credentials", model: "gemini-3.8-flash", google: []int{0, 1}},
		{name: "Stogas's credential", model: "gemini-3.8-flash", google: []int{0}, managed: true},
		{name: "an image and two credentials", model: "gemini-3.8-flash", google: []int{0, 1}, image: true},
		{name: "an image and Stogas's credential", model: "gemini-3.8-flash", google: []int{0}, image: true, managed: true},
		{name: "an image and a policy that refuses stored content", model: "gemini-3.8-flash", google: []int{0}, image: true, policy: `{"routing":{"filter":"!request.store && !request.storedInput","sort":[{"by":"deployment.id"}]}}`},
		{name: "an image for Gemini or OpenAI's model with one account", policy: either, google: []int{0, 1}, openai: []int{0}, image: true},
		{name: "an image for Gemini or OpenAI's model with two accounts", policy: either, google: []int{0}, openai: []int{0, 1}, image: true,
			wantErr: "input[1] names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "beside a data store", model: "gemini-3.8-flash", google: []int{0}, reads: "tools[1].datastore",
			tools: `,{"type":"vertex_ai_search","datastore":"projects/p/locations/global/collections/default_collection/dataStores/a"}`},
		{name: "beside a file store", model: "gemini-3.8-flash", google: []int{0}, reads: "tools[1].vector_store_ids",
			tools: `,{"type":"file_search","vector_store_ids":["fileSearchStores/a"]}`},
		{name: "a policy that refuses stored content", model: "gemini-3.8-flash", google: []int{0}, policy: `{"routing":{"filter":"!request.store && !request.storedInput"}}`},
		{name: "a policy that checks input", model: "gemini-3.8-flash", google: []int{0}, policy: `{"input":{"asciiOnly":true}}`},
		{name: "a policy that finds a character in the code", model: "gemini-3.8-flash", google: []int{0}, policy: `{"input":{"asciiOnly":true}}`, code: "é",
			wantErr: "ASCII"},
		{name: "Gemini or OpenAI's model with one account", policy: either, google: []int{0, 1}, openai: []int{0}},
		{name: "Gemini or OpenAI's model with two accounts", policy: either, google: []int{0}, openai: []int{0, 1},
			wantErr: "input[1].container_id names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := policyConfig(1)
			if tc.policy != "" {
				config = composedPolicy(t, tc.policy)
			}
			model := ""
			if tc.model != "" {
				model = `"model":"` + tc.model + `",`
			}
			tools := `{"type":"code_interpreter","container":{"type":"auto"}}` + tc.tools
			call := `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"cntr_1","code":"print(2 ** 100) # ` + tc.code + `","outputs":[{"type":"logs","logs":"1"}]}`
			if tc.image {
				tools, call = "", `{"type":"image_generation_call","id":"ig_1","status":"completed","result":"iVBORw0KGgo="}`
			}
			kind := CredentialStored
			if tc.managed {
				kind = CredentialManaged
			}
			resolved, err := ResolveRequest(RequestInput{
				Body:   []byte(`{` + model + `"tools":[` + tools + `],"input":[{"role":"user","content":"Compute 2^100"},` + call + `,{"role":"user","content":"Why?"}]}`),
				Method: "POST", Path: "/v1/responses", Policy: config,
				AvailableCredentials: map[string][]int{string(ProviderGoogleCloud): tc.google, "openai": tc.openai},
				CredentialKind:       func(schemas.ModelProvider, int) string { return kind },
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
			if state := resolved.ProviderState(); resolved.Provider != ProviderGoogleCloud || state.Reads != tc.reads || state.Keeps || state.Container != "" || state.Network != "" || (tc.reads == "") != (len(state.Fields) == 0) {
				t.Fatalf("provider state %+v at %s, want reads %q", state, resolved.Provider, tc.reads)
			}
		})
	}
}

// The first letters of a container's ID say whose it is, so a request that names one goes only to deployments of that
// provider, through the one account that holds the container. An earlier run of Claude's alone binds a request to
// nothing, because each request to Claude makes a new container unless it names one.
func TestAContainerGoesToTheProviderThatMadeIt(t *testing.T) {
	loadTestCatalog(t)
	const (
		either   = `{"routing":{"nodes":{"allow":["claude-sonnet-5-5","gpt-5.6-sol"]},"sort":[{"by":"deployment.id"}]}}`
		messages = `"max_tokens":64,"messages":[{"role":"user","content":"Read the file."}]`
		run      = `{"type":"code_interpreter_call","id":"srvtoolu_1","status":"completed","container_id":"container_1","code":"ls","outputs":[{"type":"logs","logs":"notes.txt"}],` +
			`"code_execution_tool_name":"bash_code_execution","code_execution_input":"{\"command\":\"ls\"}","code_execution_result_type":"bash_code_execution_result","code_execution_stdout":"notes.txt","code_execution_return_code":0}`
	)
	tool := func(container string) string {
		return `"tools":[{"type":"code_interpreter","container":` + container + `}]`
	}
	for _, tc := range []struct {
		name, path, model, body, policy string
		claude, openai                  []int
		provider                        schemas.ModelProvider
		reads, wantErr                  string
		// without says that the provider gets the request without the tool.
		without bool
	}{
		{name: "Anthropic's", body: tool(`"container_1"`), policy: either, claude: []int{0}, openai: []int{0, 1}, provider: schemas.Anthropic, reads: "tools[0].container"},
		{name: "OpenAI's", body: tool(`"cntr_1"`), policy: either, claude: []int{0, 1}, openai: []int{0}, provider: schemas.OpenAI, reads: "tools[0].container"},
		{name: "a new one", body: tool(`{"type":"auto"}`), policy: either, claude: []int{0, 1}, openai: []int{0}, provider: schemas.Anthropic},
		{name: "Anthropic's in a Messages request", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":"container_1"`, claude: []int{0}, provider: schemas.Anthropic, reads: "container"},
		{name: "none in a Messages request", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":null`, claude: []int{0, 1}, provider: schemas.Anthropic},
		{name: "an empty one in a Messages request", path: "/v1/messages", model: "deployment:aws-claude-haiku-5-5", body: `"container":{"id":"","skills":[]}`, provider: ProviderAWS},
		{name: "Anthropic's by its ID, with skills", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":{"id":"container_1","skills":[{"type":"anthropic","skill_id":"xlsx"}]}`,
			claude: []int{0}, provider: schemas.Anthropic, reads: "container.id"},
		{name: "a skill of the account's own", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":{"skills":[{"type":"anthropic","skill_id":"xlsx"},{"type":"custom","skill_id":"skill_1"}]}`,
			claude: []int{0}, provider: schemas.Anthropic, reads: "container.skills[1]"},
		{name: "Anthropic's skills with two accounts and a policy that checks input", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":{"skills":[{"type":"anthropic","skill_id":"xlsx"}]}`,
			claude: []int{0, 1}, policy: `{"input":{"asciiOnly":true},"routing":{"sort":[{"by":"deployment.id"}]}}`, provider: schemas.Anthropic},
		{name: "an earlier run of Claude's", body: tool(`{"type":"auto"}`) + `,"input":[` + run + `,{"role":"user","content":"Again."}]`, model: "claude-sonnet-5-5", claude: []int{0, 1}, provider: schemas.Anthropic},
		{name: "an earlier run of Claude's with GPT", body: tool(`{"type":"auto"}`) + `,"input":[` + run + `,{"role":"user","content":"Again."}]`, model: "gpt-5.6-sol", openai: []int{0, 1}, provider: schemas.OpenAI},
		{name: "a policy that allows stored input", body: tool(`"container_1"`), model: "claude-sonnet-5-5", claude: []int{0}, provider: schemas.Anthropic, reads: "tools[0].container",
			policy: `{"routing":{"filter":"request.storedInput && !request.store","sort":[{"by":"deployment.id"}]}}`},

		{name: "Anthropic's with two accounts", body: tool(`"container_1"`), policy: either, claude: []int{0, 1}, openai: []int{0},
			wantErr: "tools[0].container names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "Anthropic's in a Messages request with two accounts", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":"container_1"`, claude: []int{0, 1},
			wantErr: "container names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "a skill of the account's own with two accounts", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":{"skills":[{"type":"custom","skill_id":"skill_1"}]}`, claude: []int{0, 1},
			wantErr: "container.skills[0] names content that one provider account holds, and this request can use 2 credentials; use a key with one credential for this model"},
		{name: "Anthropic's with GPT", body: tool(`"container_1"`), model: "gpt-5.6-sol", openai: []int{0, 1}, provider: schemas.OpenAI, without: true},
		{name: "OpenAI's with Claude", body: tool(`"cntr_1"`), model: "claude-sonnet-5-5", claude: []int{0, 1}, provider: schemas.Anthropic, without: true},
		{name: "Anthropic's with a Claude that a cloud runs, beside its tool", path: "/v1/messages", model: "deployment:aws-claude-haiku-5-5",
			body: `"container":"container_1","tools":[{"type":"code_execution_20260120","name":"code_execution"}]`, provider: ProviderAWS, without: true},
		{name: "Anthropic's with a Claude that a cloud runs", path: "/v1/messages", model: "deployment:aws-claude-haiku-5-5", body: `"container":"container_1"`,
			wantErr: "container names a container of Anthropic's, which only a Claude model that Anthropic runs can use. Omit it to run code in a new container."},
		{name: "skills with a Claude that a cloud runs, beside its tool", path: "/v1/messages", model: "deployment:aws-claude-haiku-5-5",
			body: `"container":{"skills":[{"type":"custom","skill_id":"skill_1"}]},"tools":[{"type":"code_execution_20260120","name":"code_execution"}]`, provider: ProviderAWS, without: true},
		{name: "a skill with a Claude that a cloud runs", path: "/v1/messages", model: "deployment:aws-claude-haiku-5-5", body: `"container":{"skills":[{"type":"custom","skill_id":"skill_1"}]}`,
			wantErr: "container.skills[0] names a skill of an Anthropic account, which only a Claude model that Anthropic runs can use. Remove the skill."},
		{name: "a policy that refuses stored input", body: tool(`"container_1"`), model: "claude-sonnet-5-5", claude: []int{0}, policy: `{"routing":{"filter":"!request.storedInput"}}`,
			wantErr: "The routing lists and filters of the organization policy leave no deployment for this request."},
		{name: "a policy that checks input", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":"container_1"`, claude: []int{0}, policy: `{"input":{"asciiOnly":true}}`,
			wantErr: "container names content that your provider account holds, which input.asciiOnly cannot check. Omit it to run code in a new container."},
		{name: "a skill under a policy that checks input", path: "/v1/messages", model: "claude-sonnet-5-5", body: `"container":{"skills":[{"type":"custom","skill_id":"skill_1"}]}`, claude: []int{0},
			policy: `{"input":{"asciiOnly":true}}`, wantErr: "container.skills[0] names content that your provider account holds, which input.asciiOnly cannot check. Remove the skill."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			switch {
			case tc.path == "/v1/messages":
				body += "," + messages
			case !strings.Contains(body, `"input"`):
				body += `,"input":"Read the file."`
			}
			if tc.model != "" {
				body += `,"model":"` + tc.model + `"`
			}
			config := policyConfig(1)
			if tc.policy != "" {
				config = composedPolicy(t, tc.policy)
			}
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte("{" + body + "}"), Method: "POST", Path: cmp.Or(tc.path, "/v1/responses"), Policy: config,
				AvailableCredentials: map[string][]int{"anthropic": tc.claude, "openai": tc.openai, "aws": {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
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
			if resolved.Provider != tc.provider || state.Reads != tc.reads || state.Keeps || state.Store {
				t.Fatalf("provider state %+v at %s, want reads %q at %s", state, resolved.Provider, tc.reads, tc.provider)
			}
			if without := slices.Equal(resolved.DroppedParams(), []string{"tools"}); without != tc.without || without && len(resolved.responses.Tools) > 0 {
				t.Fatalf("goes without %v, with the tools %+v", resolved.DroppedParams(), resolved.responses.Tools)
			}
		})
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
			body := `{"model":"deployment:openai-gpt-5.6-sol",` + test.body + `}`
			if !strings.Contains(test.body, `"input"`) {
				body = `{"model":"deployment:openai-gpt-5.6-sol","input":"hi",` + test.body + `}`
			}
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(body), Method: "POST", Path: "/v1/responses", Policy: composedPolicy(t, test.policy),
				AvailableCredentials: map[string][]int{"openai": {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
				CredentialOptions: func(schemas.ModelProvider, int, Deployment) []string {
					return []string{"zero-data-retention"}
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
				Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hi",` + test.body + `}`),
				Method: "POST", Path: "/v1/responses", Policy: composedPolicy(t, test.policy),
				AvailableCredentials: map[string][]int{"openai": {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
				CredentialOptions: func(schemas.ModelProvider, int, Deployment) []string {
					return []string{"zero-data-retention"}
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
// did. Whatever calls the reply makes, they never read worse than the worst case that policies
// read before the call, and a reply that makes every call that it may make reads exactly that.
// A reply without calls reads as the model call alone, except for what runs whatever the model
// does: a call that the input leaves to run first, files or skills in a container, and a stored
// reply.
func TestCalledDataHandlingCountsOnlyWhatTheReplyCalled(t *testing.T) {
	loadTestCatalog(t)
	const (
		search    = `{"type":"web_search"}`
		server    = `{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp"}`
		empty     = `{"type":"code_interpreter","container":{"type":"auto"}}`
		networked = `{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}}`
		mounted   = `{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`
		skilled   = `{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"inline","name":"s","description":"d","source":{"type":"base64","media_type":"application/zip","data":"UEs="}}]}}`
		approval  = `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`
		paused    = `{"type":"web_fetch_call","id":"srvtoolu_1","status":"in_progress","action":{"type":"fetch","url":"https://a.example"}}`
	)
	mcp, code, fetch := HostedToolMCP, HostedToolCodeInterpreter, HostedToolWebFetch
	for _, test := range []struct {
		name, model, body string
		// callable lists the tools whose calls the reply may show: those that tool_choice lets the
		// model call, and those whose calls the input leaves to run first.
		callable []HostedTool
		// bare reports whether a reply without calls reads as the model call alone.
		bare bool
	}{
		{name: "a search the model may call", body: `"tools":[` + search + `]`, callable: []HostedTool{HostedToolWebSearch}, bare: true},
		{name: "a server the model may call", body: `"tools":[` + server + `]`, callable: []HostedTool{mcp}, bare: true},
		{name: "a server under tool_choice none", body: `"tools":[` + server + `],"tool_choice":"none"`, bare: true},
		{name: "an approved call under tool_choice none", body: `"tools":[` + server + `],"tool_choice":"none","input":[` + approval + `]`,
			callable: []HostedTool{mcp}},
		{name: "a container that the model may use", body: `"tools":[` + empty + `]`, callable: []HostedTool{code}, bare: true},
		{name: "a container whose code reaches the network", body: `"tools":[` + networked + `]`, callable: []HostedTool{code}, bare: true},
		{name: "a container that gets files", body: `"tools":[` + mounted + `]`, callable: []HostedTool{code}},
		{name: "files under tool_choice none", body: `"tools":[` + mounted + `],"tool_choice":"none"`},
		{name: "a skill under tool_choice none", body: `"tools":[` + skilled + `],"tool_choice":"none"`},
		{name: "a server and a container", body: `"tools":[` + server + `,` + networked + `]`, callable: []HostedTool{mcp, code}, bare: true},
		{name: "allowed tools that leave the container out", body: `"tools":[` + networked + `,` + server + `],` +
			`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"mcp","server_label":"a"}]}`, callable: []HostedTool{mcp}, bare: true},
		{name: "a stored reply", body: `"tools":[` + server + `],"store":true`, callable: []HostedTool{mcp}, bare: true},
		// Claude's code calls a web tool of February 2026 or later, so the reply may run code
		// execution, the tool, or both.
		{name: "a Claude web tool that code may call", model: "deployment:anthropic-claude-haiku-5-5", body: `"tools":[{"type":"web_fetch_20260209"}]`,
			callable: []HostedTool{fetch, code}, bare: true},
		{name: "a Claude web tool for direct calls only", model: "deployment:anthropic-claude-haiku-5-5",
			body: `"tools":[{"type":"web_fetch_20260209","allowed_callers":["direct"]}]`, callable: []HostedTool{fetch}, bare: true},
		{name: "a paused Claude fetch under tool_choice none", model: "deployment:anthropic-claude-haiku-5-5",
			body:     `"tools":[{"type":"web_fetch_20250910"}],"tool_choice":"none","input":[{"role":"user","content":"hi"},` + paused + `]`,
			callable: []HostedTool{fetch}},
	} {
		t.Run(test.name, func(t *testing.T) {
			model, provider := cmp.Or(test.model, "deployment:openai-gpt-5.6-sol"), "openai"
			if test.model != "" {
				provider = "anthropic"
			}
			body := `{"model":"` + model + `","max_output_tokens":64,` + test.body + `}`
			if !strings.Contains(test.body, `"input"`) {
				body = `{"model":"` + model + `","max_output_tokens":64,"input":"hi",` + test.body + `}`
			}
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(body), Method: "POST", Path: "/v1/responses", Policy: policyConfig(1),
				AvailableCredentials: map[string][]int{provider: {0}},
				CredentialKind:       func(schemas.ModelProvider, int) string { return CredentialStored },
				CredentialOptions: func(schemas.ModelProvider, int, Deployment) []string {
					return []string{"zero-data-retention"}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			before := resolved.EffectiveDataHandling()
			for subset := range 1 << len(test.callable) {
				called := map[HostedTool]bool{}
				for index, tool := range test.callable {
					if subset&(1<<index) != 0 {
						called[tool] = true
					}
				}
				got := resolved.CalledDataHandling(func(tool HostedTool) bool { return called[tool] })
				if !neverBetter(resolved.Deployment.Locations, before, got) {
					t.Fatalf("calls %v read %+v, worse than %+v that policies read", called, got, before)
				}
				if subset == 1<<len(test.callable)-1 && !reflect.DeepEqual(got, before) {
					t.Fatalf("every call that the reply may make reads %+v, policies read %+v", got, before)
				}
				if bare := reflect.DeepEqual(got, resolved.InferenceDataHandling()); subset == 0 && bare != test.bare {
					t.Fatalf("a reply without calls reads %+v, the model call alone %+v", got, resolved.InferenceDataHandling())
				}
			}
		})
	}
}
