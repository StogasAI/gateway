package stogas

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// catalogRoute is what the catalog says of the route that serves a request on a deployment.
type catalogRoute struct {
	id, wire     string
	Capabilities struct {
		ProgrammaticToolCalling, ToolChoice, ToolSearch, VideoRead bool
	} `json:"capabilities"`
	HostedTools map[string]struct {
		Versions []string `json:"versions"`
	} `json:"hostedTools"`
}

// offers reports whether the deployment runs a hosted tool. A version is one of Claude's, whose tool runs in no other. On
// another model it asks for the model's own tool, because a Messages request can name none of them without a version.
func (r catalogRoute) offers(tool, version string) bool {
	offer, offered := r.HostedTools[tool]
	return offered && (version == "" || r.wire != "messages" || slices.Contains(offer.Versions, version))
}

// forces reports whether a request can make the deployment call the tool. Some models take no tool_choice, Gemini calls
// its own tools only when it wants to, and Claude's tool_choice names neither its code execution nor an MCP server.
func (r catalogRoute) forces(tool string) bool {
	return r.Capabilities.ToolChoice && r.wire != "generate_content" &&
		(r.wire != "messages" || !strings.HasPrefix(tool, `{"type":"code_`) && !strings.HasPrefix(tool, `{"type":"mcp`))
}

// builtInTool is a tool that not every deployment takes.
type builtInTool struct {
	// name is the tool in an error and in a dry run, tool the tool as a request offers it with whatever else it needs,
	// and choice the tool_choice that asks for it, if the API has one.
	name, tool, choice string
	// runs reports whether a deployment takes the tool.
	runs func(catalogRoute) bool
}

func offered(tool, version string) func(catalogRoute) bool {
	return func(route catalogRoute) bool { return route.offers(tool, version) }
}

// onWire reports a tool that a provider takes on its own interface, but for some routes.
func onWire(wire string, but ...string) func(catalogRoute) bool {
	return func(route catalogRoute) bool { return route.wire == wire && !slices.Contains(but, route.id) }
}

const googleOpenAIRoute = "google-cloud-agent-platform-openai-responses"

var (
	searchesTools = func(route catalogRoute) bool {
		return route.Capabilities.ToolSearch && (route.wire == "messages" || strings.HasPrefix(route.id, "openai-") || strings.HasPrefix(route.id, "azure-"))
	}
	runsPrograms = func(route catalogRoute) bool {
		return route.wire == "responses" && route.Capabilities.ProgrammaticToolCalling
	}
	readsVideos = func(route catalogRoute) bool { return route.Capabilities.VideoRead }

	responsesTools = []builtInTool{
		{"apply_patch", `{"type":"apply_patch"}`, `{"type":"apply_patch"}`, onWire("responses", googleOpenAIRoute)},
		{"bash_20250124", `{"type":"bash_20250124","name":"bash"}`, `{"type":"function","name":"bash"}`, onWire("messages")},
		{"browser_toolset_20260904", `{"type":"browser_toolset_20260904"}`, ``, onWire("responses")},
		{"clock", `{"type":"clock"}`, `{"type":"clock"}`, onWire("responses")},
		{"code_execution_20260120", `{"type":"code_execution_20260120","name":"code_execution"}`, `{"type":"code_execution"}`, offered("code_interpreter", "code_execution_20260120")},
		{"code_interpreter", `{"type":"code_interpreter","container":{"type":"auto"}}`, `{"type":"code_interpreter"}`, offered("code_interpreter", "")},
		{"computer", `{"type":"computer"}`, `{"type":"computer"}`, onWire("responses", googleOpenAIRoute)},
		{"enterprise_web_search", `{"type":"enterprise_web_search"}`, ``, offered("enterprise_web_search", "")},
		{"file_search", `{"type":"file_search","vector_store_ids":["vs_1"]}`, `{"type":"file_search"}`, offered("file_search", "")},
		{"google_maps", `{"type":"google_maps"}`, ``, offered("google_maps", "")},
		{"image_generation", `{"type":"image_generation","model":"gpt-image-2"}`, `{"type":"image_generation"}`, offered("image_generation", "")},
		// Azure makes the image with a deployment of the customer's, which the tool has to name.
		{"image_generation", `{"type":"image_generation"}`, `{"type":"image_generation"}`, func(route catalogRoute) bool {
			return route.offers("image_generation", "") && !strings.HasPrefix(route.id, "azure-")
		}},
		{"mcp", `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`, `{"type":"mcp","server_label":"wiki"}`, offered("mcp", "")},
		{"memory_20250818", `{"type":"memory_20250818","name":"memory"}`, `{"type":"function","name":"memory"}`, onWire("messages")},
		{"programmatic_tool_calling", `{"type":"programmatic_tool_calling"}`, `{"type":"programmatic_tool_calling"}`, runsPrograms},
		{"shell", `{"type":"shell","environment":{"type":"container_auto"}}`, `{"type":"shell"}`, offered("shell", "")},
		{"shell", `{"type":"shell","environment":{"type":"local"}}`, `{"type":"shell"}`, func(route catalogRoute) bool {
			return route.wire == "responses" && !strings.HasPrefix(route.id, "aws-")
		}},
		{"text_editor_20250728", `{"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}`, `{"type":"function","name":"str_replace_based_edit_tool"}`, onWire("messages")},
		{"tool_search", `{"type":"tool_search"}`, `{"type":"tool_search"}`, searchesTools},
		{"tool_search", `{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object"}}`, `{"type":"tool_search"}`, func(route catalogRoute) bool { return route.Capabilities.ToolSearch }},
		{"tool_search", `{"type":"tool_search_tool_regex","name":"tool_search_tool_regex"}`, ``, searchesTools},
		{"vertex_ai_search", `{"type":"vertex_ai_search","datastore":"projects/p/locations/global/collections/default_collection/dataStores/a"}`, ``, offered("vertex_ai_search", "")},
		{"video_read", `{"type":"video_read","execution":"client"}`, `{"type":"video_read"}`, readsVideos},
		{"video_read", `{"type":"video_read","execution":"server"}`, `{"type":"video_read"}`, readsVideos},
		{"web_fetch", `{"type":"web_fetch"}`, `{"type":"web_fetch"}`, offered("web_fetch", "")},
		{"web_fetch_20260309", `{"type":"web_fetch_20260309","name":"web_fetch"}`, `{"type":"web_fetch"}`, offered("web_fetch", "web_fetch_20260309")},
		{"web_search", `{"type":"web_search"}`, `{"type":"web_search"}`, offered("web_search", "")},
		{"web_search", `{"type":"web_search","external_web_access":false}`, `{"type":"web_search"}`, offered("web_search_cached", "")},
		{"web_search_20250305", `{"type":"web_search_20250305","name":"web_search"}`, `{"type":"web_search"}`, offered("web_search", "web_search_20250305")},
		{"web_search_20260209", `{"type":"web_search_20260209","name":"web_search"}`, `{"type":"web_search"}`, offered("web_search", "web_search_20260209")},
		{"web_search_preview", `{"type":"web_search_preview"}`, `{"type":"web_search_preview"}`, offered("web_search", "")},
	}

	messagesTools = []builtInTool{
		{"code_execution_20250825", `{"type":"code_execution_20250825","name":"code_execution"}`, `{"type":"tool","name":"code_execution"}`, offered("code_interpreter", "code_execution_20250825")},
		{"code_execution_20260521", `{"type":"code_execution_20260521","name":"code_execution"}`, `{"type":"tool","name":"code_execution"}`, offered("code_interpreter", "code_execution_20260521")},
		{"mcp", `{"type":"mcp_toolset","mcp_server_name":"wiki"}],"mcp_servers":[{"type":"url","name":"wiki","url":"https://mcp.example.com/mcp"}`, ``, offered("mcp", "")},
		{"web_fetch_20250910", `{"type":"web_fetch_20250910","name":"web_fetch"}`, `{"type":"tool","name":"web_fetch"}`, offered("web_fetch", "web_fetch_20250910")},
		{"web_fetch_20260318", `{"type":"web_fetch_20260318","name":"web_fetch"}`, `{"type":"tool","name":"web_fetch"}`, offered("web_fetch", "web_fetch_20260318")},
		{"web_search_20250305", `{"type":"web_search_20250305","name":"web_search"}`, `{"type":"tool","name":"web_search"}`, offered("web_search", "web_search_20250305")},
		{"web_search_20260318", `{"type":"web_search_20260318","name":"web_search"}`, `{"type":"tool","name":"web_search"}`, offered("web_search", "web_search_20260318")},
		// Every Claude takes its own client tools, and what the gateway does not know.
		{"bash_20250124", `{"type":"bash_20250124","name":"bash"}`, `{"type":"tool","name":"bash"}`, onWire("messages")},
		{"browser_toolset_20260904", `{"type":"browser_toolset_20260904"}`, ``, onWire("messages")},
		{"memory_20250818", `{"type":"memory_20250818","name":"memory"}`, `{"type":"tool","name":"memory"}`, onWire("messages")},
		{"nap_20270101", `{"type":"nap_20270101","name":"nap"}`, `{"type":"tool","name":"nap"}`, onWire("messages")},
		{"text_editor_20250728", `{"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}`, `{"type":"tool","name":"str_replace_based_edit_tool"}`, onWire("messages")},
		{"tool_search", `{"type":"tool_search_tool_bm25_20251119","name":"tool_search_tool_bm25"}`, ``, func(route catalogRoute) bool { return route.wire == "messages" || searchesTools(route) }},
	}
)

// Every deployment takes a request with any built-in tool: it gets the tool as the client wrote it, or the same bytes
// as without the tool, and the record then names the loss. Only a tool_choice that asks for a missing tool, or a client
// or policy that wants no loss, turns that into an error. The catalog's own records say which deployment has which.
func TestEachBuiltInToolRunsOrIsNamed(t *testing.T) {
	catalogtest.UseFallback(t)
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	for _, api := range []struct {
		path, prompt, plain string
		tools               []builtInTool
	}{
		{"/v1/responses", `"input":"hi"`, `{"type":"function","name":"look","parameters":{"type":"object"}}`, responsesTools},
		{"/v1/messages", `"max_tokens":2000,"messages":[{"role":"user","content":"hi"}]`, `{"name":"look","input_schema":{"type":"object"}}`, messagesTools},
	} {
		var served atomic.Int32
		t.Run(api.path, func(t *testing.T) {
			for _, deployment := range slices.Sorted(maps.Keys(records["deployments"])) {
				send := func(t *testing.T, tool, more string) (*State, string, error) {
					t.Helper()
					if tool != "" {
						tool = "," + tool
					}
					var request map[string]json.RawMessage
					if err := json.Unmarshal([]byte(`{"model":"deployment:`+deployment+`",`+api.prompt+`,"tools":[`+api.plain+tool+`]`+more+`}`), &request); err != nil {
						t.Fatal(err)
					}
					state, err := recordedState(t, api.path, request)
					if err != nil {
						return nil, "", err
					}
					_, sent, err := sentFields(t, state)
					return state, sent, err
				}
				t.Run(deployment, func(t *testing.T) {
					t.Parallel()
					state, without, err := send(t, "", "")
					if err != nil {
						t.Skip(err) // Batch deployments, and those without this interface.
					}
					var record struct{ Routes map[string]json.RawMessage }
					route := catalogRoute{id: state.Resolution.Deployment.RouteID}
					var serves struct{ Interface string }
					if json.Unmarshal(records["deployments"][deployment], &record) != nil || json.Unmarshal(record.Routes[route.id], &route) != nil ||
						json.Unmarshal(records["routes"][route.id], &serves) != nil || serves.Interface == "" {
						t.Fatalf("no record of route %q", route.id)
					}
					route.wire = serves.Interface
					served.Add(1)
					for _, tool := range api.tools {
						runs := tool.runs(route)
						state, sent, err := send(t, tool.tool, "")
						if err != nil {
							t.Errorf("%s on %s: %v", tool.tool, route.id, err)
							continue
						}
						dropped, fields := state.Resolution.DroppedParams(), state.Resolution.DroppedFields()
						if runs && (sent == without || slices.Contains(dropped, "tools")) {
							t.Errorf("%s on %s: want it to run, dropped %v", tool.tool, route.id, fields)
						}
						if !runs && (sent != without || !slices.Equal(dropped, []string{"tools"}) || !slices.Equal(fields, []string{"tools." + tool.name})) {
							t.Errorf("%s on %s: want the request without it, dropped %v %v\n%s", tool.tool, route.id, dropped, fields, sent)
						}
						// check sends the tool with a field that refuses the request, with the code, where the tool does not run.
						check := func(more, code string, passes bool) {
							t.Helper()
							_, _, err := send(t, tool.tool, more)
							switch failure := catalog.PublicError(err); {
							case !runs:
								if err == nil || failure.StatusCode != http.StatusBadRequest || failure.Code != code || !strings.Contains(failure.Message, tool.name) {
									t.Errorf("%s%s on %s: want %s, got %v", tool.tool, more, route.id, code, err)
								}
							case passes != (err == nil) || err != nil && !strings.Contains(failure.Message+failure.Param, "tool_choice"):
								t.Errorf("%s%s on %s: %v", tool.tool, more, route.id, err)
							}
						}
						check(`,"provider":{"require_parameters":true}`, "unsupported_parameter", true)
						if tool.choice != "" {
							check(`,"tool_choice":`+tool.choice, "unsupported_tool", route.forces(tool.tool))
						}
					}
				})
			}
		})
		if count := served.Load(); count < 200 {
			t.Errorf("only %d deployments served %s", count, api.path)
		}
	}
}

// Codex offers a custom tool with a grammar, a tool search of its own and a search of cached pages with every request, to
// any model that its user chooses, and sends the calls of earlier turns back, whatever model made them. So the request
// runs on every deployment that takes a function, and names only what the catalog says that the deployment lacks.
func TestCodexRunsOnEveryModelThatCallsFunctions(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		shell  = `{"type":"function","name":"exec_command","description":"Runs a command.","strict":false,"parameters":{"type":"object","properties":{"cmd":{"type":"string"}},"required":["cmd"],"additionalProperties":false}}`
		patch  = `{"type":"custom","name":"apply_patch","description":"Edits files.","format":{"type":"grammar","syntax":"lark","definition":"start: /.+/"}}`
		find   = `{"type":"tool_search","execution":"client","description":"Finds deferred tools.","parameters":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"number"}},"required":["query"],"additionalProperties":false}}`
		search = `{"type":"web_search","external_web_access":false,"search_content_types":["text","image"]}`
		crm    = `{"type":"namespace","name":"mcp__crm","description":"Customers.","tools":[{"type":"function","name":"get","description":"Reads a customer.","strict":false,"defer_loading":true,"parameters":{"type":"object","properties":{}}}]}`
		first  = `{"type":"message","id":"msg_1","role":"developer","content":[{"type":"input_text","text":"You are Codex."}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"Fix the test."}]}`
		calls  = `{"type":"function_call","id":"fc_1","call_id":"call_1","name":"exec_command","arguments":"{\"cmd\":\"ls\"}"},{"type":"function_call_output","call_id":"call_1","output":"a.go"},` +
			`{"type":"custom_tool_call","id":"ctc_1","call_id":"call_2","name":"apply_patch","input":"*** Begin Patch"},{"type":"custom_tool_call_output","call_id":"call_2","output":"Done!"},` +
			`{"type":"tool_search_call","id":"tsc_1","call_id":"call_3","execution":"client","status":"completed","arguments":{"query":"customer"}},` +
			`{"type":"tool_search_output","id":"tso_1","call_id":"call_3","execution":"client","status":"completed","tools":[` + crm + `]},` +
			`{"type":"function_call","id":"fc_2","call_id":"call_4","namespace":"mcp__crm","name":"get","arguments":"{}"},{"type":"function_call_output","call_id":"call_4","output":"Ada"}`
	)
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int32
	t.Run("deployments", func(t *testing.T) {
		for _, deployment := range slices.Sorted(maps.Keys(records["deployments"])) {
			t.Run(deployment, func(t *testing.T) {
				t.Parallel()
				send := func(tools, input string) (*State, string, error) {
					var request map[string]json.RawMessage
					decodeExactly(t, []byte(`{"model":"deployment:`+deployment+`","input":[`+input+`],"tools":[`+tools+`],"tool_choice":"auto","parallel_tool_calls":true,`+
						`"reasoning":{"effort":"medium","summary":"auto"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"019","text":{"verbosity":"low"}}`), &request)
					state, err := recordedState(t, "/v1/responses", request)
					if err != nil {
						return nil, "", err
					}
					_, sent, err := sentFields(t, state)
					return state, sent, err
				}
				plain, _, err := send(shell, first)
				if err != nil {
					t.Skip(err) // Batch deployments, and those without functions, streams or this interface.
				}
				served.Add(1)
				state, sent, err := send(strings.Join([]string{shell, patch, find, search, crm}, ","), first+","+calls)
				if err != nil {
					t.Fatal(err)
				}
				capabilities := state.Resolution.Deployment.Capabilities
				want := plain.Resolution.DroppedFields()
				if !capabilities.ToolSearch {
					want = append(want, "tools.tool_search")
				}
				if _, searches := state.Resolution.Deployment.HostedTools[catalog.HostedToolWebSearchCached]; !searches {
					want = append(want, "tools.web_search")
				}
				if !capabilities.CustomTools {
					want = append(want, "tools.format")
				}
				got := state.Resolution.DroppedFields()
				if slices.Sort(want); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
					t.Errorf("without %v, want %v", got, want)
				}
				for _, word := range []string{"exec_command", "apply_patch", "Begin Patch", "Done!", "crm", "Ada"} {
					if !strings.Contains(sent, word) {
						t.Errorf("the provider does not get %q: %s", word, sent)
					}
				}
			})
		}
	})
	if count := served.Load(); count < 200 {
		t.Errorf("only %d deployments take a function", count)
	}
}

// A model of Chat Completions searches the web in every request, and its price names the call. The option that sets the
// search goes to no other deployment.
func TestTheSearchOfChatCompletionsGoesOnlyToModelsThatSearch(t *testing.T) {
	catalogtest.UseFallback(t)
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	var searching, served atomic.Int32
	t.Run("deployments", func(t *testing.T) {
		for deployment, record := range records["deployments"] {
			t.Run(deployment, func(t *testing.T) {
				t.Parallel()
				const options = `"web_search_options":{"search_context_size":"low"}`
				body := func(more string) string {
					return `{"model":"deployment:` + deployment + `","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":2000` + more + `}`
				}
				without, _, err := servedRequest(t, "/v1/chat/completions", body(""))
				if err != nil {
					t.Skip(err)
				}
				served.Add(1)
				searches := gjson.GetBytes(record, "pricing.openai_chat_completion_search_model_calls").Exists() ||
					gjson.GetBytes(record, "pricing.openai_chat_completion_search_preview_model_calls").Exists()
				if searches {
					searching.Add(1)
				}
				sent, lost, err := servedRequest(t, "/v1/chat/completions", body(","+options))
				if err != nil {
					t.Fatal(err)
				}
				if searches && (!strings.Contains(sent, options) || len(lost) > 0) {
					t.Errorf("sent %s without %v", sent, lost)
				}
				if !searches && (sent != without || !slices.Equal(lost, []string{"web_search_options"})) {
					t.Errorf("sent %s without %v, want %s", sent, lost, without)
				}
			})
		}
	})
	if searching.Load() == 0 || served.Load() < 200 {
		t.Errorf("%d of %d deployments search", searching.Load(), served.Load())
	}
}

// servedRequest returns the body that a provider gets for a request, and what its deployment gets the request without.
func servedRequest(t *testing.T, path, body string) (sent string, lost []string, err error) {
	t.Helper()
	var request map[string]json.RawMessage
	decodeExactly(t, []byte(body), &request)
	state, err := recordedState(t, path, request)
	if err != nil {
		return "", nil, err
	}
	_, sent, err = sentFields(t, state)
	return sent, state.Resolution.DroppedFields(), err
}

// offerCachedSearch adds OpenAI's search of cached pages, which the test catalog does not list, to a deployment.
func offerCachedSearch(t *testing.T, deployment string) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"deployment:` + deployment + `","input":"hi"}`)})
	if err != nil {
		t.Fatal(err)
	}
	offers := resolution.Deployment.HostedTools
	offers[catalog.HostedToolWebSearchCached] = offers[catalog.HostedToolWebSearch]
	t.Cleanup(func() { delete(offers, catalog.HostedToolWebSearchCached) })
}

// A limit says what a tool may reach, and for whom. A provider whose tool has no place for one does not get the tool, and
// the setting goes missing alone only where it tunes the tool, as a cap on its calls does.
func TestAToolGoesOnlyWithAllItsLimits(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		kept    = "the provider gets the setting"
		tool    = "the provider does not get the tool"
		setting = "the provider gets the tool without the setting"
		same    = "the setting says what the tool does anyway"
	)
	deployments := []string{"openai-gpt-6-luna", "anthropic-claude-haiku-5-5", "google-ai-studio-gemini-3.8-flash"}
	const server = `"server_label":"wiki","server_url":"https://mcp.example.com/mcp"`
	for _, test := range []struct {
		// kind is the type of the tool, base its other members, and with the setting, which replaces less in base.
		kind, base, less, with string
		// lost is the setting as DroppedFields names it after "tools.", or empty for its first member.
		lost string
		want [3]string
	}{
		{"web_search", ``, ``, `"filters":{"allowed_domains":["example.com"]}`, "", [3]string{kept, kept, tool}},
		{"web_search", ``, ``, `"filters":{"blocked_domains":["example.com"]}`, "", [3]string{kept, kept, tool}},
		{"web_search", ``, ``, `"max_uses":2`, "", [3]string{kept, kept, setting}},
		{"web_search", ``, ``, `"allowed_callers":["code_execution_20260120"]`, "", [3]string{tool, kept, tool}},
		{"web_search", ``, ``, `"allowed_callers":["direct","code_execution_20260120"]`, "", [3]string{tool, kept, tool}},
		{"web_search", ``, ``, `"allowed_callers":["direct"]`, "", [3]string{same, kept, same}},
		{"web_search", ``, ``, `"external_web_access":true`, "", [3]string{kept, same, same}},
		{"web_search", ``, ``, `"search_context_size":"high"`, "", [3]string{kept, setting, setting}},
		{"web_search", ``, ``, `"user_location":{"type":"approximate","country":"SE"}`, "", [3]string{kept, kept, setting}},
		{"web_search", ``, ``, `"response_inclusion":"excluded"`, "", [3]string{setting, kept, setting}},
		{"web_search", ``, ``, `"search_content_types":["image"]`, "", [3]string{kept, setting, setting}},
		{"web_search", ``, ``, `"search_content_types":["image"],"image_settings":{"max_results":3}`, "image_settings tools.search_content_types", [3]string{kept, setting, setting}},
		{"web_search_preview", ``, ``, `"user_location":{"type":"approximate","country":"SE"}`, "", [3]string{kept, kept, setting}},
		{"web_fetch", ``, ``, `"max_uses":2`, "", [3]string{tool, kept, setting}},
		{"web_fetch", ``, ``, `"max_content_tokens":100`, "", [3]string{tool, kept, setting}},
		{"web_fetch", ``, ``, `"filters":{"allowed_domains":["example.com"]}`, "", [3]string{tool, kept, tool}},
		{"web_fetch", ``, ``, `"use_cache":false`, "", [3]string{tool, kept, setting}},
		{"web_fetch", ``, ``, `"citations":{"enabled":true}`, "", [3]string{tool, kept, setting}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":{"type":"auto","memory_limit":"4g"}`, "container.memory_limit", [3]string{kept, setting, setting}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":{"type":"auto","file_ids":["file-1"]}`, "", [3]string{kept, tool, tool}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"]}}`, "", [3]string{kept, tool, tool}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":{"type":"auto","network_policy":{"type":"disabled"}}`, "", [3]string{kept, same, same}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":"cntr_1"`, "", [3]string{kept, tool, tool}},
		{"code_interpreter", `"container":{"type":"auto"}`, `"container":{"type":"auto"}`, `"container":"container_1"`, "", [3]string{tool, kept, tool}},
		{"file_search", `"vector_store_ids":["fileSearchStores/a"]`, ``, `"max_num_results":3`, "", [3]string{kept, tool, kept}},
		{"file_search", `"vector_store_ids":["fileSearchStores/a"]`, ``, `"filters":{"type":"eq","key":"team","value":"a"}`, "", [3]string{kept, tool, kept}},
		{"file_search", `"vector_store_ids":["fileSearchStores/a"]`, ``, `"ranking_options":{"ranker":"auto"}`, "", [3]string{kept, tool, setting}},
		{"mcp", server + `,"require_approval":"never"`, ``, `"allowed_tools":["search"]`, "", [3]string{kept, kept, tool}},
		{"mcp", server + `,"require_approval":"never"`, ``, `"allowed_tools":{"read_only":true}`, "", [3]string{kept, tool, tool}},
		{"mcp", server + `,"require_approval":"never"`, ``, `"headers":{"X-Key":"k"}`, "", [3]string{kept, tool, tool}},
		{"mcp", server + `,"require_approval":"never"`, ``, `"server_description":"Docs"`, "", [3]string{kept, setting, tool}},
		{"mcp", server + `,"require_approval":"never"`, `"require_approval":"never"`, `"require_approval":"always"`, "", [3]string{kept, tool, tool}},
		{"mcp", server + `,"require_approval":"never"`, `"require_approval":"never"`, `"require_approval":{"never":{"tool_names":["search"]}}`, "", [3]string{kept, tool, tool}},
		// A server asks by default.
		{"mcp", server + `,"require_approval":"never"`, `,"require_approval":"never"`, ``, "", [3]string{kept, tool, tool}},
		{"mcp", server + `,"require_approval":"never"`, server, `"server_label":"mail","connector_id":"connector_gmail"`, "", [3]string{kept, tool, tool}},
		{"mcp", server + `,"require_approval":"never"`, server, `"server_label":"mail","tunnel_id":"tun_1"`, "", [3]string{kept, tool, tool}},
	} {
		written := func(base string) string { return `,{"type":"` + test.kind + `",` + strings.TrimPrefix(base, ",") + `}` }
		limited := test.base + "," + test.with
		if test.less != "" {
			limited = strings.Replace(test.base, test.less, test.with, 1)
		}
		for at, deployment := range deployments {
			body := func(tool string) string {
				return `{"model":"deployment:` + deployment + `","input":"hi","tools":[{"type":"function","name":"look"}` + strings.ReplaceAll(tool, ",}", "}") + `,{"type":"function","name":"find"}]}`
			}
			sent, lost, err := servedRequest(t, "/v1/responses", body(written(limited)))
			if err != nil {
				t.Errorf("%s with %s on %s: %v", test.kind, test.with, deployment, err)
				continue
			}
			plain, _, err := servedRequest(t, "/v1/responses", body(written(test.base)))
			if err != nil {
				t.Fatal(err)
			}
			without, _, err := servedRequest(t, "/v1/responses", body(""))
			if err != nil {
				t.Fatal(err)
			}
			named := test.lost
			if named == "" {
				named, _, _ = strings.Cut(strings.TrimPrefix(test.with, `"`), `"`)
			}
			var got string
			switch {
			case sent == without && slices.Equal(lost, []string{"tools." + test.kind}):
				got = tool
			case sent == plain && strings.Join(lost, " ") == "tools."+named:
				got = setting
			case sent == plain && len(lost) == 0:
				got = same
			case sent != plain && sent != without && len(lost) == 0:
				got = kept
			}
			if got != test.want[at] {
				t.Errorf("%s with %s on %s: want %s, got %q without %q\n%s", test.kind, test.with, deployment, test.want[at], got, lost, sent)
			}
		}
	}
}

// An mcp_toolset of a Messages request turns the tools of a server on and off. OpenAI's one list holds the tools that may
// run, so its models get no server whose toolset rules single tools out, nor one without any tool, which an empty list
// would open whole. Claude gets each toolset as written.
func TestAServersTurnedOffToolsStayOff(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, test := range []struct {
		settings, allowed string
		missing           bool
	}{
		{``, "", false},
		{`,"default_config":{"enabled":true},"configs":{"read":{"enabled":true},"list":{}}`, "", false},
		{`,"default_config":{"enabled":false},"configs":{"read":{"enabled":true},"list":{"enabled":true},"delete":{"enabled":false}}`, `["list","read"]`, false},
		{`,"configs":{"delete":{"enabled":false}}`, "", true},
		{`,"default_config":{"enabled":true},"configs":{"read":{"enabled":true},"delete":{"enabled":false}}`, "", true},
		{`,"default_config":{"enabled":false}`, "", true},
		{`,"default_config":{"enabled":false},"configs":{"delete":{"enabled":false},"list":{}}`, "", true},
	} {
		toolset := `{"type":"mcp_toolset","mcp_server_name":"wiki"` + test.settings + `}`
		for _, deployment := range []string{"openai-gpt-6-luna", "azure-gpt-5.6-sol", "anthropic-claude-haiku-5-5"} {
			sent, lost, err := servedRequest(t, "/v1/messages", `{"model":"deployment:`+deployment+`","max_tokens":100,"messages":[{"role":"user","content":"hi"}],
				"mcp_servers":[{"type":"url","name":"wiki","url":"https://mcp.example.com/mcp"}],"tools":[`+toolset+`]}`)
			if err != nil {
				t.Errorf("%s on %s: %v", toolset, deployment, err)
				continue
			}
			tool := gjson.Get(sent, "tools.0")
			if deployment == "anthropic-claude-haiku-5-5" {
				if !sameJSON(t, []byte(tool.Raw), []byte(toolset)) || len(lost) > 0 {
					t.Errorf("Claude gets %s without %v, want %s", tool.Raw, lost, toolset)
				}
			} else if test.missing {
				if tool.Exists() || !slices.Equal(lost, []string{"tools.mcp"}) {
					t.Errorf("%s on %s: %s without %v, want no server", toolset, deployment, sent, lost)
				}
			} else if tool.Get("type").Str != "mcp" || tool.Get("allowed_tools").Raw != test.allowed || len(lost) > 0 {
				t.Errorf("%s on %s: %s without %v, want the tools %s", toolset, deployment, tool.Raw, lost, test.allowed)
			}
		}
	}
}

// Only Claude reads examples of a function's input, and the record of any other model says so.
func TestLostExamplesOfAFunctionAreNamed(t *testing.T) {
	catalogtest.UseFallback(t)
	for deployment, want := range map[string][]string{
		"anthropic-claude-haiku-5-5": nil, "aws-claude-haiku-5-5": nil,
		"openai-gpt-6-luna": {"tools.input_examples"}, "aws-kimi-k3": {"tools.input_examples"}, "google-ai-studio-gemini-3.8-flash": {"tools.input_examples"},
	} {
		sent, lost, err := servedRequest(t, "/v1/messages", `{"model":"deployment:`+deployment+`","max_tokens":100,"messages":[{"role":"user","content":"hi"}],
			"tools":[{"name":"look","input_schema":{"type":"object","properties":{"at":{"type":"string"}}},"input_examples":[{"at":"the bridge"}]},{"name":"find","input_schema":{"type":"object"},"input_examples":[]}]}`)
		if err != nil || !slices.Equal(lost, want) || strings.Contains(sent, "the bridge") != (want == nil) {
			t.Errorf("%s: %v, without %v, want %v\n%s", deployment, err, lost, want, sent)
		}
	}
}

// A request without the tools that its deployment lacks is the one that its client would have written for the
// deployment. A tool_choice stays as long as a reply can still hold what it asks for.
func TestAToolChoiceKeepsWhatIsLeftOfIt(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		look   = `{"type":"function","name":"look"}`
		search = `{"type":"web_search"}`
		wiki   = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`
		clock  = `{"type":"clock"}`
		named  = `{"type":"function","name":"web_search"}`
		choose = `,"tool_choice":`
		loaded = `,"input":[{"type":"additional_tools","role":"developer","tools":[` + look + `]},{"role":"user","content":"hi"}]`
	)
	allowed := func(mode, tools string) string {
		return choose + `{"type":"allowed_tools","mode":"` + mode + `","tools":[` + tools + `]}`
	}
	for name, test := range map[string]struct {
		tools, rest string
		// left and rests are the tools and the rest of the same request without the missing tools, and refused what a
		// refusal names instead.
		left, rests, refused string
	}{
		"auto":                            {look + "," + search, choose + `"auto"`, look, choose + `"auto"`, ""},
		"a call of any tool":              {look + "," + search, choose + `"required"`, look, choose + `"required"`, ""},
		"no call":                         {look + "," + search, choose + `"none"`, look, choose + `"none"`, ""},
		"one parallel call":               {look + "," + search, `,"parallel_tool_calls":false`, look, `,"parallel_tool_calls":false`, ""},
		"no tool left":                    {search, "", "", "", ""},
		"no tool left for auto":           {search, choose + `"auto","parallel_tool_calls":false`, "", "", ""},
		"no tool left for none":           {search, choose + `"none"`, "", "", ""},
		"a cap on calls that are gone":    {look + "," + search, `,"max_tool_calls":3`, look, "", ""},
		"no tool left for any call":       {search + "," + wiki, choose + `"required"`, "", "", "web_search or mcp"},
		"any call of a function in input": {search, choose + `"required"` + loaded, "", choose + `"required"` + loaded, ""},
		"the missing tool":                {look + "," + search, choose + search, "", "", "web_search"},
		"the missing server":              {look + "," + wiki, choose + `{"type":"mcp","server_label":"wiki"}`, "", "", "mcp"},
		"the unknown tool":                {look + "," + clock, choose + clock, "", "", "clock"},
		"a function":                      {look + "," + search, choose + look, look, choose + look, ""},
		"a function of the same name":     {named + "," + search, choose + named, named, choose + named, ""},
		"a list with a function":          {look + "," + search, allowed("auto", look+","+search), look, allowed("auto", look), ""},
		"a list with a function to call":  {look + "," + search + "," + clock, allowed("required", clock+","+look+","+search), look, allowed("required", look), ""},
		"a list of missing tools":         {look + "," + search, allowed("auto", search), look, choose + `"none"`, ""},
		"a list of missing tools to call": {look + "," + search + "," + wiki, allowed("required", search+`,{"type":"mcp","server_label":"wiki"}`), "", "", "web_search or mcp"},
		"a tool of a namespace": {`{"type":"namespace","name":"crm","description":"CRM.","tools":[` + look + `,` + clock + `]}`, "",
			`{"type":"namespace","name":"crm","description":"CRM.","tools":[` + look + `]}`, "", ""},
		"every tool of a namespace": {look + `,{"type":"namespace","name":"crm","description":"CRM.","tools":[` + clock + `]}`, "", look, "", ""},
	} {
		// A Claude of Bedrock's own hosting, and a model on Chat Completions.
		for _, deployment := range []string{"aws-claude-haiku-5-5", "aws-kimi-k3"} {
			request := func(tools, rest string) string {
				if tools != "" {
					tools = `,"tools":[` + tools + `]`
				}
				if !strings.Contains(rest, `"input"`) {
					rest += `,"input":"hi"`
				}
				return `{"model":"deployment:` + deployment + `"` + tools + rest + `}`
			}
			sent, lost, err := servedRequest(t, "/v1/responses", request(test.tools, test.rest))
			if test.refused != "" {
				refusal := catalog.PublicError(err)
				if want := "No deployment for this request runs " + test.refused + ", which tool_choice asks for. Change tool_choice or choose another model."; refusal.Message != want ||
					refusal.Code != "unsupported_tool" || refusal.Param != "tool_choice" || refusal.StatusCode != http.StatusBadRequest {
					t.Errorf("%s on %s: %+v, want %s", name, deployment, refusal, want)
				}
				continue
			}
			if err != nil || len(lost) == 0 {
				t.Errorf("%s on %s: error %v, without %v", name, deployment, err, lost)
				continue
			}
			want, _, err := servedRequest(t, "/v1/responses", request(test.left, test.rests))
			if err != nil {
				t.Fatal(name, err)
			}
			if sent != want {
				t.Errorf("%s on %s: sent\n%s\nwant\n%s", name, deployment, sent, want)
			}
		}
	}
}

// Claude refuses a system message that offers or withdraws a tool which the request does not declare (capture
// anthropic/tool-changes), so a message goes without the tools that the deployment lacks, and an empty one stays out.
func TestNoMessageRefersToAMissingTool(t *testing.T) {
	catalogtest.UseFallback(t)
	if refused := exchange(t, providerCapture(t, "anthropic/tool-changes"), "a tool that the request does not declare"); refused.Response.Status != http.StatusBadRequest {
		t.Fatalf("Claude answered %d in the recording", refused.Response.Status)
	}
	request := func(tools, first, second string) string {
		return `{"model":"deployment:aws-claude-haiku-5-5","max_tokens":100,"tools":[{"name":"look","input_schema":{"type":"object"}}` + tools +
			`,"messages":[{"role":"user","content":"hi"},` + first + `{"role":"user","content":"ho"},` + second + `{"role":"user","content":"again"}]}`
	}
	system := func(blocks string) string { return `{"role":"system","content":[` + blocks + `]},` }
	const (
		text   = `{"type":"text","text":"Search again."}`
		look   = `{"type":"tool_removal","tool":{"type":"tool_reference","name":"look"}}`
		search = `{"type":"tool_addition","tool":{"type":"tool_reference","name":"web_search"}}`
		server = `{"type":"tool_removal","tool":{"type":"mcp_toolset_reference","server_name":"wiki"}}`
		ask    = `{"type":"tool_removal","tool":{"type":"mcp_tool_reference","server_name":"wiki","name":"look"}}`
	)
	sent, lost, err := servedRequest(t, "/v1/messages", request(`,{"type":"web_search_20250305","name":"web_search"},{"type":"mcp_toolset","mcp_server_name":"wiki"}],`+
		`"mcp_servers":[{"type":"url","name":"wiki","url":"https://mcp.example.com/mcp"}]`, system(text+`,`+search+`,`+look), system(server+`,`+ask)))
	if err != nil {
		t.Fatal(err)
	}
	if names := []string{"tools.web_search_20250305", "tools.mcp"}; !slices.Equal(lost, names) {
		t.Errorf("without %v, want %v", lost, names)
	}
	want, _, err := servedRequest(t, "/v1/messages", request(`]`, system(text+`,`+look), ``))
	if err != nil {
		t.Fatal(err)
	}
	if sent != want {
		t.Errorf("sent\n%s\nwant\n%s", sent, want)
	}
}

// max_tool_calls caps the calls of the tools that the provider runs. OpenAI's interface takes the field, and Claude a cap
// on each of its web tools. A provider that cannot hold every tool to it runs them all, because it ends its own loop, and
// the record then names the field. The field goes with the last of these tools, because OpenAI refuses it alone. A cap
// that a request sets on its only such tool reaches OpenAI as the field.
func TestACapOnCallsNeverCostsATool(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		look   = `{"type":"function","name":"look"}`
		search = `{"type":"web_search"}`
		twice  = `{"type":"web_search","max_uses":2}`
		thrice = `{"type":"web_search","max_uses":3}`
		fetch  = `{"type":"web_fetch"}`
		code   = `{"type":"code_interpreter","container":{"type":"auto"}}`
		wiki   = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`
		video  = `{"type":"video_read","execution":"server"}`
		capped = `"max_tool_calls":2,`
	)
	const astra = "openai-gpt-6.3-astra"
	const openAI, bedrock, claude, gemini = "openai-gpt-6-luna", "aws-gpt-6-luna", "anthropic-claude-haiku-5-5", "google-ai-studio-gemini-3.8-flash"
	for _, test := range []struct {
		field, tools, deployment string
		// runs are the types of the tools that the provider gets, caps the places of its body that hold a cap of two calls,
		// and lost the parameters that the record names.
		runs, caps, lost string
	}{
		{capped, look, openAI, "function", "max_tool_calls", ""},
		{capped, search, openAI, "web_search", "max_tool_calls", ""},
		{capped, search + "," + code + "," + wiki, openAI, "web_search code_interpreter mcp", "max_tool_calls", ""},
		{capped, search + "," + fetch, openAI, "web_search", "max_tool_calls", "tools"},
		{capped, fetch + "," + look, openAI, "function", "", "tools"},
		{capped, search + "," + look, bedrock, "function", "", "tools"},
		{capped, fetch + "," + video, astra, "video_read", "max_tool_calls", "tools"},
		{capped, video + "," + look, openAI, "function", "", "tools"},
		{capped, look, claude, "", "", ""},
		{capped, search, claude, "web_search_20250305", "tools.0.max_uses", ""},
		{capped, fetch + "," + look, claude, "web_fetch_20250910", "tools.0.max_uses", ""},
		{capped, search + "," + fetch, claude, "web_search_20250305 web_fetch_20250910", "tools.0.max_uses tools.1.max_uses", "max_tool_calls"},
		{capped, search + "," + code + "," + wiki, claude, "web_search_20250305 code_execution_20250825 mcp_toolset", "tools.0.max_uses", "max_tool_calls"},
		{capped, code + "," + look, claude, "code_execution_20250825", "", "max_tool_calls"},
		{capped, look, gemini, "", "", ""},
		{capped, search + "," + code + "," + look, gemini, "", "", "max_tool_calls"},
		{"", twice + "," + look, openAI, "web_search function", "max_tool_calls", ""},
		{"", twice + "," + look, claude, "web_search_20250305", "tools.0.max_uses", ""},
		{"", twice + "," + look, gemini, "", "", "tool_settings"},
		{"", twice + "," + code, openAI, "web_search code_interpreter", "", "tool_settings"},
		{capped, thrice, openAI, "web_search", "max_tool_calls", ""},
		{`"max_tool_calls":9,`, twice, openAI, "web_search", "max_tool_calls", ""},
		{capped, thrice + "," + code, openAI, "web_search code_interpreter", "max_tool_calls", "tool_settings"},
	} {
		var request map[string]json.RawMessage
		decodeExactly(t, []byte(`{"model":"deployment:`+test.deployment+`","input":"hi",`+test.field+`"tools":[`+test.tools+`]}`), &request)
		state, err := recordedState(t, "/v1/responses", request)
		if err != nil {
			t.Fatal(err)
		}
		_, sent, err := sentFields(t, state)
		var runs, caps []string
		for _, tool := range gjson.Get(sent, "tools.#.type").Array() {
			runs = append(runs, tool.Str)
		}
		for _, place := range []string{"max_tool_calls", "tools.0.max_uses", "tools.1.max_uses"} {
			if gjson.Get(sent, place).Raw == "2" {
				caps = append(caps, place)
			}
		}
		lost := state.Resolution.DroppedParams()
		if err != nil || strings.Join(runs, " ") != test.runs || strings.Join(caps, " ") != test.caps || strings.Join(lost, " ") != test.lost ||
			strings.Count(sent, `"max_uses"`)+strings.Count(sent, `"max_tool_calls"`) != len(caps) {
			t.Errorf("%s gets %s without %v for %s%s: %v", test.deployment, sent, lost, test.field, test.tools, err)
		}
	}
}

// A provider that would run only one of two tools gets the one that it runs, and OpenAI one search for both kinds of
// Claude's.
func TestAProviderGetsNoToolThatItWouldRunForAnother(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, test := range map[string]struct{ deployment, tools, gets, want, lost string }{
		// Google calls a search of either by one name.
		"both of Google's searches": {"google-cloud-gemini-3.8-flash", `{"type":"web_search"},{"type":"enterprise_web_search"}`,
			"tools", `[{"enterpriseWebSearch":{}}]`, "tools.web_search"},
		// Google would run only the last.
		"two searches of files": {"google-ai-studio-gemini-3.8-flash", `{"type":"file_search","vector_store_ids":["fileSearchStores/a"]},{"type":"file_search","vector_store_ids":["fileSearchStores/b"]}`,
			"tools", `[{"fileSearch":{"fileSearchStoreNames":["fileSearchStores/a"]}}]`, "tools.file_search"},
		"two kinds of tool search": {"openai-gpt-6-luna", `{"type":"function","name":"look","defer_loading":true},{"type":"tool_search_tool_regex","name":"tool_search_tool_regex"},{"type":"tool_search_tool_bm25","name":"tool_search_tool_bm25"}`,
			"tools", `[{"type":"function","name":"look","defer_loading":true},{"type":"tool_search"}]`, ""},
		"an image on Azure without its deployment": {"azure-gpt-5.6-sol", `{"type":"image_generation","model":"gpt-image-2"},{"type":"image_generation"}`,
			"tools", `[{"type":"image_generation"}]`, "tools.image_generation"},
	} {
		sent, lost, err := servedRequest(t, "/v1/responses", `{"model":"deployment:`+test.deployment+`","input":"hi","tools":[`+test.tools+`]}`)
		if err != nil || !sameJSON(t, []byte(gjson.Get(sent, test.gets).Raw), []byte(test.want)) || strings.Join(lost, " ") != test.lost {
			t.Errorf("%s: %s gets %s without %v: %v", name, test.deployment, sent, lost, err)
		}
	}
}
