package catalog

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestRequestFactsListToolsServersAndSystemMessages(t *testing.T) {
	const responsesTools = `[{"type":"function","name":"lookup","parameters":{}},{"type":"custom","name":"run_sql"},{"type":"web_search"},` +
		`{"type":"mcp","server_label":"docs","server_url":"https://MCP.Example.com.:8443/sse?key=secret","allowed_tools":["search","fetch"]},` +
		`{"type":"mcp","server_label":"drive","connector_id":"Connector_GoogleDrive","allowed_tools":{"read_only":true}},` +
		`{"type":"mcp","server_label":"bücher","server_url":"https://bücher.example/mcp","allowed_tools":{"tool_names":["find"],"read_only":true}},` +
		`{"type":"mcp","server_label":"local","tunnel_id":"tun_1","allowed_tools":[]},` +
		`{"type":"mcp","server_label":"broken","server_url":"not a url"},` +
		`{"type":"mcp","server_label":"both","server_url":"https://allowed.example/mcp","tunnel_id":"TUN_2","allowed_tools":["read"]}]`
	const chatTools = `[{"type":"function","function":{"name":"lookup","parameters":{}}},{"type":"function","function":{"name":"lookup"}}]`
	const chatCustomTools = `[{"type":"custom","custom":{"name":"run_sql"}},{"type":"function","function":{"name":"lookup"}}]`
	// An ID carries its field's prefix, so a URL whose host spells a connector's ID stays a host.
	servers := []string{"", "allowed.example/mcp", "connector:connector_googledrive", "mcp.example.com:8443/sse", "tunnel:tun_1", "tunnel:tun_2", "xn--bcher-kva.example/mcp"}
	serverTools := []string{"#*", "allowed.example/mcp#read", "connector:connector_googledrive#*", "mcp.example.com:8443/sse#fetch", "mcp.example.com:8443/sse#search",
		"tunnel:tun_1#*", "tunnel:tun_2#read", "xn--bcher-kva.example/mcp#find"}
	for _, test := range []struct {
		name                               string
		route                              Route
		body                               string
		client, servers, tools, unattended []string
		system                             bool
	}{
		{name: "every tool", route: RouteResponses, body: `{"tools":` + responsesTools + `}`,
			client: []string{"lookup", "run_sql"}, servers: servers, tools: serverTools},
		// The provider can connect to a listed server whatever tool_choice says.
		{name: "no callable tool", route: RouteResponses, body: `{"tools":` + responsesTools + `,"tool_choice":"none"}`, servers: servers, tools: serverTools},
		{name: "a URL that spells a connector", route: RouteResponses,
			body:    `{"tools":[{"type":"mcp","server_label":"a","server_url":"https://connector_gmail/mcp"},{"type":"mcp","server_label":"b","server_url":"https://[connector:gmail]/mcp"}]}`,
			servers: []string{"", "connector_gmail/mcp"}, tools: []string{"#*", "connector_gmail/mcp#*"}},
		{name: "namespace tools by their own names", route: RouteResponses,
			body: `{"tools":[{"type":"function","name":"lookup"},{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"exec"}]},` +
				`{"type":"namespace","name":"crm","description":"CRM tools.","tools":[{"type":"function","name":"find"},{"type":"custom","name":"note"}]}]}`,
			client: []string{"exec", "find", "lookup", "note"}},
		// A search that the client runs can load tools that the request does not declare.
		{name: "tools that a tool search loaded", route: RouteResponses,
			body: `{"tools":[{"type":"function","name":"lookup"}],"input":[{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[` +
				`{"type":"namespace","name":"crm","description":"CRM tools.","tools":[{"type":"function","name":"find"},{"type":"custom","name":"note"}]},{"type":"function","name":"run_shell"}]}]}`,
			client: []string{"find", "lookup", "note", "run_shell"}},
		{name: "functions named as hosted tools stay client tools", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"web_search","parameters":{}},{"type":"custom","name":"web_fetch"}]}`,
			client: []string{"web_fetch", "web_search"}},
		{name: "a forced function counts every function", route: RouteResponses,
			body: `{"tools":` + responsesTools + `,"tool_choice":{"type":"function","name":"lookup"}}`, client: []string{"lookup"}, servers: servers, tools: serverTools},
		{name: "shell and apply_patch by their types", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"lookup"},{"type":"shell","environment":{"type":"local"}},{"type":"apply_patch"}]}`,
			client: []string{"apply_patch", "lookup", "shell"}},
		{name: "computer by its type", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"lookup"},{"type":"computer"}]}`,
			client: []string{"computer", "lookup"}},
		{name: "a forced computer tool leaves the others out", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"lookup"},{"type":"computer"}],"tool_choice":{"type":"computer"}}`,
			client: []string{"computer"}},
		{name: "a forced shell leaves the other types out", route: RouteResponses,
			body:   `{"tools":[{"type":"function","name":"lookup"},{"type":"shell"},{"type":"apply_patch"}],"tool_choice":{"type":"shell"}}`,
			client: []string{"shell"}},
		{name: "allowed MCP tools count every server", route: RouteResponses,
			body: `{"tools":[{"type":"function","name":"lookup"},{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp"},` +
				`{"type":"mcp","server_label":"b","server_url":"https://b.example/mcp"}],` +
				`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"mcp","server_label":"a"}]}}`,
			servers: []string{"a.example/mcp", "b.example/mcp"}, tools: []string{"a.example/mcp#*", "b.example/mcp#*"}},
		// A server counts when require_approval frees any of its calls, whatever tool_choice says.
		{name: "servers that run calls without approval", route: RouteResponses,
			body: `{"tool_choice":"none","tools":[{"type":"mcp","server_label":"a","server_url":"https://a.example/mcp","require_approval":"never"},` +
				`{"type":"mcp","server_label":"b","connector_id":"connector_gmail","require_approval":{"never":{"read_only":true}}},` +
				`{"type":"mcp","server_label":"c","server_url":"https://c.example/mcp","require_approval":{"always":{"tool_names":["delete"]}}},` +
				`{"type":"mcp","server_label":"d","server_url":"https://d.example/mcp","require_approval":"always"},` +
				`{"type":"mcp","server_label":"e","server_url":"https://e.example/mcp"}]}`,
			servers:    []string{"a.example/mcp", "c.example/mcp", "connector:connector_gmail", "d.example/mcp", "e.example/mcp"},
			tools:      []string{"a.example/mcp#*", "c.example/mcp#*", "connector:connector_gmail#*", "d.example/mcp#*", "e.example/mcp#*"},
			unattended: []string{"a.example/mcp", "connector:connector_gmail"}},
		{name: "instructions", route: RouteResponses, body: `{"instructions":"Answer briefly.","input":"hi"}`, system: true},
		{name: "empty instructions", route: RouteResponses, body: `{"instructions":"","input":"hi"}`},
		{name: "a developer message", route: RouteResponses, body: `{"input":[{"role":"developer","content":"Be brief."},{"role":"user","content":"hi"}]}`,
			system: true},
		{name: "a user message", route: RouteResponses, body: `{"input":[{"role":"user","content":"hi"}]}`},
		{name: "Chat functions, once each", route: RouteChat, body: `{"tools":` + chatTools + `,"messages":[{"role":"system","content":"x"}]}`,
			client: []string{"lookup"}, system: true},
		{name: "Chat with tool_choice none", route: RouteChat, body: `{"tools":` + chatTools + `,"tool_choice":"none"}`},
		{name: "Chat custom tools", route: RouteChat, body: `{"tools":` + chatCustomTools + `}`, client: []string{"lookup", "run_sql"}},
		{name: "a forced Chat function counts every function", route: RouteChat,
			body: `{"tools":` + chatCustomTools + `,"tool_choice":{"type":"function","function":{"name":"lookup"}}}`, client: []string{"lookup"}},
		{name: "a forced Chat custom tool", route: RouteChat,
			body: `{"tools":` + chatCustomTools + `,"tool_choice":{"type":"custom","custom":{"name":"run_sql"}}}`, client: []string{"run_sql"}},
		{name: "allowed Chat tools count every tool of their types", route: RouteChat,
			body:   `{"tools":` + chatCustomTools + `,"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"custom","custom":{"name":"run_sql"}}]}}}`,
			client: []string{"run_sql"}},
		{name: "allowed Chat tools of both types", route: RouteChat,
			body: `{"tools":` + chatCustomTools + `,"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"custom","custom":{"name":"run_sql"}},` +
				`{"type":"function","function":{"name":"lookup"}}]}}}`, client: []string{"lookup", "run_sql"}},
		// The request's checks refuse a malformed list, and the policies before them read every tool.
		{name: "allowed Chat tools without a list", route: RouteChat,
			body: `{"tools":` + chatCustomTools + `,"tool_choice":{"type":"allowed_tools"}}`, client: []string{"lookup", "run_sql"}},
		{name: "legacy Chat functions", route: RouteChat, body: `{"functions":[{"name":"old"}],"messages":[{"role":"user","content":"x"}]}`,
			client: []string{"old"}},
		{name: "legacy Chat functions turned off", route: RouteChat, body: `{"functions":[{"name":"old"}],"function_call":"none"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(test.body), &raw); err != nil {
				t.Fatal(err)
			}
			facts := readRequestTools(test.route, raw).facts
			for _, list := range []struct {
				name      string
				got, want []string
			}{{"client tools", facts.clientTools, test.client}, {"MCP servers", facts.mcpServers, test.servers}, {"MCP tools", facts.mcpTools, test.tools},
				{"MCP servers without approval", facts.mcpUnattended, test.unattended}} {
				// Policies read an empty list, never a missing one.
				if list.got == nil || !slices.Equal(list.got, append([]string{}, list.want...)) {
					t.Fatalf("%s %q, want %q", list.name, list.got, list.want)
				}
			}
			if got := facts.systemMessages(); got != test.system {
				t.Fatalf("system messages %v, want %v", got, test.system)
			}
		})
	}
}

func TestPoliciesReadRequestToolsAndMessages(t *testing.T) {
	loadTestCatalog(t)
	compile := func(filter string) *policy.Config {
		t.Helper()
		document, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": filter}})
		source, err := policy.CompileSource(document)
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	noShell := compile(`!('run_shell' in request.clientTools)`)
	noClientTools := compile(`size(request.clientTools) == 0`)
	noSystem := compile(`!request.systemMessages`)
	short := compile(`request.estimatedTextTokens <= 1000`)
	anthropic := map[string][]int{"anthropic": {0}}
	const deployment = "anthropic-claude-fable-5-1"
	for _, test := range []struct {
		name   string
		config *policy.Config
		body   string
		want   string
	}{
		{name: "a denied function", config: noShell,
			body: `{"model":"deployment:` + deployment + `","input":"hi","tools":[{"type":"function","name":"run_shell","parameters":{}}]}`, want: "model_unavailable"},
		{name: "another function", config: noShell,
			body: `{"model":"deployment:` + deployment + `","input":"hi","tools":[{"type":"function","name":"lookup","parameters":{}}]}`, want: deployment},
		{name: "a denied function the model cannot call", config: noClientTools,
			body: `{"model":"deployment:` + deployment + `","input":"hi","tools":[{"type":"function","name":"run_shell","parameters":{}}],"tool_choice":"none"}`,
			want: deployment},
		{name: "instructions", config: noSystem, body: `{"model":"deployment:` + deployment + `","input":"hi","instructions":"Be brief."}`, want: "model_unavailable"},
		{name: "a system message", config: noSystem,
			body: `{"model":"deployment:` + deployment + `","input":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}]}`, want: "model_unavailable"},
		{name: "user messages alone", config: noSystem, body: `{"model":"deployment:` + deployment + `","input":[{"role":"user","content":"hi"}]}`, want: deployment},
		{name: "4,000 bytes of text", config: short, body: `{"model":"deployment:` + deployment + `","input":"` + strings.Repeat("abcd", 1000) + `"}`, want: deployment},
		{name: "4,001 bytes of text", config: short, body: `{"model":"deployment:` + deployment + `","input":"` + strings.Repeat("abcd", 1000) + `e"}`, want: "model_unavailable"},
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

	// The MCP fields reach the policies that admins write to turn MCP off, allow servers, allow
	// tools and require approval.
	openai := map[string][]int{"openai": {0}}
	const denyTool = `!request.mcpTools.exists(tool, tool in ['a.example/mcp#*', 'a.example/mcp#delete'])`
	mcp := func(server, fields string) string {
		return `{"model":"deployment:openai-gpt-5.6-sol","input":"hi","tools":[{"type":"mcp","server_label":"s","server_url":"https://` + server + `"` + fields + `}]}`
	}
	for _, test := range []struct {
		name, filter, body string
		allowed            bool
	}{
		{"MCP off", `!('mcp' in request.hostedTools)`, mcp("a.example/mcp", ""), false},
		{"a denied server", `!('a.example/mcp' in request.mcpServers)`, mcp("a.example/mcp", ""), false},
		{"another server", `!('a.example/mcp' in request.mcpServers)`, mcp("b.example/mcp", ""), true},
		// A server that names no tools allows every tool, so the rule that the Docs give for one
		// tool refuses that too.
		{"a denied tool", denyTool, mcp("a.example/mcp", `,"allowed_tools":["delete"]`), false},
		{"every tool of a server", denyTool, mcp("a.example/mcp", ""), false},
		{"another tool", denyTool, mcp("a.example/mcp", `,"allowed_tools":["search"]`), true},
		{"calls without approval", `size(request.mcpServersWithoutApproval) == 0`, mcp("a.example/mcp", `,"require_approval":"never"`), false},
		{"approved calls", `size(request.mcpServersWithoutApproval) == 0`, mcp("a.example/mcp", ""), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := ResolveRequest(RequestInput{Body: []byte(test.body), Method: "POST", Path: "/v1/responses",
				Policy: compile(test.filter), AvailableCredentials: openai})
			if allowed := err == nil; allowed != test.allowed || err != nil && PublicError(err).Code != "model_unavailable" {
				t.Fatalf("resolved %v (%v), want allowed %v", resolved, err, test.allowed)
			}
		})
	}

	// A simulation sends no prompt, and policies read its tools as those of a request.
	for tool, filter := range map[string]string{
		"":         `size(request.clientTools) == 0 && request.estimatedTextTokens == 0`,
		"function": `request.clientTools == ['look']`,
	} {
		simulation := simulate(RequestInput{AvailableCredentials: anthropic, Policy: compile(`!request.systemMessages && ` + filter)},
			RouteResponses, "deployment:"+deployment, toolsOf(strings.Fields(tool)...))
		if simulation.Err != nil || len(simulation.Pairs) == 0 {
			t.Fatalf("simulation with the tool %q: %v with %d pairs", tool, simulation.Err, len(simulation.Pairs))
		}
	}
}

// Policies that compare these fields with a string that they can never hold fail at save.
func TestRequestToolFieldsRefuseImpossibleValues(t *testing.T) {
	for _, filter := range []string{
		`'MCP.example.com/mcp' in request.mcpServers`,
		`'https://mcp.example.com/mcp' in request.mcpServers`,
		// A host alone names no server: one host can serve many.
		`'mcp.example.com' in request.mcpServers`,
		`'mcp.example.com/mcp?key=1' in request.mcpServers`,
		`'connector:gmail/x' in request.mcpServers`,
		`'mcp.example.com/mcp' in request.mcpTools`,
		`'mcp.example.com/search' in request.mcpTools`,
		`request.mcpTools.exists(tool, tool == 'search')`,
	} {
		document, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": filter}})
		if _, err := policy.CompileSource(document); err == nil {
			t.Fatalf("%s compiled", filter)
		}
	}
	for _, filter := range []string{
		`request.mcpServers.all(server, server == 'mcp.example.com/mcp' || server.startsWith('internal.example.com/') || server == 'connector:connector_gmail')`,
		`request.mcpServers.all(server, server in ['mcp.example.com/', '[2001:db8::1]:8443/mcp', 'mcp.example.com:8443/a/b%20c'])`,
		`!request.mcpTools.exists(tool, tool.endsWith('#*') || tool == 'mcp.example.com/mcp#delete_repo')`,
		// The filters that Docs show.
		`request.clientTools.all(tool, tool.startsWith('crm_'))`,
		`!request.clientTools.exists(tool, tool.matches('^(run|exec)_.*$'))`,
		`request.mcpServers.all(server, server.startsWith('mcp.example.com/'))`,
		`request.mcpTools.all(tool, tool.startsWith('mcp.example.com/mcp#get_'))`,
		`!request.mcpTools.exists(tool, tool.endsWith('#*') || tool.endsWith('#delete_repo'))`,
		`!request.mcpTools.exists(tool, tool in ['mcp.example.com/mcp#*', 'mcp.example.com/mcp#delete_repo'])`,
		`request.mcpServersWithoutApproval.all(server, server == 'mcp.example.com/mcp')`,
		`request.clientTools.all(name, name.matches('^(get|list)_'))`,
		`request.systemMessages`,
	} {
		document, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": filter}})
		if _, err := policy.CompileSource(document); err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
	}
}

// A server URL names the host and path that the provider connects to, or no server. URL readers
// disagree about user names, spaces, backslashes, control characters, escaped host characters,
// numbers in place of a host, dot segments, escaped slashes and empty segments, so a URL that
// another reader could send to a different server names none, and a list of allowed servers
// refuses it. Two URLs with one name reach one server.
func TestMCPServerNamesNeverNameAServerThatAnotherReaderWouldNotReach(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]string{
		`https://evil.example/@allowed.example`:    "evil.example/@allowed.example",
		`https://evil.example#@allowed.example/`:   "evil.example/",
		`https://evil.example?@allowed.example/`:   "evil.example/",
		`https://allowed.example@evil.example/mcp`: "",
		`https://a@allowed.example@evil.example/`:  "",
		`https://:@allowed.example/mcp`:            "",
		`https://evil.example\@allowed.example/`:   "",
		`https://allowed.example\@evil.example/`:   "",
		`https:\\evil.example\@allowed.example/`:   "",
		`https://evil.example\.allowed.example/`:   "",
		`https://allowed.example%40evil.example/`:  "",
		`https://allowed.example%2eevil.example/`:  "",
		`https://allowed.example:evil.example/`:    "",
		"https://evil.example\t@allowed.example/":  "",
		"https://allowed.example\n.evil.example/":  "",
		`https://allowed.example /mcp`:             "",
		`https://allowed.example/mcp `:             "",
		` https://allowed.example/mcp`:             "",
		"https://allowed.example/mcp\x7f":          "",
		`https://allowed.example;evil.example/`:    "",
		`https://allowed.example,evil.example/`:    "",
		`https://allowed_.example/mcp`:             "allowed_.example/mcp",
		`https://allowed..example/mcp`:             "",
		`https://allowed.example../mcp`:            "",
		`https://.allowed.example/mcp`:             "",
		`https:///mcp`:                             "",
		`https://xn--a.example/mcp`:                "",
		"https://ａllowed.example/mcp":              "allowed.example/mcp",
		"https://allowed。example/mcp":              "allowed.example/mcp",
		"https://bücher.example/mcp":               "xn--bcher-kva.example/mcp",
		`HTTPS://ALLOWED.example.:443/mcp`:         "allowed.example/mcp",
		`https://allowed.example:/mcp`:             "allowed.example/mcp",
		`https://allowed.example`:                  "allowed.example/",
		// Another scheme reaches another port of the host, and a URL without one reaches none.
		`http://allowed.example/mcp`:     "",
		`http://allowed.example:443/mcp`: "",
		`ftp://allowed.example/mcp`:      "",
		`wss://allowed.example/mcp`:      "",
		`//allowed.example/mcp`:          "",
		`allowed.example/mcp`:            "",
		`https:allowed.example/mcp`:      "",
		`https:/allowed.example/mcp`:     "",
		// A port has one spelling.
		`https://allowed.example:0443/mcp`:  "allowed.example/mcp",
		`https://allowed.example:08443/mcp`: "allowed.example:8443/mcp",
		`https://allowed.example:65535/mcp`: "allowed.example:65535/mcp",
		`https://allowed.example:65536/mcp`: "",
		`https://allowed.example:99999/mcp`: "",
		`https://allowed.example:0/mcp`:     "",
		`https://allowed.example:-1/mcp`:    "",
		// An address has one spelling, and a number that only some readers take for an address has none.
		`https://192.0.2.1/mcp`:                 "192.0.2.1/mcp",
		`https://192.0.2.1./mcp`:                "192.0.2.1/mcp",
		`https://192.0.2.01/mcp`:                "",
		`https://192.0.2/mcp`:                   "",
		`https://0xc0.0.2.1/mcp`:                "",
		`https://3221225985/mcp`:                "",
		`https://192.0.2.1.5/mcp`:               "",
		`https://allowed.example.1/mcp`:         "",
		`https://[::ffff:192.0.2.1]:8443/mcp`:   "[::ffff:192.0.2.1]:8443/mcp",
		`https://[2001:DB8:0:0:0:0:0:1]/mcp`:    "[2001:db8::1]/mcp",
		`https://[2001:db8::1]:443/mcp`:         "[2001:db8::1]/mcp",
		`https://[0:0:0:0:0:ffff:c000:201]/mcp`: "[::ffff:192.0.2.1]/mcp",
		`https://[fe80::1%25eth0]/mcp`:          "",
		`https://[192.0.2.1]/mcp`:               "",
		`https://[::1/mcp`:                      "",
		// One host serves many servers, each at its path or port.
		`https://shared.example/@acme/wiki/mcp?api_key=secret#x`: "shared.example/@acme/wiki/mcp",
		`https://shared.example:9000/mcp`:                        "shared.example:9000/mcp",
		`https://shared.example/Team/MCP/`:                       "shared.example/Team/MCP/",
		// An escape of a character that needs none reads as the character.
		`https://shared.example/%61cme/a%20b%2fc`: "",
		`https://shared.example/%61cme/a%20b%3fc`: "shared.example/acme/a%20b%3Fc",
		// A path that a reader could resolve to another server's.
		`https://shared.example/acme/../evil/mcp`:     "",
		`https://shared.example/acme/%2e%2e/evil/mcp`: "",
		`https://shared.example/acme/./mcp`:           "",
		`https://shared.example/acme/..`:              "",
		`https://shared.example//evil/mcp`:            "",
		`https://shared.example/acme//mcp`:            "",
		`https://shared.example/acme\..\evil`:         "",
		`https://shared.example/acme%5c..%5cevil`:     "",
		`https://shared.example/acme%2F..%2Fevil`:     "",
		"https://shared.example/acme\tmcp":            "",
		`https://shared.example/acme%`:                "",
		`https://shared.example/acme%zz`:              "",
	} {
		encoded, err := json.Marshal(address)
		if err != nil {
			t.Fatal(err)
		}
		names := MCPServerNames(map[string]json.RawMessage{"server_url": encoded})
		if len(names) != 1 || names[0] != want {
			t.Errorf("%q names %q, want %q", address, names, want)
		}
		// Every name is one that a policy can hold, and none holds the # that ends a server.
		if want != "" {
			document, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": "'" + want + "' in request.mcpServers"}})
			if _, err := policy.CompileSource(document); err != nil || strings.Contains(want, "#") {
				t.Errorf("a policy cannot name %q: %v", want, err)
			}
		}
	}
	for id, want := range map[string]string{"Connector_GoogleDrive": "connector:connector_googledrive", "a#b": "", "a/b": "", "a b": ""} {
		encoded, _ := json.Marshal(id)
		if names := MCPServerNames(map[string]json.RawMessage{"connector_id": encoded}); len(names) != 1 || names[0] != want {
			t.Errorf("connector %q names %q, want %q", id, names, want)
		}
	}
}

// A name that policies read is at most MaxRequestNameBytes long, whichever field sends it. An MCP
// tool's name is bounded apart from its server's.
func TestALongRequestNameIsRefused(t *testing.T) {
	loadTestCatalog(t)
	name := func(size int) string { return strings.Repeat("a", size) }
	mcp := func(path, tool string) string {
		return `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/` + path + `","allowed_tools":["` + tool + `"]}`
	}
	server := MaxRequestNameBytes - len("mcp.example.com/")
	function := func(name string) string { return `{"type":"function","name":"` + name + `","parameters":{}}` }
	chat := func(name string) string {
		return `{"type":"function","function":{"name":"` + name + `","parameters":{}}}`
	}
	messages := func(name string) string { return `{"name":"` + name + `","input_schema":{"type":"object"}}` }
	const question = `"messages":[{"role":"user","content":"hi"}]`
	for _, test := range []struct {
		name, path, input, tool string
		refused                 bool
	}{
		{"a function of the largest size", "/v1/responses", `"input":"hi"`, function(name(MaxRequestNameBytes)), false},
		{"a longer function", "/v1/responses", `"input":"hi"`, function(name(MaxRequestNameBytes + 1)), true},
		{"a Chat Completions function of the largest size", "/v1/chat/completions", question, chat(name(MaxRequestNameBytes)), false},
		{"a longer Chat Completions function", "/v1/chat/completions", question, chat(name(MaxRequestNameBytes + 1)), true},
		{"a Messages tool of the largest size", "/v1/messages", question + `,"max_tokens":16`, messages(name(MaxRequestNameBytes)), false},
		{"a longer Messages tool", "/v1/messages", question + `,"max_tokens":16`, messages(name(MaxRequestNameBytes + 1)), true},
		{"a server and a tool of the largest size", "/v1/responses", `"input":"hi"`, mcp(name(server), name(MaxRequestNameBytes)), false},
		{"a longer server", "/v1/responses", `"input":"hi"`, mcp(name(server+1), "ask"), true},
		{"a longer tool of a server", "/v1/responses", `"input":"hi"`, mcp("mcp", name(MaxRequestNameBytes+1)), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:anthropic-claude-fable-5-1",` + test.input + `,"tools":[` + test.tool + `]}`),
				Method: "POST", Path: test.path, Policy: policyConfig(2), AvailableCredentials: map[string][]int{"anthropic": {0}}})
			refused := err != nil && PublicError(err).Code == "invalid_request" && strings.Contains(PublicError(err).Message, "longer than 1024 bytes")
			if refused != test.refused {
				t.Fatalf("refused %v (%v), want %v", refused, err, test.refused)
			}
		})
	}
}

// A client chooses how many tools a request lists and how long their names are, so a rule that
// reads each one costs what the request makes it cost. The policy's allowance meters that work:
// past it the request is refused, and a list that the rule could not finish reading never passes.
// A rule may use the whole allowance, so lists of the sizes that clients send pass.
func TestToolListsChargeThePolicyAllowance(t *testing.T) {
	loadTestCatalog(t)
	const deployment = "anthropic-claude-fable-5-1"
	functions := func(count int, name func(int) string) string {
		tools := make([]string, count)
		for index := range tools {
			tools[index] = `{"type":"function","name":"` + name(index) + `","parameters":{}}`
		}
		return `{"model":"deployment:` + deployment + `","input":"hi","tools":[` + strings.Join(tools, ",") + `]}`
	}
	short := func(index int) string { return fmt.Sprintf("lookup_%05d", index) }
	// The longest names that a request may send.
	long := func(index int) string {
		return fmt.Sprintf("%05d_%s", index, strings.Repeat("a", MaxRequestNameBytes-6))
	}
	for _, test := range []struct {
		name, filter, body, want string
	}{
		{"membership in a long list", `!('run_shell' in request.clientTools)`, functions(20_000, short), deployment},
		{"the count of a long list", `size(request.clientTools) < 50000`, functions(20_000, short), deployment},
		{"a prefix on each name of a long list", `request.clientTools.all(tool, tool.startsWith('lookup_'))`, functions(10_000, short), deployment},
		{"a prefix on each name of a longer list", `request.clientTools.all(tool, tool.startsWith('lookup_'))`, functions(40_000, short), "policy_work_limit_exceeded"},
		{"a pattern on each name of a list", `!request.clientTools.exists(tool, tool.matches('^(run|exec)_.*$'))`, functions(2_000, short), deployment},
		{"a pattern on each name of a long list", `!request.clientTools.exists(tool, tool.matches('^(run|exec)_.*$'))`, functions(20_000, short), "policy_work_limit_exceeded"},
		{"a pattern that checks the form of each name", `request.clientTools.all(tool, tool.matches('^[a-z0-9_-]{1,64}$'))`, functions(5_000, short), deployment},
		{"a pattern on long names", `!request.clientTools.exists(tool, tool.matches('^(run|exec)_.*$'))`, functions(1_000, long), deployment},
		// A short pattern can compile to a large program, and a match costs the work that it
		// does, so the pattern's length does not hide it.
		{"a pattern that compiles large on long names", `!request.clientTools.exists(tool, tool.matches('(?:a?){1000}b'))`, functions(100, long), "policy_work_limit_exceeded"},
		{"the length of each name against every other", `request.clientTools.all(tool, request.clientTools.all(other, size(other) > 0))`, functions(120, long), "policy_work_limit_exceeded"},
		{"each name against every other", `request.clientTools.all(tool, request.clientTools.exists(other, other == tool))`, functions(1_000, short), "policy_work_limit_exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			document, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": test.filter}})
			source, err := policy.CompileSource(document)
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := ResolveRequest(RequestInput{Body: []byte(test.body), Method: "POST", Path: "/v1/responses",
				Policy: config, AvailableCredentials: map[string][]int{"anthropic": {0}}})
			got := ""
			if err != nil {
				got = PublicError(err).Code
			} else {
				got = resolved.Deployment.ID
			}
			if got != test.want || err != nil && PublicError(err).Message != "The organization policy exceeded its limit of 100,000 work units. Simplify its expressions." {
				t.Fatalf("got %s (%v), want %s", got, err, test.want)
			}
		})
	}
}
