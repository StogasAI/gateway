package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"iter"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"golang.org/x/net/idna"
)

// requestTools are the tools that a request lists, as routing and policies read them from the
// body as sent. A tool counts as one the model may call unless tool_choice rules out its type, so
// a choice that forces one function still counts every tool of that type.
type requestTools struct {
	hosted hostedToolUse
	facts  *requestFacts
}

// hostedToolUse is the hosted tools that a request lists, in three sets. A deployment must take
// every listed tool. Policies read the enabled ones as the request's tools: each that tool_choice
// lets the model call or whose call runs before the model writes, and every remote MCP server,
// code interpreter and hosted shell, which the provider contacts or starts whatever tool_choice
// says. The provider connects to a listed MCP
// server to read its tools before the model chooses one, starts a hosted shell's container
// (capture openai/hosted-shell) and looks up the container of each call that the input sends back
// (capture openai/container-replay).
//
// Data handling joins only the reached ones, which can get request content: each that the model
// may call, each whose call the input leaves for the provider to run before the model writes
// (waitingCalls), and a container tool whose container gets files or skills. Reading a
// server's tools sends none of the request, and a container that no code runs in and that gets
// no files holds none of it.
type hostedToolUse struct {
	listed, enabled, reached []HostedTool
	// first lists the reached tools whose calls run before the model writes. They run whatever
	// tool_choice says, and in this request whatever its reply shows.
	first []HostedTool
	// waiting reads those calls from the input, once.
	waiting func() waitingCalls
	// codeRuns reports whether the model may call a container tool, whose code can reach the
	// network that the container allows, and filled whether a container tool puts files or skills
	// in its container before any code runs.
	codeRuns, filled bool
	// altered reports a hosted tool with a field that the gateway does not know, which can change what the tool does.
	altered bool
	// codeForWeb says that code interpreter stands in the sets only for Claude's code, which its web tools let call them.
	codeForWeb bool
	// features are the parts of the request that a business associate agreement can leave out besides the hosted tools
	// (requestFeatures), each once.
	features []string
}

// on is the use of the hosted tools at a deployment. Another model than Claude runs its own web tools, which no code calls.
func (u hostedToolUse) on(deployment *Deployment) hostedToolUse {
	if !u.codeForWeb || deployment.UsesClaudeWire() {
		return u
	}
	for _, tools := range []*[]HostedTool{&u.listed, &u.enabled, &u.reached, &u.first} {
		*tools = slices.DeleteFunc(slices.Clone(*tools), func(tool HostedTool) bool { return tool == HostedToolCodeInterpreter })
	}
	return u
}

// requestFacts are the request fields that policies read about tools and messages. Every
// candidate of a request shares them.
type requestFacts struct {
	// clientTools are the names of the tools that the model may call and the client runs: function
	// and custom tools, and shell in a local environment, apply_patch and computer under those
	// names.
	clientTools []string
	// mcpServers name the remote MCP servers that the request lists: a URL's host and path
	// (mcpServerName), connector: and a connector ID, or tunnel: and a tunnel ID. mcpTools lists
	// server#name for each tool that the request allows on one of them, or server#* when it doesn't
	// name the server's tools, as an empty allowed_tools doesn't (capture
	// openai/mcp-empty-allowed-tools); no server's name holds a #. mcpUnattended lists the servers
	// that can run a call without the client's approval.
	mcpServers, mcpTools, mcpUnattended []string
	// systemMessages reports whether the request sends a system or developer message, or
	// instructions. Only policies that read it scan the messages.
	systemMessages func() bool
	// standardTextTokens is requestTextTokens of the request as sent, which only policies that
	// read it count.
	standardTextTokens func() int
	// archive is the path of the request's first inline skill, such as
	// tools[0].environment.skills[1]: a ZIP archive that the model reads in the container and that no
	// check of text can read.
	archive string
}

// readRequestTools reads a request's tools in one pass. Only Responses requests list hosted tools.
func readRequestTools(route Route, raw map[string]json.RawMessage) requestTools {
	facts := &requestFacts{clientTools: []string{}, mcpServers: []string{}, mcpTools: []string{}, mcpUnattended: []string{}}
	facts.systemMessages = sync.OnceValue(func() bool {
		sends, _ := requestSendsSystemMessages(route, raw)
		return sends
	})
	facts.standardTextTokens = sync.OnceValue(func() int { return requestTextTokens(raw, route) })
	result := requestTools{facts: facts}
	tools := toolsIn(raw["tools"])
	switch route {
	case RouteResponses:
		// A tool in a namespace counts by its own name, and so does a tool that a tool search in the
		// input loaded.
		list := append(ResponsesToolList(tools), ResponsesToolList(ResponsesLoadedTools(raw["input"]))...)
		declared := make([]string, 0, len(list))
		for _, entry := range list {
			tool := entry.Tool
			if written, unknown := toolAsWritten(tool); unknown {
				tool = written
			}
			if kind := rawStringValue(tool["type"]); kind != "" {
				declared = append(declared, kind)
			}
		}
		facts.archive = inlineSkill(tools)
		callable := EffectiveToolTypes(raw, declared)
		types := make(map[schemas.ResponsesToolType]bool, len(callable))
		for _, kind := range callable {
			types[CanonicalResponsesToolType(kind)] = true
		}
		result.hosted.waiting = sync.OnceValue(func() waitingCalls { return readWaitingCalls(raw["input"]) })
		callsFirst := sync.OnceValue(func() []HostedTool { return result.hosted.waiting().first() })
		runsCode := slices.ContainsFunc(list, func(entry NamespacedTool) bool {
			hosted, _ := HostedToolOf(entry.Tool)
			return hosted == HostedToolCodeInterpreter
		})
		for _, entry := range list {
			if tool, unknown := toolAsWritten(entry.Tool); unknown {
				result.addUnknownTool(tool)
				continue
			}
			kind := CanonicalResponsesToolType(rawStringValue(entry.Tool["type"]))
			hosted, isHosted := HostedToolOf(entry.Tool)
			result.hosted.addFeature(toolFeature(entry.Tool, hosted))
			if hosted == HostedToolToolSearch || hosted == HostedToolPrograms {
				result.hosted.listed = addHostedTool(result.hosted.listed, hosted)
				continue
			}
			if isHosted {
				container := hosted == HostedToolCodeInterpreter || hosted == HostedToolShell
				// A run of Claude's code can call each web tool that lets code call it.
				codeCalls := WebToolLetsCodeCall(entry.Tool)
				codeFirst := codeCalls && slices.Contains(callsFirst(), HostedToolCodeInterpreter)
				first := codeFirst || slices.Contains(callsFirst(), hosted)
				filled := container && containerGetsContent(entry.Tool)
				result.hosted.listed = addHostedTool(result.hosted.listed, hosted)
				result.hosted.altered = result.hosted.altered || rawJSONValueSet(entry.Tool[asWrittenField])
				if types[kind] || hosted == HostedToolMCP || container || first {
					result.hosted.enabled = addHostedTool(result.hosted.enabled, hosted)
				}
				if first {
					result.hosted.first = addHostedTool(result.hosted.first, hosted)
				}
				if types[kind] || first || filled {
					result.hosted.reached = addHostedTool(result.hosted.reached, hosted)
				}
				result.hosted.codeRuns = result.hosted.codeRuns || container && types[kind]
				result.hosted.filled = result.hosted.filled || filled
				// A Claude web tool that code may call runs Anthropic's code execution wherever the
				// tool itself runs, whose offer states what its container keeps.
				if codeCalls {
					result.hosted.codeForWeb = !runsCode
					result.hosted.listed = addHostedTool(result.hosted.listed, HostedToolCodeInterpreter)
					if types[kind] || first {
						result.hosted.enabled = addHostedTool(result.hosted.enabled, HostedToolCodeInterpreter)
						result.hosted.reached = addHostedTool(result.hosted.reached, HostedToolCodeInterpreter)
					}
					if codeFirst {
						result.hosted.first = addHostedTool(result.hosted.first, HostedToolCodeInterpreter)
					}
				}
			}
			switch {
			case kind == schemas.ResponsesToolTypeMCP:
				facts.addMCPServer(entry.Tool)
			case !types[kind] || isHosted:
			case kind == schemas.ResponsesToolTypeFunction || kind == schemas.ResponsesToolTypeCustom:
				facts.clientTools = append(facts.clientTools, clientToolName(entry.Tool))
			// OpenAI's shell, apply_patch, computer and video_read tools have no name of their own; the model
			// calls them by their type, which no function or custom tool beside them may have.
			case kind == schemas.ResponsesToolTypeShell || kind == schemas.ResponsesToolTypeApplyPatch ||
				kind == schemas.ResponsesToolTypeComputer || kind == schemas.ResponsesToolTypeVideoRead && rawStringValue(entry.Tool["execution"]) != ExecutionServer:
				facts.clientTools = append(facts.clientTools, string(kind))
			}
		}
	case RouteChat:
		declared := make([]string, len(tools))
		for index, tool := range tools {
			declared[index] = rawStringValue(tool["type"])
		}
		callable := EffectiveToolTypes(raw, declared)
		for index, tool := range tools {
			// A tool holds its name in the object of its type.
			if definition, ok := rawObjectValue(tool[declared[index]]); ok && slices.Contains(callable, declared[index]) {
				facts.clientTools = append(facts.clientTools, rawStringValue(definition["name"]))
			}
		}
	}
	facts.clientTools = sortedNames(facts.clientTools)
	facts.mcpServers = sortedNames(facts.mcpServers)
	facts.mcpTools = sortedNames(facts.mcpTools)
	facts.mcpUnattended = sortedNames(facts.mcpUnattended)
	return result
}

// toolsIn returns the tools of a list that are objects.
func toolsIn(raw json.RawMessage) (tools []map[string]json.RawMessage) {
	list, _ := rawjson.Array(raw)
	for _, entry := range list {
		if tool, err := rawjson.Object(entry); err == nil {
			tools = append(tools, tool)
		}
	}
	return tools
}

// addUnknownTool adds a tool of a type that the gateway does not know, whatever tool_choice says. It can run at the client,
// so policies see it among the client's tools, by its name or else its type. A type that begins as one of a hosted tool,
// such as a later version of Claude's web search, counts as that tool too.
func (t *requestTools) addUnknownTool(tool map[string]json.RawMessage) {
	add := func(hosted HostedTool) {
		t.hosted.enabled, t.hosted.reached = addHostedTool(t.hosted.enabled, hosted), addHostedTool(t.hosted.reached, hosted)
	}
	if known, hosted := HostedToolOf(tool); hosted && hostedToolRank(known) >= 0 {
		add(known)
	}
	if WebToolLetsCodeCall(tool) {
		add(HostedToolCodeInterpreter)
	}
	t.facts.clientTools = append(t.facts.clientTools, cmp.Or(rawStringValue(tool["name"]), rawStringValue(tool["type"])))
}

// skillArchive is the type of an inline skill's archive, the one that OpenAI takes.
var skillArchive = inputfiles.MediaType{Class: "application", Value: "application/zip"}

// inlineSkill is the path of the first inline skill of a hosted shell among tools, or "".
func inlineSkill(tools []map[string]json.RawMessage) string {
	for index, tool := range tools {
		if hosted, _ := HostedToolOf(tool); hosted != HostedToolShell {
			continue
		}
		environment, _ := rawObjectValue(tool["environment"])
		skills, _ := rawjson.Array(environment["skills"])
		for skillIndex, rawSkill := range skills {
			if skill, _ := rawObjectValue(rawSkill); rawStringValue(skill["type"]) == "inline" {
				return fmt.Sprintf("tools[%d].environment.skills[%d]", index, skillIndex)
			}
		}
	}
	return ""
}

// containerGetsContent reports whether a container tool puts content in its container before any
// code runs: files that it mounts, or skills that a hosted shell loads.
func containerGetsContent(tool map[string]json.RawMessage) bool {
	options, _ := containerOptions(tool, "")
	object, _ := rawObjectValue(options)
	files, _ := rawjson.Array(object["file_ids"])
	skills, _ := rawjson.Array(object["skills"])
	return len(files) > 0 || len(skills) > 0
}

// NamespacedTool is a tool that a Responses request declares, at the top level or in a namespace.
type NamespacedTool struct {
	// Namespace names the namespace that holds the tool. It is empty for a top-level tool and for a
	// tool in the namespace functions, in which OpenAI's models call top-level tools.
	Namespace string
	Tool      map[string]json.RawMessage
}

// ResponsesToolList lists a Responses request's tools with the tools of each namespace in its
// place, which are the tools that the model calls.
func ResponsesToolList(tools []map[string]json.RawMessage) []NamespacedTool {
	list := make([]NamespacedTool, 0, len(tools))
	for _, tool := range tools {
		if CanonicalResponsesToolType(rawStringValue(tool["type"])) != schemas.ResponsesToolTypeNamespace {
			list = append(list, NamespacedTool{Tool: tool})
			continue
		}
		namespace := rawStringValue(tool["name"])
		if namespace == providerutils.DefaultToolNamespace {
			namespace = ""
		}
		members, _ := rawjson.Array(tool["tools"])
		for _, raw := range members {
			if member, err := rawjson.Object(raw); err == nil {
				list = append(list, NamespacedTool{Namespace: namespace, Tool: member})
			}
		}
	}
	return list
}

// ResponsesLoadedTools returns the tools that the items of a Responses input bring: those that a
// tool_search_output loads, and those that a system message of a Messages request defines. The model
// calls them as it calls the request's own tools, and the request need not declare them.
func ResponsesLoadedTools(input json.RawMessage) []map[string]json.RawMessage {
	if !bytes.Contains(input, []byte("tool_search_output")) && !bytes.Contains(input, []byte("tool_definition")) {
		return nil
	}
	items, err := rawjson.Array(input)
	if err != nil {
		return nil
	}
	var loaded []map[string]json.RawMessage
	add := func(raw json.RawMessage) {
		if tool, ok := rawObjectValue(raw); ok {
			loaded = append(loaded, tool)
		}
	}
	for _, raw := range items {
		item, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		if rawStringValue(item["type"]) == "tool_search_output" {
			tools, _ := rawjson.Array(item["tools"])
			for _, tool := range tools {
				add(tool)
			}
		} else if rawStringValue(item["role"]) == "system" {
			blocks, _ := rawjson.Array(item["content"])
			for _, block := range blocks {
				if block, ok := rawObjectValue(block); ok {
					add(definedTool(block))
				}
			}
		}
	}
	return loaded
}

// definedTool is the tool that a content block of a system message defines, or nil.
func definedTool(block map[string]json.RawMessage) json.RawMessage {
	tool, _ := rawObjectValue(block["tool"])
	return tool["definition"]
}

// addMCPServer adds an MCP tool's servers and the tools that it allows on them. A field that the gateway does not know can
// name another server, allow more tools or let their calls run, so the tool also counts as one without a name, which no
// list of allowed servers holds.
func (f *requestFacts) addMCPServer(tool map[string]json.RawMessage) {
	names, servers := mcpAllowedToolNames(tool["allowed_tools"]), MCPServerNames(tool)
	unattended := MCPRunsWithoutApproval(tool["require_approval"])
	if rawJSONValueSet(tool[asWrittenField]) {
		names, servers, unattended = nil, append(servers, ""), true
	}
	for _, server := range servers {
		f.mcpServers = append(f.mcpServers, server)
		if unattended {
			f.mcpUnattended = append(f.mcpUnattended, server)
		}
		if len(names) == 0 {
			f.mcpTools = append(f.mcpTools, server+"#*")
		}
		for _, name := range names {
			f.mcpTools = append(f.mcpTools, server+"#"+name)
		}
	}
}

// MCPServerNames names the server of an MCP tool by each of server_url, connector_id and
// tunnel_id that it sets, so a list of allowed servers checks whichever one the provider uses.
// An ID carries its field's prefix, which no URL's name can hold, since a URL's name holds a
// slash and an ID's none, so a URL never reads as a connector. A tool that names no server, or
// names one in a form that has no name, reads as an empty name, which no rule can hold; the
// gateway refuses the request that sends it.
func MCPServerNames(tool map[string]json.RawMessage) []string {
	var names []string
	for _, name := range mcpServers(tool) {
		names = append(names, name)
	}
	if len(names) == 0 {
		return []string{""}
	}
	return names
}

// mcpServers yields each field of an MCP tool that names its server, with the name.
func mcpServers(tool map[string]json.RawMessage) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		if address := rawStringValue(tool["server_url"]); address != "" && !yield("server_url", mcpServerName(address)) {
			return
		}
		for _, field := range [][2]string{{"connector_id", "connector:"}, {"tunnel_id", "tunnel:"}} {
			if id := rawStringValue(tool[field[0]]); id != "" && !yield(field[0], mcpServerID(field[1], id)) {
				return
			}
		}
	}
}

// mcpServerAddress says which URLs name an MCP server (mcpServerName).
const mcpServerAddress = "an https URL with a plain host and path, without a user name, space, backslash, dot segment, empty segment or encoded slash"

// CheckMCPServer refuses a remote MCP tool, at its path, whose server has no name, because it would pass every rule that
// denies servers by name.
func CheckMCPServer(tool map[string]json.RawMessage, path string) error {
	named := false
	for field, name := range mcpServers(tool) {
		at := path + "." + field
		switch {
		case name != "":
			named = true
		case field == "server_url":
			return invalidRequest(at, at+" must be "+mcpServerAddress)
		default:
			return invalidRequest(at, at+" must hold only letters, digits, '.', '_' and '-'")
		}
	}
	if !named {
		return invalidRequest(path, path+" must name its server by server_url, connector_id or tunnel_id")
	}
	return nil
}

// mcpServerID names a connector or a tunnel by its ID in lowercase, after its field's prefix. An
// ID with a character that no provider's ID holds has no name, so that a name never holds the #
// that ends a server in a tool's entry.
func mcpServerID(prefix, id string) string {
	for _, character := range []byte(id) {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' ||
			character == '.' || character == '_' || character == '-') {
			return ""
		}
	}
	return prefix + strings.ToLower(id)
}

// mcpServerName names the server that an https URL reaches, as policies read it: the host in
// lowercase ASCII, a port other than 443, and the path, such as mcp.example.com/mcp. One host can
// serve many servers, each at its own path or port, so the host alone would let a rule that allows
// one of them allow them all. The query is left out, because it often holds a token.
//
// Each server has one name, and each name one server. A URL of another scheme reaches another
// port of the host, so it has no name. URL readers disagree about user names, spaces, backslashes,
// control characters, escaped host characters, numbers in place of a host, dot segments, escaped
// slashes and empty path segments. A URL that another reader could send to a different server has
// no name either, so no rule mistakes it for another, and the request that sends it is refused. A
// path keeps its letter case and its escapes, except those of characters that need none.
func mcpServerName(address string) string {
	if strings.IndexFunc(address, func(character rune) bool { return character <= ' ' || character == 0x7f }) >= 0 {
		return ""
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil {
		return ""
	}
	host, ok := mcpServerHost(parsed.Host, parsed.Hostname())
	path, pathOK := mcpServerPath(parsed.EscapedPath())
	if !ok || !pathOK {
		return ""
	}
	if written := parsed.Port(); written != "" {
		// Go has checked that it holds only digits.
		port, err := strconv.ParseUint(written, 10, 16)
		if err != nil || port == 0 {
			return ""
		}
		if port != 443 {
			host += ":" + strconv.FormatUint(port, 10)
		}
	}
	return host + path
}

// mcpHostNames reads a host name as a browser does. Servers answer under names with an underscore,
// which the strict rules for domain names refuse, so mcpServerHost checks the characters itself.
var mcpHostNames = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.CheckHyphens(true), idna.CheckJoiners(true), idna.StrictDomainName(false))

// mcpServerHost returns the one way to write a host, or false for a host that readers could take
// for another. An address is written as the netip package writes it. A name holds lowercase ASCII
// letters, digits, hyphens and underscores without the dot that can end it, and its last part is
// no number, because readers take a host that ends with one for an address, and read 0x7f.1 and
// 2130706433 as 127.0.0.1.
func mcpServerHost(written, name string) (string, bool) {
	if strings.HasPrefix(written, "[") {
		address, err := netip.ParseAddr(name)
		return "[" + address.String() + "]", err == nil && address.Zone() == ""
	}
	name, err := mcpHostNames.ToASCII(strings.TrimSuffix(strings.ToLower(name), "."))
	if err != nil || name == "" {
		return "", false
	}
	last := name
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || strings.IndexFunc(label, func(character rune) bool {
			return !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_')
		}) >= 0 {
			return "", false
		}
		last = label
	}
	if last[0] >= '0' && last[0] <= '9' {
		address, err := netip.ParseAddr(name)
		return address.String(), err == nil && address.Is4()
	}
	return name, true
}

// mcpServerPath returns a URL's path as every reader reads it, or false when readers could
// disagree. An empty path is the root.
func mcpServerPath(escaped string) (string, bool) {
	if escaped == "" {
		return "/", true
	}
	if escaped[0] != '/' {
		return "", false
	}
	var path strings.Builder
	for index := 0; index < len(escaped); index++ {
		character := escaped[index]
		switch {
		case character <= ' ' || character >= 0x7f || character == '\\':
			return "", false
		case character != '%':
			path.WriteByte(character)
		default:
			if index+2 >= len(escaped) {
				return "", false
			}
			value, err := strconv.ParseUint(escaped[index+1:index+3], 16, 8)
			if err != nil {
				return "", false
			}
			switch decoded := byte(value); {
			case decoded == '/' || decoded == '\\':
				return "", false
			case decoded >= 'a' && decoded <= 'z', decoded >= 'A' && decoded <= 'Z', decoded >= '0' && decoded <= '9',
				decoded == '-', decoded == '.', decoded == '_', decoded == '~':
				path.WriteByte(decoded)
			default:
				path.WriteString(strings.ToUpper(escaped[index : index+3]))
			}
			index += 2
		}
	}
	segments := strings.Split(path.String()[1:], "/")
	for index, segment := range segments {
		if segment == "." || segment == ".." || segment == "" && index < len(segments)-1 {
			return "", false
		}
	}
	return path.String(), true
}

// MCPRunsWithoutApproval reports whether an MCP tool's require_approval lets some call run
// without the client's approval: never, or a never filter. The provider asks for approval of
// every call by default. A never filter frees the tools that it names or marks read-only. An
// empty one frees nothing, and still counts.
func MCPRunsWithoutApproval(raw json.RawMessage) bool {
	if rawStringValue(raw) == "never" {
		return true
	}
	filters, ok := rawObjectValue(raw)
	never := filters["never"]
	return ok && len(never) > 0 && string(bytes.TrimSpace(never)) != "null"
}

// mcpAllowedToolNames reads the tool names in allowed_tools, as a list or as a filter's
// tool_names. None means the request doesn't name the server's tools: a missing list, an empty
// one, or a filter by read_only alone.
func mcpAllowedToolNames(raw json.RawMessage) []string {
	if filter, ok := rawObjectValue(raw); ok && filter != nil {
		raw = filter["tool_names"]
	}
	list, err := rawjson.Array(raw)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(list))
	for _, item := range list {
		if name := rawStringValue(item); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// MaxRequestNameBytes bounds each name that policies read from a request: a client tool, an MCP
// server and an MCP tool. An expression reads a name for one unit in a membership test or a
// comparison of lists, so a name's length must not decide the work. It is eight times the longest
// tool name that a provider takes, and holds a server's host with a path of 700 bytes.
const MaxRequestNameBytes = 1 << 10

// longName reports whether a name that policies read is longer than MaxRequestNameBytes. An MCP
// tool's entry holds its server's name, which is checked as a server.
func (f *requestFacts) longName() bool {
	long := func(name string) bool { return len(name) > MaxRequestNameBytes }
	tool := func(entry string) bool {
		_, name, _ := strings.Cut(entry, "#")
		return long(name)
	}
	return slices.ContainsFunc(f.clientTools, long) || slices.ContainsFunc(f.mcpServers, long) ||
		slices.ContainsFunc(f.mcpUnattended, long) || slices.ContainsFunc(f.mcpTools, tool)
}

// sortedNames sorts names and drops repeats. An empty name stays, so that a list of allowed
// names refuses it.
func sortedNames(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// requestSendsSystemMessages reports whether a request sends a system or developer message, or
// Responses instructions.
func requestSendsSystemMessages(route Route, raw map[string]json.RawMessage) (bool, error) {
	messageField := "messages"
	if route == RouteResponses {
		messageField = "input"
		instructions := bytes.TrimSpace(raw["instructions"])
		if len(instructions) != 0 && !bytes.Equal(instructions, []byte("null")) && !bytes.Equal(instructions, []byte(`""`)) {
			return true, nil
		}
	}
	value := bytes.TrimSpace(raw[messageField])
	if len(value) == 0 || value[0] != '[' {
		return false, nil
	}
	var messages []struct{ Role string }
	if err := json.Unmarshal(value, &messages); err != nil {
		return false, invalidRequestField(route, map[string]json.RawMessage{messageField: value})
	}
	return slices.ContainsFunc(messages, func(message struct{ Role string }) bool {
		return message.Role == "system" || message.Role == "developer"
	}), nil
}

// HostedTools lists, in canonical order, the hosted tools that the request lets the model call,
// with every remote MCP server, code interpreter and hosted shell that it lists.
func (r *ResolvedRequest) HostedTools() []HostedTool {
	if r == nil {
		return nil
	}
	return r.tools.enabled
}

// ReachedHostedTools lists, in canonical order, the hosted tools that the request's content can
// reach, whose data handling EffectiveDataHandling joins.
func (r *ResolvedRequest) ReachedHostedTools() []HostedTool {
	if r == nil {
		return nil
	}
	return r.tools.reached
}

// HoldsClientCalls reports whether the conversation holds a call of a function or a custom tool, or can hold
// one in the turns that its provider keeps.
func (r *ResolvedRequest) HoldsClientCalls() bool {
	return r != nil && (r.clientCalls || r.providerState.Held != "")
}

// CapHostedToolUses lowers the max_uses of each hosted tool of the given types to most, the cap that the
// client set for the whole request, which the hold then reserves.
func (r *ResolvedRequest) CapHostedToolUses(most int, toolTypes ...schemas.ResponsesToolType) {
	if r == nil || r.responses == nil {
		return
	}
	lowered := func(uses *int) *int {
		if uses != nil && *uses <= most {
			return uses
		}
		return &most
	}
	for i := range r.responses.ResponsesParameters.Tools {
		tool := &r.responses.ResponsesParameters.Tools[i]
		if !slices.Contains(toolTypes, tool.Type) {
			continue
		}
		switch tool.Type {
		case schemas.ResponsesToolTypeWebSearch:
			if tool.ResponsesToolWebSearch == nil {
				tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
			}
			tool.ResponsesToolWebSearch.MaxUses = lowered(tool.ResponsesToolWebSearch.MaxUses)
		case schemas.ResponsesToolTypeWebFetch:
			if tool.ResponsesToolWebFetch == nil {
				tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
			}
			tool.ResponsesToolWebFetch.MaxUses = lowered(tool.ResponsesToolWebFetch.MaxUses)
		}
	}
	for _, tool := range r.pricing.RawTools {
		if !slices.Contains(toolTypes, CanonicalResponsesToolType(rawjson.NormalizedStringField(tool, "type"))) {
			continue
		}
		if uses, set := rawIntValue(tool["max_uses"]); !set || uses > most {
			tool["max_uses"] = json.RawMessage(strconv.Itoa(most))
		}
	}
}

// keepClaudeToolVersions gives each parsed web search, web fetch and code interpreter the version of
// Claude's tool that its type names, such as web_fetch_20260209. Core reads every dated type as the
// unversioned tool and would pick a version of its own for it.
func (r *ResolvedRequest) keepClaudeToolVersions() {
	versions := map[schemas.ResponsesToolType][]*string{}
	for _, tool := range r.pricing.RawTools {
		rawType := rawjson.NormalizedStringField(tool, "type")
		kind := CanonicalResponsesToolType(rawType)
		var version *string
		if ClaudeToolDate(rawType) != "" {
			version = &rawType
		}
		versions[kind] = append(versions[kind], version)
	}
	for i := range r.responses.ResponsesParameters.Tools {
		tool := &r.responses.ResponsesParameters.Tools[i]
		listed := versions[tool.Type]
		if len(listed) == 0 {
			continue
		}
		version := listed[0]
		versions[tool.Type] = listed[1:]
		switch {
		case version == nil:
		case tool.Type == schemas.ResponsesToolTypeWebSearch:
			if tool.ResponsesToolWebSearch == nil {
				tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
			}
			tool.ResponsesToolWebSearch.Version = version
		case tool.Type == schemas.ResponsesToolTypeWebFetch:
			if tool.ResponsesToolWebFetch == nil {
				tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
			}
			tool.ResponsesToolWebFetch.Version = version
		case tool.Type == schemas.ResponsesToolTypeCodeInterpreter:
			if tool.ResponsesToolCodeInterpreter == nil {
				tool.ResponsesToolCodeInterpreter = &schemas.ResponsesToolCodeInterpreter{}
			}
			tool.ResponsesToolCodeInterpreter.Version = version
		}
	}
}

// splitTools splits a tools field into its tools, which borrow it, and reports whether it failed.
func splitTools(raw json.RawMessage) ([]map[string]json.RawMessage, bool) {
	entries, err := rawjson.Array(raw)
	if err != nil {
		return nil, true
	}
	tools := make([]map[string]json.RawMessage, len(entries))
	for i, entry := range entries {
		if rawJSONNull(entry) {
			continue
		}
		if tools[i], err = rawjson.Object(entry); err != nil {
			return nil, true
		}
	}
	return tools, false
}
