package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// groupPlanner plans a request on the deployments that take most of its tools (builtInTools), for one of its models
// after the other.
type groupPlanner struct {
	input RequestInput
	// own names those of ownFields that the request sent, model the terms of the model that it plans, and preference
	// what the request's provider field asks for.
	own        []string
	model      []string
	preference RoutingPreference
	// reached counts the deployments that the models so far reach.
	reached int
	// bridgeGap is rawConversionGap of the whole request.
	bridgeGap func() string
	tools     builtInTools
	// variants holds what the groups share. Each reads its own tools, state and parameters.
	variants requestVariants
}

// unserved is a refusal that says why no deployment of a group, or of one of the request's models, serves the request.
// Those that take fewer of its tools, or another model that it names, still can.
type unserved struct{ error }

func (e unserved) Unwrap() error { return e.error }

// reachesNothing reports a refusal that says only that the request's credentials reach none of the deployments.
func reachesNothing(err error) bool {
	return errors.Is(err, ErrModelUnavailable) || PublicError(err).Code == ErrByokTargetUnavailable.Code
}

// planGroups plans the request on the first group that can serve it. The refusal of the first group stands, because the
// request lacks the least there, unless no credential reaches it and one reaches a later group.
func (p *groupPlanner) planGroups(selections []routingSelection) (*planner, error) {
	input, route := &p.input, p.variants.route
	groups := p.tools.groups(selections, func(selection routingSelection, need toolNeed) bool {
		// An account of ours runs nothing whose price the gateway does not know, and a policy that must read all of the
		// request cannot read what the gateway does not know.
		readable := !need.native() || input.unvetted.content || input.customerCalls(selection.provider) && !checksRequest(input.Policy)
		return readable && selection.deployment.takesTool(need, selection.provider, route, input.messages)
	})
	var refusal error
	for i, group := range groups {
		if i > 0 {
			if err := p.variants.step(); err != nil {
				return nil, err
			}
			input.policyBudget.ForgetResults() // Policies read the tools that this group gets.
		}
		plan, err := p.plan(group, refusal != nil && reachesNothing(refusal))
		if !errors.As(err, new(unserved)) {
			for _, rest := range groups[i+1:] {
				input.trace.removeGroup(rest, p.tools.missing(rest))
			}
			return plan, err
		}
		if refusal == nil || reachesNothing(refusal) && slices.ContainsFunc(group.selections, input.reaches) {
			refusal = err
		}
	}
	return nil, refusal
}

// plan plans the request on one group, which gets it without the tools that the group lacks. credentials says that the
// request's credentials reach no deployment that lacks fewer.
func (p *groupPlanner) plan(group toolGroup, credentials bool) (plan *planner, err error) {
	input, variants, route, gap := p.input, p.variants, p.variants.route, p.bridgeGap
	defer func() { err = variants.clientError(err) }()
	var missing unknownFields
	if slices.Contains(group.lacked, true) {
		if input.unvetted.content && p.tools.lacks(group, nativeNeed) {
			var removed []ruledOut
			for _, selection := range group.selections {
				removed = append(removed, ruledOut{selection, input.unvetted.native})
			}
			input.trace.ruleOut(removed)
			return nil, unserved{input.unvetted.native}
		}
		fields := maps.Clone(variants.fields)
		variants.fields, gap = fields, sync.OnceValue(func() string { return rawConversionGap(fields, route) })
		var native error
		if p.tools.lacks(group, nativeNeed) {
			native, input.unvetted = input.unvetted.native, input.unvetted.forOthers(fields)
		}
		missing = p.tools.missing(group)
		if err := p.tools.without(group, fields, &variants.settingItems, native, credentials); err != nil {
			input.trace.removeGroup(group, missing)
			return nil, unserved{err}
		}
	}
	fields, selections := variants.fields, group.selections
	tools := readRequestTools(route, fields)
	if tools.facts.longName() {
		return nil, APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
			Message: "A tool or MCP server name is longer than " + strconv.Itoa(MaxRequestNameBytes) + " bytes"}
	}
	// Nothing says what the provider runs for what the gateway does not know, so policies see a hosted tool.
	if input.unvetted.native != nil {
		tools.hosted.enabled, tools.hosted.reached = addHostedTool(tools.hosted.enabled, HostedToolUnknown), addHostedTool(tools.hosted.reached, HostedToolUnknown)
	}
	// kept records what a filter rules out, and returns its refusal.
	kept := func(removed []ruledOut, err error) error {
		input.trace.ruleOut(removed)
		variants.ruledOut = append(variants.ruledOut, removed...)
		if err != nil && len(removed) > 0 {
			return unserved{err}
		}
		return err
	}
	state := readProviderState(route, fields)
	selections, removed, err := filterProviderState(selections, state, route)
	if err := kept(removed, err); err != nil {
		return nil, err
	}
	params, err := readRequestParams(fields, route, input, p.own, missing, variants.updates)
	if err != nil {
		return nil, err
	}
	tools.hosted.addFeatures(fields, params.thinking.display == "titles", variants.attachments)
	selections, removed, err = filterRequestParameters(selections, fields, route, input.messages, gap, params)
	if err := kept(removed, err); err != nil {
		return nil, err
	}
	selections, removed, err = variants.updates.filter(selections, fields, state)
	if err := kept(removed, err); err != nil {
		return nil, err
	}
	changes, _ := input.messagesContext[toolChangesKey{}].(toolChanges)
	selections, removed, err = changes.filter(selections)
	if err := kept(removed, err); err != nil {
		return nil, err
	}
	variants.selections, variants.tools, variants.facts, variants.providerState, variants.params = selections, tools.hosted, tools.facts, state, params
	return planRequest(input, route, p.model, p.preference, &variants)
}

// toolGroup are deployments that get the same tools of a request.
type toolGroup struct {
	selections []routingSelection
	// lacked marks the needs of the request's tools that they do not meet.
	lacked []bool
}

// groups puts the deployments that take the same tools of the request together, those that lack the fewest first.
func (t *builtInTools) groups(selections []routingSelection, takes func(routingSelection, toolNeed) bool) []toolGroup {
	var groups []toolGroup
	for _, selection := range selections {
		lacked := make([]bool, len(t.needs))
		for i, need := range t.needs {
			lacked[i] = !takes(selection, need)
		}
		i := slices.IndexFunc(groups, func(group toolGroup) bool { return slices.Equal(group.lacked, lacked) })
		if i < 0 {
			i, groups = len(groups), append(groups, toolGroup{lacked: lacked})
		}
		groups[i].selections = append(groups[i].selections, selection)
	}
	count := func(group toolGroup) (count int) {
		for _, lacks := range group.lacked {
			if lacks {
				count++
			}
		}
		return count
	}
	slices.SortStableFunc(groups, func(a, b toolGroup) int { return count(a) - count(b) })
	return groups
}

// lacks reports whether a group lacks one of the request's needs.
func (t *builtInTools) lacks(group toolGroup, need toolNeed) bool {
	index := slices.Index(t.needs, need)
	return index >= 0 && group.lacked[index]
}

// offers reports whether a deployment of the group runs the hosted tool for some requests.
func (g *toolGroup) offers(tool HostedTool) bool {
	return slices.ContainsFunc(g.selections, func(selection routingSelection) bool {
		_, offers := selection.deployment.HostedTools[tool]
		return offers
	})
}

// missing names the tools that a group lacks, once each.
func (t *builtInTools) missing(group toolGroup) (names unknownFields) {
	for _, tool := range t.list {
		if group.lacked[tool.need] {
			names.add(tool.name)
		}
	}
	for index, field := range t.askedBy {
		if field != "" && group.lacked[index] {
			names.add(string(t.needs[index].kind))
		}
	}
	return names
}

// leftOut is a tool that a group lacks.
type leftOut struct {
	name string
	tool map[string]json.RawMessage
}

// without takes the tools that a group lacks out of a request's fields, with what only they need, and keeps in taken
// where the client wrote each tool that is left. It refuses a request that cannot go without one of them, because its
// tool_choice asks for the tool, a function serves programs alone or the conversation holds a video. native is the
// refusal of what only another provider may know, for a group that is not told of it.
func (t *builtInTools) without(group toolGroup, fields map[string]json.RawMessage, taken *settingItems, native error, credentials bool) error {
	for index, field := range t.askedBy {
		if field != "" && group.lacked[index] {
			return toolsUnavailable([]string{string(t.needs[index].kind)}, field, credentials)
		}
	}
	gone, opened := map[toolSlot]string{}, map[int]bool{}
	for _, tool := range t.list {
		if group.lacked[tool.need] {
			gone[tool.toolSlot], opened[tool.index] = tool.name, true
		}
	}
	if _, search := gone[toolSlot{-1, -1}]; search {
		delete(fields, chatSearchOptions)
		return nil
	}
	var (
		kept    []json.RawMessage
		sources []toolSource
		left    []map[string]json.RawMessage
		removed []leftOut
	)
	for index, entry := range rawjson.Items(fields["tools"]) {
		tool, _ := rawjson.Object(entry)
		source := taken.source(index)
		if name, lost := gone[toolSlot{index, -1}]; lost {
			removed = append(removed, leftOut{name, tool})
			continue
		}
		if opened[index] {
			var members []json.RawMessage
			var places []toolPlace
			for member, entry := range rawjson.Items(tool["tools"]) {
				if name, lost := gone[toolSlot{index, member}]; lost {
					nested, _ := rawjson.Object(entry)
					removed = append(removed, leftOut{name, nested})
					continue
				}
				members, places = append(members, entry), append(places, source.memberPlace(member))
			}
			if len(members) == 0 {
				removed = append(removed, leftOut{rawStringValue(tool["name"]), tool})
				continue
			}
			tool["tools"], source.members = joinRawArray(members), places
			entry = joinRawObject(tool)
		}
		kept, sources, left = append(kept, entry), append(sources, source), append(left, tool)
	}
	if fields["tools"], taken.tools = joinRawArray(kept), sources; len(kept) == 0 {
		delete(fields, "tools")
	}
	capped, runsCode := false, false
	for _, entry := range ResponsesToolList(left) {
		hosted, runs := HostedToolOf(entry.Tool)
		_, unknown := toolAsWritten(entry.Tool)
		capped = capped || runs || unknown || rawStringValue(entry.Tool["type"]) == string(schemas.ResponsesToolTypeVideoRead)
		runsCode = runsCode || hosted == HostedToolCodeInterpreter || WebToolLetsCodeCall(entry.Tool)
	}
	if !capped {
		delete(fields, "max_tool_calls") // It caps only the calls that a provider runs.
	}
	if !runsCode {
		delete(fields, containerField) // Claude's code runs in it.
	}
	if choice := fields["tool_choice"]; rawJSONValueSet(choice) {
		// The model calls the functions that the input brings too.
		left = append(left, ResponsesLoadedTools(fields["input"])...)
		rest, asked := choiceWithout(choice, left, removed, native != nil)
		switch {
		case rest != nil:
			fields["tool_choice"] = rest
		case slices.Contains(asked, string(HostedToolImageGeneration)) && group.offers(HostedToolImageGeneration):
			return errUnnamedImageModel
		case len(asked) > 0:
			return toolsUnavailable(asked, "tool_choice", credentials)
		default:
			return native
		}
	}
	fields["input"] = withoutToolChanges(fields["input"], removed)
	dropToolControls(fields)
	return nil
}

// withoutToolChanges takes out of an input the blocks of system messages that offer or withdraw a removed tool, because
// Claude refuses a reference to a tool that the request does not declare (capture anthropic/tool-changes).
func withoutToolChanges(input json.RawMessage, removed []leftOut) json.RawMessage {
	if !bytes.Contains(input, []byte("tool_reference")) && !bytes.Contains(input, []byte("mcp_toolset_reference")) {
		return input
	}
	// An MCP server and a tool can have the same name.
	type named struct{ server, name string }
	gone := map[named]bool{}
	for _, tool := range removed {
		written, _ := toolAsWritten(tool.tool)
		if server := rawStringValue(tool.tool["server_label"]); server != "" {
			gone[named{server: server}] = true
		} else {
			gone[named{name: cmp.Or(rawStringValue(tool.tool["name"]), rawStringValue(written["name"]))}] = true
		}
	}
	items, err := rawjson.Array(input)
	if err != nil {
		return input
	}
	for index, raw := range items {
		item, _ := rawjson.Object(raw)
		if rawStringValue(item["role"]) != "system" {
			continue
		}
		blocks, _ := rawjson.Array(item["content"])
		kept := slices.DeleteFunc(slices.Clone(blocks), func(raw json.RawMessage) bool {
			block, _ := rawjson.Object(raw)
			reference, _ := rawObjectValue(block["tool"])
			if server := rawStringValue(reference["server_name"]); server != "" {
				return gone[named{server: server}]
			}
			return reference != nil && gone[named{name: rawStringValue(reference["name"])}]
		})
		if len(kept) < len(blocks) {
			item["content"] = joinRawArray(kept)
			items[index] = joinRawObject(item)
		}
	}
	return joinRawArray(items)
}

// choiceWithout returns a request's tool_choice without the tools that are removed. It returns nothing for a choice that
// only they could meet, with the names of those that it asks for: the tool that it forces, or every one of those of which
// the model must call one. unknown says that the provider gets no type that the gateway does not know either.
func choiceWithout(choice json.RawMessage, left []map[string]json.RawMessage, removed []leftOut, unknown bool) (json.RawMessage, []string) {
	var asked unknownFields
	object, _ := rawObjectValue(choice)
	if object == nil {
		if rawStringValue(choice) != "required" || len(left) > 0 {
			return choice, nil
		}
		for _, tool := range removed {
			asked.add(tool.name)
		}
		return nil, asked
	}
	// lost reports whether an entry names only removed tools, whose names it adds, or has a type that no tool has.
	lost := func(entry map[string]json.RawMessage) (lost bool) {
		if slices.ContainsFunc(left, func(tool map[string]json.RawMessage) bool { return chooses(entry, tool) }) {
			return false
		}
		for _, tool := range removed {
			if chooses(entry, tool.tool) {
				asked.add(tool.name)
				lost = true
			}
		}
		return lost || unknown && responsesSelectors[rawStringValue(entry["type"])] == nil
	}
	allowed := ReadAllowedTools(object)
	if allowed == nil {
		if lost(object) {
			return nil, asked
		}
		return choice, nil
	}
	var entries []json.RawMessage
	for index, entry := range rawjson.Items(object["tools"]) {
		if !lost(allowed.Tools[index]) {
			entries = append(entries, entry)
		}
	}
	switch {
	case len(entries) == len(allowed.Tools):
		return choice, nil
	case len(entries) > 0:
		object["tools"] = joinRawArray(entries)
		return joinRawObject(object), nil
	case allowed.Mode == "required":
		return nil, asked
	}
	return json.RawMessage(`"none"`), nil
}

// chooses reports whether an entry of a tool_choice names a tool: a function, a custom tool or a namespace by its name,
// an MCP server by its label, and any other tool by its type. A Messages request names each of Claude's client tools,
// and a tool that the gateway does not know, as a function.
func chooses(entry, tool map[string]json.RawMessage) bool {
	if written, unknown := toolAsWritten(tool); unknown {
		tool = written
	}
	same := func(member string) bool { return rawStringValue(entry[member]) == rawStringValue(tool[member]) }
	chosen, kind := schemas.ResponsesToolType(rawStringValue(entry["type"])), schemas.ResponsesToolType(rawStringValue(tool["type"]))
	switch chosen {
	case schemas.ResponsesToolTypeFunction:
		return kind != schemas.ResponsesToolTypeCustom && kind != schemas.ResponsesToolTypeNamespace && clientToolName(tool) != "" &&
			clientToolName(tool) == rawStringValue(entry["name"])
	case schemas.ResponsesToolTypeCustom, schemas.ResponsesToolTypeNamespace:
		return kind == chosen && same("name")
	case schemas.ResponsesToolTypeMCP:
		return kind == chosen && same("server_label")
	}
	family := func(kind schemas.ResponsesToolType) schemas.ResponsesToolType {
		if kind = CanonicalResponsesToolType(string(kind)); kind == schemas.ResponsesToolTypeWebSearchPreview {
			return schemas.ResponsesToolTypeWebSearch
		}
		return kind
	}
	// A client chooses each of Claude's client tools as the function that its calls name.
	return family(chosen) != schemas.ResponsesToolTypeFunction && family(chosen) == family(kind)
}
