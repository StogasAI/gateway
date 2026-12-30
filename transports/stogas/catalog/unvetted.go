package catalog

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// unvetted is what a request holds that no shape lists: something that a provider adds and the next version of a client
// sends, a field of another gateway, or a misspelled one.
//
// A customer's own provider account runs whatever tools it offers, at a cost that its owner pays. So a deployment that
// takes the request's own interface gets a tool that the gateway does not know as the client wrote it, with the items
// and blocks of its calls (native). Every other field that no shape lists goes to no provider, and the request goes on
// without it, so that a client's new version keeps working. Its records say that it lost one (policy.UnknownFields)
// without the name, which is the client's own text. A policy can refuse the request instead, and that error names the
// fields, as a dry run does. TensorZero offers the same choice as deny_unknown_fields.
type unvetted struct {
	// fields are the paths of the first fields that no provider gets, such as messages.content.priority.
	fields unknownFields
	// toolFields are those inside tools that the gateway knows, and the fields there that hold a word that it does not.
	// Only the provider that writes the interface gets them (ResolvedRequest.keepsToolFields), because the others take a
	// new field later, and refuse it until then.
	toolFields unknownFields
	// betas are the anthropic-beta values that the gateway does not know. Anthropic gets them beside a tool that may need
	// one (ResolvedRequest.UnvettedBetas).
	betas []string
	// native is the refusal of the first item, block, tool or other word that only the provider whose interface the
	// request uses may know, for a request that no such deployment can serve. word is that word, and place its path.
	// content says that it stands in the conversation, which goes to a model whole. Any other such word stays out where
	// the provider does not know it, with the tool that it names (builtInTools).
	native      error
	word, place string
	content     bool
}

// nativeRefusal records the first word that only the provider whose interface the request uses may know, with its
// refusal and its path in the words of that interface.
func (u *unvetted) nativeRefusal(strange *misfit, refusal error, place string) {
	u.word, u.place, u.native, u.content = strange.value, place, ItemError(refusal), strange.inPrompt()
}

// isPrompt reports whether a field of a request holds its conversation, on any interface.
func isPrompt(field string) bool {
	return slices.ContainsFunc(slices.Collect(maps.Values(promptFields)), func(fields []string) bool { return slices.Contains(fields, field) })
}

// forOthers takes what only the provider whose interface the request uses may know out of the fields that another one
// gets, but for its tools (builtInTools.without).
func (u unvetted) forOthers(fields map[string]json.RawMessage) unvetted {
	u.native, u.word, u.place, u.fields = nil, "", "", slices.Clone(u.fields)
	if raw := fields["include"]; rawjson.Kind(raw) == '[' {
		var known []json.RawMessage
		for _, value := range rawjson.Items(raw) {
			if word := rawStringValue(value); slices.Contains(included.oneOf, word) {
				known = append(known, value)
			} else {
				u.fields.add("include." + word)
			}
		}
		if fields["include"] = joinRawArray(known); len(known) == 0 {
			delete(fields, "include")
		}
	}
	return u
}

// lost names what a deployment gets the request without: the fields that no provider gets, and those of tools and the
// betas where it takes none.
func (u *unvetted) lost(toolFields, betas bool) []string {
	names := slices.Clone(u.fields)
	if toolFields {
		names.add(u.toolFields...)
	}
	if betas {
		for _, value := range u.betas {
			names.add("anthropic-beta." + value)
		}
	}
	return names
}

// managedRefusal is the error for a request that only Stogas's own credentials could serve. Stogas pays for what they
// run, so they send nothing whose price it does not know.
func (u *unvetted) managedRefusal() error {
	refusal := PublicError(u.native)
	refusal.Message = strings.TrimSuffix(refusal.Message, ".") + ". With your own provider credential, any other value goes to the provider as you write it."
	return ItemError(refusal)
}

// uncheckable is the error for a request whose policies check all that it says, by the setting that does.
func (u *unvetted) uncheckable(setting string) error {
	return attachmentRefusal(u.place, " has the unknown value '"+u.word+"', which "+setting+" cannot check")
}

// takesNative reports whether the deployment gets a request over the interface that the client called, so that what only
// its provider may know can go as the client wrote it.
func (d Deployment) takesNative(provider schemas.ModelProvider, route Route, messages bool) bool {
	if messages {
		return d.UsesClaudeWire(provider)
	}
	return d.speaksOpenAIResponses(provider, route) && !d.runsGemini()
}

// keepsToolFields reports whether the provider gets the fields that the gateway does not know in the tools that it does.
// The provider that writes the interface takes a new one first. The others refuse it until they have it, so they get one
// only in a request with something else that goes as written. A policy that checks all that a request says cannot check
// such a field, so none goes.
func (r *ResolvedRequest) keepsToolFields() bool {
	if r.params == nil || r.checked || !r.customerAccount() || !r.Deployment.takesNative(r.Provider, r.Route, r.Messages) {
		return false
	}
	author := schemas.OpenAI
	if r.Messages {
		author = schemas.Anthropic
	}
	return r.Provider == author && len(r.params.unvetted.toolFields) > 0 || r.params.unvetted.native != nil
}

// checksRequest reports whether a policy must read all that a request says.
func checksRequest(config *policy.Config) bool {
	setting, _, _ := config.RequestCheck()
	return setting != ""
}

// dropToolFields leaves the fields that the gateway does not know out of the tools that it does, for a provider that does
// not get them.
func (r *ResolvedRequest) dropToolFields() {
	if r.responses == nil || len(r.params.unvetted.toolFields) == 0 || r.keepsToolFields() {
		return
	}
	r.responses.Tools = withoutUnknownFields(r.responses.Tools)
	for _, tool := range r.pricing.RawTools {
		if _, unknown := toolAsWritten(tool); !unknown {
			delete(tool, asWrittenField)
		}
	}
}

// UnvettedBetas lists the anthropic-beta values that Anthropic gets although the gateway does not know them: those of a
// request with a tool, or a field of one, that the gateway does not know either and that may need a value. Claude's other
// hostings refuse a value that they do not have.
func (r *ResolvedRequest) UnvettedBetas() []string {
	if r == nil || r.Provider != schemas.Anthropic || !r.keepsToolFields() {
		return nil
	}
	return r.params.unvetted.betas
}

// sendsUnknown reports whether the provider gets something of which nothing says where it sends the request's content: a
// tool that the gateway does not know, or an unknown field of one that the provider runs.
func (r *ResolvedRequest) sendsUnknown() bool {
	return r.params != nil && r.params.unvetted.native != nil || r.tools.altered && r.keepsToolFields()
}

// maxUnknownNames bounds what an error and a dry run repeat of a client's text: this many names of at most
// maxUnknownNameBytes each. A request can hold millions of names, and the first few show what to change.
const maxUnknownNames, maxUnknownNameBytes = 8, 128

// unknownFields are paths of fields. A path holds no index, because a list repeats a field in each of its elements, and
// no name that the client chose.
type unknownFields []string

func (n *unknownFields) add(paths ...string) {
	for _, path := range paths {
		if path = shortened(path); len(*n) < maxUnknownNames && !slices.Contains(*n, path) {
			*n = append(*n, path)
		}
	}
}

// shortened returns as much of a client's name or value as an error and a dry run repeat.
func shortened(text string) string {
	if len(text) <= maxUnknownNameBytes {
		return text
	}
	return strings.ToValidUTF8(text[:maxUnknownNameBytes], "") + "…"
}

// take holds a request to its shape. It removes the fields that no shape lists from the request, puts what only a
// provider may know into the form in which core carries it, and returns both, or the first place where the request
// differs from the shape. strange is the first of the words that only a provider may know, or the first of the
// conversation's own, which a request cannot go without.
func (f fields) take(members map[string]json.RawMessage, kinds bool) (taken unvetted, strange, found *misfit) {
	rewrite := false
	found = f.decoded(members, pass{kinds: kinds, rewrite: &rewrite})
	if found != nil && found.native {
		strange = found
		if found.tool {
			if other := f.decoded(members, pass{kinds: kinds, rewrite: &rewrite, tools: true}); other != nil && other.native && other.inPrompt() {
				strange = other
			}
		}
		found = f.decoded(members, pass{kinds: kinds, rewrite: &rewrite, native: true})
	}
	if found != nil || strange == nil && !rewrite {
		return taken, nil, found
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		member, known := f[name]
		if !known {
			if !rawJSONNull(members[name]) {
				taken.fields.add(name)
			}
			delete(members, name)
			continue
		}
		members[name], _ = taken.without(member, members[name], name)
	}
	return taken, strange, nil
}

// without returns a value of a shape without the names that the shape does not list, and whether it had any.
// The shapes that it passes over hold no names, or are refused with one.
func (u *unvetted) without(value shape, raw json.RawMessage, path string) (json.RawMessage, bool) {
	switch value := value.(type) {
	case exact:
		return u.without(value.shape, raw, path)
	case fields:
		return u.withoutMembers(value, raw, path)
	case listShape:
		return u.withoutItems(value.item, raw, path)
	case mapShape:
		return eachMember(raw, func(_ string, member json.RawMessage) (json.RawMessage, bool) {
			return u.without(value.value, member, path)
		})
	case fileFilter:
		return u.withoutMembers(value.of(raw), raw, path)
	case eitherShape:
		if rawjson.Kind(raw) == '[' {
			return u.withoutItems(value.list.item, raw, path)
		}
		return u.withoutMembers(value.object, raw, path)
	case textOrObject:
		return u.without(value.object, raw, path)
	case toolShape:
		return u.tool(value, raw, path)
	case taggedShape:
		tag, object, strange := value.choose(raw, pass{})
		raw, shorter := u.withoutMembers(object, raw, path)
		if value.native == nativeBlock && (strange != nil || slices.Contains(value.untyped, tag)) {
			return asWritten(string(schemas.ResponsesMessageContentBlockTypeAsWritten), raw), true
		}
		return raw, shorter
	case contentShape:
		if rawjson.Kind(raw) == '[' {
			return u.withoutItems(value.taggedShape, raw, path)
		}
		return u.without(value.taggedShape, raw, path)
	}
	return raw, false
}

func (u *unvetted) withoutMembers(object fields, raw json.RawMessage, path string) (json.RawMessage, bool) {
	if object == nil {
		return raw, false
	}
	return eachMember(raw, func(name string, value json.RawMessage) (json.RawMessage, bool) {
		at := path + "." + name
		if member, known := object[name]; known {
			return u.without(member, value, at)
		}
		if !rawJSONNull(value) {
			u.fields.add(at)
		}
		return nil, true
	})
}

// eachMember returns an object with what take makes of each member, where nil leaves one out, and whether any changed.
func eachMember(raw json.RawMessage, take func(name string, value json.RawMessage) (json.RawMessage, bool)) (json.RawMessage, bool) {
	kept, changed := []byte{'{'}, false
	for name, value := range rawjson.Fields(raw) {
		value, other := take(name, value)
		changed = changed || other
		if value == nil {
			continue
		}
		if len(kept) > 1 {
			kept = append(kept, ',')
		}
		kept = append(append(append(kept, quotedJSON(name)...), ':'), value...)
	}
	if !changed {
		return raw, false
	}
	return append(kept, '}'), true
}

func (u *unvetted) withoutItems(item shape, raw json.RawMessage, path string) (json.RawMessage, bool) {
	var items []json.RawMessage
	changed := false
	for _, value := range rawjson.Items(raw) {
		value, shorter := u.without(item, value, path)
		items, changed = append(items, value), changed || shorter
	}
	if !changed {
		return raw, false
	}
	return joinRawArray(items), true
}

// tool returns a tool in the form in which core carries what it has no field for (schemas.WithAsWritten): a tool of a
// type that no shape lists whole, and of any other tool each member that holds something unknown, beside what the shape
// lists of it.
func (u *unvetted) tool(tool toolShape, raw json.RawMessage, path string) (json.RawMessage, bool) {
	_, object, strange := tool.choose(raw, pass{})
	switch {
	case strange != nil:
		return asWritten(string(schemas.ResponsesToolTypeAsWritten), raw), true
	case object == nil:
		return raw, false
	}
	written := map[string]json.RawMessage{}
	known, changed := eachMember(raw, func(name string, value json.RawMessage) (json.RawMessage, bool) {
		member, listed := object[name]
		at := path + "." + name
		switch {
		case rawJSONNull(value):
			return nil, true
		case !listed:
			u.toolFields.add(at)
			written[name] = value
			return nil, true
		case holdsTools(member):
			return u.without(member, value, at)
		}
		var inside unvetted
		left, shorter := inside.without(member, value, at)
		u.toolFields.add(inside.fields...)
		strange := member.misfit(value, pass{rewrite: new(bool)}) != nil
		if strange || len(inside.fields) > 0 {
			written[name] = value
		}
		if strange {
			u.toolFields.add(at)
			return nil, true
		}
		return left, shorter
	})
	if len(written) == 0 {
		return known, changed
	}
	return withMember(known, asWrittenField, joinRawObject(written)), true
}

// holdsTools reports whether a member holds tools of their own, as a namespace does.
func holdsTools(member shape) bool {
	list, ok := member.(listShape)
	if ok {
		_, ok = list.item.(toolShape)
	}
	return ok
}

// asWrittenField is the member in which core carries what the client wrote (schemas.WithAsWritten).
const asWrittenField = "as_written"

// toolAsWritten returns a tool of a type that no shape lists as the client wrote it, or false for any other.
func toolAsWritten(tool map[string]json.RawMessage) (map[string]json.RawMessage, bool) {
	if rawStringValue(tool["type"]) != string(schemas.ResponsesToolTypeAsWritten) {
		return nil, false
	}
	return rawObjectValue(tool[asWrittenField])
}

// withoutUnknownFields returns tools without the fields that the gateway does not know. A tool of an unknown type goes as
// the client wrote it.
func withoutUnknownFields(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	known := slices.Clone(tools)
	for i := range known {
		if known[i].Type != schemas.ResponsesToolTypeAsWritten {
			known[i].AsWritten = nil
		}
		if namespace := known[i].ResponsesToolNamespace; namespace != nil {
			members := *namespace
			members.Tools = withoutUnknownFields(namespace.Tools)
			known[i].ResponsesToolNamespace = &members
		}
	}
	return known
}

// asWritten returns a tool or a block of a type that no shape lists as core carries it. Policies and records know the
// tool by its name.
func asWritten(kind string, raw json.RawMessage) json.RawMessage {
	carried := map[string]json.RawMessage{"type": quotedJSON(kind), asWrittenField: raw}
	for member, value := range rawjson.Fields(raw) {
		if _, text := rawjson.String(value); member == "name" && text {
			carried["name"] = value
		}
	}
	return joinRawObject(carried)
}

func quotedJSON(text string) json.RawMessage {
	quoted, _ := json.Marshal(text)
	return quoted
}

// joinRawObject writes an object of these members in the order of their names.
func joinRawObject(members map[string]json.RawMessage) json.RawMessage {
	object := json.RawMessage("{}")
	for _, name := range slices.Sorted(maps.Keys(members)) {
		object = withMember(object, name, members[name])
	}
	return object
}

// withMember returns an object with one more member behind its others.
func withMember(object json.RawMessage, name string, value json.RawMessage) json.RawMessage {
	object = bytes.TrimSpace(object)
	object = object[:len(object)-1]
	joined := append(make(json.RawMessage, 0, len(object)+len(name)+len(value)+len(`,"":}`)), object...)
	if len(bytes.TrimSpace(object)) > 1 {
		joined = append(joined, ',')
	}
	return append(append(append(append(joined, quotedJSON(name)...), ':'), value...), '}')
}
