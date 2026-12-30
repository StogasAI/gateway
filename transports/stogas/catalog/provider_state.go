package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// ProviderState is what a request keeps or reads in its provider account through OpenAI's API: a
// reply that the provider stores (store), a stored reply that it continues (previous_response_id),
// a conversation that it adds to (conversation), the vector stores that file search searches, the
// container that code interpreter or a hosted shell runs in, or a generated image that the input
// sends back by its ID. Each lives in one account, so only a customer's own credential serves such
// a request, never Stogas's, and only on the provider's own API, which no translation carries.
// Gemini reads one thing in its account, the stores that its own searches read: file search stores on
// Google AI Studio and the data stores of Agent Search on Google Cloud. It takes nothing else of this.
//
// OpenAI's prompt templates (prompt) stay refused: a template can hold instructions, tools and
// output settings that the gateway never sees, so policies on tools and the checks of the reply
// could not hold.
type ProviderState struct {
	// Fields lists the fields that keep or read provider state, in this order: store where the
	// provider gets store: true, each of previous_response_id and conversation that the request
	// sends, vector_store_ids where a file search reads vector stores, container where code
	// interpreter or a hosted shell runs in one, and image_generation_call where the input sends
	// back a generated image by its ID, and vertex_ai_search where Agent Search reads a data store
	// or a search app.
	Fields []string
	// Store is the store value that the provider gets: the client's, or, where the client sends
	// none, true for a request that continues a stored reply or a conversation, as OpenAI's own
	// default would, because a reply that the provider does not keep ends the chain. Otherwise
	// the gateway sends false where OpenAI's default stores, so nothing stays at the provider
	// unless the request asks.
	Store bool
	// Keeps reports whether the provider keeps the request's content after the call because it
	// stores the reply or adds the turn to a conversation. A container keeps content too when its
	// tool reaches it (ResolvedRequest.keeps).
	Keeps bool
	// Held names the first field whose earlier conversation the provider holds and the gateway
	// never reads: previous_response_id or conversation. Its size is unknown, and it can hold the
	// calls that the input answers.
	Held string
	// Reads is the path of the first field that names content in one account, which the model
	// reads and no input check can: Held, a container tool's container, files and stored skills, the
	// container of a call that the input sends back while a container tool is listed, which OpenAI
	// runs the next calls in (captures openai/code-interpreter and openai/hosted-shell), an image
	// generation call that the input sends back, which OpenAI reads from the stored reply (capture
	// openai/image-generation-replay), or, when the request reads nothing else, Searched.
	Reads string
	// Image is the path of the first image generation call that the input sends back, such as input[1].
	Image string
	// Searched is the path of the first store that a search reads, such as tools[0].vector_store_ids
	// of a file search, or tools[0].datastore or tools[0].engine of Agent Search. The model answers
	// from documents there, which the gateway never reads.
	Searched string
	// Container is the path of the first container tool, such as tools[1]. The provider bills a
	// container to the account by its time, which no reply reports, so only the account's owner
	// pays for it.
	Container string
	// Network is the path of the first thing that can let a container's code reach the network:
	// a network policy that allows domains, or a container that the request names or sends back,
	// which keeps the network policy that it was made with and that the gateway never sees.
	Network string
	// claude is the container of Anthropic's that the request asks for.
	claude claudeContainer
	// Tunnel is the path of the first remote MCP server that the request names by tunnel_id.
	// OpenAI reaches a server through a tunnel only for the organizations that its owner chose,
	// so, as with content in one account, routing must not choose between credentials.
	Tunnel string
}

// claudeContainer is the container in which Claude's code goes on, or into which Anthropic copies skills
// (https://platform.claude.com/docs/en/build-with-claude/skills-guide). A Messages request names it in container, and a
// Responses request in its code interpreter. No network reaches such a container.
type claudeContainer struct {
	// sent is the container as the client wrote it, which Anthropic gets.
	sent json.RawMessage
	// path is the place of the first thing that one account holds, an earlier container or a skill of its own, or empty.
	path string
}

// readClaudeContainer reads the container of a Messages request, or none from one that names neither a container nor a
// skill.
func readClaudeContainer(sent json.RawMessage) claudeContainer {
	container := claudeContainer{sent: sent}
	options, _ := rawObjectValue(sent)
	switch {
	case rawStringValue(sent) != "":
		container.path = containerField
	case rawStringValue(options["id"]) != "":
		container.path = containerField + ".id"
	case rawArrayLen(options["skills"]) == 0:
		return claudeContainer{}
	default:
		// Every account has Anthropic's own skills.
		for index, entry := range rawjson.Items(options["skills"]) {
			if skill, _ := rawObjectValue(entry); rawStringValue(skill["type"]) != "anthropic" {
				container.path = fmt.Sprintf("%s.skills[%d]", containerField, index)
				break
			}
		}
	}
	return container
}

// claudeContainerID starts the ID of each container of Anthropic's. OpenAI's start with cntr_.
const claudeContainerID = "container_"

// vectorStoresField, containerField and imageCallField name the vector stores of a file search, a container and
// an earlier image in ProviderState.Fields.
const (
	vectorStoresField = "vector_store_ids"
	containerField    = "container"
	imageCallField    = "image_generation_call"
)

// readProviderState reads what a request keeps or reads at its provider, after planning has
// dropped the fields that are null and continuation IDs that are empty. Chat Completions has only
// store. The interface's checks refuse a value of the wrong type.
func readProviderState(route Route, raw map[string]json.RawMessage) ProviderState {
	var state ProviderState
	var held []string
	if route == RouteResponses {
		for _, name := range [...]string{"previous_response_id", "conversation"} {
			if _, ok := raw[name]; ok {
				held = append(held, name)
			}
		}
	}
	store, set := raw["store"]
	state.Store = rawJSONTrue(store) || !set && len(held) > 0
	if state.Store {
		state.Fields = append(state.Fields, "store")
	}
	state.Fields = append(state.Fields, held...)
	if len(held) > 0 {
		state.Held, state.Reads = held[0], held[0]
	}
	if route == RouteResponses {
		vectorStores, dataStores := false, false
		tools, _ := rawjson.Array(raw["tools"])
		for index, rawTool := range tools {
			tool, err := rawjson.Object(rawTool)
			if err != nil {
				continue
			}
			path := fmt.Sprintf("tools[%d]", index)
			switch hosted, _ := HostedToolOf(tool); hosted {
			case HostedToolFileSearch:
				vectorStores = true
				state.Searched = cmp.Or(state.Searched, path+".vector_store_ids")
			case HostedToolVertexAISearch:
				dataStores = true
				store := path + ".datastore"
				if _, ok := tool["engine"]; ok {
					store = path + ".engine"
				}
				state.Searched = cmp.Or(state.Searched, store)
			case HostedToolMCP:
				if state.Tunnel == "" && rawStringValue(tool["tunnel_id"]) != "" {
					state.Tunnel = path + ".tunnel_id"
				}
			case HostedToolCodeInterpreter, HostedToolShell:
				if state.Container == "" {
					state.Container = path
				}
				named, read := containerRead(tool, path)
				state.read(read)
				if id := rawStringValue(tool["container"]); state.claude.sent == nil && strings.HasPrefix(id, claudeContainerID) {
					state.claude = claudeContainer{tool["container"], named}
				}
				if state.Network == "" {
					state.Network = named
				}
				if state.Network == "" {
					state.Network = networkAllowed(tool, path)
				}
			}
		}
		if vectorStores {
			state.Fields = append(state.Fields, vectorStoresField)
		}
		if state.Container != "" {
			state.Fields = append(state.Fields, containerField)
			replayed := replayedContainer(raw["input"])
			state.read(replayed)
			if state.Network == "" {
				state.Network = replayed
			}
		}
		// Only a Messages request has a container beside its tools.
		if sent := raw[containerField]; rawJSONValueSet(sent) {
			state.claude = readClaudeContainer(sent)
			if state.Container == "" && state.claude.path != "" {
				state.Fields = append(state.Fields, containerField)
			}
			state.read(state.claude.path)
		}
		if state.Image = replayedImageCall(raw["input"]); state.Image != "" {
			state.Fields = append(state.Fields, imageCallField)
			state.read(state.Image)
		}
		if dataStores {
			state.Fields = append(state.Fields, string(HostedToolVertexAISearch))
		}
		state.read(state.Searched)
	}
	state.Keeps = state.Store || slices.Contains(held, "conversation")
	return state
}

// read records path, unless it is empty or an earlier field names content in one account.
func (s *ProviderState) read(path string) {
	if s.Reads == "" {
		s.Reads = path
	}
}

// containerOptions returns a container tool's container options and their path: code
// interpreter's container, or a hosted shell's environment.
func containerOptions(tool map[string]json.RawMessage, path string) (json.RawMessage, string) {
	if hosted, _ := HostedToolOf(tool); hosted == HostedToolShell {
		return tool["environment"], path + ".environment"
	}
	return tool["container"], path + ".container"
}

// containerRead returns the path of the container that a container tool names, code interpreter's
// by its ID or a hosted shell's by reference, and the path of the first thing in its account that
// the tool names: that container, the files that the tool mounts, or a skill that a hosted shell
// loads from the account. Either is "" when the tool names none.
func containerRead(tool map[string]json.RawMessage, path string) (named, read string) {
	options, place := containerOptions(tool, path)
	if rawStringValue(options) != "" {
		return place, place
	}
	object, _ := rawObjectValue(options)
	if rawStringValue(object["container_id"]) != "" {
		return place + ".container_id", place + ".container_id"
	}
	if files, _ := rawjson.Array(object["file_ids"]); len(files) > 0 {
		return "", place + ".file_ids"
	}
	skills, _ := rawjson.Array(object["skills"])
	for index, rawSkill := range skills {
		if skill, _ := rawObjectValue(rawSkill); rawStringValue(skill["type"]) == "skill_reference" {
			return "", fmt.Sprintf("%s.skills[%d]", place, index)
		}
	}
	return "", ""
}

// networkAllowed returns the path of a container tool's network policy when it allows domains, or
// "". A container that the request makes reaches no network otherwise.
func networkAllowed(tool map[string]json.RawMessage, path string) string {
	options, place := containerOptions(tool, path)
	object, _ := rawObjectValue(options)
	policy, _ := rawObjectValue(object["network_policy"])
	if kind := rawStringValue(policy["type"]); kind != "" && kind != "disabled" {
		return place + ".network_policy"
	}
	return ""
}

// replayedContainer is the path of the container that the input's first call of OpenAI's code interpreter
// or of a hosted shell names, or "". A run of Claude's goes to OpenAI as a note (callAsText).
func replayedContainer(input json.RawMessage) string {
	if !bytes.Contains(input, []byte("container_id")) {
		return ""
	}
	items, _ := rawjson.Array(input)
	for index, rawItem := range items {
		item, _ := rawObjectValue(rawItem)
		switch rawStringValue(item["type"]) {
		case "code_interpreter_call":
			if id := rawStringValue(item["container_id"]); id != "" && !strings.HasPrefix(id, claudeContainerID) {
				return fmt.Sprintf("input[%d].container_id", index)
			}
		case "shell_call":
			if environment, _ := rawObjectValue(item["environment"]); rawStringValue(environment["container_id"]) != "" {
				return fmt.Sprintf("input[%d].environment.container_id", index)
			}
		}
	}
	return ""
}

// replayedImageCall is the path of the input's first image generation call that names an image by
// its ID, or "". Planning has reduced each such call to its type and ID (keepImageCallIDs).
func replayedImageCall(input json.RawMessage) string {
	if !bytes.Contains(input, []byte("image_generation_call")) {
		return ""
	}
	items, _ := rawjson.Array(input)
	for index, rawItem := range items {
		if item, _ := rawObjectValue(rawItem); rawStringValue(item["type"]) == "image_generation_call" && rawStringValue(item["id"]) != "" {
			return fmt.Sprintf("input[%d]", index)
		}
	}
	return ""
}

// field names the field that a refusal names: the content that the request reads, store, or the
// container tool. It names a searched store only when nothing else keeps or reads state, because
// Gemini, which searches its own, takes none of the others.
func (s ProviderState) field() string {
	switch {
	case s.Reads != "" && s.Reads != s.Searched:
		return s.Reads
	case s.Container != "" && !s.Store:
		return s.Container
	case s.Store:
		return "store"
	}
	return s.Searched
}

// keepsProviderState reports whether the deployment takes provider state on route: OpenAI's own API
// for every model, and Azure's for OpenAI's models. A deployment that takes the request through
// the translation, or Claude on Azure, takes none.
func (d Deployment) keepsProviderState(provider schemas.ModelProvider, route Route) bool {
	if d.bridges(route) {
		return false
	}
	return provider == schemas.OpenAI || provider == schemas.Azure && d.Upstream.ModelFormat == "OpenAI"
}

// searchedStores are the fields of the stores that a search reads, which Gemini searches itself.
var searchedStores = []string{vectorStoresField, string(HostedToolVertexAISearch)}

// filterProviderState keeps the deployments that take the request's provider state.
func filterProviderState(selections []routingSelection, state ProviderState, route Route) ([]routingSelection, []ruledOut, error) {
	if len(state.Fields) == 0 {
		return selections, nil, nil
	}
	field, needs := state.field(), " needs one of OpenAI's models on OpenAI or Azure, which keep it in your provider account."
	if field != "" && field == state.claude.path {
		what := "a container of Anthropic's"
		if strings.Contains(field, ".skills[") {
			what = "a skill of an Anthropic account"
		}
		needs = " names " + what + ", which only a Claude model that Anthropic runs can use."
	}
	refusal := providerStateRefusal(field, field+needs)
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		if _, takes := state.on(selection.provider, *selection.deployment, route); takes {
			kept = append(kept, selection)
			continue
		}
		removed = append(removed, ruledOut{selection, refusal})
	}
	if len(kept) == 0 {
		return nil, removed, refusal
	}
	return kept, removed, nil
}

// at is the state that the request keeps or reads at a deployment that takes it (on).
func (s ProviderState) at(provider schemas.ModelProvider, d Deployment, route Route) ProviderState {
	state, _ := s.on(provider, d, route)
	return state
}

// on is the state that the request keeps or reads at the deployment, and whether the deployment takes all of
// it. An earlier image goes only to one that keeps provider state (readsHostedCall), so every other reads none.
//
// Gemini runs code in a sandbox that lasts for the request, and Claude in a container whose offer states what
// Anthropic keeps, so a container that the request makes is no state of the account there. Neither gets a tool whose
// container has files, a network or another provider's ID (toolWire.holdsContainer), and neither goes on in the
// container of a run that the input sends back. So of what a request reads, only the stores that Gemini searches and
// the container that a request names for Claude remain.
func (s ProviderState) on(provider schemas.ModelProvider, d Deployment, route Route) (ProviderState, bool) {
	_, runsCode := d.HostedTools[HostedToolCodeInterpreter]
	runsCode = runsCode && d.UsesClaudeWire()
	if s.claude.path != "" && !runsCode {
		return s, false
	}
	if d.keepsProviderState(provider, route) {
		if provider == schemas.Azure {
			// Azure gives no container a network, and refuses a policy that asks for one (capture
			// azure/code-interpreter).
			s.Network = ""
		}
		return s, true
	}
	if s.Image != "" {
		s.Fields = slices.DeleteFunc(slices.Clone(s.Fields), func(field string) bool { return field == imageCallField })
		if s.Reads == s.Image {
			s.Reads = s.Searched
		}
		s.Image = ""
	}
	if len(s.Fields) == 0 {
		return s, true
	}
	gemini := d.runsGemini()
	if !gemini && !runsCode {
		return s, false
	}
	on := ProviderState{Tunnel: s.Tunnel}
	for _, field := range s.Fields {
		switch {
		case field == containerField:
		case gemini && slices.Contains(searchedStores, field):
			on.Fields, on.Reads, on.Searched = append(on.Fields, field), s.Searched, s.Searched
		default:
			return s, false
		}
	}
	if on.claude = s.claude; s.claude.path != "" {
		on.Fields, on.Reads = []string{containerField}, s.claude.path
	}
	return on, true
}

// ProviderStateUnsupported is the code of a request whose provider state no pair can take.
const ProviderStateUnsupported = "provider_state_unsupported"

// providerStateRefusal refuses field for reason and says how the request does without it.
func providerStateRefusal(field, reason string) APIError {
	fix := "Send the whole conversation in input."
	switch {
	case field == "store":
		fix = "Omit store or set it to false."
	case strings.HasPrefix(field, containerField+".skills["):
		fix = "Remove the skill."
	case strings.HasPrefix(field, containerField):
		fix = "Omit it to run code in a new container."
	case strings.HasPrefix(field, "tools[") && strings.HasSuffix(field, ".container"):
		fix = `Set it to {"type":"auto"} to run code in a new container.`
	case strings.HasPrefix(field, "tools["):
		fix = "Remove the tool."
	case strings.HasPrefix(field, "input["):
		fix = "Remove the call from input."
	}
	return APIError{StatusCode: http.StatusBadRequest, Code: ProviderStateUnsupported, Type: ErrorTypeInvalidRequest, Param: field, Message: reason + " " + fix}
}

// ManagedRefusal refuses the request's provider state on one of Stogas's credentials, whose
// accounts every organization shares, or is nil for a request that keeps and reads nothing there.
func (s ProviderState) ManagedRefusal() error {
	if len(s.Fields) == 0 {
		return nil
	}
	field := s.field()
	return providerStateRefusal(field, field+" needs your own provider credential, because Stogas's provider accounts keep nothing for a request.")
}

// heldInputCheckRefusal refuses held content where a policy checks every input, since the gateway
// never reads it.
func heldInputCheckRefusal(field, check string) error {
	return providerStateRefusal(field, field+" names content that your provider account holds, which "+check+" cannot check.")
}

// heldStateAccounts refuses a request that names an object in one provider account, which held
// content and a tunnel are, when more than one credential could serve it. Nothing tells which
// credential's account holds the object, so routing must not choose one.
func heldStateAccounts(field, object string, candidates []*ResolvedRequest, credentials map[*ResolvedRequest][]int) error {
	count, fix := credentialSpread(candidates, credentials)
	if count <= 1 {
		return nil
	}
	return APIError{
		StatusCode: http.StatusBadRequest, Code: ProviderStateUnsupported, Type: ErrorTypeInvalidRequest, Param: field,
		Message: fmt.Sprintf("%s names %s, and this request can use %d credentials; %s", field, object, count, fix),
	}
}
