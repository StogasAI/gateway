package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	additionalToolsItem     = string(schemas.ResponsesMessageTypeAdditionalTools)
	configurationUpdateItem = string(schemas.ResponsesMessageTypeConfigurationUpdate)
)

// configurationUpdates are the configuration_update items of a Responses input. Each changes the
// reasoning effort, the format of the reply or both from its place on, and a setting keeps its value
// until a later item changes it. A client sends one because a change of the request's own settings,
// which stand before the conversation, makes the provider read all of it again instead of its
// prompt cache.
//
// The request takes the settings in effect as its own, so that every check, policy, hold and
// deployment reads what the reply runs with. A deployment that takes such a change inside a
// conversation gets the items back in their places, after the request's own settings (place). On any
// other, the reply is the same and only the cache misses. The reply names the request's own settings
// on every deployment, as OpenAI's does (capture openai/configuration-update).
type configurationUpdates struct {
	items []configurationUpdate
	// changed are the settings that some item changes, and ownEffort, ownMaxTokens and ownFormat the
	// request's own values of those.
	changed      updatedSettings
	ownEffort    *string
	ownMaxTokens *int
	ownFormat    json.RawMessage
	// continued reports a reply from which a client can continue without sending the items again
	// (filter).
	continued bool
}

// updatedSettings names settings that a configuration update can change.
type updatedSettings struct{ effort, format bool }

type configurationUpdate struct {
	// path names the item in the client's input, and before counts the other items before it.
	path   string
	before int
	// effort and format are empty where the item leaves the setting.
	effort string
	format json.RawMessage
}

// settingItems are the items that takeSettingItems took out of a client's input: their positions, in
// order, and the path of the one whose format the request takes as its own.
type settingItems struct {
	positions []int
	format    string
	// tools are where the client wrote each tool of the request, when it has those of the items too or goes
	// without a tool that its deployments lack (builtInTools). It is nil while every tool stands in its own place.
	tools []toolSource
	// messages holds the places of a Messages request (messagesPlaces), and is nil for any other.
	messages map[string]string
}

// clientRefusal is a refusal that names the places of the client's own input.
type clientRefusal struct {
	error
	refusal APIError
}

func (e clientRefusal) Error() string { return e.refusal.Message }

func (e clientRefusal) Unwrap() error { return e.error }

func (e clientRefusal) As(target any) bool {
	refusal, ok := target.(*APIError)
	if ok {
		*refusal = e.refusal
	}
	return ok
}

// requestPath matches a path in a request, such as tools[0].tools[1].name.
var requestPath = regexp.MustCompile(`[a-z_]+(?:\[[0-9]+\]|\.[a-z_]+)+`)

// indexedPath matches the start of a path to an input item or a tool.
var indexedPath = regexp.MustCompile(`^(input|tools)\[([0-9]+)\](?:\.tools\[([0-9]+)\])?`)

// source returns where the client wrote a tool of the request.
func (taken settingItems) source(index int) toolSource {
	if index < len(taken.tools) {
		return taken.tools[index]
	}
	return toolSource{toolPlace: toolPlace{item: -1, index: index, member: -1}}
}

// clientPath returns a path that a check names as the client's own request has it. The checks count
// only the input items that takeSettingItems left, count the tools that those items declared among
// the request's and none that the request goes without, and read the format of an update as the
// request's own.
func (taken settingItems) clientPath(path string) string {
	if place, attached := taken.messages[path]; attached {
		return place
	}
	if rest, ok := strings.CutPrefix(path, "text.format"); ok && taken.format != "" {
		return taken.format + rest
	}
	match := indexedPath.FindStringSubmatchIndex(path)
	if match == nil {
		return path
	}
	index, _ := strconv.Atoi(path[match[4]:match[5]])
	if path[:match[3]] == "input" {
		for _, position := range taken.positions {
			if position <= index {
				index++
			}
		}
		return "input[" + strconv.Itoa(index) + path[match[5]:]
	}
	source := taken.source(index)
	place, rest := source.toolPlace, path[match[5]+1:]
	if match[6] >= 0 {
		member, _ := strconv.Atoi(path[match[6]:match[7]])
		place, rest = source.memberPlace(member), path[match[1]:]
	}
	path = place.path() + rest
	if taken.messages != nil {
		return strings.NewReplacer("[", ".", "]", "").Replace(path)
	}
	return path
}

// clientError returns an error of a check as its client reads it: with the places that it names as
// the client sent them, and with the field that its message starts with as its param.
func (taken settingItems) clientError(err error, fields map[string]json.RawMessage) error {
	var refusal APIError
	if errors.As(err, new(clientRefusal)) || !errors.As(err, &refusal) {
		return err
	}
	message, param := refusal.Message, refusal.Param
	if len(taken.positions) > 0 || taken.tools != nil || taken.messages != nil {
		message, param = requestPath.ReplaceAllStringFunc(message, taken.clientPath), taken.clientPath(param)
	}
	if param == "" && refusal.StatusCode == http.StatusBadRequest {
		param = refusedField(message, fields)
	}
	if message == refusal.Message && param == refusal.Param {
		return err
	}
	refusal.Message, refusal.Param = message, param
	return clientRefusal{err, refusal}
}

// refusedField returns the field that a refusal starts with, such as tools[0].name, or "" where the
// text starts with a word that is none of the request's fields.
func refusedField(message string, fields map[string]json.RawMessage) string {
	path, _, _ := strings.Cut(message, " ")
	path = strings.TrimSuffix(path, ":")
	name := path[:strings.IndexAny(path+".", ".[")]
	if _, sent := fields[name]; !sent && message != name+" is required" {
		return ""
	}
	return path
}

// ItemError returns an error of a check that names the places of the client's input already.
func ItemError(err error) error {
	var refusal APIError
	if !errors.As(err, &refusal) {
		return err
	}
	return clientRefusal{err, refusal}
}

// ClientError returns an error of the request's checks as its client reads it (settingItems).
func (r *ResolvedRequest) ClientError(err error) error {
	if r == nil || err == nil {
		return err
	}
	return r.settingItems.clientError(err, r.RawBody())
}

// takeSettingItems takes the items out of a Responses input that change the request instead of
// adding to its conversation: the tools of an additional_tools item join the top-level ones, and
// applyConfigurationUpdates reads the configuration updates once the request's own settings have
// passed their checks.
func takeSettingItems(rawData map[string]json.RawMessage) ([]configurationUpdate, settingItems, error) {
	raw := rawData["input"]
	if !bytes.Contains(raw, []byte(additionalToolsItem)) && !bytes.Contains(raw, []byte(configurationUpdateItem)) {
		return nil, settingItems{}, nil
	}
	items, err := rawjson.Array(raw)
	if err != nil {
		return nil, settingItems{}, nil
	}
	kept := make([]json.RawMessage, 0, len(items))
	var (
		declared []declaredTool
		updates  []configurationUpdate
		taken    settingItems
	)
	for index, itemRaw := range items {
		kind := ""
		item, err := rawjson.Object(itemRaw)
		if err == nil {
			kind = rawStringValue(item["type"])
		}
		path := func() string { return "input[" + strconv.Itoa(index) + "]" }
		switch kind {
		case additionalToolsItem:
			// The item's role, which OpenAI requires to be developer, selects nothing once the tools are
			// top-level ones.
			tools, err := rawjson.Array(item["tools"])
			if err != nil {
				return nil, settingItems{}, invalidField(path() + ".tools")
			}
			for position, tool := range tools {
				declared = append(declared, declaredTool{raw: tool, place: toolPlace{item: index, index: position, member: -1}})
			}
			taken.positions = append(taken.positions, index)
		case configurationUpdateItem:
			update, err := configurationUpdateOf(item, path())
			if err != nil {
				return nil, settingItems{}, err
			}
			update.before = len(kept)
			if update.format != nil {
				taken.format = path() + ".text.format"
			}
			updates, taken.positions = append(updates, update), append(taken.positions, index)
		default:
			kept = append(kept, itemRaw)
		}
	}
	switch len(kept) {
	case len(items):
		return nil, settingItems{}, nil
	case 0:
		return nil, settingItems{}, invalidInputItem("input", "input must contain at least one item besides "+additionalToolsItem+" and "+configurationUpdateItem)
	}
	rawData["input"] = joinRawArray(kept)
	taken.tools, err = addDeclaredTools(rawData, declared)
	return updates, taken, err
}

// configurationUpdateOf reads a configuration_update item. Its ID, which a reply gives it, selects
// nothing.
func configurationUpdateOf(item map[string]json.RawMessage, path string) (configurationUpdate, error) {
	update := configurationUpdate{path: path}
	reasoning, ok := rawObjectValue(item["reasoning"])
	if !ok && rawJSONValueSet(item["reasoning"]) {
		return update, invalidField(path + ".reasoning")
	}
	if effort := reasoning["effort"]; rawJSONValueSet(effort) {
		update.effort = rawStringValue(effort)
		if err := checkReasoningEffort(update.effort, path+".reasoning.effort"); err != nil {
			return update, err
		}
	}
	text, ok := rawObjectValue(item["text"])
	if !ok && rawJSONValueSet(item["text"]) {
		return update, invalidField(path + ".text")
	}
	if format := text["format"]; rawJSONValueSet(format) {
		if _, ok := rawObjectValue(format); !ok {
			return update, invalidField(path + ".text.format")
		}
		update.format = format
	}
	if update.effort == "" && update.format == nil {
		return update, invalidInputItem(path, path+" must set reasoning.effort or text.format")
	}
	return update, nil
}

// applyConfigurationUpdates gives the request the settings that its updates leave in effect. The
// request's own values must be valid too, whichever deployment serves it.
func applyConfigurationUpdates(rawData map[string]json.RawMessage, items []configurationUpdate) (*configurationUpdates, error) {
	if len(items) == 0 {
		return nil, nil
	}
	updates := &configurationUpdates{items: items}
	effort, format := "", json.RawMessage(nil)
	for _, item := range items {
		effort = cmp.Or(item.effort, effort)
		if item.format != nil {
			format = item.format
		}
	}
	if effort != "" {
		if err := updates.applyEffort(rawData, effort); err != nil {
			return nil, err
		}
	}
	// The check of text names one that is no object.
	if text, ok := rawObjectValue(rawData["text"]); format != nil && (ok || len(rawData["text"]) == 0) {
		updates.changed.format = true
		if rawJSONValueSet(text["format"]) {
			updates.ownFormat = text["format"]
		}
		if text == nil {
			text = make(map[string]json.RawMessage, 1)
		}
		text["format"] = format
		// Text is every provider's default, which some refuse to read as a format.
		if rawJSONTextFormat(format) {
			delete(text, "format")
		}
		if err := setRawObject(rawData, "text", text); err != nil {
			return nil, err
		}
	}
	return updates, nil
}

func (u *configurationUpdates) applyEffort(rawData map[string]json.RawMessage, effort string) error {
	reasoning, ok := rawObjectValue(rawData["reasoning"])
	if !ok && len(rawData["reasoning"]) > 0 {
		return invalidField("reasoning")
	}
	u.changed.effort = true
	for _, raw := range []json.RawMessage{reasoning["effort"], rawData["reasoning.effort"]} {
		if own := rawStringValue(raw); own != "" {
			if err := checkReasoningEffort(own, "reasoning.effort"); err != nil {
				return err
			}
			u.ownEffort = &own
		}
	}
	if budget, set := rawIntValue(reasoning["max_tokens"]); set {
		u.ownMaxTokens = &budget
	}
	if err := validateReasoningMaxTokens(u.ownEffort, nil, u.ownMaxTokens); err != nil {
		return err
	}
	if reasoning == nil {
		reasoning = make(map[string]json.RawMessage, 1)
	}
	reasoning["effort"] = json.RawMessage(strconv.Quote(effort))
	delete(reasoning, "max_tokens")
	delete(rawData, "reasoning.effort")
	return setRawObject(rawData, "reasoning", reasoning)
}

// setRawObject encodes an object as a field of the request, or leaves the field out when nothing is
// in it.
func setRawObject(rawData map[string]json.RawMessage, field string, object map[string]json.RawMessage) error {
	if len(object) == 0 {
		delete(rawData, field)
		return nil
	}
	encoded, err := sonic.Marshal(object)
	if err != nil {
		return ErrInvalidJSON
	}
	rawData[field] = encoded
	return nil
}

// stay reports which settings of the updates the deployment takes inside the conversation. read says
// that a plugin reads the request, whose fields hold the format in effect alone.
//
// OpenAI's models take the items on the Responses APIs of OpenAI and Azure from GPT-5.6 on, the
// first with explicit prompt caching, but not in pro mode or with automatic truncation. Their
// formats are text or a JSON schema, and Azure takes none (capture openai/configuration-update).
//
// Claude's newer models take an effort as a message (place), and refuse another one while thinking
// is off (capture anthropic/message-effort). A request that turns thinking off therefore never gets
// one: Claude checks each thinking block against the messages before it, so an update must have the
// same form in every request of its conversation.
func (u *configurationUpdates) stay(selection routingSelection, raw map[string]json.RawMessage, read bool) updatedSettings {
	if u == nil || selection.deployment.bridges(RouteResponses) {
		return updatedSettings{}
	}
	deployment, stay := *selection.deployment, u.changed
	switch {
	case deployment.servesOpenAIModel(selection.provider, RouteResponses):
		if !deployment.Capabilities.ExplicitPromptCaching || len(deployment.ReasoningEfforts) == 0 ||
			deployment.Upstream.ReasoningMode != "" || rawStringValue(raw["truncation"]) == "auto" {
			return updatedSettings{}
		}
		stay.format = stay.format && selection.provider == schemas.OpenAI && !read &&
			!slices.ContainsFunc(u.formats(), func(format UpdatedFormat) bool {
				object, _ := rawObjectValue(format.Raw)
				kind := rawStringValue(object["type"])
				return kind != "text" && kind != "json_schema"
			})
	case deployment.UsesClaudeWire(selection.provider) && deployment.takesMessageEffort():
		if u.ownEffort != nil && *u.ownEffort == "none" && deployment.Reasoning == "optional" {
			return updatedSettings{}
		}
		stay.format = false
	default:
		return updatedSettings{}
	}
	return stay
}

// UpdatedFormat is a reply format that a configuration update sets or replaces, with its path in the
// client's request.
type UpdatedFormat struct {
	Path string
	Raw  json.RawMessage
}

// formats lists the formats that the updates set, after the request's own.
func (u *configurationUpdates) formats() []UpdatedFormat {
	var formats []UpdatedFormat
	if u.ownFormat != nil {
		formats = append(formats, UpdatedFormat{Path: "text.format", Raw: u.ownFormat})
	}
	for _, item := range u.items {
		if item.format != nil {
			formats = append(formats, UpdatedFormat{Path: item.path + ".text.format", Raw: item.format})
		}
	}
	return formats
}

// UpdatedFormats lists the formats that the request's configuration updates set and replace. Its
// text field holds only the last.
func (r *ResolvedRequest) UpdatedFormats() []UpdatedFormat {
	if r == nil || r.updates == nil {
		return nil
	}
	return r.updates.formats()
}

// filter leaves out the deployments that would lose an update. A client continues from OpenAI's
// automatic compaction or from what its provider account stores without sending again what came
// before, so an update that did not stay in the input would end with the reply.
func (u *configurationUpdates) filter(selections []routingSelection, raw map[string]json.RawMessage, state ProviderState) ([]routingSelection, []ruledOut, error) {
	if u == nil {
		return selections, nil, nil
	}
	u.continued = compactsAtThreshold(raw) || state.Keeps
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		if err := u.refusal(u.stay(selection, raw, false)); err != nil {
			removed = append(removed, ruledOut{selection, err})
			continue
		}
		kept = append(kept, selection)
	}
	if len(kept) == 0 {
		return nil, removed, removed[0].err
	}
	return kept, removed, nil
}

// refusal refuses a request on a deployment that would lose an update.
func (u *configurationUpdates) refusal(stay updatedSettings) error {
	if u == nil || !u.continued || stay == u.changed {
		return nil
	}
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Param: "input",
		Message: "The selected deployment cannot keep configuration_update items in place, so a request that continues from this reply would lose their settings. Set them at the top of the request instead."}
}

// hold counts what the provider reads of the updates that stay beside the request's fields: each
// item, and the formats that the one in effect replaced.
func (u *configurationUpdates) hold(stay updatedSettings, stats *inputHoldStats) {
	if stay == (updatedSettings{}) {
		return
	}
	stats.Messages += len(u.items)
	if stay.format {
		formats := u.formats()
		for _, format := range formats[:len(formats)-1] {
			appendCompactJSONText(format.Raw, stats)
		}
	}
}

// place puts the updates back into the pair's typed input as its deployment takes them, with the
// settings that stay there. ToBifrost then sends the request's own settings at its top.
func (u *configurationUpdates) place(r *ResolvedRequest, request *openaiprovider.OpenAIResponsesRequest, stay updatedSettings) (err error) {
	r.updates = u
	if stay == (updatedSettings{}) {
		return nil
	}
	input := request.Input.OpenAIResponsesRequestInputArray
	placed := make([]schemas.ResponsesMessage, 0, len(input)+len(u.items))
	taken := 0
	for _, update := range u.items {
		if !stay.effort {
			update.effort = ""
		}
		if !stay.format {
			update.format = nil
		}
		if update.effort == "" && update.format == nil {
			continue
		}
		item, err := r.configurationItem(update)
		if err != nil {
			return err
		}
		placed = append(append(placed, input[taken:update.before]...), item)
		taken = update.before
	}
	request.Input.OpenAIResponsesRequestInputArray = append(placed, input[taken:]...)
	if r.UsesClaudeWire() {
		// The reply thinks, whatever the update asks for (configurationItem).
		request.Reasoning.Effort = new(r.Deployment.NearestReasoningEffort(*request.Reasoning.Effort))
	}
	if r.ownSettings, err = u.own(stay); err != nil {
		return err
	}
	return normalizeResponsesReasoning(r.ownSettings.reasoning, false, r.Deployment, r.outputTokenLimit)
}

// configurationItem is an update as the pair's deployment takes it, with one of its own efforts:
// OpenAI's item, or for Claude a system message without content. A message cannot turn Claude's
// thinking off, so none is the lowest effort there.
func (r *ResolvedRequest) configurationItem(update configurationUpdate) (item schemas.ResponsesMessage, err error) {
	if r.UsesClaudeWire() {
		item.Type, item.Role = new(schemas.ResponsesMessageTypeMessage), new(schemas.ResponsesInputMessageRoleSystem)
		item.OutputConfig = &schemas.ResponsesMessageOutputConfig{Effort: new(r.Deployment.NearestReasoningEffort(update.effort))}
		return item, nil
	}
	encoded := []byte(`{"type":"` + configurationUpdateItem + `"`)
	if update.effort != "" {
		selected, err := normalizeReasoningEffort(update.effort, r.Deployment, r.outputTokenLimit)
		if err != nil {
			return item, err
		}
		encoded = append(encoded, `,"reasoning":{"effort":"`+*selected.Effort+`"}`...)
	}
	if update.format != nil {
		encoded = append(append(append(encoded, `,"text":{"format":`...), update.format...), '}')
	}
	if item.UnmarshalJSON(append(encoded, '}')) != nil {
		return item, ErrInvalidJSON
	}
	return item, nil
}

// ownSettings are a request's own values of the settings that its updates change, nil for a setting
// that none changes.
type ownSettings struct {
	reasoning *schemas.ResponsesParametersReasoning
	text      *schemas.ResponsesTextConfig
}

// own returns the request's own values of the settings that stay names.
func (u *configurationUpdates) own(stay updatedSettings) (*ownSettings, error) {
	own := &ownSettings{}
	if stay.effort {
		own.reasoning = &schemas.ResponsesParametersReasoning{Effort: u.ownEffort, MaxTokens: u.ownMaxTokens}
	}
	if stay.format {
		own.text = &schemas.ResponsesTextConfig{}
		if u.ownFormat != nil && sonic.Unmarshal(u.ownFormat, &own.text.Format) != nil {
			return nil, invalidField("text.format")
		}
	}
	return own, nil
}

// replace returns the reasoning and text of a request with its own settings instead of those in
// effect. A control without any setting is none.
func (s *ownSettings) replace(reasoning *schemas.ResponsesParametersReasoning, text *schemas.ResponsesTextConfig) (*schemas.ResponsesParametersReasoning, *schemas.ResponsesTextConfig) {
	if s != nil && s.reasoning != nil {
		own := schemas.ResponsesParametersReasoning{}
		if reasoning != nil {
			own = *reasoning
		}
		own.Effort, own.MaxTokens = s.reasoning.Effort, s.reasoning.MaxTokens
		if reasoning = &own; own == (schemas.ResponsesParametersReasoning{}) {
			reasoning = nil
		}
	}
	if s != nil && s.text != nil {
		own := schemas.ResponsesTextConfig{}
		if text != nil {
			own = *text
		}
		own.Format = s.text.Format
		if text = &own; own == (schemas.ResponsesTextConfig{}) {
			text = nil
		}
	}
	return reasoning, text
}

// OwnSettings returns the reasoning and text of the request as the client set them at its top, given
// those that its configuration updates left in effect.
func (r *ResolvedRequest) OwnSettings(reasoning *schemas.ResponsesParametersReasoning, text *schemas.ResponsesTextConfig) (*schemas.ResponsesParametersReasoning, *schemas.ResponsesTextConfig, error) {
	if r == nil || r.updates == nil {
		return reasoning, text, nil
	}
	own, err := r.updates.own(r.updates.changed)
	if err != nil {
		return nil, nil, err
	}
	reasoning, text = own.replace(reasoning, text)
	return reasoning, text, nil
}

// SettingsInEffect returns the parameters of the pair's provider request with the effort and format
// that its reply runs with, which an item of the input can set: a configuration update, or a system
// message of Claude's.
func (r *ResolvedRequest) SettingsInEffect(request *schemas.BifrostResponsesRequest) *schemas.ResponsesParameters {
	effort := schemas.PerMessageEffortInEffect(request.Input)
	placed := r.ownSettings != nil && r.responses != nil && !r.UsesClaudeWire()
	if effort == "" && !placed || request.Params == nil {
		return request.Params
	}
	params := *request.Params
	if placed {
		params.Reasoning, params.Text = r.responses.Reasoning, r.responses.Text
		return &params
	}
	reasoning := schemas.ResponsesParametersReasoning{}
	if params.Reasoning != nil {
		reasoning = *params.Reasoning
	}
	reasoning.Effort, params.Reasoning = &effort, &reasoning
	return &params
}

// withoutItems keeps what the reply needs of the updates once the input is released, in memory of
// its own.
func (u *configurationUpdates) withoutItems() *configurationUpdates {
	if u == nil {
		return nil
	}
	kept := *u
	kept.items, kept.ownFormat = nil, bytes.Clone(u.ownFormat)
	return &kept
}
