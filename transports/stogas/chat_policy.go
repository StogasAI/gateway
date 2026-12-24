package stogas

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	maxPromptCacheKeyBytes   = 256
	maxPortableStopSequences = 16
	maxStopSequenceBytes     = 1024
)

func validateCommonChatCompletionPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteChat {
		return nil
	}
	raw := state.Resolution.RawBody()
	if len(raw) == 0 {
		return invalidRequest("Invalid chat completion request")
	}
	if _, ok := raw["messages"]; !ok {
		return invalidRequest("messages is required")
	}
	for _, name := range catalog.ChatRefusedFields {
		if _, ok := raw[name]; ok {
			return unsupportedParameterError(name)
		}
	}
	if !state.PreparedCredential.UsesBYOK() {
		if err := state.Resolution.ProviderState().ManagedRefusal(); err != nil {
			return err
		}
	}
	if err := validateJSONBool(raw, "store"); err != nil {
		return err
	}
	if err := validateJSONBool(raw, "stream"); err != nil {
		return err
	}
	if err := validateJSONBool(raw, "parallel_tool_calls"); err != nil {
		return err
	}
	if err := validatePromptCacheKey(raw["prompt_cache_key"]); err != nil {
		return err
	}
	if err := validateStreamOptions(raw, true, false); err != nil {
		return err
	}
	if err := validateNumber(raw, "temperature"); err != nil {
		return err
	}
	if err := validateNumber(raw, "top_p"); err != nil {
		return err
	}
	if err := validateChatStop(raw["stop"]); err != nil {
		return err
	}
	if err := validateChatResponseFormat(raw["response_format"]); err != nil {
		return err
	}
	if err := validateInteger(raw, "max_completion_tokens"); err != nil {
		return err
	}
	if err := validateInteger(raw, "max_tokens"); err != nil {
		return err
	}
	metadata, err := parseMetadata(raw["metadata"], state.MetadataHeader)
	if err != nil {
		return err
	}
	state.Metadata = metadata
	if state.Labels, err = parseLabels(raw["labels"]); err != nil {
		return err
	}
	if err := validateModalities(raw["modalities"]); err != nil {
		return err
	}
	if err := validateN(raw["n"]); err != nil {
		return err
	}
	if err := validateChatMessagesTextOnly(state, raw["messages"]); err != nil {
		return err
	}
	return nil
}

type chatToolRef struct {
	kind string
	name string
}

func invalidRequest(message string) error {
	return catalog.APIError{StatusCode: http.StatusBadRequest, Type: catalog.ErrorTypeInvalidRequest, Message: message}
}

// atField gives a refusal the field that it is about, for one whose message does not name it.
func atField(err error, path string) error {
	var refusal catalog.APIError
	if !errors.As(err, &refusal) || refusal.Param != "" {
		return err
	}
	refusal.Param = path
	return refusal
}

func unsupportedParameterError(name string) error {
	switch name {
	case "fallbacks":
		return invalidRequest("Fallbacks are not supported")
	case "speed":
		return invalidRequest(`speed is not supported; use service_tier "fast"`)
	case "inference_geo":
		return invalidRequest("inference_geo is not supported; use a regional deployment ID or a routing filter")
	case "prompt":
		return invalidRequest("prompt is not supported; send the prompt text in instructions and input")
	case "moderation":
		// Dropping it as unknown would answer a request that asked to be blocked.
		return invalidRequest("moderation is not supported; no request or response is moderated")
	}
	if hint, ok := otherEndpointParameters[name]; ok {
		return invalidRequest(name + " is " + hint)
	}
	return invalidRequest(name + " is not supported")
}

// otherEndpointParameters names the controls that Chat Completions and
// Responses spell differently. Dropping them as unknown would silently lose
// an output limit, a system prompt or an output format, so each gets 400 with
// the name this endpoint uses.
var otherEndpointParameters = map[string]string{
	"instructions":          "a Responses field; use a system or developer message",
	"max_completion_tokens": "a Chat Completions field; use max_output_tokens",
	"max_output_tokens":     "a Responses field; use max_completion_tokens",
	"max_tokens":            "a Chat Completions field; use max_output_tokens",
	"reasoning_effort":      "a Chat Completions field; use reasoning.effort",
	"reasoning_max_tokens":  "a Chat Completions field; use reasoning.max_tokens",
	"response_format":       "a Chat Completions field; use text.format",
	"text":                  "a Responses field; use response_format and verbosity",
	"verbosity":             "a Chat Completions field; use text.verbosity",
	"web_search_options":    "a Chat Completions field; use a web_search tool",
}

func validateNumber(raw map[string]json.RawMessage, name string) error {
	valueRaw, ok := raw[name]
	if !ok {
		return nil
	}
	var value float64
	if err := sonic.Unmarshal(valueRaw, &value); err != nil {
		return invalidRequest(name + " must be a number")
	}
	return nil
}

func validateChatStop(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil {
		return invalidRequest("stop must be a string or array of strings")
	}
	return validateStopSequenceValues(values, "stop", maxPortableStopSequences, "stop sequences must be non-empty strings")
}

func validateStopSequenceArray(raw json.RawMessage, path string, maxItems int) error {
	values, err := validateStringArray(raw, path, maxItems)
	if err != nil {
		return err
	}
	return validateStopSequenceValues(values, path, maxItems, path+" must contain non-empty strings")
}

func validateStopSequenceValues(values []string, path string, maxItems int, emptyMessage string) error {
	if maxItems > 0 && len(values) > maxItems {
		return invalidRequest(path + " contains too many items")
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			return invalidRequest(emptyMessage)
		}
		if len(value) > maxStopSequenceBytes {
			return invalidRequest(path + " values must not exceed 1024 bytes")
		}
		if strings.ContainsRune(value, '\x00') {
			return invalidRequest(path + " values must not contain NUL")
		}
		if _, duplicate := seen[value]; duplicate {
			return invalidRequest(path + " must not contain duplicate values")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validateStringArray(raw json.RawMessage, path string, maxItems int) ([]string, error) {
	if !rawJSONValueSet(raw) {
		return nil, nil
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil {
		return nil, invalidRequest(path + " must be an array of strings")
	}
	if maxItems > 0 && len(values) > maxItems {
		return nil, invalidRequest(path + " contains too many items")
	}
	for _, value := range values {
		if value == "" {
			return nil, invalidRequest(path + " must contain non-empty strings")
		}
	}
	return values, nil
}

func validateChatResponseFormat(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	format, ok := rawObject(raw)
	if !ok {
		return invalidRequest("response_format must be an object")
	}
	formatType, ok := rawStringValue(format["type"])
	if !ok {
		return invalidRequest("response_format.type must be a string")
	}
	switch formatType {
	case "text", "json_object":
		if !onlyRawKeys(format, "type") {
			return invalidRequest("response_format type " + formatType + " supports only type")
		}
	case "json_schema":
		if !onlyRawKeys(format, "type", "json_schema") {
			return invalidRequest("response_format type json_schema requires only type and json_schema")
		}
		return validateStructuredOutputDefinition(format["json_schema"], "response_format.json_schema")
	default:
		return invalidRequest("response_format.type must be text, json_object, or json_schema")
	}
	return nil
}

func validateStructuredOutputDefinition(raw json.RawMessage, path string) error {
	definition, ok := rawObject(raw)
	if !ok {
		return invalidRequest(path + " must contain only name, description, schema, and strict")
	}
	return validateStructuredOutputDefinitionMap(definition, path)
}

func validateStructuredOutputDefinitionMap(definition map[string]json.RawMessage, path string) error {
	if !onlyRawKeysOptional(definition, "name", "description", "schema", "strict") {
		return invalidRequest(path + " must contain only name, description, schema, and strict")
	}
	name, err := requiredInputString(definition, "name", path, false)
	if err != nil {
		return err
	}
	if err := validateName(name, path+".name"); err != nil {
		return err
	}
	if description, exists := definition["description"]; exists {
		if _, ok := rawStringValue(description); !ok {
			return invalidRequest(path + ".description must be a string")
		}
	}
	if schema, ok := rawObject(definition["schema"]); !ok || schema == nil {
		return invalidRequest(path + ".schema must be an object")
	}
	if strict, exists := definition["strict"]; exists {
		if err := validateRawJSONBool(strict, path+".strict"); err != nil {
			return err
		}
	}
	return nil
}

func validateChatPrediction(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	prediction, ok := rawObject(raw)
	if !ok || !onlyRawKeys(prediction, "type", "content") {
		return invalidRequest("prediction must contain only type and content")
	}
	if rawString(prediction["type"]) != "content" {
		return invalidRequest("prediction.type must be content")
	}
	if _, ok := rawStringValue(prediction["content"]); ok {
		return nil
	}
	var parts []map[string]json.RawMessage
	if err := sonic.Unmarshal(prediction["content"], &parts); err != nil || len(parts) == 0 {
		return invalidRequest("prediction.content must be a string or non-empty array of text parts")
	}
	for index, part := range parts {
		path := "prediction.content[" + strconv.Itoa(index) + "]"
		if !onlyRawKeys(part, "type", "text") || rawString(part["type"]) != "text" {
			return invalidRequest(path + " must contain only type=text and text")
		}
		if _, ok := rawStringValue(part["text"]); !ok {
			return invalidRequest(path + ".text must be a string")
		}
	}
	return nil
}

func validateInteger(raw map[string]json.RawMessage, name string) error {
	valueRaw, ok := raw[name]
	if !ok {
		return nil
	}
	var value int
	if err := sonic.Unmarshal(valueRaw, &value); err != nil {
		return invalidRequest(name + " must be an integer")
	}
	return nil
}

func validateStreamOptions(raw map[string]json.RawMessage, allowIncludeUsage bool, allowIncludeObfuscation bool) error {
	valueRaw, ok := raw["stream_options"]
	if !ok {
		return nil
	}
	if !rawBool(raw["stream"]) {
		return invalidRequest("stream_options requires stream=true")
	}
	options, ok := rawObject(valueRaw)
	if !ok {
		return invalidRequest("stream_options must be an object")
	}
	for name, rawValue := range options {
		switch name {
		case "include_obfuscation":
			if !allowIncludeObfuscation {
				return invalidRequest("stream_options.include_obfuscation is not supported for Chat Completions")
			}
			if err := validateRawJSONBool(rawValue, "stream_options."+name); err != nil {
				return err
			}
		case "include_usage":
			if !allowIncludeUsage {
				return invalidRequest("stream_options.include_usage is not supported for Responses")
			}
			if err := validateRawJSONBool(rawValue, "stream_options."+name); err != nil {
				return err
			}
		default:
			return invalidRequest("stream_options." + name + " is not supported")
		}
	}
	return nil
}

func validateRawJSONBool(raw json.RawMessage, name string) error {
	var value bool
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return invalidRequest(name + " must be a boolean")
	}
	return nil
}

// MetadataHeader carries metadata for clients that can add headers but not body fields, such as
// coding agents, as Portkey's x-portkey-metadata and Cloudflare's cf-aig-metadata do.
const MetadataHeader = "Stogas-Request-Metadata"

// parseMetadata reads the metadata object that request records keep, from the body and the
// metadata header. A body key replaces the header's, since the body belongs to this one request.
// JSON writes a control character as six bytes, and PostgreSQL's jsonb refuses U+0000, so
// neither keys nor values may contain one.
func parseMetadata(raw json.RawMessage, header []string) (map[string]string, error) {
	if len(header) > 1 {
		return nil, invalidRequest(MetadataHeader + " must appear at most once")
	}
	var metadata map[string]any
	if len(header) == 1 {
		if err := sonic.UnmarshalString(header[0], &metadata); err != nil || metadata == nil {
			return nil, invalidRequest(MetadataHeader + " must be a JSON object")
		}
	}
	if len(raw) != 0 {
		var body map[string]any
		if err := sonic.Unmarshal(raw, &body); err != nil {
			return nil, invalidRequest("metadata must be an object")
		}
		if metadata == nil {
			metadata = body
		} else {
			maps.Copy(metadata, body)
		}
	}
	if metadata == nil && len(raw) == 0 {
		return nil, nil
	}
	if len(metadata) > billing.MaxMetadataEntries {
		if len(header) == 1 {
			return nil, invalidRequest("metadata supports at most 16 keys, counting those of " + MetadataHeader)
		}
		return nil, invalidRequest("metadata supports at most 16 keys")
	}
	parsed := make(map[string]string, len(metadata))
	for key, value := range metadata {
		if key == "" || len(key) > billing.MaxMetadataKeyBytes || !metadataText(key) {
			return nil, invalidRequest("metadata keys must be valid strings up to 64 bytes without control characters")
		}
		// The key passed the checks above, so the error can name it.
		text, ok := value.(string)
		if !ok {
			return nil, invalidRequest("metadata." + key + " must be a string")
		}
		if len(text) > billing.MaxMetadataValueBytes || !metadataText(text) {
			return nil, invalidRequest("metadata." + key + " must be a valid string up to 512 bytes without control characters")
		}
		parsed[key] = text
	}
	return parsed, nil
}

// parseLabels reads Google Cloud's request labels. Google decides which keys and values it takes
// and refuses the others itself, so the gateway checks only that they are strings.
func parseLabels(raw json.RawMessage) (map[string]string, error) {
	if !rawJSONValueSet(raw) {
		return nil, nil
	}
	values, ok := rawObject(raw)
	if !ok {
		return nil, invalidRequest("labels must be an object")
	}
	labels := make(map[string]string, len(values))
	for key, value := range values {
		if !rawJSONValueSet(value) {
			continue
		}
		text, ok := rawStringValue(value)
		if !ok {
			return nil, invalidRequest("labels values must be strings")
		}
		labels[key] = text
	}
	if len(labels) == 0 {
		return nil, nil
	}
	return labels, nil
}

func metadataText(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 })
}

// RequestSessionID reads the ID that groups a request with others in its
// organization's logs, as OpenRouter does: the body's session_id or else the
// X-Session-Id header. Codex sends its own Session-Id header and Claude Code
// X-Claude-Code-Session-Id, which count only when nothing else names a
// session and the value is valid, so a change in either client never fails
// its requests. Providers never receive the ID.
func RequestSessionID(body map[string]json.RawMessage, header http.Header) (string, error) {
	if raw, ok := body["session_id"]; ok {
		id, ok := rawStringValue(raw)
		if !ok || !validSessionID(id) {
			return "", invalidRequest("session_id must be a string up to 256 bytes without control characters")
		}
		if id != "" {
			return id, nil
		}
	}
	values := header.Values("X-Session-Id")
	if len(values) > 1 {
		return "", invalidRequest("X-Session-Id must appear at most once")
	}
	if len(values) == 1 {
		if !validSessionID(values[0]) {
			return "", invalidRequest("X-Session-Id must be up to 256 bytes without control characters")
		}
		if values[0] != "" {
			return values[0], nil
		}
	}
	for _, name := range []string{"Session-Id", "X-Claude-Code-Session-Id"} {
		// An empty header names no session, so the next header can.
		if values := header.Values(name); len(values) == 1 && values[0] != "" && validSessionID(values[0]) {
			return values[0], nil
		}
	}
	return "", nil
}

func validSessionID(id string) bool {
	return len(id) <= billing.MaxSessionIDBytes && metadataText(id)
}

// App names the application that sent a request, as its attribution headers give it.
type App struct {
	Title string
	URL   string
}

// RequestApp reads the headers that name the application that sent a request: Stogas-App-Title
// and Stogas-App-URL, else the attribution headers that OpenRouter and Vercel's AI Gateway
// define, X-OpenRouter-Title, or the older X-Title, for its name and HTTP-Referer for its URL.
// Each value comes from the first of its headers that the request sends. Clients such as Cline
// and Roo Code send OpenRouter's headers on their own, so a missing, repeated or invalid header
// names nothing and never fails the request. The URL loses its credentials, query and fragment,
// which can hold secrets, and its final slash, so that one app has one URL. Providers never
// receive either value.
func RequestApp(header http.Header) App {
	var app App
	for _, name := range []string{"Stogas-App-Title", "X-Openrouter-Title", "X-Title"} {
		if title := strings.TrimSpace(singleHeader(header, name)); title != "" {
			if len(title) <= billing.MaxMetadataValueBytes && metadataText(title) {
				app.Title = title
			}
			break
		}
	}
	for _, name := range []string{"Stogas-App-Url", "Http-Referer"} {
		if value := strings.TrimSpace(singleHeader(header, name)); value != "" {
			app.URL = appURL(value)
			break
		}
	}
	return app
}

func singleHeader(header http.Header, name string) string {
	if values := header.Values(name); len(values) == 1 {
		return values[0]
	}
	return ""
}

func appURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || parsed.Opaque != "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	text := scheme + "://" + strings.ToLower(parsed.Host) + strings.TrimRight(parsed.EscapedPath(), "/")
	if len(text) > billing.MaxMetadataValueBytes || !metadataText(text) {
		return ""
	}
	return text
}

// Agent names the agent that sent a request. An empty ID names the session's main conversation,
// and an empty parent ID says that the main conversation started the agent.
type Agent struct {
	ID       string
	ParentID string
	Name     string
}

// RequestAgent reads which agent sent a request, from Stogas-Agent-Id, Stogas-Parent-Agent-Id and
// Stogas-Agent-Name, else from the headers that Claude Code, Codex and OpenCode send on a
// subagent's requests. The Stogas headers fail a request whose value is invalid, as X-Session-Id
// does. The clients' own headers name nothing when invalid, so a change in a client never fails
// its requests. An ID that equals the session's names the main conversation. Providers never
// receive the headers.
func RequestAgent(header http.Header, sessionID string) (Agent, error) {
	agent, err := stogasAgent(header)
	if err != nil {
		return Agent{}, err
	}
	if agent == (Agent{}) {
		agent = clientAgent(header)
	}
	if sessionID != "" && agent.ID == sessionID {
		agent.ID = ""
	}
	if agent.ID == "" || agent.ParentID == agent.ID || agent.ParentID == sessionID {
		agent.ParentID = ""
	}
	return agent, nil
}

func stogasAgent(header http.Header) (Agent, error) {
	var agent Agent
	for _, field := range []struct {
		name  string
		value *string
	}{
		{"Stogas-Agent-Id", &agent.ID},
		{"Stogas-Parent-Agent-Id", &agent.ParentID},
		{"Stogas-Agent-Name", &agent.Name},
	} {
		values := header.Values(field.name)
		if len(values) > 1 {
			return Agent{}, invalidRequest(field.name + " must appear at most once")
		}
		if len(values) == 1 {
			if !validSessionID(values[0]) {
				return Agent{}, invalidRequest(field.name + " must be up to 256 bytes without control characters")
			}
			*field.value = values[0]
		}
	}
	if agent.ParentID != "" && agent.ID == "" {
		return Agent{}, invalidRequest("Stogas-Parent-Agent-Id needs Stogas-Agent-Id")
	}
	if agent.ParentID != "" && agent.ParentID == agent.ID {
		return Agent{}, invalidRequest("Stogas-Parent-Agent-Id must differ from Stogas-Agent-Id")
	}
	return agent, nil
}

// clientAgent reads the agent headers of coding clients, which name a subagent only. Claude Code
// sends its own; Codex marks a subagent with X-OpenAI-Subagent and names it by its thread; and
// OpenCode runs a subagent as a child session, which names its parent. Codex and OpenCode send
// their session headers on the main conversation's requests too, so those count only beside the
// subagent's mark. A parent that is the client's root session is the main conversation.
func clientAgent(header http.Header) Agent {
	value := func(name string) string {
		if text := singleHeader(header, name); validSessionID(text) {
			return text
		}
		return ""
	}
	if id := value("X-Claude-Code-Agent-Id"); id != "" {
		return Agent{ID: id, ParentID: value("X-Claude-Code-Parent-Agent-Id"), Name: value("X-Claude-Code-Agent-Type")}
	}
	if name := value("X-Openai-Subagent"); name != "" {
		agent := Agent{ID: value("Thread-Id"), ParentID: value("X-Codex-Parent-Thread-Id"), Name: name}
		if agent.ParentID == value("Session-Id") {
			agent.ParentID = ""
		}
		return agent
	}
	parent := value("X-Opencode-Parent-Session-Id")
	if parent == "" {
		parent = value("X-Parent-Session-Id")
	}
	if id := value("X-Opencode-Session-Id"); parent != "" && id != "" {
		return Agent{ID: id, ParentID: parent}
	}
	return Agent{}
}

// TraceContext is the caller's W3C trace context, from the traceparent and tracestate headers
// that OpenTelemetry clients send, so a log can be found from the client's trace and a trace
// export joins it. Providers never receive either header.
type TraceContext struct {
	TraceID, ParentSpanID string
	// Flags are the trace flags that the traceparent's version defines: sampled and random for
	// version 00, and sampled alone for a later version, whose other flags can mean other things.
	Flags byte
	// State is the caller's tracestate: its list members joined by commas, or empty.
	State string
}

// RequestTrace reads the caller's trace context. A missing or invalid traceparent names no trace
// and, as the W3C Trace Context specification asks, never fails the request. A repeated
// traceparent names none either: HTTP would combine its values into one, which is not a valid
// traceparent.
func RequestTrace(header http.Header) TraceContext {
	values := header.Values("Traceparent")
	if len(values) != 1 {
		return TraceContext{}
	}
	value := values[0]
	// Version 00 has exactly four fields. A later version starts with the
	// same four and may add more after a dash; version ff is invalid.
	if len(value) < 55 || !lowerHex(value[:2]) || value[:2] == "ff" ||
		(len(value) > 55 && (value[:2] == "00" || value[55] != '-')) {
		return TraceContext{}
	}
	trace, parent, flags := value[3:35], value[36:52], value[53:55]
	if value[2] != '-' || value[35] != '-' || value[52] != '-' ||
		!lowerHex(trace) || !lowerHex(parent) || !lowerHex(flags) ||
		strings.Trim(trace, "0") == "" || strings.Trim(parent, "0") == "" {
		return TraceContext{}
	}
	known := byte(0x01)
	if value[:2] == "00" {
		known |= 0x02
	}
	bits, _ := strconv.ParseUint(flags, 16, 8)
	return TraceContext{TraceID: trace, ParentSpanID: parent, Flags: byte(bits) & known, State: traceState(header.Values("Tracestate"))}
}

// traceState joins the list members of the caller's tracestate headers, which HTTP combines into
// one list, with commas and without optional whitespace. A list with an invalid or repeated key,
// an invalid value or more than 32 members gives none, which the W3C Trace Context specification
// allows. Past 512 characters the list loses members longer than 128 characters first, and then
// members from its end, as the specification orders.
func traceState(values []string) string {
	var members, keys []string
	size := -1
	for _, value := range values {
		for member := range strings.SplitSeq(value, ",") {
			// The specification allows empty members, and space or tabs around a member.
			member = strings.Trim(member, " \t")
			if member == "" {
				continue
			}
			key, state, _ := strings.Cut(member, "=")
			if len(members) == 32 || !traceStateKey(key) || !traceStateValue(state) || slices.Contains(keys, key) {
				return ""
			}
			members, keys = append(members, member), append(keys, key)
			size += 1 + len(member)
		}
	}
	for _, long := range []bool{true, false} {
		for i := len(members) - 1; i >= 0 && size > 512; i-- {
			if !long || len(members[i]) > 128 {
				size -= 1 + len(members[i])
				members = slices.Delete(members, i, i+1)
			}
		}
	}
	return strings.Join(members, ",")
}

// traceStateKey reports whether a tracestate key is valid: a lowercase letter or a digit, and up
// to 255 more of them or of the characters _, -, *, / and @.
func traceStateKey(key string) bool {
	if key == "" || len(key) > 256 || !(key[0] >= 'a' && key[0] <= 'z' || key[0] >= '0' && key[0] <= '9') {
		return false
	}
	return !strings.ContainsFunc(key, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("_-*/@", r)
	})
}

// traceStateValue reports whether a tracestate value is valid: up to 256 printable ASCII
// characters other than commas and equals signs, of which the last is not a space.
func traceStateValue(value string) bool {
	if value == "" || len(value) > 256 || value[len(value)-1] == ' ' {
		return false
	}
	return !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' || r == ',' || r == '=' })
}

func lowerHex(text string) bool {
	return !strings.ContainsFunc(text, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

func validateModalities(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var modalities []string
	if err := sonic.Unmarshal(raw, &modalities); err != nil {
		return invalidRequest("modalities must be an array")
	}
	if len(modalities) != 1 || modalities[0] != "text" {
		return invalidRequest("modalities must be exactly [\"text\"]")
	}
	return nil
}

func validateN(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var value int
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return invalidRequest("n must be an integer")
	}
	if value != 1 {
		return invalidRequest("n must be 1")
	}
	return nil
}

// validatePromptCacheKey checks a prompt cache key on every deployment, although only the
// deployments that route by it receive it (catalog.ResolvedRequest.ToBifrost).
func validatePromptCacheKey(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var value string
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return invalidRequest("prompt_cache_key must be a string")
	}
	if value == "" || len(value) > maxPromptCacheKeyBytes || strings.ContainsAny(value, "\x00\r\n") || !utf8.ValidString(value) {
		return invalidRequest("prompt_cache_key must be a non-empty string up to 256 bytes without control line breaks")
	}
	return nil
}

func onlyRawKeysOptional(object map[string]json.RawMessage, keys ...string) bool {
	_, found := unknownRawKey(object, keys...)
	return !found
}

// unknownRawKey returns the first key of object, in sorted order, that keys does not list, so that
// an error names the same field each time. The empty string is a key that JSON allows, so found
// says whether there is one.
func unknownRawKey(object map[string]json.RawMessage, keys ...string) (unknown string, found bool) {
	for key := range object {
		if !slices.Contains(keys, key) && (!found || key < unknown) {
			unknown, found = key, true
		}
	}
	return unknown, found
}

// rejectUnknownRawKeys refuses an object that holds a key outside keys, and names that key.
func rejectUnknownRawKeys(object map[string]json.RawMessage, path string, keys ...string) error {
	if key, found := unknownRawKey(object, keys...); found {
		return invalidRequest(path + "." + key + " is not supported")
	}
	return nil
}

type chatMessageInputValidation struct {
	// pending holds the IDs of the calls whose result has not come yet. Some gateways and servers number the
	// calls of each reply anew, so a call can take the ID of an earlier one that has its result (capture
	// openai/repeated-call-ids).
	pending map[string]bool
}

func validateChatMessagesTextOnly(state *State, raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return invalidRequest("messages must be a non-empty array")
	}
	rawMessages, err := rawjson.Array(raw)
	if err != nil {
		return invalidRequest("messages must be an array")
	}
	if len(rawMessages) == 0 {
		return invalidRequest("messages must contain at least one message")
	}
	validation := chatMessageInputValidation{pending: make(map[string]bool)}
	var turn inputTurn
	for index, messageRaw := range rawMessages {
		message, err := rawjson.Object(messageRaw)
		if err != nil {
			return invalidRequest("messages must contain only objects")
		}
		path := fmt.Sprintf("messages[%d]", index)
		role, ok := rawStringValue(message["role"])
		if !ok {
			return invalidRequest(path + ".role must be a string")
		}
		if len(validation.pending) > 0 && role != string(schemas.ChatMessageRoleTool) {
			return invalidRequest(path + " must be a tool result because the preceding assistant tool calls are unresolved")
		}
		switch schemas.ChatMessageRole(role) {
		case schemas.ChatMessageRoleSystem, schemas.ChatMessageRoleDeveloper, schemas.ChatMessageRoleUser:
			if err := rejectUnsupportedInputKeys(message, path, "role", "name", "content"); err != nil {
				return err
			}
			if err := validateOptionalChatMessageName(message, path); err != nil {
				return err
			}
			if !rawJSONValueSet(message["content"]) {
				return invalidRequest(path + ".content is required")
			}
			if err := validateChatMessageContent(state, message["content"], path+".content", role == string(schemas.ChatMessageRoleUser)); err != nil {
				return err
			}
			if err := rejectBlankClaudeMessage(state, role, message["content"], path+".content"); err != nil {
				return err
			}
			turn.message()
		case schemas.ChatMessageRoleAssistant:
			if err := validateChatAssistantInput(state, message, path, &validation); err != nil {
				return err
			}
			turn.output()
			if responsesUsesAnthropicWire(state) && index == len(rawMessages)-1 {
				if err := rejectTrailingAssistantWhitespace(message["content"], path+".content"); err != nil {
					return err
				}
			}
		case schemas.ChatMessageRoleTool:
			if err := validateChatToolResultInput(state, message, path, &validation); err != nil {
				return err
			}
			turn.result(rawString(message["tool_call_id"]))
		default:
			return invalidRequest(path + ".role is not supported")
		}
	}
	if len(validation.pending) > 0 {
		return invalidRequest("assistant tool calls require one matching tool result each in the same stateless request")
	}
	if state != nil {
		state.answeredCallIDs = turn.answered
	}
	return nil
}

func rejectTrailingAssistantWhitespace(raw json.RawMessage, path string) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	if text, ok := rawStringValue(raw); ok {
		if strings.TrimRight(text, " \n\r\t") != text {
			return invalidRequest(path + " must not end in whitespace on an Anthropic assistant prefill")
		}
		return nil
	}
	var blocks []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &blocks); err != nil {
		return nil
	}
	for index := len(blocks) - 1; index >= 0; index-- {
		if !stringInSet(rawString(blocks[index]["type"]), "text", "output_text") {
			continue
		}
		text, ok := rawStringValue(blocks[index]["text"])
		if ok && strings.TrimRight(text, " \n\r\t") != text {
			return invalidRequest(path + " must not end in whitespace on an Anthropic assistant prefill")
		}
		return nil
	}
	return nil
}

func validateChatAssistantInput(state *State, message map[string]json.RawMessage, path string, validation *chatMessageInputValidation) error {
	if err := rejectUnsupportedInputKeys(message, path, "role", "name", "content", "refusal", "reasoning", "reasoning_content", "reasoning_details", "annotations", "tool_calls"); err != nil {
		return err
	}
	if err := validateOptionalChatMessageName(message, path); err != nil {
		return err
	}
	// The content can be an empty text, as in a reply that says nothing.
	hasPayload := rawJSONValueSet(message["content"])
	if hasPayload {
		if err := validateChatMessageContent(state, message["content"], path+".content", false); err != nil {
			return err
		}
	}
	// A deployment without a refusal field gets an earlier refusal as the assistant's text
	// (catalog.ResolvedRequest.KeepCarriedPreferences).
	if refusal, ok := message["refusal"]; ok {
		value, ok := rawStringValue(refusal)
		if !ok {
			return invalidRequest(path + ".refusal must be a string")
		}
		hasPayload = hasPayload || hasNonWhitespace(value)
	}
	// reasoning_content is another name for reasoning, which DeepSeek-style clients read and send.
	// A reply carries the text under both names, so a client that sends the reply back sends both.
	reasoningSet, reasoningGiven := false, false
	reasoningValue := ""
	for _, name := range []string{"reasoning", "reasoning_content"} {
		raw, ok := message[name]
		if !ok {
			continue
		}
		value, ok := rawStringValue(raw)
		if !ok {
			return invalidRequest(path + "." + name + " must be a string")
		}
		if reasoningGiven && value != reasoningValue {
			return invalidRequest(path + ".reasoning_content must equal reasoning")
		}
		reasoningValue, reasoningGiven = value, true
		reasoningSet = hasNonWhitespace(value)
		hasPayload = hasPayload || reasoningSet
	}
	// Reasoning history passes these checks on every deployment, and each deployment gets only the
	// history that it takes back (catalog.ResolvedRequest.KeepReadableHistory).
	// An empty array holds nothing, as a client's stream accumulator leaves it for a reply
	// without reasoning, and as OpenAI's replies carry their annotations.
	if details, ok := message["reasoning_details"]; ok && !rawJSONEmptyArray(details) {
		if err := validateChatReasoningDetails(details, path+".reasoning_details"); err != nil {
			return err
		}
		if reasoningSet && !chatReasoningMatchesDetails(reasoningValue, details) {
			return invalidRequest(path + ".reasoning must start with the visible text in reasoning_details")
		}
		hasPayload = true
	}
	// Only OpenAI's models take annotations back, and the others go without them.
	if annotations, ok := message["annotations"]; ok && !rawJSONEmptyArray(annotations) {
		if err := validateChatAnnotations(annotations, path+".annotations"); err != nil {
			return err
		}
		hasPayload = true
	}
	if calls, ok := message["tool_calls"]; ok {
		if err := validateChatToolCalls(state, calls, path+".tool_calls", validation); err != nil {
			return err
		}
		hasPayload = true
	}
	if !hasPayload {
		return invalidRequest(path + " must contain content, refusal, reasoning history, annotations, or tool calls")
	}
	return nil
}

func validateChatToolResultInput(state *State, message map[string]json.RawMessage, path string, validation *chatMessageInputValidation) error {
	if err := rejectUnsupportedInputKeys(message, path, "role", "name", "content", "tool_call_id"); err != nil {
		return err
	}
	if err := validateOptionalChatMessageName(message, path); err != nil {
		return err
	}
	callID, err := requiredInputString(message, "tool_call_id", path, false)
	if err != nil {
		return err
	}
	if !validation.pending[callID] {
		return invalidRequest(path + ".tool_call_id must match an unresolved preceding assistant tool call")
	}
	content, ok := message["content"]
	if !ok {
		return invalidRequest(path + ".content is required")
	}
	if err := validateChatMessageContent(state, content, path+".content", true); err != nil {
		return err
	}
	delete(validation.pending, callID)
	return nil
}

func validateChatToolCalls(state *State, raw json.RawMessage, path string, validation *chatMessageInputValidation) error {
	var calls []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &calls); err != nil || len(calls) == 0 {
		return invalidRequest(path + " must be a non-empty array")
	}
	for index, call := range calls {
		callPath := fmt.Sprintf("%s[%d]", path, index)
		// A call holds its tool's name and what it passes under the call's type: a function's
		// arguments, or a custom tool's input.
		kind, input := rawString(call["type"]), "arguments"
		switch kind {
		case "function":
		case "custom":
			if !takesCustomTools(state) {
				return invalidRequest(callPath + ": " + customToolsUnsupported)
			}
			input = "input"
		default:
			return invalidRequest(callPath + ".type must be function or custom")
		}
		// A reply's tool calls carry an index, which a client that sends the reply back keeps. No
		// provider gets it.
		if err := rejectUnsupportedInputKeys(call, callPath, "index", "type", "id", kind); err != nil {
			return err
		}
		callID, err := requiredInputString(call, "id", callPath, false)
		if err != nil {
			return err
		}
		if err := validateProviderToolCallID(callID, callPath+".id"); err != nil {
			return err
		}
		if validation.pending[callID] {
			return invalidRequest(callPath + ".id duplicates another tool call of the message")
		}
		definitionPath := callPath + "." + kind
		var definition map[string]json.RawMessage
		if err := sonic.Unmarshal(call[kind], &definition); err != nil || definition == nil {
			return invalidRequest(definitionPath + " must be an object")
		}
		if err := rejectUnsupportedInputKeys(definition, definitionPath, "name", input); err != nil {
			return err
		}
		// A model can call a tool by another name than any that a request declares, and does not always
		// write its arguments as the JSON object that they should be
		// (catalog.ResolvedRequest.KeepCarriedPreferences).
		if _, err := requiredInputString(definition, "name", definitionPath, false); err != nil {
			return err
		}
		if _, err := requiredInputString(definition, input, definitionPath, true); err != nil {
			return err
		}
		validation.pending[callID] = true
	}
	return nil
}

// validateProviderToolCallID bounds a tool call ID. Claude takes only letters, digits, "_" and "-",
// so it gets an ID with other characters under a hash (catalog.ResolvedRequest.KeepCarriedPreferences).
func validateProviderToolCallID(value string, path string) error {
	if len(value) > 64 {
		return invalidRequest(path + " must contain at most 64 bytes")
	}
	return nil
}

// Presence checks need only the leading whitespace scan. Trimming both ends
// needlessly scans large trailing padding; keep the standard ASCII fast path.
func hasNonWhitespace(text string) bool {
	return strings.TrimLeftFunc(strings.TrimLeft(text, " \t\n\r\v\f"), unicode.IsSpace) != ""
}

// rejectBlankClaudeMessage refuses a user's message without a text or an attachment for Claude, the only model
// that refuses one (capture openai/blank-messages). Core would leave it out of a Responses request.
func rejectBlankClaudeMessage(state *State, role string, content json.RawMessage, path string) error {
	if role != string(schemas.ChatMessageRoleUser) || !stateUsesClaudeWire(state) {
		return nil
	}
	says := false
	if text, ok := rawjson.String(content); ok {
		says = hasNonWhitespace(text)
	} else if parts, err := rawjson.Array(content); err == nil {
		says = slices.ContainsFunc(parts, func(raw json.RawMessage) bool {
			part, _ := rawjson.Object(raw)
			text, ok := rawjson.String(part["text"])
			return !ok || hasNonWhitespace(text)
		})
	}
	if !says {
		return invalidRequest(path + " must contain text or an attachment for Claude")
	}
	return nil
}

// validateChatMessageContent checks a message's content: a text, which can be empty, or its parts. Only a
// user message and a tool result take attachments, and the catalog says which of them each deployment reads
// there.
func validateChatMessageContent(state *State, raw json.RawMessage, path string, attachments bool) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	if _, ok := rawStringValue(raw); ok {
		return nil
	}
	blocks, err := rawjson.Array(raw)
	if err != nil || len(blocks) == 0 {
		return invalidRequest(path + " must be text or a non-empty array of content parts")
	}
	for index, blockRaw := range blocks {
		blockPath := fmt.Sprintf("%s[%d]", path, index)
		block, err := rawjson.Object(blockRaw)
		if err != nil {
			return invalidRequest(blockPath + " must be an object")
		}
		// Routing read the video_url parts of the other messages as files (inputfiles.FoldVideos).
		if kind := rawString(block["type"]); kind == "file" || kind == "image_url" || kind == "input_audio" || kind == "video_url" {
			if !attachments {
				return invalidRequest(blockPath + " attachments require a user message or a tool result")
			}
			if err := validateNativeAttachment(state, block, blockPath, false); err != nil {
				return err
			}
			continue
		}
		if rawString(block["type"]) != "text" {
			return invalidRequest(blockPath + ".type must be text, image_url, input_audio, file or video_url")
		}
		if err := rejectUnsupportedInputKeys(block, blockPath, "type", "text", "cache_control", "prompt_cache_breakpoint"); err != nil {
			return err
		}
		if _, ok := rawjson.String(block["text"]); !ok {
			return invalidRequest(blockPath + ".text must be a string")
		}
	}
	return nil
}

// validateChatReasoningDetails checks the reasoning details that replies return: text, with
// Claude's signature or plain, and encrypted data, under the ID of OpenAI's reasoning item or as
// Claude's redacted thinking. It also takes the summaries, formats and missing indexes of
// OpenRouter's details, so that a conversation can move from OpenRouter. No provider reads a
// summary, an index or a format back, so the gateway leaves summaries out and never sends the other
// two.
func validateChatReasoningDetails(raw json.RawMessage, path string) error {
	var details []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &details); err != nil || len(details) == 0 {
		return invalidRequest(path + " must be a non-empty array")
	}
	for index, detail := range details {
		detailPath := fmt.Sprintf("%s[%d]", path, index)
		if format, ok := detail["format"]; ok {
			if _, ok := rawStringValue(format); !ok {
				return invalidRequest(detailPath + ".format must be a string")
			}
		}
		switch rawString(detail["type"]) {
		case string(schemas.BifrostReasoningDetailsTypeText):
			if err := rejectUnsupportedInputKeys(detail, detailPath, "id", "index", "format", "type", "text", "signature"); err != nil {
				return err
			}
			_, signed := detail["signature"]
			if signed {
				if _, err := requiredInputString(detail, "signature", detailPath, false); err != nil {
					return err
				}
			}
			// A stream gives Claude's hidden reasoning as a signature without text.
			if _, hasText := detail["text"]; hasText || !signed {
				if _, err := requiredInputString(detail, "text", detailPath, true); err != nil {
					return err
				}
			}
		case string(schemas.BifrostReasoningDetailsTypeSummary):
			if err := rejectUnsupportedInputKeys(detail, detailPath, "id", "index", "format", "type", "summary"); err != nil {
				return err
			}
			if _, err := requiredInputString(detail, "summary", detailPath, true); err != nil {
				return err
			}
		case string(schemas.BifrostReasoningDetailsTypeEncrypted):
			if err := rejectUnsupportedInputKeys(detail, detailPath, "id", "index", "format", "type", "data"); err != nil {
				return err
			}
			data, err := requiredInputString(detail, "data", detailPath, false)
			if err != nil {
				return err
			}
			if !catalog.IntactEncryptedReasoning(data) {
				return invalidRequest(detailPath + ".data must be sent back unchanged")
			}
		default:
			return invalidRequest(detailPath + ".type must be reasoning.text, reasoning.summary or reasoning.encrypted")
		}
		if id, ok := detail["id"]; ok {
			if _, ok := rawStringValue(id); !ok {
				return invalidRequest(detailPath + ".id must be a string")
			}
		}
	}
	return nil
}

func chatReasoningMatchesDetails(reasoning string, raw json.RawMessage) bool {
	var details []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &details); err != nil {
		return false
	}
	visible := make([]string, 0, len(details))
	for _, detail := range details {
		if rawString(detail["type"]) == string(schemas.BifrostReasoningDetailsTypeText) {
			visible = append(visible, rawString(detail["text"]))
		}
	}
	return reasoningHoldsDetails(reasoning, visible)
}

func validateChatAnnotations(raw json.RawMessage, path string) error {
	var annotations []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &annotations); err != nil || len(annotations) == 0 {
		return invalidRequest(path + " must be a non-empty array")
	}
	for index, annotation := range annotations {
		annotationPath := fmt.Sprintf("%s[%d]", path, index)
		if err := rejectUnsupportedInputKeys(annotation, annotationPath, "type", "url_citation"); err != nil {
			return err
		}
		if rawString(annotation["type"]) != "url_citation" {
			return invalidRequest(annotationPath + ".type must be url_citation")
		}
		var citation map[string]json.RawMessage
		if err := sonic.Unmarshal(annotation["url_citation"], &citation); err != nil || citation == nil {
			return invalidRequest(annotationPath + ".url_citation must be an object")
		}
		if err := rejectUnsupportedInputKeys(citation, annotationPath+".url_citation", "start_index", "end_index", "title", "url"); err != nil {
			return err
		}
		start, startExists, startErr := rawInteger(citation["start_index"], annotationPath+".url_citation.start_index")
		if startErr != nil || !startExists || start < 0 {
			return invalidRequest(annotationPath + ".url_citation.start_index must be a non-negative integer")
		}
		end, endExists, endErr := rawInteger(citation["end_index"], annotationPath+".url_citation.end_index")
		if endErr != nil || !endExists || end < start {
			return invalidRequest(annotationPath + ".url_citation.end_index must be an integer at or after start_index")
		}
		for _, key := range []string{"title", "url"} {
			if _, err := requiredInputString(citation, key, annotationPath+".url_citation", true); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateOptionalChatMessageName checks a message's name, which a deployment without a place for
// one goes without (catalog.ResolvedRequest.KeepCarriedPreferences).
func validateOptionalChatMessageName(message map[string]json.RawMessage, path string) error {
	if _, ok := message["name"]; !ok {
		return nil
	}
	_, err := requiredInputString(message, "name", path, false)
	return err
}

// validateChatTools checks the tools of a Chat Completions request: function tools, and the custom
// tools whose call carries free text, which routing sends only to a deployment that takes them.
func validateChatTools(raw json.RawMessage) ([]chatToolRef, error) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil, nil
	}
	var tools []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &tools); err != nil {
		return nil, invalidRequest("tools must be an array")
	}
	refs := make([]chatToolRef, 0, len(tools))
	seenNames := make(map[string]bool, len(tools))
	for index, tool := range tools {
		path := fmt.Sprintf("tools[%d]", index)
		kind := rawString(tool["type"])
		var keys []string
		switch kind {
		case "function":
			if err := rejectUnsupportedInputKeys(tool, path, "type", "function", "cache_control"); err != nil {
				return nil, err
			}
			keys = []string{"name", "description", "parameters", "strict"}
		case "custom":
			if err := rejectUnsupportedInputKeys(tool, path, "type", "custom"); err != nil {
				return nil, err
			}
			keys = []string{"name", "description", "format"}
		default:
			return nil, invalidRequest(path + ".type must be function or custom on Chat Completions. The Responses API takes other tools.")
		}
		// A tool holds its definition under its type's name.
		definitionPath := path + "." + kind
		var definition map[string]json.RawMessage
		if err := sonic.Unmarshal(tool[kind], &definition); err != nil || definition == nil {
			return nil, invalidRequest(definitionPath + " must be an object")
		}
		if err := rejectUnsupportedInputKeys(definition, definitionPath, keys...); err != nil {
			return nil, err
		}
		name, err := requiredInputString(definition, "name", definitionPath, false)
		if err != nil {
			return nil, err
		}
		if err := validateName(name, definitionPath+".name"); err != nil {
			return nil, err
		}
		if seenNames[name] {
			return nil, invalidRequest(definitionPath + ".name duplicates another tool")
		}
		if description, ok := definition["description"]; ok {
			if _, ok := rawStringValue(description); !ok {
				return nil, invalidRequest(definitionPath + ".description must be a string")
			}
		}
		if parameters, ok := definition["parameters"]; ok {
			var schema map[string]json.RawMessage
			if err := sonic.Unmarshal(parameters, &schema); err != nil || schema == nil {
				return nil, invalidRequest(definitionPath + ".parameters must be an object")
			}
		}
		if strict, ok := definition["strict"]; ok {
			var value bool
			if err := sonic.Unmarshal(strict, &value); err != nil {
				return nil, invalidRequest(definitionPath + ".strict must be a boolean")
			}
		}
		if format, ok := definition["format"]; ok {
			if err := validateChatCustomToolFormat(format, definitionPath+".format"); err != nil {
				return nil, err
			}
		}
		seenNames[name] = true
		refs = append(refs, chatToolRef{kind: kind, name: name})
	}
	return refs, nil
}

// validateChatCustomToolFormat checks the input format of a custom tool, which Chat Completions
// spells with its grammar in an object of its own.
func validateChatCustomToolFormat(raw json.RawMessage, path string) error {
	format, ok := rawObject(raw)
	if !ok || format == nil {
		return invalidRequest(path + " must be an object")
	}
	switch rawString(format["type"]) {
	case "text":
		return rejectUnsupportedInputKeys(format, path, "type")
	case "grammar":
		if err := rejectUnsupportedInputKeys(format, path, "type", "grammar"); err != nil {
			return err
		}
		grammar, ok := rawObject(format["grammar"])
		if !ok || grammar == nil {
			return invalidRequest(path + ".grammar must be an object")
		}
		if err := rejectUnsupportedInputKeys(grammar, path+".grammar", "definition", "syntax"); err != nil {
			return err
		}
		return validateCustomToolGrammar(grammar, path+".grammar")
	default:
		return invalidRequest(path + ".type must be text or grammar")
	}
}

// validateCustomToolGrammar checks the grammar that a custom tool's input must match.
func validateCustomToolGrammar(grammar map[string]json.RawMessage, path string) error {
	if _, err := requiredInputString(grammar, "definition", path, false); err != nil {
		return err
	}
	syntax, err := requiredInputString(grammar, "syntax", path, false)
	if err != nil {
		return err
	}
	if syntax != "lark" && syntax != "regex" {
		return invalidRequest(path + ".syntax must be lark or regex")
	}
	return nil
}

// validateName refuses the name of a tool or an output schema that holds a character other than a
// letter, digit, underscore, or hyphen. The provider decides how long it may be: OpenAI, Azure,
// Claude and Gemini take tool names of 128 characters and Meta's Muse takes 64, and each refusal
// names the limit (capture openai/tool-name-length).
func validateName(name, path string) error {
	if !validName(name) {
		return invalidRequest(path + " must contain only letters, digits, underscores, or hyphens")
	}
	return nil
}

func validName(name string) bool {
	for index := 0; index < len(name); index++ {
		value := name[index]
		if (value >= 'a' && value <= 'z') ||
			(value >= 'A' && value <= 'Z') ||
			(value >= '0' && value <= '9') || value == '_' || value == '-' {
			continue
		}
		return false
	}
	return name != ""
}

// validateChatToolChoice checks a tool_choice: a mode, a declared tool that the model must call, or
// allowed_tools, which lists the declared tools that it may call.
func validateChatToolChoice(raw json.RawMessage, tools []chatToolRef) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var choice string
	if err := sonic.Unmarshal(raw, &choice); err == nil {
		switch choice {
		case "auto", "none":
			return nil
		case "required":
			if len(tools) == 0 {
				return invalidRequest("tool_choice requires supported tools")
			}
			return nil
		default:
			return invalidRequest("tool_choice must be auto, none, required, or a supported tool object")
		}
	}
	var object map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &object); err != nil {
		return invalidRequest("tool_choice must be auto, none, required, or a supported tool object")
	}
	kind := rawString(object["type"])
	if kind != "function" && kind != "custom" && kind != "allowed_tools" {
		return invalidRequest("tool_choice must be auto, none, required, or a supported tool object")
	}
	if len(tools) == 0 {
		return invalidRequest("tool_choice requires supported tools")
	}
	declared := make(map[chatToolRef]bool, len(tools))
	for _, tool := range tools {
		declared[tool] = true
	}
	if kind != "allowed_tools" {
		return validateChatToolSelector(object, "tool_choice", declared)
	}
	if err := rejectUnsupportedInputKeys(object, "tool_choice", "type", kind); err != nil {
		return err
	}
	const path = "tool_choice.allowed_tools"
	var members map[string]json.RawMessage
	if err := sonic.Unmarshal(object[kind], &members); err != nil || members == nil {
		return invalidRequest(path + " must be an object")
	}
	if err := rejectUnsupportedInputKeys(members, path, "mode", "tools"); err != nil {
		return err
	}
	if mode := rawString(members["mode"]); mode != "auto" && mode != "required" {
		return invalidRequest(path + ".mode must be auto or required")
	}
	var allowed []map[string]json.RawMessage
	if err := sonic.Unmarshal(members["tools"], &allowed); err != nil || len(allowed) == 0 {
		return invalidRequest(path + ".tools must list at least one tool")
	}
	for index, selector := range allowed {
		if err := validateChatToolSelector(selector, fmt.Sprintf("%s.tools[%d]", path, index), declared); err != nil {
			return err
		}
	}
	return nil
}

// validateChatToolSelector checks an object that names a declared tool under the tool's type.
func validateChatToolSelector(selector map[string]json.RawMessage, path string, declared map[chatToolRef]bool) error {
	kind := rawString(selector["type"])
	if kind != "function" && kind != "custom" {
		return invalidRequest(path + ".type must be function or custom")
	}
	if err := rejectUnsupportedInputKeys(selector, path, "type", kind); err != nil {
		return err
	}
	var named map[string]json.RawMessage
	if err := sonic.Unmarshal(selector[kind], &named); err != nil || named == nil {
		return invalidRequest(path + "." + kind + " must be an object")
	}
	if err := rejectUnsupportedInputKeys(named, path+"."+kind, "name"); err != nil {
		return err
	}
	name, err := requiredInputString(named, "name", path+"."+kind, false)
	if err != nil || !validName(name) {
		return invalidRequest(path + " must name a " + kind + " tool")
	}
	if !declared[chatToolRef{kind: kind, name: name}] {
		return invalidRequest(path + " selects an unknown " + kind + " tool")
	}
	return nil
}
