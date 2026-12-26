package stogas

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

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
