package catalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// A Messages request reaches planning, the Responses checks, policies, redaction, holds, records
// and settlement in its Responses form, which core's typed conversion makes. Core writes it back as
// each Claude hosting's Messages body. Its names are closed at every depth: messagesBody lists every
// name that the gateway carries, and a refusal names the field in the words of Anthropic's own API
// (capture anthropic/messages-refusals), which Claude Code's recovery matches before it retries
// without the capability. The values are checked in the Responses form, as on the Responses route.

// messagesKind is the JSON kind of a Messages value that the gateway reads no deeper, such as a
// tool's input_schema (messagesAny).
type messagesKind uint8

const (
	messagesAny messagesKind = iota
	messagesString
	messagesInteger
	messagesNumber
	messagesBool
	messagesStrings
)

// messagesObject lists the keys that a Messages object may hold, with what each holds: a
// messagesKind, a nested messagesObject, a messagesList, a messagesUnion or messagesContent.
type messagesObject map[string]any

type messagesList struct{ item any }

// messagesUnion is an object whose tag field, type or role, picks its shape. The path of a refusal
// holds the tag's value, as in tools.0.custom.priority, except where Anthropic reads a plain
// object: a message, or an object that it knows in one shape, such as an MCP server. An object
// without the tag takes the untagged shape when the union names one.
type messagesUnion struct {
	tag      string
	shapes   map[string]messagesObject
	untagged string
	plain    bool
	// dated gives the shape of a Claude web tool, whose tag names its version after a prefix such
	// as web_search_. Every version takes one shape, and a version that this build does not know
	// goes on with a customer's own credential (hostedToolUse.newVersions).
	dated map[string]messagesObject
}

// messagesContent is a list of the union's objects, or a string where text allows one, or a single
// object where single allows one.
type messagesContent struct {
	messagesUnion
	text, single bool
}

// messagesMap is an object whose keys the client names, such as the tools of an MCP server, each
// holding the same shape.
type messagesMap struct{ value any }

var (
	messagesCacheControl = messagesUnion{tag: "type", shapes: map[string]messagesObject{
		"ephemeral": {"type": messagesString, "ttl": messagesString},
	}}
	messagesText  = messagesObject{"type": messagesString, "text": messagesString, "cache_control": messagesCacheControl}
	messagesImage = messagesObject{"type": messagesString, "cache_control": messagesCacheControl,
		"source": messagesUnion{tag: "type", shapes: map[string]messagesObject{
			"base64": {"type": messagesString, "media_type": messagesString, "data": messagesString},
			"url":    {"type": messagesString, "url": messagesString},
		}}}
	messagesDocument = messagesObject{"type": messagesString, "title": messagesString, "cache_control": messagesCacheControl,
		"citations": messagesObject{"enabled": messagesBool},
		"source": messagesUnion{tag: "type", shapes: map[string]messagesObject{
			"base64": {"type": messagesString, "media_type": messagesString, "data": messagesString},
			"text":   {"type": messagesString, "media_type": messagesString, "data": messagesString},
			"url":    {"type": messagesString, "url": messagesString},
			"file":   {"type": messagesString, "file_id": messagesString},
		}}}
	messagesCodeExecutionFiles = messagesList{messagesUnion{tag: "type", shapes: map[string]messagesObject{
		"code_execution_output": {"type": messagesString, "file_id": messagesString},
	}}}
	messagesSystemContent = messagesContent{text: true, messagesUnion: messagesUnion{tag: "type", plain: true,
		shapes: map[string]messagesObject{"text": messagesText}}}
	// Claude names who made each tool call, which the client sends back with its message. The route
	// takes no tool that code execution calls, so Claude makes every call itself.
	messagesCaller = messagesUnion{tag: "type", shapes: map[string]messagesObject{"direct": {"type": messagesString}}}
	// Code execution can call a web search or web fetch that lets it (WebToolLetsCodeCall), and
	// the call names the code execution call that made it.
	messagesHostedCaller = messagesUnion{tag: "type", shapes: map[string]messagesObject{
		"direct":         {"type": messagesString},
		ClaudeCodeCaller: {"type": messagesString, "tool_id": messagesString},
	}}
	messagesBlockShapes = map[string]messagesObject{
		"text": {"type": messagesString, "text": messagesString, "cache_control": messagesCacheControl,
			"citations": messagesList{messagesUnion{tag: "type", shapes: map[string]messagesObject{
				"web_search_result_location": {"type": messagesString, "url": messagesString, "title": messagesString,
					"encrypted_index": messagesString, "cited_text": messagesString},
			}}}},
		"image":             messagesImage,
		"document":          messagesDocument,
		"thinking":          {"type": messagesString, "thinking": messagesString, "signature": messagesString},
		"redacted_thinking": {"type": messagesString, "data": messagesString},
		"compaction": {"type": messagesString, "content": messagesString, "encrypted_content": messagesString,
			"cache_control": messagesCacheControl},
		"tool_use": {"type": messagesString, "id": messagesString, "name": messagesString, "input": messagesAny,
			"cache_control": messagesCacheControl, "caller": messagesCaller},
		"tool_result": {"type": messagesString, "tool_use_id": messagesString, "is_error": messagesBool,
			"cache_control": messagesCacheControl,
			"content": messagesContent{text: true, messagesUnion: messagesUnion{tag: "type", shapes: map[string]messagesObject{
				"text":           messagesText,
				"image":          messagesImage,
				"document":       messagesDocument,
				"tool_reference": {"type": messagesString, "tool_name": messagesString},
			}}}},
		"server_tool_use": {"type": messagesString, "id": messagesString, "name": messagesString, "input": messagesAny,
			"cache_control": messagesCacheControl, "caller": messagesHostedCaller},
		"web_search_tool_result": {"type": messagesString, "tool_use_id": messagesString, "cache_control": messagesCacheControl,
			"caller": messagesHostedCaller,
			"content": messagesContent{single: true, messagesUnion: messagesUnion{tag: "type", shapes: map[string]messagesObject{
				"web_search_result": {"type": messagesString, "url": messagesString, "title": messagesString,
					"encrypted_content": messagesString, "page_age": messagesString},
				"web_search_tool_result_error": {"type": messagesString, "error_code": messagesString},
			}}}},
		"web_fetch_tool_result": {"type": messagesString, "tool_use_id": messagesString, "cache_control": messagesCacheControl,
			"caller": messagesHostedCaller,
			"content": messagesUnion{tag: "type", shapes: map[string]messagesObject{
				"web_fetch_result": {"type": messagesString, "url": messagesString, "retrieved_at": messagesString,
					"content": messagesDocument},
				"web_fetch_tool_result_error": {"type": messagesString, "error_code": messagesString},
			}}},
		// The result of the code execution that called a web tool (capture
		// anthropic/web-dynamic-filtering). Anthropic encrypts the output of code that read search
		// results.
		"code_execution_tool_result": {"type": messagesString, "tool_use_id": messagesString, "cache_control": messagesCacheControl,
			"content": messagesUnion{tag: "type", shapes: map[string]messagesObject{
				"code_execution_result": {"type": messagesString, "stdout": messagesString, "stderr": messagesString,
					"return_code": messagesInteger, "abort_reason": messagesString, "content": messagesCodeExecutionFiles},
				"encrypted_code_execution_result": {"type": messagesString, "encrypted_stdout": messagesString, "stderr": messagesString,
					"return_code": messagesInteger, "content": messagesCodeExecutionFiles},
				"code_execution_tool_result_error": {"type": messagesString, "error_code": messagesString},
			}}},
	}
	messagesBlocks = messagesContent{text: true, messagesUnion: messagesUnion{tag: "type", shapes: messagesBlockShapes}}
	// Claude writes the calls of its MCP connector and their results in its own messages, and
	// Anthropic refuses them in a user message (capture anthropic/mcp-connector). A result holds
	// text alone.
	messagesAssistantBlocks = messagesContent{text: true, messagesUnion: messagesUnion{tag: "type",
		shapes: joinMessagesShapes(messagesBlockShapes, map[string]messagesObject{
			"mcp_tool_use": {"type": messagesString, "id": messagesString, "name": messagesString, "server_name": messagesString,
				"input": messagesAny, "cache_control": messagesCacheControl},
			"mcp_tool_result": {"type": messagesString, "tool_use_id": messagesString, "is_error": messagesBool, "cache_control": messagesCacheControl,
				"content": messagesContent{text: true, messagesUnion: messagesUnion{tag: "type", shapes: map[string]messagesObject{
					"text": {"type": messagesString, "text": messagesString},
				}}}},
			// The tools that a server lists, which the connector writes from
			// ClaudeMCPToolListingVersion on and takes back (capture anthropic/mcp-tool-listing).
			"mcp_tool_listing": {"type": messagesString, "mcp_server_name": messagesString, "tools": messagesMCPListedTools},
		})}}
	messagesMCPToolConfig = messagesObject{"enabled": messagesBool, "defer_loading": messagesBool}
	// A server's tools as the connector lists them and as a toolset pins them.
	messagesMCPListedTools = messagesList{messagesObject{"name": messagesString, "description": messagesString,
		"input_schema": messagesAny, "annotations": messagesAny}}
	// The Responses checks decide which version takes allowed_callers, use_cache and
	// response_inclusion (validateClaudeWebToolVersion).
	messagesWebSearchTool = messagesObject{"type": messagesString, "name": messagesString, "max_uses": messagesInteger,
		"allowed_domains": messagesStrings, "blocked_domains": messagesStrings, "cache_control": messagesCacheControl,
		"allowed_callers": messagesStrings, "response_inclusion": messagesString,
		"user_location": messagesObject{"type": messagesString, "city": messagesString, "region": messagesString,
			"country": messagesString, "timezone": messagesString}}
	messagesWebFetchTool = messagesObject{"type": messagesString, "name": messagesString, "max_uses": messagesInteger,
		"allowed_domains": messagesStrings, "blocked_domains": messagesStrings, "max_content_tokens": messagesInteger,
		"cache_control": messagesCacheControl, "allowed_callers": messagesStrings, "use_cache": messagesBool,
		"response_inclusion": messagesString}
	messagesTools = messagesList{messagesUnion{tag: "type", untagged: "custom", shapes: map[string]messagesObject{
		"custom": {"type": messagesString, "name": messagesString, "description": messagesString, "input_schema": messagesAny,
			"cache_control": messagesCacheControl, "defer_loading": messagesBool, "strict": messagesBool,
			"eager_input_streaming": messagesBool},
		AnthropicBashToolType:       {"type": messagesString, "name": messagesString, "cache_control": messagesCacheControl},
		AnthropicTextEditorToolType: {"type": messagesString, "name": messagesString, "max_characters": messagesInteger, "cache_control": messagesCacheControl},
		"mcp_toolset": {"type": messagesString, "mcp_server_name": messagesString, "cache_control": messagesCacheControl,
			"default_config": messagesMCPToolConfig, "configs": messagesMap{messagesMCPToolConfig}, "tools": messagesMCPListedTools},
	}, dated: map[string]messagesObject{"web_search_": messagesWebSearchTool, "web_fetch_": messagesWebFetchTool}}}
	// messagesBody lists the fields of a Messages request: Anthropic's that the gateway carries,
	// those that the Responses checks refuse with their own message (container, fallbacks and
	// inference_geo), and Stogas's own, which work as on the other routes.
	messagesBody = messagesObject{
		"model": messagesString,
		"messages": messagesList{messagesUnion{tag: "role", plain: true, shapes: map[string]messagesObject{
			"user":      {"role": messagesString, "content": messagesBlocks},
			"assistant": {"role": messagesString, "content": messagesAssistantBlocks},
			"system": {"role": messagesString, "content": messagesSystemContent,
				"output_config": messagesObject{"effort": messagesString}},
		}}},
		"max_tokens":     messagesInteger,
		"system":         messagesSystemContent,
		"metadata":       messagesObject{"user_id": messagesString},
		"stop_sequences": messagesStrings,
		"stream":         messagesBool,
		"temperature":    messagesNumber,
		"top_k":          messagesInteger,
		"top_p":          messagesNumber,
		"thinking": messagesUnion{tag: "type", untagged: "adaptive", shapes: map[string]messagesObject{
			"adaptive":      {"type": messagesString, "display": messagesString},
			"between_tools": {"type": messagesString},
			"disabled":      {"type": messagesString},
			"enabled":       {"type": messagesString, "budget_tokens": messagesInteger, "display": messagesString},
		}},
		"tools": messagesTools,
		"tool_choice": messagesUnion{tag: "type", shapes: map[string]messagesObject{
			"auto": {"type": messagesString, "disable_parallel_tool_use": messagesBool},
			"any":  {"type": messagesString, "disable_parallel_tool_use": messagesBool},
			"tool": {"type": messagesString, "name": messagesString, "disable_parallel_tool_use": messagesBool},
			"none": {"type": messagesString},
		}},
		"output_config": messagesObject{"effort": messagesString, "task_budget": messagesAny,
			"format": messagesObject{"type": messagesString, "schema": messagesAny}},
		"context_management": messagesAny,
		"cache_control":      messagesCacheControl,
		"service_tier":       messagesString,
		"speed":              messagesString,
		"container":          messagesAny,
		"fallbacks":          messagesAny,
		"inference_geo":      messagesAny,
		"mcp_servers": messagesList{messagesUnion{tag: "type", plain: true, shapes: map[string]messagesObject{
			"url": {"type": messagesString, "url": messagesString, "name": messagesString, "authorization_token": messagesString},
		}}},
		"policy":          messagesAny,
		"encryption_keys": messagesAny,
		"labels":          messagesAny,
		"provider":        messagesAny,
		"session_id":      messagesAny,
	}
)

// messagesPassedFields keep their name in the Responses form, whose checks read them.
var messagesPassedFields = []string{
	"model", "stream", "temperature", "top_p", "top_k", "stop_sequences", "context_management", "cache_control",
	"container", "fallbacks", "inference_geo", "policy", "encryption_keys", "labels", "provider", "session_id",
}

// rawJSONValueSet reports a value that names something: present and not null.
func rawJSONValueSet(raw json.RawMessage) bool {
	return len(raw) > 0 && !rawJSONNull(raw)
}

// messagesBetas lists the anthropic-beta values that the Messages route takes, true for each that
// goes on to the hostings that take it. A value that only announces a field sends nothing: core
// sends each hosting the values that the fields of a request need, and Claude Code sends its whole
// set on every request, whether or not the request holds the fields. The route takes each value
// that core sends for a field that the route takes, as Anthropic's SDKs send it with that field.
var messagesBetas = map[string]bool{
	"context-management-2025-06-27":             false,
	"compact-2026-01-12":                        false,
	"advanced-tool-use-2025-11-20":              false,
	"tool-search-tool-2025-10-19":               false,
	"fine-grained-tool-streaming-2025-05-14":    false,
	"structured-outputs-2025-11-13":             false,
	"effort-2025-11-24":                         false,
	"task-budgets-2026-03-13":                   false,
	"fast-mode-2026-02-01":                      false,
	"extended-cache-ttl-2025-04-11":             false,
	"files-api-2025-04-14":                      false,
	"thinking-display-updates-2026-08-18":       false,
	"mid-conversation-output-config-2026-07-01": false,
	"mid-conversation-tool-changes-2026-07-01":  false,
	"mcp-client-2025-11-20":                     false,
	// The connector version that writes each server's tools in a reply and takes them back. Core
	// sends the older value for a body with MCP servers unless the request carries this one.
	ClaudeMCPToolListingVersion: true,
	// Thinking between tool calls on Claude older than 4.6, and the count of thinking tokens in
	// usage. Neither changes a price.
	"interleaved-thinking-2025-05-14": true,
	"thinking-token-count-2026-05-13": true,
	// Short titles of the thinking in place of its summary, which display "titles" asks for.
	"thinking-display-titles-2026-12-01": true,
	// Claude Code's own value, which only the Claude API takes.
	"claude-code-20250219": true,
}

// MessagesBetas reads the anthropic-beta headers of a Messages request and returns the values that
// go on to the hostings that take them. A value that the route does not take fails with the token
// that Claude Code reads, as a gateway names a rejected capability, and Claude Code sends the
// request again without the value.
func MessagesBetas(headers []string) ([]string, error) {
	var carried []string
	for _, header := range headers {
		for value := range strings.SplitSeq(header, ",") {
			value = strings.TrimSpace(value)
			carry, taken := messagesBetas[value]
			switch {
			case value == "":
			case !taken:
				return nil, APIError{StatusCode: http.StatusBadRequest, Code: "unsupported_request", Type: ErrorTypeInvalidRequest, Message: "capability_rejected: beta_header:" + value}
			case carry && !slices.Contains(carried, value):
				carried = append(carried, value)
			}
		}
	}
	return carried, nil
}

// joinMessagesShapes returns the shapes of each map in one map.
func joinMessagesShapes(shapes ...map[string]messagesObject) map[string]messagesObject {
	joined := map[string]messagesObject{}
	for _, each := range shapes {
		maps.Copy(joined, each)
	}
	return joined
}

func messagesError(path, message string) error {
	if path != "" {
		message = path + ": " + message
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message}
}

func messagesPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// checkMessagesObject refuses a key that the shape does not list and a value of another kind, in
// Anthropic's words. A null value counts as absent, as on the other routes. Keys are checked in
// byte order, so the same body always gets the same refusal.
func checkMessagesObject(object map[string]json.RawMessage, path string, shape messagesObject) error {
	for _, key := range slices.Sorted(maps.Keys(object)) {
		raw := object[key]
		if rawJSONNull(raw) {
			continue
		}
		value, known := shape[key]
		if !known {
			return messagesError(messagesPath(path, key), "Extra inputs are not permitted")
		}
		if err := checkMessagesValue(raw, messagesPath(path, key), value); err != nil {
			return err
		}
	}
	return nil
}

func checkMessagesValue(raw json.RawMessage, path string, shape any) error {
	switch shape := shape.(type) {
	case messagesKind:
		return checkMessagesKind(raw, path, shape)
	case messagesObject:
		object, err := rawjson.Object(raw)
		if err != nil {
			return messagesError(path, "Input does not match the expected shape.")
		}
		return checkMessagesObject(object, path, shape)
	case messagesMap:
		object, err := rawjson.Object(raw)
		if err != nil {
			return messagesError(path, "Input should be an object")
		}
		for _, key := range slices.Sorted(maps.Keys(object)) {
			if raw := object[key]; !rawJSONNull(raw) {
				if err := checkMessagesValue(raw, messagesPath(path, key), shape.value); err != nil {
					return err
				}
			}
		}
		return nil
	case messagesList:
		items, err := rawjson.Array(raw)
		if err != nil {
			return messagesError(path, "Input should be a valid array")
		}
		for index, item := range items {
			if err := checkMessagesValue(item, messagesPath(path, strconv.Itoa(index)), shape.item); err != nil {
				return err
			}
		}
		return nil
	case messagesUnion:
		return shape.check(raw, path)
	case messagesContent:
		switch trimmed := bytes.TrimSpace(raw); {
		case shape.text && len(trimmed) > 0 && trimmed[0] == '"':
			return checkMessagesKind(raw, path, messagesString)
		case shape.single && len(trimmed) > 0 && trimmed[0] == '{':
			return shape.check(raw, path)
		}
		items, err := rawjson.Array(raw)
		if err != nil {
			return messagesError(path, "Input should be a valid array")
		}
		for index, item := range items {
			if err := shape.check(item, messagesPath(path, strconv.Itoa(index))); err != nil {
				return err
			}
		}
		return nil
	}
	return messagesError(path, "Extra inputs are not permitted")
}

func (u messagesUnion) check(raw json.RawMessage, path string) error {
	object, err := rawjson.Object(raw)
	if err != nil {
		if u.plain {
			return messagesError(path, "Input does not match the expected shape.")
		}
		return messagesError(path, "Input should be an object")
	}
	name := u.untagged
	if tag := object[u.tag]; rawJSONValueSet(tag) {
		if name = rawStringValue(tag); name == "" {
			name = string(bytes.Trim(tag, ` "`))
		}
	} else if name == "" {
		return messagesError(messagesPath(path, u.tag), "Field required")
	}
	shape, ok := u.shapes[name]
	if date := ClaudeWebToolDate(name); !ok && date != "" {
		shape, ok = u.dated[strings.TrimSuffix(name, date)]
	}
	if !ok {
		expected := make([]string, 0, len(u.shapes))
		for _, tag := range slices.Sorted(maps.Keys(u.shapes)) {
			expected = append(expected, "'"+tag+"'")
		}
		switch {
		case u.tag == "role":
			return messagesError("messages", `Unexpected role "`+name+`". Allowed roles are "user", "assistant" or "system".`)
		case u.plain:
			return messagesError(messagesPath(path, u.tag), "Input should be "+strings.Join(expected, ", "))
		}
		return messagesError(path, fmt.Sprintf("Input tag '%s' found using '%s' does not match any of the expected tags: %s",
			name, u.tag, strings.Join(expected, ", ")))
	}
	if !u.plain {
		path = messagesPath(path, name)
	}
	return checkMessagesObject(object, path, shape)
}

func checkMessagesKind(raw json.RawMessage, path string, kind messagesKind) error {
	switch kind {
	case messagesString:
		var value string
		if sonic.Unmarshal(raw, &value) != nil {
			return messagesError(path, "Input should be a valid string")
		}
	case messagesInteger:
		if _, ok := rawInteger(raw); ok {
			break
		}
		switch rawIntegerBeyondRange(raw) {
		case 1:
			return messagesError(path, "Input should be less than or equal to "+strconv.Itoa(math.MaxInt))
		case -1:
			return messagesError(path, "Input should be greater than or equal to "+strconv.Itoa(math.MinInt))
		}
		return messagesError(path, "Input should be a valid integer")
	case messagesNumber:
		var value float64
		if sonic.Unmarshal(raw, &value) != nil {
			return messagesError(path, "Input should be a valid number")
		}
	case messagesBool:
		var value bool
		if sonic.Unmarshal(raw, &value) != nil {
			return messagesError(path, "Input should be a valid boolean")
		}
	case messagesStrings:
		items, err := rawjson.Array(raw)
		if err != nil {
			return messagesError(path, "Input should be a valid array")
		}
		for index, item := range items {
			if err := checkMessagesKind(item, messagesPath(path, strconv.Itoa(index)), messagesString); err != nil {
				return err
			}
		}
	}
	return nil
}

// messagesTextDocumentsAsBase64 gives each plain text document of a message or a tool result a
// base64 text/plain source. Core would carry a text source's text in file_data, where file
// processing reads base64. As a text/plain data URL, the document is a text file that text
// extraction, input checks and the token hold read, and core sends Claude the same text source.
func messagesTextDocumentsAsBase64(blocks []anthropicprovider.AnthropicContentBlock) {
	for i := range blocks {
		block := &blocks[i]
		switch block.Type {
		case anthropicprovider.AnthropicContentBlockTypeDocument:
			if block.Source == nil {
				continue
			}
			if source := block.Source.SourceObj; source != nil && source.Type == "text" && source.Data != nil {
				encoded := base64.StdEncoding.EncodeToString([]byte(*source.Data))
				source.Type, source.Data, source.MediaType = "base64", &encoded, schemas.Ptr("text/plain")
			}
		case anthropicprovider.AnthropicContentBlockTypeToolResult:
			if block.Content != nil {
				messagesTextDocumentsAsBase64(block.Content.ContentBlocks)
			}
		}
	}
}

// checkMessagesSystemTurns refuses a system message with content after the conversation starts where
// Anthropic takes none, in its words (capture anthropic/system-message-placement): it comes right
// after a user message or a server tool result that ends the assistant's, and last or right before
// the assistant's. System messages in a row count as one, and one that only sets the effort can stand
// anywhere. Core would send any other as user text. Those before the conversation are its system
// prompt, which Anthropic takes only as the system field.
func checkMessagesSystemTurns(messages []anthropicprovider.AnthropicMessage) error {
	const system = anthropicprovider.AnthropicMessageRoleSystem
	const effortAnywhere = "; the directive-only form (content: [] with output_config) is accepted at any position"
	for start := 0; start < len(messages); start++ {
		if messages[start].Role != system {
			continue
		}
		first, last := -1, start
		for ; last < len(messages) && messages[last].Role == system; last++ {
			if content := messages[last].Content; first < 0 && (content.ContentStr != nil && *content.ContentStr != "" || len(content.ContentBlocks) > 0) {
				first = last
			}
		}
		if start > 0 && first >= 0 {
			before := messages[start-1]
			blocks := before.Content.ContentBlocks
			served := len(blocks) > 0 && strings.HasSuffix(string(blocks[len(blocks)-1].Type), "_tool_result")
			switch {
			case before.Role != anthropicprovider.AnthropicMessageRoleUser && !served:
				return messagesError("messages."+strconv.Itoa(first), "role 'system' must follow a 'user' message or an 'assistant' message ending in a server tool result"+effortAnywhere)
			case last < len(messages) && messages[last].Role != anthropicprovider.AnthropicMessageRoleAssistant:
				return messagesError("messages."+strconv.Itoa(first), "role 'system' must precede an 'assistant' message or end the array"+effortAnywhere)
			}
		}
		start = last
	}
	return nil
}

// carryMessagesSystemTurns gives the deployment the later system messages of a Messages request as
// it takes them. An older model refuses one with content, in Anthropic's words. An effort that a
// message sets for the turns after it is the nearest that the deployment has, and a deployment that
// takes none on a message gets the one in effect for the reply as the effort of the request.
func (r *ResolvedRequest) carryMessagesSystemTurns(request *openaiprovider.OpenAIResponsesRequest) error {
	input := request.Input.OpenAIResponsesRequestInputArray
	system := func(item *schemas.ResponsesMessage) bool {
		return item.Role != nil && *item.Role == schemas.ResponsesInputMessageRoleSystem
	}
	if start := slices.IndexFunc(input, func(item schemas.ResponsesMessage) bool { return !system(&item) }); start >= 0 && !ClaudeFeaturesOf(r.Deployment.ModelID).LaterSystem {
		for index := range input[start:] {
			if item := &input[start+index]; system(item) && !item.IsEffortOnlySystemItem() {
				return messagesError("", "role 'system' is not supported on this model")
			}
		}
	}
	if !schemas.HasPerMessageOutputConfig(input) {
		return nil
	}
	if !r.Deployment.takesMessageEffort() {
		hoisted := (&schemas.BifrostResponsesRequest{Input: input, Params: &request.ResponsesParameters}).HoistPerMessageEffort()
		request.Input.OpenAIResponsesRequestInputArray, request.Reasoning = hoisted.Input, hoisted.Params.Reasoning
		return nil
	}
	// Other deployments share the items.
	input = slices.Clone(input)
	for index := range input {
		config := input[index].OutputConfig
		if config == nil || config.Effort == nil {
			continue
		}
		selected, err := normalizeReasoningEffort(*config.Effort, r.Deployment, r.outputTokenLimit)
		if err != nil {
			return err
		}
		input[index].OutputConfig = &schemas.ResponsesMessageOutputConfig{Effort: selected.Effort}
	}
	request.Input.OpenAIResponsesRequestInputArray = input
	return nil
}

type messagesThinkingKey struct{}

// MessagesThinking is the thinking parameter of the Messages request that a call serves, or nil when
// the request has none.
func MessagesThinking(ctx *schemas.BifrostContext) *anthropicprovider.AnthropicThinking {
	thinking, _ := ctx.Value(messagesThinkingKey{}).(*anthropicprovider.AnthropicThinking)
	return thinking
}

// messagesToResponses checks a Messages request and returns its Responses form, with the values
// that write the client's own thinking, effort and tools back into each hosting's body: those that
// core's conversion keeps on its context, and the thinking parameter.
// They hold nothing of the client's body.
func messagesToResponses(fields map[string]json.RawMessage) (map[string]json.RawMessage, map[any]any, error) {
	if err := checkMessagesObject(fields, "", messagesBody); err != nil {
		return nil, nil, err
	}
	for _, name := range []string{"max_tokens", "messages"} {
		if !rawJSONValueSet(fields[name]) {
			return nil, nil, messagesError(name, "Field required")
		}
	}
	// auto runs a Standard request on a Priority Tier commitment of the account first, and
	// standard_only keeps it off one (StandardOnly).
	switch tier := fields["service_tier"]; {
	case rawJSONValueSet(tier) && rawStringValue(tier) != "auto" && rawStringValue(tier) != "standard_only":
		return nil, nil, messagesError("service_tier", "Input should be 'auto' or 'standard_only'")
	}
	speed := rawStringValue(fields["speed"])
	if rawJSONValueSet(fields["speed"]) && speed != "standard" && speed != "fast" {
		return nil, nil, messagesError("speed", "Input should be 'fast' or 'standard', got '"+speed+"'")
	}
	request, err := typedMessages(fields)
	if err != nil {
		return nil, nil, messagesError("", "Input should be a valid Messages request")
	}
	servers, err := messagesMCPServers(request)
	if err != nil {
		return nil, nil, err
	}
	compacts := request.ContextManagement != nil && slices.ContainsFunc(request.ContextManagement.Edits,
		func(edit anthropicprovider.ContextManagementEdit) bool {
			return edit.Type == anthropicprovider.ContextManagementEditTypeCompact
		})
	for m, message := range request.Messages {
		for b, block := range message.Content.ContentBlocks {
			path := "messages." + strconv.Itoa(m) + ".content." + strconv.Itoa(b)
			compaction := block.Type == anthropicprovider.AnthropicContentBlockTypeCompaction
			switch {
			case compaction && !compacts:
				return nil, nil, messagesError(path, "`compaction` blocks require a `compact_20260112` strategy in `context_management.edits`.")
			case compaction && block.Content != nil && block.Content.ContentStr != nil && *block.Content.ContentStr == "":
				return nil, nil, messagesError(path+".compaction.content", "content cannot be empty")
			case block.Type == anthropicprovider.AnthropicContentBlockTypeThinking && (block.Signature == nil || *block.Signature == ""):
				return nil, nil, messagesError(path+".thinking.signature", "Field required")
			case block.Type == anthropicprovider.AnthropicContentBlockTypeRedactedThinking && (block.Data == nil || *block.Data == ""):
				return nil, nil, messagesError(path+".redacted_thinking.data", "Field required")
			}
		}
	}
	if err := checkMessagesSystemTurns(request.Messages); err != nil {
		return nil, nil, err
	}
	if thinking := request.Thinking; thinking != nil {
		switch {
		case thinking.Type == "":
			thinking.Type = "adaptive"
		case thinking.Type == "enabled" && thinking.BudgetTokens == nil:
			return nil, nil, messagesError("thinking.enabled.budget_tokens", "Field required")
		case thinking.Type == "between_tools":
			// One model's own name for thinking that is off. Every deployment gets the form that it
			// takes.
			thinking.Type = "disabled"
		}
	}
	// The route serves Claude alone, so core converts every request as Claude's, whatever the
	// selector names: it keeps signed thinking in the place where the client sent it.
	request.Model = "claude"
	for m := range request.Messages {
		messagesTextDocumentsAsBase64(request.Messages[m].Content.ContentBlocks)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if request.Thinking != nil {
		thinking := *request.Thinking
		ctx.SetValue(messagesThinkingKey{}, &thinking)
	}
	converted := request.ToBifrostResponsesRequest(ctx)
	markHostedCalls(converted.Input, request.Messages)
	responses := make(map[string]json.RawMessage, len(fields)+4)
	for _, name := range messagesPassedFields {
		if raw := fields[name]; rawJSONValueSet(raw) {
			responses[name] = bytes.Clone(raw)
		}
	}
	if raw := fields["max_tokens"]; rawJSONValueSet(raw) {
		responses["max_output_tokens"] = bytes.Clone(raw)
	}
	// speed chooses the tier as service_tier does on the other routes, so standard keeps a request
	// off the Fast deployment that its model names, whose price is higher.
	if speed != "" {
		responses["service_tier"] = json.RawMessage(strconv.Quote(speed))
	}
	if output, err := rawjson.Object(fields["output_config"]); err == nil && rawJSONValueSet(output["task_budget"]) {
		responses["task_budget"] = bytes.Clone(output["task_budget"])
	}
	input, err := sonic.Marshal(messagesReasoningItems(converted.Input))
	if err != nil {
		return nil, nil, err
	}
	responses["input"] = input
	put := func(name string, value any) {
		if err == nil {
			responses[name], err = sonic.Marshal(value)
		}
	}
	if params := converted.Params; params != nil {
		if params.User != nil {
			put("user", params.User)
		}
		if reasoning := params.Reasoning; reasoning != nil {
			// Core gives a thinking budget the effort of its share of max_tokens, and adaptive
			// thinking the effort high, which is not every model's default. The reasoning names an
			// effort only where the client sent one, and none where it turned thinking off.
			if sentEffort := request.OutputConfig != nil && request.OutputConfig.Effort != nil; !sentEffort && request.Thinking.Type != "disabled" {
				reasoning.Effort = nil
			}
			put("reasoning", reasoning)
		}
		if params.Text != nil {
			put("text", params.Text)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	if raw := fields["tool_choice"]; rawJSONValueSet(raw) {
		if err := messagesToolChoice(raw, request.Tools, responses); err != nil {
			return nil, nil, err
		}
	}
	if raw := fields["tools"]; rawJSONValueSet(raw) {
		if responses["tools"], err = messagesResponsesTools(raw, servers); err != nil {
			return nil, nil, err
		}
	}
	return responses, ctx.GetUserValues(), nil
}

// messagesToolChoice writes a tool_choice into the Responses form: any as required, a named tool as
// the selector of its kind, a client tool as a function and a web tool by its declared type, and
// disable_parallel_tool_use as parallel_tool_calls. Anthropic counts no MCP server as a tool that
// the request provides, so neither any nor a name can force one (capture anthropic/tool-choice).
func messagesToolChoice(raw json.RawMessage, tools []anthropicprovider.AnthropicTool, responses map[string]json.RawMessage) error {
	choice, err := rawjson.Object(raw)
	if err != nil {
		return err
	}
	switch rawStringValue(choice["type"]) {
	case "any":
		if !slices.ContainsFunc(tools, func(tool anthropicprovider.AnthropicTool) bool { return tool.MCPToolset == nil }) {
			return messagesError("", "tool_choice.any may only be specified while providing tools")
		}
		responses["tool_choice"] = json.RawMessage(`"required"`)
	case "tool":
		if !rawJSONValueSet(choice["name"]) {
			return messagesError("tool_choice.tool.name", "Field required")
		}
		name := rawStringValue(choice["name"])
		index := slices.IndexFunc(tools, func(tool anthropicprovider.AnthropicTool) bool {
			return tool.MCPToolset == nil && tool.Name == name
		})
		if index < 0 {
			return messagesError("", "Tool '"+name+"' not found in provided tools")
		}
		selector := struct {
			Type string `json:"type"`
			Name string `json:"name,omitempty"`
		}{"function", name}
		if declared := tools[index].Type; declared != nil && ClaudeWebToolDate(string(*declared)) != "" {
			selector.Type, selector.Name = string(*declared), ""
		}
		if responses["tool_choice"], err = sonic.Marshal(selector); err != nil {
			return err
		}
	default:
		responses["tool_choice"] = bytes.Clone(choice["type"])
	}
	if disabled := choice["disable_parallel_tool_use"]; rawJSONValueSet(disabled) {
		responses["parallel_tool_calls"] = strconv.AppendBool(nil, !rawJSONTrue(disabled))
	}
	return nil
}

// messagesMCPServers checks the request's MCP servers against its mcp_toolset tools, as Anthropic
// does, and returns the servers by name: each server has a URL and a name of its own, and exactly
// one toolset names it. Core writes each server in the place of its toolset, so it would keep
// neither a toolset without its server nor a server without a toolset.
func messagesMCPServers(request *anthropicprovider.AnthropicMessageRequest) (map[string]anthropicprovider.AnthropicMCPServerV2, error) {
	servers := make(map[string]anthropicprovider.AnthropicMCPServerV2, len(request.MCPServers))
	for index, server := range request.MCPServers {
		path := "mcp_servers." + strconv.Itoa(index)
		switch _, repeated := servers[server.Name]; {
		case server.URL == "":
			return nil, messagesError(path+".url", "Field required")
		case server.Name == "":
			return nil, messagesError(path+".name", "Field required")
		case repeated:
			return nil, messagesError("mcp_servers", "MCP server names must be unique")
		}
		servers[server.Name] = server
	}
	used := make(map[string]bool, len(servers))
	for index, tool := range request.Tools {
		if tool.MCPToolset == nil {
			continue
		}
		switch name := tool.MCPToolset.MCPServerName; {
		case name == "":
			return nil, messagesError("tools."+strconv.Itoa(index)+".mcp_toolset.mcp_server_name", "Field required")
		case servers[name].Name == "":
			return nil, messagesError("", "`mcp_toolset` references server '"+name+"' which is not defined in `mcp_servers`.")
		case used[name]:
			return nil, messagesError("tools", "Each MCP server can only be configured once. Duplicate server(s): "+name)
		default:
			used[name] = true
		}
	}
	for _, server := range request.MCPServers {
		if !used[server.Name] {
			return nil, messagesError("", "MCP server '"+server.Name+"' is defined but not referenced by any `mcp_toolset` in `tools`.")
		}
	}
	return servers, nil
}

// markHostedCalls gives each call of a hosted tool the cache mark of its blocks, which core's
// conversion leaves out. The call and its result are one item with one mark: the result's where both
// have one, because it covers the call too. A call and a result in messages of their own are two
// items with the same ID.
func markHostedCalls(items []schemas.ResponsesMessage, messages []anthropicprovider.AnthropicMessage) {
	calls, results := map[string]*schemas.CacheControl{}, map[string]*schemas.CacheControl{}
	for _, message := range messages {
		for _, block := range message.Content.ContentBlocks {
			switch {
			case block.CacheControl == nil:
			case block.Type == anthropicprovider.AnthropicContentBlockTypeServerToolUse, block.Type == anthropicprovider.AnthropicContentBlockTypeMCPToolUse:
				if block.ID != nil {
					calls[*block.ID] = block.CacheControl
				}
			case block.ToolUseID != nil && block.Type != anthropicprovider.AnthropicContentBlockTypeToolResult:
				results[*block.ToolUseID] = block.CacheControl
			}
		}
	}
	mark := func(item *schemas.ResponsesMessage, marks map[string]*schemas.CacheControl) {
		if item.ID != nil && item.CacheControl == nil {
			item.CacheControl = marks[*item.ID]
			delete(marks, *item.ID)
		}
	}
	for index := len(items) - 1; index >= 0 && len(results) > 0; index-- {
		mark(&items[index], results)
	}
	for index := 0; index < len(items) && len(calls) > 0; index++ {
		mark(&items[index], calls)
	}
}

// messagesReasoningItems gives each thinking and redacted_thinking block its own reasoning item, the
// form of the gateway's Responses replies, which holds the block in encrypted_content. Core joins a
// run of thinking blocks into one item.
func messagesReasoningItems(converted []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	items := make([]schemas.ResponsesMessage, 0, len(converted))
	add := func(block anthropicprovider.AnthropicContentBlock) {
		encoded, _ := anthropicprovider.EncodeThinkingBlock(block)
		items = append(items, schemas.ResponsesMessage{
			Type:               schemas.Ptr(schemas.ResponsesMessageTypeReasoning),
			ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}, EncryptedContent: &encoded},
		})
	}
	for _, item := range converted {
		if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeReasoning {
			items = append(items, item)
			continue
		}
		if item.Content != nil {
			for _, block := range item.Content.ContentBlocks {
				if block.Type == schemas.ResponsesOutputMessageContentTypeReasoning && block.Text != nil {
					add(anthropicprovider.AnthropicContentBlock{Type: anthropicprovider.AnthropicContentBlockTypeThinking, Thinking: block.Text, Signature: block.Signature})
				}
			}
		}
		if item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
			add(anthropicprovider.AnthropicContentBlock{Type: anthropicprovider.AnthropicContentBlockTypeRedactedThinking, Data: item.ResponsesReasoning.EncryptedContent})
		}
	}
	return items
}

// messagesResponsesTools writes each tool as a Responses request names it for Claude: a client tool
// as a function, and web search and web fetch with their domains in filters. Anthropic's bash and
// text editor tools keep their own form. A client tool leaves out eager_input_streaming, which the
// gateway sets on every client tool of a Claude request (streamToolInput). An mcp_toolset and its
// server become one remote MCP tool (messagesMCPTool).
func messagesResponsesTools(raw json.RawMessage, servers map[string]anthropicprovider.AnthropicMCPServerV2) (json.RawMessage, error) {
	items, err := rawjson.Array(raw)
	if err != nil {
		return nil, err
	}
	tools := make([]map[string]json.RawMessage, len(items))
	for index, item := range items {
		tool, err := rawjson.Object(item)
		if err != nil {
			return nil, err
		}
		out := make(map[string]json.RawMessage, len(tool))
		for key, value := range tool {
			if rawJSONValueSet(value) {
				out[key] = value
			}
		}
		switch rawStringValue(out["type"]) {
		case "", "custom":
			out["type"] = json.RawMessage(`"function"`)
			if schema, ok := out["input_schema"]; ok {
				out["parameters"] = schema
				delete(out, "input_schema")
			}
			delete(out, "eager_input_streaming")
		default:
			if ClaudeWebToolDate(rawStringValue(out["type"])) == "" {
				break
			}
			filters := map[string]json.RawMessage{}
			for _, key := range []string{"allowed_domains", "blocked_domains"} {
				if value, ok := out[key]; ok {
					filters[key] = value
					delete(out, key)
				}
			}
			if len(filters) > 0 {
				if out["filters"], err = sonic.Marshal(filters); err != nil {
					return nil, err
				}
			}
		case "mcp_toolset":
			if out, err = messagesMCPTool(out, servers[rawStringValue(out["mcp_server_name"])], "tools."+strconv.Itoa(index)+".mcp_toolset"); err != nil {
				return nil, err
			}
		}
		tools[index] = out
	}
	return sonic.Marshal(tools)
}

// messagesMCPTool writes an mcp_toolset and its server as the remote MCP tool of a Responses request,
// which Claude runs without asking the client (require_approval never). The toolset's own settings
// keep their form, in default_config and tool_configs, from which core writes the toolset back as
// the client sent it. A toolset that turns off the tools that it does not name lists the ones that
// it turns on in allowed_tools, which policies read. When it turns none on, policies read the empty
// list as every tool, as OpenAI reads one, which is more than Claude can call. Any other toolset can
// call every tool of the server.
func messagesMCPTool(toolset map[string]json.RawMessage, server anthropicprovider.AnthropicMCPServerV2, path string) (map[string]json.RawMessage, error) {
	tool := map[string]json.RawMessage{"type": json.RawMessage(`"mcp"`), "require_approval": json.RawMessage(`"never"`)}
	fields := map[string]any{"server_label": server.Name, "server_url": server.URL}
	if server.AuthorizationToken != nil {
		fields["authorization"] = *server.AuthorizationToken
	}
	type config struct {
		Enabled      *bool `json:"enabled"`
		DeferLoading *bool `json:"defer_loading"`
	}
	var defaults config
	var configs map[string]*config
	if raw := toolset["default_config"]; len(raw) > 0 {
		if err := sonic.Unmarshal(raw, &defaults); err != nil {
			return nil, err
		}
	}
	if raw := toolset["configs"]; len(raw) > 0 {
		if err := sonic.Unmarshal(raw, &configs); err != nil {
			return nil, err
		}
	}
	// A tool search that loads an MCP server's tools is unreviewed, as on OpenAI.
	deferred := map[string]*config{path + ".default_config": &defaults}
	for name, config := range configs {
		deferred[path+".configs."+name] = config
	}
	for _, at := range slices.Sorted(maps.Keys(deferred)) {
		if config := deferred[at]; config != nil && config.DeferLoading != nil && *config.DeferLoading {
			return nil, messagesError(at+".defer_loading", "Deferred loading of MCP tools is not supported")
		}
	}
	if defaults.Enabled != nil && !*defaults.Enabled {
		names := []string{}
		for _, name := range slices.Sorted(maps.Keys(configs)) {
			if config := configs[name]; config != nil && config.Enabled != nil && *config.Enabled {
				names = append(names, name)
			}
		}
		fields["allowed_tools"] = names
	}
	for name, value := range fields {
		encoded, err := sonic.Marshal(value)
		if err != nil {
			return nil, err
		}
		tool[name] = encoded
	}
	for from, to := range map[string]string{"default_config": "default_config", "configs": "tool_configs", "cache_control": "cache_control", "tools": "pinned_tools"} {
		if value, ok := toolset[from]; ok {
			tool[to] = value
		}
	}
	return tool, nil
}
