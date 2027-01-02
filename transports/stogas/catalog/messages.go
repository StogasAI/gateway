package catalog

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/bridge"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// A Messages request reaches planning, the Responses checks, policies, redaction, holds, records
// and settlement in its Responses form, which core's typed conversion makes. Core writes it back as
// each Claude hosting's Messages body. Its names are known at every depth: messagesBody lists every
// name that the gateway carries, and a refusal names the field in the words of Anthropic's own API
// (capture anthropic/messages-refusals), which Claude Code's recovery matches before it retries
// without the capability. The values are checked in the Responses form, as on the Responses route.

var (
	messagesSourceNeeds = map[string][]string{"base64": {"media_type", "data"}, "url": {"url"}, "file": {"file_id"}}
	messagesText        = fields{"type": stringValue, "text": stringValue, "cache_control": cacheControl}
	messagesImage       = fields{"type": stringValue, "cache_control": cacheControl,
		"transformations": refusedShape{message: "'transformations' is not supported. Scale the image before you send it.",
			harmless: `{"oversized_image":"downsize"}`},
		"source": taggedShape{tag: "type", needs: messagesSourceNeeds, shapes: map[string]fields{
			"base64": {"type": stringValue, "media_type": stringValue, "data": stringValue},
			"url":    {"type": stringValue, "url": stringValue},
			"file":   {"type": stringValue, "file_id": stringValue},
		}}}
	messagesDocument = fields{"type": stringValue, "title": stringValue, "context": stringValue, "cache_control": cacheControl,
		"citations": fields{"enabled": boolValue},
		"source": taggedShape{tag: "type", needs: messagesSourceNeeds, shapes: map[string]fields{
			"base64": {"type": stringValue, "media_type": stringValue, "data": stringValue},
			"text":   {"type": stringValue, "media_type": stringValue, "data": stringValue},
			"url":    {"type": stringValue, "url": stringValue},
			"file":   {"type": stringValue, "file_id": stringValue},
		}}}
	// A search result of the client's own, such as a passage of its documents, which Claude cites by its texts
	// (https://platform.claude.com/docs/en/build-with-claude/search-results). Another model reads it as text
	// (bridge.WrittenBlocksAsText).
	messagesSearchResult = fields{"type": stringValue, "source": stringValue, "title": stringValue, "cache_control": cacheControl,
		"citations": fields{"enabled": boolValue}, "content": listShape{taggedShape{tag: "type", shapes: map[string]fields{"text": messagesText}}}}
	// Claude cites a document of the request by its place there, a text by its characters, a PDF by its pages
	// and a document of blocks by those.
	messagesDocumentCitation = fields{"type": stringValue, "cited_text": stringValue, "document_index": integerValue,
		"document_title": stringValue, "file_id": stringValue}
	messagesCodeExecutionFiles = listShape{taggedShape{tag: "type", shapes: map[string]fields{
		"code_execution_output":      {"type": stringValue, "file_id": stringValue},
		"bash_code_execution_output": {"type": stringValue, "file_id": stringValue},
	}}}
	messagesSystemContent = contentShape{text: true, tag: "type", plain: true,
		shapes: map[string]fields{"text": messagesText}}
	// A system message after the conversation's start can also offer the model a tool or withdraw one, by
	// the name of a tool that the request declares. An offer can define a function instead, which holds,
	// policies and redaction read as one of the request's tools (ResponsesLoadedTools).
	messagesToolReferences = map[string]fields{
		"tool_reference":        {"type": stringValue, "name": stringValue},
		"mcp_tool_reference":    {"type": stringValue, "server_name": stringValue, "name": stringValue},
		"mcp_toolset_reference": {"type": stringValue, "server_name": stringValue},
	}
	messagesTurnContent = contentShape{text: true, tag: "type",
		needs: map[string][]string{"tool_addition": {"tool"}, "tool_removal": {"tool"}}, shapes: map[string]fields{
			"text": messagesText,
			"tool_addition": {"type": stringValue, "cache_control": cacheControl,
				"tool": taggedShape{tag: "type", shapes: joinShapes(messagesToolReferences, map[string]fields{
					"tool_definition": {"type": stringValue, "definition": taggedShape{tag: "type", untagged: "custom", plain: true,
						needs: map[string][]string{"custom": {"name"}}, shapes: map[string]fields{"custom": messagesFunction}}},
				})}},
			"tool_removal": {"type": stringValue, "cache_control": cacheControl,
				"tool": taggedShape{tag: "type", shapes: messagesToolReferences}},
		}}
	// Claude names who made each tool call, which the client sends back with its message: Claude itself, or
	// the run of its code that a tool lets call it (WebToolLetsCodeCall, or allowed_callers of a function).
	messagesCaller      = fields{"type": stringValue, "tool_id": stringValue}
	messagesLoadedTool  = fields{"type": stringValue, "tool_name": stringValue}
	messagesDownload    = fields{"type": stringValue, "download_id": stringValue, "url": stringValue}
	messagesBlockShapes = map[string]fields{
		"text": {"type": stringValue, "text": stringValue, "cache_control": cacheControl,
			"citations": listShape{taggedShape{tag: "type", shapes: map[string]fields{
				"char_location":          messagesDocumentCitation.and(fields{"start_char_index": integerValue, "end_char_index": integerValue}),
				"page_location":          messagesDocumentCitation.and(fields{"start_page_number": integerValue, "end_page_number": integerValue}),
				"content_block_location": messagesDocumentCitation.and(fields{"start_block_index": integerValue, "end_block_index": integerValue}),
				"web_search_result_location": {"type": stringValue, "url": stringValue, "title": stringValue,
					"encrypted_index": stringValue, "cited_text": stringValue},
				"search_result_location": {"type": stringValue, "source": stringValue, "title": stringValue, "cited_text": stringValue,
					"search_result_index": integerValue, "start_block_index": integerValue, "end_block_index": integerValue},
			}}}},
		"image":             messagesImage,
		"document":          messagesDocument,
		"search_result":     messagesSearchResult,
		"thinking":          {"type": stringValue, "thinking": stringValue, "signature": stringValue},
		"redacted_thinking": {"type": stringValue, "data": stringValue},
		"compaction": {"type": stringValue, "content": stringValue, "encrypted_content": stringValue,
			"cache_control": cacheControl},
		"tool_use": {"type": stringValue, "id": stringValue, "name": stringValue, "input": objectValue,
			"cache_control": cacheControl, "caller": messagesCaller, "toolset_name": stringValue},
		"tool_result": {"type": stringValue, "tool_use_id": stringValue, "is_error": boolValue,
			"cache_control": cacheControl, "toolset_name": stringValue,
			"status": stringValue, // Whether the call still runs (AnthropicWaitToolType).
			"content": contentShape{text: true, taggedShape: taggedShape{tag: "type", needs: messagesBlockNeeds, native: nativeBlock, untyped: messagesUntyped, shapes: map[string]fields{
				"text":           messagesText,
				"image":          messagesImage,
				"document":       messagesDocument,
				"search_result":  messagesSearchResult,
				"tool_reference": messagesLoadedTool,
				// The client's browser after a call of its toolset.
				"browser_state": {"type": stringValue,
					"tabs": listShape{fields{"tab_id": stringValue, "title": stringValue, "url": stringValue, "active": boolValue}},
					"state_changes": listShape{taggedShape{tag: "type", shapes: map[string]fields{
						"tab_opened":         {"type": stringValue, "tab_id": stringValue},
						"download_started":   messagesDownload,
						"download_completed": messagesDownload.and(fields{"path": stringValue, "size_bytes": integerValue}),
						"download_failed":    messagesDownload.and(fields{"error": stringValue}),
					}}}},
			}}}},
		// A search of Claude's own for tools that the request defers, and the tools that it loaded.
		"tool_search_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"content": taggedShape{tag: "type", shapes: map[string]fields{
				"tool_search_tool_search_result": {"type": stringValue,
					"tool_references": listShape{taggedShape{tag: "type", shapes: map[string]fields{"tool_reference": messagesLoadedTool}}}},
				"tool_search_tool_result_error": {"type": stringValue, "error_code": stringValue, "error_message": stringValue},
			}}},
		"server_tool_use": {"type": stringValue, "id": stringValue, "name": stringValue, "input": objectValue,
			"cache_control": cacheControl, "caller": messagesCaller},
		"web_search_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"caller": messagesCaller,
			"content": contentShape{single: true, taggedShape: taggedShape{tag: "type", shapes: map[string]fields{
				"web_search_result": {"type": stringValue, "url": stringValue, "title": stringValue,
					"encrypted_content": stringValue, "page_age": stringValue},
				"web_search_tool_result_error": {"type": stringValue, "error_code": stringValue},
			}}}},
		"web_fetch_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"caller": messagesCaller,
			"content": taggedShape{tag: "type", shapes: map[string]fields{
				"web_fetch_result": {"type": stringValue, "url": stringValue, "retrieved_at": stringValue,
					"content": taggedShape{tag: "type", plain: true, needs: messagesBlockNeeds, shapes: map[string]fields{"document": messagesDocument}}},
				"web_fetch_tool_result_error": {"type": stringValue, "error_code": stringValue},
			}}},
		// The results of code execution (captures anthropic/code-execution and
		// anthropic/web-dynamic-filtering). Anthropic encrypts the output of code that read search
		// results.
		"code_execution_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"content": taggedShape{tag: "type", shapes: map[string]fields{
				"code_execution_result": {"type": stringValue, "stdout": stringValue, "stderr": stringValue,
					"return_code": integerValue, "abort_reason": stringValue, "content": messagesCodeExecutionFiles},
				"encrypted_code_execution_result": {"type": stringValue, "encrypted_stdout": stringValue, "stderr": stringValue,
					"return_code": integerValue, "content": messagesCodeExecutionFiles},
				"code_execution_tool_result_error": {"type": stringValue, "error_code": stringValue},
			}}},
		"bash_code_execution_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"content": taggedShape{tag: "type", shapes: map[string]fields{
				"bash_code_execution_result": {"type": stringValue, "stdout": stringValue, "stderr": stringValue,
					"return_code": integerValue, "content": messagesCodeExecutionFiles},
				"bash_code_execution_tool_result_error": {"type": stringValue, "error_code": stringValue},
			}}},
		"text_editor_code_execution_tool_result": {"type": stringValue, "tool_use_id": stringValue, "cache_control": cacheControl,
			"content": taggedShape{tag: "type", shapes: map[string]fields{
				"text_editor_code_execution_view_result": {"type": stringValue, "file_type": stringValue, "content": stringValue,
					"start_line": integerValue, "num_lines": integerValue, "total_lines": integerValue},
				"text_editor_code_execution_create_result": {"type": stringValue, "is_file_update": boolValue},
				"text_editor_code_execution_str_replace_result": {"type": stringValue, "lines": stringValues, "old_start": integerValue,
					"old_lines": integerValue, "new_start": integerValue, "new_lines": integerValue},
				"text_editor_code_execution_tool_result_error": {"type": stringValue, "error_code": stringValue, "error_message": stringValue},
			}}},
	}
	messagesUntyped = []string{"search_result", "browser_state"}
	// Core's conversion leaves out a block that lacks one of these, which Anthropic requires.
	messagesBlockNeeds = map[string][]string{"image": {"source"}, "document": {"source"},
		"redacted_thinking": {"data"}, "tool_use": {"id", "name"}, "tool_result": {"tool_use_id"}}
	// The tools of Claude's own that a server_tool_use can call.
	messagesServerTools = map[string]oneOf{"server_tool_use": {"web_search", "web_fetch", "code_execution", "bash_code_execution",
		"text_editor_code_execution", "tool_search_tool_bm25", "tool_search_tool_regex"}}
	messagesBlocks = contentShape{text: true, tag: "type", needs: messagesBlockNeeds, native: nativeBlock, untyped: messagesUntyped, named: messagesServerTools, shapes: messagesBlockShapes}
	// Claude writes the calls of its MCP connector and their results in its own messages, and
	// Anthropic refuses them in a user message (capture anthropic/mcp-connector).
	messagesAssistantBlocks = contentShape{text: true, tag: "type", needs: messagesBlockNeeds, native: nativeBlock, untyped: messagesUntyped, named: messagesServerTools,
		shapes: joinShapes(messagesBlockShapes, map[string]fields{
			"mcp_tool_use": {"type": stringValue, "id": stringValue, "name": stringValue, "server_name": stringValue,
				"input": objectValue, "cache_control": cacheControl},
			"mcp_tool_result": {"type": stringValue, "tool_use_id": stringValue, "is_error": boolValue, "cache_control": cacheControl,
				"content": contentShape{text: true, taggedShape: taggedShape{tag: "type", needs: messagesBlockNeeds, shapes: map[string]fields{
					"text":  {"type": stringValue, "text": stringValue},
					"image": messagesImage, // From mcp-client-2026-11-21 on (capture anthropic/mcp-tool-images).
				}}}},
			// The tools that a server lists, which the connector writes from
			// ClaudeMCPToolListingVersion on and takes back (capture anthropic/mcp-tool-listing).
			"mcp_tool_listing": {"type": stringValue, "mcp_server_name": stringValue, "tools": messagesMCPListedTools},
		})}
	messagesMCPToolConfig = fields{"enabled": boolValue, "defer_loading": boolValue}
	// A server's tools as the connector lists them and as a toolset pins them.
	messagesMCPListedTools = listShape{fields{"name": stringValue, "description": stringValue,
		"input_schema": objectValue, "annotations": objectValue}}
	// Anthropic decides which version takes use_cache and response_inclusion. The gateway holds
	// allowed_callers to the versions that bring their own code (checkPlaces).
	messagesWebSearchTool = fields{"type": stringValue, "name": stringValue, "max_uses": integerValue,
		"allowed_domains": stringValues, "blocked_domains": stringValues, "cache_control": cacheControl,
		"allowed_callers": stringValues, "response_inclusion": stringValue,
		"user_location": fields{"type": stringValue, "city": stringValue, "region": stringValue,
			"country": stringValue, "timezone": stringValue}}
	messagesWebFetchTool = fields{"type": stringValue, "name": stringValue, "max_uses": integerValue,
		"allowed_domains": stringValues, "blocked_domains": stringValues, "max_content_tokens": integerValue,
		"cache_control": cacheControl, "allowed_callers": stringValues, "use_cache": boolValue,
		"response_inclusion": stringValue, "citations": fields{"enabled": boolValue}}
	messagesFunction = fields{"type": stringValue, "name": stringValue, "description": stringValue, "input_schema": objectValue,
		"cache_control": cacheControl, "defer_loading": boolValue, "strict": boolValue, "eager_input_streaming": boolValue,
		"input_examples": listShape{objectValue}}
	messagesToolSearch = fields{"type": stringValue, "name": stringValue, "cache_control": cacheControl}
	messagesClientTool = messagesToolSearch.and(fields{"defer_loading": boolValue, "input_examples": listShape{objectValue}})
	messagesToolset    = fields{"type": stringValue, "cache_control": cacheControl, "configs": mapShape{messagesMCPToolConfig}}
	messagesTools      = listShape{toolShape{taggedShape{tag: "type", untagged: "custom", needs: map[string][]string{"custom": {"name"}, "mcp_toolset": {"mcp_server_name"}},
		shapes: joinShapes(claudeVersions(messagesWebSearchTool, messagesWebFetchTool, messagesToolSearch), map[string]fields{
			"custom":                          messagesFunction,
			"tool_search_tool_bm25":           messagesToolSearch,
			"tool_search_tool_bm25_20251119":  messagesToolSearch,
			"tool_search_tool_regex":          messagesToolSearch,
			"tool_search_tool_regex_20251119": messagesToolSearch,
			AnthropicBashToolType:             messagesClientTool,
			AnthropicTextEditorToolType:       messagesClientTool.and(fields{"max_characters": integerValue}),
			AnthropicMemoryToolType:           messagesClientTool,
			AnthropicWaitToolType:             messagesToolSearch.and(fields{"max_wait_seconds": integerValue}),
			AnthropicComputerToolsetType:      messagesToolset,
			AnthropicBrowserToolsetType:       messagesToolset,
			"mcp_toolset": {"type": stringValue, "mcp_server_name": stringValue, "cache_control": cacheControl,
				"default_config": messagesMCPToolConfig, "configs": mapShape{messagesMCPToolConfig}, "tools": messagesMCPListedTools},
		})}}}
	claudeAmount = fields{"type": stringValue, "value": integerValue}
	taskBudget   = fields{"type": stringValue, "total": integerValue, "remaining": integerValue}
	// Another kind of edit could cost what no hold covers, as a compaction does. The Responses route takes the
	// edits too, beside the compaction of OpenAI, a list.
	contextEdits = fields{"edits": listShape{taggedShape{tag: "type", shapes: map[string]fields{
		"clear_thinking_20251015": {"type": anyValue, "keep": textOrObject{object: claudeAmount}}, // "all", or an amount
		"clear_tool_uses_20250919": {"type": anyValue, "clear_tool_inputs": orTexts{boolValue}, "exclude_tools": stringValues,
			"clear_at_least": claudeAmount, "keep": claudeAmount, "trigger": claudeAmount},
		"compact_20260112": {"type": anyValue, "instructions": stringValue, "pause_after_compaction": boolValue, "trigger": claudeAmount},
	}}}}
	messagesFormat = taggedShape{tag: "type", plain: true, shapes: map[string]fields{"json_schema": {"type": stringValue, "schema": objectValue}}}
	// What Claude does with thinking that no longer fits the conversation before it.
	messagesBlockBinding = fields{"prefix_mismatch_behavior": stringValue}
	// messagesBody lists the fields of a Messages request: Anthropic's that the gateway carries, those that
	// it refuses with a message of its own, and the gateway's own, which work as on the other routes.
	messagesBody = fields{
		"model": stringValue,
		"messages": listShape{taggedShape{tag: "role", plain: true, shapes: map[string]fields{
			"user":      {"role": stringValue, "content": messagesBlocks},
			"assistant": {"role": stringValue, "content": messagesAssistantBlocks},
			"system": {"role": stringValue, "content": messagesTurnContent, "clear_at": stringValue,
				"output_config": fields{"effort": effortWords}},
		}}},
		"max_tokens":     integerValue,
		"system":         messagesSystemContent,
		"metadata":       fields{"user_id": stringValue},
		"stop_sequences": stringValues,
		"stream":         boolValue,
		"temperature":    numberValue,
		"top_k":          integerValue,
		"top_p":          numberValue,
		"thinking": taggedShape{tag: "type", untagged: "adaptive", shapes: map[string]fields{
			"adaptive":      {"type": stringValue, "display": stringValue, "block_binding": messagesBlockBinding},
			"between_tools": {"type": stringValue},
			"disabled":      {"type": stringValue},
			"enabled":       {"type": stringValue, "budget_tokens": integerValue, "display": stringValue, "block_binding": messagesBlockBinding},
		}},
		"tools": messagesTools,
		"tool_choice": taggedShape{tag: "type", needs: map[string][]string{"tool": {"name"}}, shapes: map[string]fields{
			"auto": {"type": stringValue, "disable_parallel_tool_use": boolValue},
			"any":  {"type": stringValue, "disable_parallel_tool_use": boolValue},
			"tool": {"type": stringValue, "name": stringValue, "disable_parallel_tool_use": boolValue},
			"none": {"type": stringValue},
		}},
		"output_config": fields{"effort": effortWords, "task_budget": taskBudget, "format": messagesFormat},
		// Anthropic still takes the name that the format had in its beta, as older SDKs send it
		// (https://platform.claude.com/docs/en/build-with-claude/structured-outputs).
		"output_format":      messagesFormat,
		"context_management": contextEdits,
		// The container of an earlier reply, in which the request's code goes on, by its ID, or an object that also
		// lists the skills which the container loads.
		"container":     textOrObject{object: fields{"id": stringValue, "skills": listShape{each(stringValue, "type", "skill_id", "version")}}},
		"cache_control": cacheControl,
		"diagnostics":   fields{"previous_message_id": stringValue},
		// The credit of a refusal, with which a retry on another model costs what it would have there from the start.
		"fallback_credit_token": textOrObject{object: fields{"token": stringValue, "mode": stringValue}},
		"safeguards": listShape{taggedShape{tag: "type", plain: true, shapes: map[string]fields{
			"dangerous_tool_use": {"type": stringValue, "classifier_context": objectValue},
		}}},
		// auto runs a Standard request on a Priority Tier commitment of the account first, and standard_only keeps
		// it off one (StandardOnly).
		"service_tier": oneOf{"auto", "standard_only"},
		"speed":        stringValue,
		// Fields of Anthropic's that decide what a request holds, what its reply is or who pays for it.
		"billing_policy": refusedShape{message: "'billing_policy' is not supported. The credential that sends a request pays for it."},
		"compaction":     refusedShape{message: "'compaction' is not supported. Use the compact_20260112 edit in 'context_management'."},
		"thread":         refusedShape{message: "'thread' is not supported. Send the whole conversation in 'messages'."},
		"mcp_servers": listShape{taggedShape{tag: "type", plain: true, needs: map[string][]string{"url": {"url", "name"}}, shapes: map[string]fields{
			"url": {"type": stringValue, "url": stringValue, "name": stringValue, "authorization_token": stringValue},
		}}},
		"policy":          anyValue,
		"encryption_keys": anyValue,
		"labels":          textMap,
		"models":          stringValues,
		"fallbacks":       textOrObject{oneOf{"default"}, fallbackModels},
		"provider":        anyValue,
		"session_id":      anyValue,
	}.and(refusedOnMessages)
)

// messagesPassedFields keep their name in the Responses form, whose checks read them.
var messagesPassedFields = []string{
	"model", "models", "fallbacks", "stream", "temperature", "top_p", "top_k", "stop_sequences", "context_management", "cache_control",
	"container", "diagnostics", "fallback_credit_token", "safeguards", "policy", "encryption_keys", "labels", "provider", "session_id",
}

// rawJSONValueSet reports a value that names something: present and not null.
func rawJSONValueSet(raw json.RawMessage) bool {
	return len(raw) > 0 && !rawJSONNull(raw)
}

// Betas reads the values of a Messages request's anthropic-beta headers, each once.
func Betas(headers []string) (values []string) {
	for _, header := range headers {
		for value := range strings.SplitSeq(header, ",") {
			if value = strings.TrimSpace(value); value != "" && !slices.Contains(values, value) {
				values = append(values, value)
			}
		}
	}
	return values
}

func messagesError(path, message string) error {
	if path != "" {
		message = path + ": " + message
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message}
}

// checkMessagesFields refuses the first value of a Messages request that its shape does not allow, in the
// words of Anthropic's API. It returns what no shape lists (unvetted).
func checkMessagesFields(body map[string]json.RawMessage) (unvetted, error) {
	taken, strange, found := messagesBody.take(body, true)
	if found != nil {
		return unvetted{}, messagesFieldError(found)
	}
	if strange != nil {
		taken.nativeRefusal(strange, messagesFieldError(strange), strings.Join(messagesPlace(strange), "."))
	}
	return taken, nil
}

// messagesPlace is the path of a misfit as Anthropic writes one, such as tools.0.type.
func messagesPlace(found *misfit) []string {
	steps := make([]string, 0, len(found.path))
	for _, step := range slices.Backward(found.path) {
		if step.name == "" {
			step.name = strconv.Itoa(step.index)
		}
		steps = append(steps, step.name)
	}
	return steps
}

func messagesFieldError(found *misfit) error {
	steps := messagesPlace(found)
	path := strings.Join(steps, ".")
	switch found.problem {
	case missingTag:
		return messagesError(path, "Field required")
	case refusedName:
		if len(steps) == 1 { // The message begins with the name.
			path = ""
		}
		return messagesError(path, found.value)
	case otherKind:
		if found.value == "" {
			return messagesError(path, "Input does not match the expected shape.")
		}
		return messagesError(path, "Input should be "+found.value)
	}
	switch tag := found.tagged.tag; {
	case tag == "role":
		return messagesError("messages", `Unexpected role "`+found.value+`". Allowed roles are "user", "assistant" or "system".`)
	case found.tagged.plain, tag == "":
		return messagesError(path, "Input should be "+policy.Enumerated(quotedWords(found.supported), "or"))
	default:
		return messagesError(strings.TrimSuffix(path, "."+tag), fmt.Sprintf("Input tag '%s' found using '%s' does not match any of the expected tags: %s",
			found.value, tag, strings.Join(quotedWords(found.supported), ", ")))
	}
}

// messagesThinking returns the blocks of a message with their thinking in the form that core carries. Thinking without a
// signature is reasoning in plain text (PlainReasoning), as the gateway returns that of most models, with an empty one.
// It goes to no model when it says nothing, or beside thinking that is signed or encrypted, whose summary it is. The
// signature of Claude's thinking stands for a text that the client left out.
func messagesThinking(blocks []anthropicprovider.AnthropicContentBlock) []anthropicprovider.AnthropicContentBlock {
	says := func(text *string) bool { return text != nil && *text != "" }
	signed := func(block anthropicprovider.AnthropicContentBlock) bool {
		return block.Type == anthropicprovider.AnthropicContentBlockTypeRedactedThinking ||
			block.Type == anthropicprovider.AnthropicContentBlockTypeThinking && says(block.Signature)
	}
	sealed, kept := slices.ContainsFunc(blocks, signed), blocks[:0]
	for _, block := range blocks {
		switch {
		case block.Type != anthropicprovider.AnthropicContentBlockTypeThinking:
		case signed(block):
			block.Thinking = cmp.Or(block.Thinking, new(""))
		case sealed || !says(block.Thinking):
			continue
		default:
			block.Signature = nil
		}
		kept = append(kept, block)
	}
	return kept
}

// messagesDocuments returns the blocks of a message or a tool result with their documents in the form that core carries.
//
// A plain text document gets a base64 text/plain source. Core would carry a text source's text in file_data, where file
// processing reads base64. As a text/plain data URL, the document is a text file that text extraction, input checks and
// the token hold read, and core sends Claude the same text source.
//
// The context of a document, which core drops, becomes a text before it. Claude reads both and cites neither, and as a
// text, each model and each check of the request reads it too.
func messagesDocuments(blocks []anthropicprovider.AnthropicContentBlock) []anthropicprovider.AnthropicContentBlock {
	contexts := 0
	for i := range blocks {
		block := &blocks[i]
		switch block.Type {
		case anthropicprovider.AnthropicContentBlockTypeDocument:
			if documentContext(block) != nil {
				contexts++
			}
			if block.Source == nil {
				continue
			}
			if source := block.Source.SourceObj; source != nil && source.Type == "text" && source.Data != nil {
				encoded := base64.StdEncoding.EncodeToString([]byte(*source.Data))
				source.Type, source.Data, source.MediaType = "base64", &encoded, new("text/plain")
			}
		case anthropicprovider.AnthropicContentBlockTypeToolResult:
			if block.Content != nil {
				block.Content.ContentBlocks = messagesDocuments(block.Content.ContentBlocks)
			}
		}
	}
	if contexts == 0 {
		return blocks
	}
	parted := make([]anthropicprovider.AnthropicContentBlock, 0, len(blocks)+contexts)
	for _, block := range blocks {
		if text := documentContext(&block); text != nil {
			parted = append(parted, anthropicprovider.AnthropicContentBlock{Type: anthropicprovider.AnthropicContentBlockTypeText, Text: text})
			block.Context = nil
		}
		parted = append(parted, block)
	}
	return parted
}

// documentContext is what a client says about a document of the conversation, or nil. Core carries that of a page that
// Claude fetched, inside the result.
func documentContext(block *anthropicprovider.AnthropicContentBlock) *string {
	if block.Type != anthropicprovider.AnthropicContentBlockTypeDocument || block.Context == nil || *block.Context == "" {
		return nil
	}
	return block.Context
}

// carryMessagesReasoning gives the deployment the reasoning controls of a Messages request. The efforts that its
// system messages set for the turns after them become the nearest that the deployment has, or, where it takes none on
// a message, the one in effect for the reply becomes the effort of the request.
func (r *ResolvedRequest) carryMessagesReasoning(request *openaiprovider.OpenAIResponsesRequest, own messagesReasoning) error {
	input := request.Input.OpenAIResponsesRequestInputArray
	if !r.Deployment.takesMessageEffort() {
		hoisted := (&schemas.BifrostResponsesRequest{Input: input, Params: &request.ResponsesParameters}).HoistPerMessageEffort()
		request.Input.OpenAIResponsesRequestInputArray, request.Reasoning = hoisted.Input, hoisted.Params.Reasoning
		if !r.UsesClaudeWire() {
			request.Reasoning = own.control(request.Reasoning, r.Deployment)
		}
		return nil
	}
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
	return nil
}

type (
	unvettedKey       struct{}
	messagesPlacesKey struct{}
)

// messagesFiles returns the paths of the images and the documents of a Messages request in their order, by the ID of
// the call of Claude's own that returned them, or by "" for those that the client sent.
func messagesFiles(messages []anthropicprovider.AnthropicMessage) map[string][]string {
	sent := map[string][]string{}
	var visit func(path, call string, blocks []anthropicprovider.AnthropicContentBlock)
	visit = func(path, call string, blocks []anthropicprovider.AnthropicContentBlock) {
		for index, block := range blocks {
			at, answered, content := path+".content."+strconv.Itoa(index), "", []anthropicprovider.AnthropicContentBlock(nil)
			if block.ToolUseID != nil {
				answered = *block.ToolUseID
			}
			if block.Content != nil {
				content = block.Content.ContentBlocks
			}
			switch block.Type {
			case anthropicprovider.AnthropicContentBlockTypeImage, anthropicprovider.AnthropicContentBlockTypeDocument:
				sent[call] = append(sent[call], at)
			case anthropicprovider.AnthropicContentBlockTypeToolResult:
				visit(at, "", content)
			case anthropicprovider.AnthropicContentBlockTypeMCPToolResult:
				visit(at, answered, content)
			case anthropicprovider.AnthropicContentBlockTypeWebFetchToolResult:
				// It holds one document, in an object of its own.
				sent[answered] = append(sent[answered], at+".content.content")
			}
		}
	}
	for index, message := range messages {
		visit("messages."+strconv.Itoa(index), "", message.Content.ContentBlocks)
	}
	return sent
}

// messagesPlaces maps the path of each image and document in the Responses form of a Messages request to its
// path in the request (messagesFiles), which an error names. Both hold those of a call, and those of the client, in
// one order. The result of a call of Claude's own stands in the item of the call.
func messagesPlaces(sent map[string][]string, items []schemas.ResponsesMessage) map[string]string {
	places := map[string]string{}
	if len(sent) == 0 {
		return places
	}
	place := func(call, path string) {
		if paths := sent[call]; len(paths) > 0 {
			places[path], sent[call] = paths[0], paths[1:]
		}
	}
	list := func(call, path string, blocks []schemas.ResponsesMessageContentBlock) {
		for index, block := range blocks {
			switch block.Type {
			case schemas.ResponsesInputMessageContentBlockTypeImage, schemas.ResponsesInputMessageContentBlockTypeFile:
				place(call, path+"["+strconv.Itoa(index)+"]")
			}
		}
	}
	for index, item := range items {
		at := "input[" + strconv.Itoa(index) + "]"
		if item.Content != nil {
			list("", at+".content", item.Content.ContentBlocks)
		}
		call := item.ResponsesToolMessage
		if call == nil {
			continue
		}
		own := ""
		if kind := item.Type; item.ID != nil && kind != nil && (*kind == schemas.ResponsesMessageTypeMCPCall || *kind == schemas.ResponsesMessageTypeWebFetchCall) {
			own = *item.ID
		}
		if call.Output != nil {
			list(own, at+".output", call.Output.ResponsesFunctionToolCallOutputBlocks)
		}
		if fetch := call.ResponsesWebFetchCall; fetch != nil && fetch.Document != nil {
			place(own, at+".web_fetch_document")
		}
	}
	return places
}

// nameMessagesFormat gives the output format of an older SDK the name that it has today.
func nameMessagesFormat(fields map[string]json.RawMessage) error {
	format := fields["output_format"]
	delete(fields, "output_format")
	if !rawJSONValueSet(format) {
		return nil
	}
	config := map[string]json.RawMessage{}
	if sent := fields["output_config"]; rawJSONValueSet(sent) {
		if err := json.Unmarshal(sent, &config); err != nil {
			return ErrInvalidJSON
		}
	}
	if contradict(format, config["format"]) {
		return messagesError("", "'output_format' and 'output_config.format' have different values. Send only one of them.")
	}
	config["format"] = format
	renamed, err := json.Marshal(config)
	fields["output_config"] = renamed
	return err
}

// messagesToResponses checks a Messages request and returns its Responses form, with the values that core's
// conversion keeps on its context to write the client's own thinking, effort and tools back into each
// hosting's body. They hold nothing of the client's body.
func messagesToResponses(fields map[string]json.RawMessage) (map[string]json.RawMessage, map[any]any, error) {
	unvetted, err := checkMessagesFields(fields)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range []string{"max_tokens", "messages"} {
		if !rawJSONValueSet(fields[name]) {
			return nil, nil, messagesError(name, "Field required")
		}
	}
	if rawJSONNullOrEmptyArray(fields["messages"]) {
		return nil, nil, messagesError("messages", "at least one message is required")
	}
	if err := nameMessagesFormat(fields); err != nil {
		return nil, nil, err
	}
	speed := rawStringValue(fields["speed"])
	if rawJSONValueSet(fields["speed"]) && speed != "standard" && speed != "fast" {
		return nil, nil, messagesError("speed", "Input should be 'fast' or 'standard', got '"+speed+"'")
	}
	if rawjson.Kind(fields["fallbacks"]) == '"' {
		// Anthropic would choose the model by the reason for which Claude declines, and bill two models in one call.
		unvetted.fields.add("fallbacks")
		delete(fields, "fallbacks")
	}
	request, err := typedMessages(fields)
	if err != nil {
		return nil, nil, messagesError("", "Input should be a valid Messages request")
	}
	servers, err := messagesMCPServers(request)
	if err != nil {
		return nil, nil, err
	}
	if thinking := request.Thinking; thinking != nil {
		switch {
		case thinking.Type == "", thinking.Type == "enabled" && thinking.BudgetTokens == nil:
			// DeepSeek and Moonshot turn thinking on without a budget in their versions of this API
			// (https://api-docs.deepseek.com/guides/anthropic_api).
			thinking.Type = "adaptive"
		case thinking.Type == "between_tools":
			// One model's own name for thinking that is off. Every deployment gets the form that it
			// takes.
			thinking.Type = "disabled"
		}
		// A deployment's least budget would make one of a budget that is none.
		if thinking.BudgetTokens != nil && *thinking.BudgetTokens < 1 {
			return nil, nil, messagesError("thinking.enabled.budget_tokens", "Input should be greater than or equal to 1024")
		}
	}
	// Core converts the request as one for Claude, whichever models can serve it, so it keeps signed thinking in the
	// place where the client sent it.
	request.Model = "claude"
	files := messagesFiles(request.Messages)
	for m := range request.Messages {
		content := &request.Messages[m].Content
		content.ContentBlocks = messagesDocuments(messagesThinking(content.ContentBlocks))
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	converted := request.ToBifrostResponsesRequest(ctx)
	for index := range converted.Input {
		item := &converted.Input[index]
		switch {
		case item.Type == nil, *item.Type == schemas.ResponsesMessageTypeMessage, *item.Type == schemas.ResponsesMessageTypeFunctionCall:
			// Core makes one up, so that one request would never have the same body twice. No provider needs it.
			item.ID = nil
		case *item.Type == schemas.ResponsesMessageTypeReasoning:
			item.ID = sentReasoningID(item)
		}
	}
	responses := make(map[string]json.RawMessage, len(fields))
	for _, name := range messagesPassedFields {
		// A model that is null is a mistake (requestedModels), and every other null is a field that is not set.
		if raw := fields[name]; rawJSONValueSet(raw) || name == "model" && raw != nil {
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
	input, err := sonic.Marshal(converted.Input)
	if err != nil {
		return nil, nil, err
	}
	responses["input"] = input
	ctx.SetValue(unvettedKey{}, unvetted)
	ctx.SetValue(messagesPlacesKey{}, messagesPlaces(files, converted.Input))
	ctx.SetValue(toolChangesKey{}, messagesToolChanges(request.Messages, converted))
	ctx.SetValue(messagesReasoningKey{}, messagesReasoningOf(request, converted.Input))
	put := func(name string, value any) {
		if err == nil {
			responses[name], err = sonic.Marshal(value)
		}
	}
	if params := converted.Params; params != nil {
		if params.User != nil {
			// Anthropic's one field for an end user has the purpose of OpenAI's safety_identifier (EndUserIDs).
			put("safety_identifier", params.User)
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

// hostedResults are the values of include that return what a hosted tool of OpenAI's found or wrote.
var hostedResults = map[schemas.ResponsesToolType]string{
	schemas.ResponsesToolTypeWebSearch:       "web_search_call.action.sources",
	schemas.ResponsesToolTypeCodeInterpreter: "code_interpreter_call.outputs",
}

// matchClaudeDefaults asks OpenAI's Responses API for what Claude's API does with every Messages request. That API
// reads a function without strict as strict, and has the model fill in every property (capture openai/null-strict), while
// to Claude such a schema is guidance. Claude holds a reply to an output schema, and so does OpenAI where its strict mode
// takes the schema, which elsewhere guides the reply. Claude's reply names the pages that a search found and holds what
// a run of code wrote, which OpenAI returns only on request.
func (r *ResolvedRequest) matchClaudeDefaults() {
	if !r.Messages || r.responses == nil || r.UsesClaudeWire() || r.Bridged() {
		return
	}
	tools := slices.Clone(r.responses.Tools)
	for index := range tools {
		if function := tools[index].ResponsesToolFunction; function != nil && function.Strict == nil {
			guides := *function
			guides.Strict = new(false)
			tools[index].ResponsesToolFunction = &guides
		}
		if result := hostedResults[tools[index].Type]; result != "" && r.takesResponsesControls() && !slices.Contains(r.responses.Include, result) {
			r.responses.Include = append(slices.Clip(r.responses.Include), result)
		}
	}
	r.responses.Tools = tools
	if text := r.responses.Text; text != nil && text.Format != nil && text.Format.JSONSchema != nil {
		format, stated := *text.Format, *text
		format.Strict = new(bridge.FitsStrictMode(gjson.GetBytes(r.pricing.RawBody["text"], "format.schema")))
		stated.Format = &format
		r.responses.Text = &stated
	}
}

// RelaysClaude reports a request whose client gets Claude's reply as Claude wrote it: a Messages request that Claude
// serves. The reply of any other model is converted into Claude's form.
func (r *ResolvedRequest) RelaysClaude() bool { return r.Messages && r.UsesClaudeWire() }

// MessagesReplyContext holds what core kept of a Messages request for the conversion of its reply, such as the name of
// the client's own tool search.
func (r *ResolvedRequest) MessagesReplyContext() *schemas.BifrostContext {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	for key, value := range r.messagesContext {
		ctx.SetValue(key, value)
	}
	return ctx
}

// messagesToolChoice writes a tool_choice into the Responses form: any as required, a named tool as
// the selector of its kind, a client tool as a function and a tool that Claude runs by its declared
// type, and disable_parallel_tool_use as parallel_tool_calls. Anthropic counts no MCP server as a tool that
// the request provides, so neither any nor a name can force one (capture anthropic/tool-choice).
func messagesToolChoice(raw json.RawMessage, tools []anthropicprovider.AnthropicTool, responses map[string]json.RawMessage) error {
	choice, err := rawjson.Object(raw)
	if err != nil {
		return err
	}
	switch rawStringValue(choice["type"]) {
	case "any":
		responses["tool_choice"] = json.RawMessage(`"required"`)
	case "tool":
		selector := struct {
			Type string `json:"type"`
			Name string `json:"name,omitempty"`
		}{"function", rawStringValue(choice["name"])}
		for _, tool := range tools {
			if tool.MCPToolset != nil || tool.Name != selector.Name || tool.Type == nil {
				continue
			}
			if kind := string(*tool.Type); ClaudeToolDate(kind) != "" || schemas.ToolSearchVariantName(kind) != "" {
				selector.Type, selector.Name = kind, ""
				break
			}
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

// messagesMCPServers returns the request's MCP servers by name, each a name of its own that a toolset
// names. Core writes each server in the place of its toolset, so it would keep neither a toolset without
// its server nor a server without a toolset, which Anthropic refuses too.
func messagesMCPServers(request *anthropicprovider.AnthropicMessageRequest) (map[string]anthropicprovider.AnthropicMCPServerV2, error) {
	servers := make(map[string]anthropicprovider.AnthropicMCPServerV2, len(request.MCPServers))
	for index, server := range request.MCPServers {
		if mcpServerName(server.URL) == "" {
			return nil, messagesError("mcp_servers."+strconv.Itoa(index)+".url", "Input should be "+mcpServerAddress)
		}
		if _, repeated := servers[server.Name]; repeated {
			return nil, messagesError("mcp_servers", "MCP server names must be unique")
		}
		servers[server.Name] = server
	}
	used := make(map[string]bool, len(servers))
	for _, tool := range request.Tools {
		if tool.MCPToolset == nil {
			continue
		}
		name := tool.MCPToolset.MCPServerName
		if _, defined := servers[name]; !defined {
			return nil, messagesError("", "`mcp_toolset` references server '"+name+"' which is not defined in `mcp_servers`.")
		}
		used[name] = true
	}
	for _, server := range request.MCPServers {
		if !used[server.Name] {
			return nil, messagesError("", "MCP server '"+server.Name+"' is defined but not referenced by any `mcp_toolset` in `tools`.")
		}
	}
	return servers, nil
}

// messagesResponsesTools writes each tool as a Responses request names it for Claude: a client tool
// as a function, and web search and web fetch with their domains in filters. Anthropic's other tools
// keep their own form. An mcp_toolset and its server become one remote MCP tool (messagesMCPTool).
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
		default:
			if ClaudeToolDate(rawStringValue(out["type"])) == "" {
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
				if out["filters"], err = rawjson.Encode(filters); err != nil {
					return nil, err
				}
			}
		case "mcp_toolset":
			if out, err = messagesMCPTool(out, servers[rawStringValue(out["mcp_server_name"])]); err != nil {
				return nil, err
			}
		}
		tools[index] = out
	}
	return rawjson.Encode(tools)
}

// messagesMCPTool writes an mcp_toolset and its server as the remote MCP tool of a Responses request,
// which Claude runs without asking the client (require_approval never). The toolset's own settings
// keep their form, in default_config and tool_configs, from which core writes the toolset back as
// the client sent it. A toolset that turns off the tools that it does not name lists the ones that
// it turns on in allowed_tools, which policies read. When it turns none on, policies read the empty
// list as every tool, as OpenAI reads one, which is more than Claude can call. Any other toolset can
// call every tool of the server.
func messagesMCPTool(toolset map[string]json.RawMessage, server anthropicprovider.AnthropicMCPServerV2) (map[string]json.RawMessage, error) {
	tool := map[string]json.RawMessage{"type": json.RawMessage(`"mcp"`), "require_approval": json.RawMessage(`"never"`)}
	fields := map[string]any{"server_label": server.Name, "server_url": server.URL}
	if server.AuthorizationToken != nil {
		fields["authorization"] = *server.AuthorizationToken
	}
	type config struct {
		Enabled *bool `json:"enabled"`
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
	for from, to := range map[string]string{"default_config": "default_config", "configs": "tool_configs", "cache_control": "cache_control", "tools": "pinned_tools",
		asWrittenField: asWrittenField} {
		if value, ok := toolset[from]; ok {
			tool[to] = value
		}
	}
	return tool, nil
}
