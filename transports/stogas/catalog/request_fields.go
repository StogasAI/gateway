package catalog

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// chatBody and responsesBody list every name that the gateway knows in a Chat Completions and a Responses
// request, at every depth: the fields of OpenAI's API and of the other APIs that the gateway carries, and the
// gateway's own. They are the same for every deployment, and a request is checked once, as the client sent it,
// before routing. A name belongs here only if core's request types keep it, since core would drop another without a
// word. A value has a kind here where core's decoder or a conversion would drop one of another kind without a
// word. The typed decoding names every other one. TestEveryRequestFieldHasARequest and
// TestEveryRequestFieldReachesEachProvider check both.

// refusedEverywhere are fields that no interface of the gateway offers and that say more than a setting: what a
// request holds or checks, what it costs, or where it may run. Other gateways offer some of them, and without them
// the model would answer another request, or one that the client wanted stopped.
var refusedEverywhere = fields{
	"functions":       refusedShape{message: "Unsupported parameter: 'functions'. Use 'tools' instead."},
	"guardrails":      refusedShape{message: "Unsupported parameter: 'guardrails'. Use a policy instead."},
	"inference_geo":   refusedShape{message: "Unsupported parameter: 'inference_geo'. Use a regional deployment ID or a routing filter instead."},
	"moderation":      refusedShape{message: "Unsupported parameter: 'moderation'. Use a screening service in a policy instead."},
	"preset":          refusedShape{message: "Unsupported parameter: 'preset'. Send its instructions and settings in the request instead."},
	"providerOptions": refusedShape{message: "Unsupported parameter: 'providerOptions'. Use 'provider' or a routing policy instead."},
}

// fieldsOf refuses fields of another interface that say what a request holds or needs: its prompt, tools and
// format, and its limits. A setting of another interface is a name like any that the gateway does not know
// (unknownFields).
func fieldsOf(api string, names ...string) fields {
	refused := fields{}
	for _, name := range names {
		refused[name] = refusedShape{message: "Unsupported parameter: '" + name + "'. It belongs to the " + api + " API."}
	}
	return refused
}

var (
	fastSpeed     = fields{"speed": refusedShape{message: "Unsupported parameter: 'speed'. Set 'service_tier' to 'fast' instead."}}
	refusedOnChat = refusedEverywhere.and(fastSpeed, fieldsOf("Messages", "container", "mcp_servers", "output_config", "system"),
		fieldsOf("Responses", "conversation", "input", "max_tool_calls", "previous_response_id", "prompt"))
	refusedOnResponses = refusedEverywhere.and(fastSpeed, fieldsOf("Messages", "container", "mcp_servers", "output_config", "system"),
		fieldsOf("Chat Completions", "messages"))
	refusedOnMessages = refusedEverywhere.and(
		fieldsOf("Chat Completions", "max_completion_tokens", "response_format", "web_search_options"),
		fieldsOf("Responses", "conversation", "input", "instructions", "max_output_tokens", "max_tool_calls", "previous_response_id", "prompt", "text"))
)

var (
	// Every deployment gets the nearest effort that it has, so the scale is the gateway's own.
	effortWords = oneOf(append([]string{"none"}, policy.ReasoningEfforts...))
	// The mode and the tier select deployments.
	modeWords = oneOf{ModeStandard, ModePro}
	tierWords = append(oneOf{"auto"}, slices.Sorted(maps.Keys(serviceTierNames))...)

	// The marks that ask for an entry of the prompt cache, in Claude's form and in OpenAI's.
	cacheControl       = taggedShape{tag: "type", shapes: map[string]fields{"ephemeral": {"type": stringValue, "ttl": oneOf{"5m", "1h"}}}, priced: true}
	cacheLifetimes     = oneOf{"30m", PromptCacheTTL12h}
	cacheBreakpoint    = taggedShape{tag: "mode", shapes: map[string]fields{"explicit": {"mode": stringValue, "ttl": cacheLifetimes}}, priced: true}
	cacheOptions       = fields{"mode": oneOf{"implicit", "explicit"}, "ttl": cacheLifetimes}
	cacheControlFields = fields{"cache_control": cacheControl}
	// Both providers' cache marks stand on the same parts. A deployment gets those that it reads
	// (KeepCarriedPreferences).
	markFields = cacheControlFields.and(fields{"prompt_cache_breakpoint": cacheBreakpoint})

	// reasoningDisplay is the gateway's own control of the reasoning that a Chat Completions reply shows.
	reasoningDisplay = oneOf{"omitted", "summarized", "updates"}

	// The words of a tool choice, and the modes of a list of allowed tools. Every provider has words of its own
	// for them, so another one would reach most as if the client had made no choice.
	choiceWords = oneOf{"auto", "none", "required"}
	listModes   = oneOf{"auto", "required"}

	// included are the output fields that a Responses request can ask for beside the usual ones. Another value
	// could ask for something that the gateway neither bills nor lets policies read, so only a customer's own
	// account gets one (unvetted).
	included = nativeWords{oneOf{
		"code_interpreter_call.outputs", "computer_call_output.output.image_url", "file_search_call.results", "message.input_image.image_url",
		schemas.ResponsesIncludeOutputTextLogProbs, "reasoning.encrypted_content", "web_search_call.action.sources", "web_search_call.results",
	}}

	approximateLocation = leaves("city", "country", "region", "timezone")
	urlCitation         = leaves("type", "start_index", "end_index", "title", "url")
)

// textMap is an object of texts under names that the client chooses.
var textMap = exact{mapShape{stringValue}}

// fallbackModels lists the models that a request tries after its first (modelLists). An entry can be an object, whose
// settings for that model alone, such as Anthropic's max_tokens, the request goes on without.
var fallbackModels = exact{listShape{textOrObject{object: fields{"model": stringValue,
	"messages": refusedShape{message: "'messages' is not supported in 'fallbacks'. Every model gets the messages of the request."}}}}}

// sharedFields are those of OpenAI's two interfaces that select deployments, that records keep, or that are the
// gateway's own.
var sharedFields = leaves("policy", "encryption_keys", "provider", "session_id").and(fields{
	"model": stringValue, "models": stringValues, "fallbacks": fallbackModels, "stream": boolValue,
	"service_tier": tierWords, "metadata": textMap, "labels": textMap,
	"stop_sequences": stringValues, "task_budget": taskBudget,
	"plugins": exact{listShape{each(stringValue, "id").and(each(boolValue, "enabled"))}},
})

var (
	chatTextPart = leaves("type", "text").and(markFields)
	chatParts    = map[string]fields{
		"text":        chatTextPart,
		"image_url":   leaves("type").and(markFields, fields{"image_url": exact{each(stringValue, "url", "detail")}}),
		"input_audio": leaves("type").and(markFields, fields{"input_audio": exact{each(stringValue, "data", "format")}}),
		"file":        leaves("type").and(markFields, fields{"file": exact{each(stringValue, "file_data", "file_url", "file_id", "filename", "file_type")}}),
		"video_url":   leaves("type").and(markFields, fields{"video_url": exact{each(stringValue, "url")}}),
	}
	chatPartNeeds = map[string][]string{"image_url": {"image_url.url"}, "input_audio": {"input_audio.data"}, "file": {"file"}, "video_url": {"video_url.url"}}
	chatContent   = contentShape{text: true, tag: "type", needs: chatPartNeeds, shapes: chatParts}
	chatMessage   = leaves("role", "name").and(cacheControlFields, fields{"content": chatContent})
	chatReply     = contentShape{text: true, tag: "type", needs: chatPartNeeds, shapes: joinShapes(chatParts, map[string]fields{
		"refusal": leaves("type", "refusal")})}
	chatCall = leaves("index", "type", "id").and(cacheControlFields, fields{
		"function": leaves("name", "arguments"), "custom": leaves("name", "input")})
	chatNeeds     = map[string][]string{"function": {"function.name"}, "custom": {"custom.name"}, "allowed_tools": {"allowed_tools.tools"}}
	chatSelectors = map[string]fields{
		"function": {"type": anyValue, "function": leaves("name")},
		"custom":   {"type": anyValue, "custom": leaves("name")},
	}

	chatTools = listShape{taggedShape{needs: chatNeeds, tag: "type", shapes: map[string]fields{
		"function": leaves("type").and(cacheControlFields, fields{"function": leaves("name", "description", "parameters", "strict")}),
		"custom": {"type": anyValue, "custom": leaves("name", "description").and(fields{
			"format": fields{"type": anyValue, "grammar": leaves("definition", "syntax")}})},
	}}}
	// The tools of such a message join the request's (takeMessageTools).
	chatInstruction = chatMessage.and(fields{"tools": chatTools})

	chatBody = leaves(
		"store", "user", "safety_identifier",
		"max_completion_tokens", "max_tokens", "temperature", "top_p", "top_k", "frequency_penalty", "presence_penalty",
		"repetition_penalty", "seed", "logit_bias", "logprobs", "top_logprobs",
		"parallel_tool_calls", "reasoning_max_tokens", "verbosity",
		"prompt_cache_key", "prompt_cache_retention",
	).and(sharedFields, refusedOnChat, cacheControlFields, fields{
		"audio":                      refusedShape{message: "Unsupported parameter: 'audio'. Responses contain only text."},
		"function_call":              refusedShape{message: "Unsupported parameter: 'function_call'. Use 'tool_choice' instead."},
		"instructions":               refusedShape{message: "Unsupported parameter: 'instructions'. In the Chat Completions API, use a system or developer message instead."},
		"max_output_tokens":          refusedShape{message: "Unsupported parameter: 'max_output_tokens'. In the Chat Completions API, use 'max_completion_tokens' instead."},
		"modalities":                 refusedShape{message: "Unsupported parameter: 'modalities'. Responses contain only text.", harmless: `["text"]`},
		"n":                          refusedShape{message: "'n' must be 1. Send one request for each response.", harmless: "1"},
		"prompt_cache_isolation_key": refusedShape{message: "Unsupported parameter: 'prompt_cache_isolation_key'. Use 'prompt_cache_key' instead."},
		"text":                       refusedShape{message: "Unsupported parameter: 'text'. In the Chat Completions API, use 'response_format' and 'verbosity' instead."},

		"stop":               orTexts{stringValue},
		"context_management": exact{contextEdits},
		"messages": listShape{taggedShape{tag: "role", needs: map[string][]string{"tool": {"tool_call_id"}}, shapes: map[string]fields{
			"system":    chatInstruction,
			"developer": chatInstruction,
			"user":      chatMessage,
			"assistant": chatMessage.and(leaves("refusal", "reasoning", "reasoning_content"), fields{
				"audio":         refusedShape{message: "'audio' is not supported in a message. Send the text of the response in 'content'."},
				"content":       chatReply,
				"function_call": refusedShape{message: "'function_call' is not supported in a message. Use 'tool_calls' instead."},
				"tool_calls":    listShape{chatCall},
				"reasoning_details": listShape{taggedShape{tag: "type", shapes: map[string]fields{
					"reasoning.text":      leaves("id", "index", "format", "type", "text", "signature"),
					"reasoning.summary":   leaves("id", "index", "format", "type", "summary"),
					"reasoning.encrypted": leaves("id", "index", "format", "type").and(fields{"data": returned(intactReasoning)}),
				}}},
				"annotations": listShape{fields{"type": anyValue, "url_citation": urlCitation}},
			}),
			"tool": chatMessage.and(leaves("tool_call_id", "is_error")),
		}}},
		"tools": chatTools,
		"tool_choice": textOrObject{choiceWords, taggedShape{needs: chatNeeds, tag: "type", shapes: joinShapes(chatSelectors, map[string]fields{
			"allowed_tools": {"type": anyValue, "allowed_tools": fields{"mode": listModes,
				"tools": listShape{taggedShape{needs: chatNeeds, tag: "type", shapes: chatSelectors}}}},
		})}},
		"response_format": exact{taggedShape{tag: "type", needs: map[string][]string{"json_schema": {"json_schema"}}, open: fields{"type": stringValue,
			"json_schema": fields{"name": stringValue, "description": stringValue, "schema": objectValue, "strict": boolValue}}}},
		"prediction":         fields{"type": anyValue, "content": listShape{leaves("type", "text")}},
		"stream_options":     leaves("include_usage", "include_obfuscation"),
		"web_search_options": leaves("search_context_size").and(fields{"user_location": fields{"type": anyValue, "approximate": approximateLocation}}),
		// Without prewarm, which only Responses has, the request would generate a reply and be charged for it.
		"prompt_cache_options": cacheOptions.and(fields{"prewarm": refusedShape{message: "Unknown parameter: 'prompt_cache_options.prewarm'."}}),
		"reasoning":            exact{leaves("max_tokens", "enabled").and(fields{"effort": effortWords, "mode": modeWords, "display": reasoningDisplay})},
		"reasoning_effort":     effortWords,
		"reasoning_display":    reasoningDisplay,
	})
)

var (
	responsesAttachments = map[string]fields{
		"input_image": each(stringValue, "type", "image_url", "file_id", "detail").and(markFields),
		"input_file":  each(stringValue, "type", "file_data", "file_url", "file_id", "filename", "file_type", "detail").and(markFields),
		"input_audio": each(stringValue, "type", "audio_url", "file_id").and(markFields, fields{
			"format":      leaves("type", "sample_rate"),
			"input_audio": exact{each(stringValue, "data", "format").and(leaves("sample_rate"))}, // inputfiles.FoldFiles
		}),
		"input_video": each(stringValue, "type", "video_url").and(markFields),
	}
	responsesPartNeeds = map[string][]string{"input_video": {"video_url"}}
	responsesInputText = map[string]fields{"input_text": leaves("type", "text").and(markFields)}
	videoReference     = each(stringValue, "type", "execution", "file_id", "video_id")
	tokenLogprob       = leaves("token", "logprob", "bytes")
	documentCitation   = leaves("type", "text", "index", "filename", "file_id")
	responsesContent   = contentShape{text: true, tag: "type", needs: responsesPartNeeds, shapes: joinShapes(responsesAttachments, responsesInputText, map[string]fields{
		"output_text": leaves("type", "text").and(markFields, fields{
			"logprobs": listShape{tokenLogprob.and(fields{"top_logprobs": listShape{tokenLogprob}})},
			"annotations": listShape{taggedShape{tag: "type", shapes: map[string]fields{
				// Claude's citations hold the text that they quote and their place in the search result.
				"url_citation": urlCitation.and(leaves("text", "encrypted_index")),
				// One of a file that Gemini searched has the place of its words, as one of a page.
				"file_citation":           leaves("type", "file_id", "filename", "index", "start_index", "end_index"),
				"container_file_citation": leaves("type", "container_id", "file_id", "filename", "start_index", "end_index"),
				// Claude's citations of a page that it fetched.
				"char_location":          documentCitation.and(leaves("start_char_index", "end_char_index")),
				"page_location":          documentCitation.and(leaves("start_page_number", "end_page_number")),
				"content_block_location": documentCitation.and(leaves("start_block_index", "end_block_index")),
			}}},
		}),
		"refusal": leaves("type", "refusal"),
		// A video that the model reads piece by piece with OpenAI's video_read tool.
		"input_video_reference": videoReference.and(markFields),
		// Claude's summary of a conversation, which it reads in place of everything before it.
		"compaction": leaves("type", "summary", "encrypted_content").and(markFields),
	})}
	// The parts that a tool's output can hold.
	responsesOutput = contentShape{text: true, tag: "type", needs: responsesPartNeeds, shapes: joinShapes(responsesAttachments, responsesInputText)}

	hostedCaller   = leaves("type", "tool_id")
	callerFields   = fields{"caller": each(stringValue, "type", "caller_id")}
	computerAction = leaves("type", "x", "y", "button", "keys", "scroll_x", "scroll_y", "text").and(fields{"path": listShape{leaves("x", "y")}})
	mcpError       = textOrObject{object: leaves("type", "code", "message", "content")}
	// Claude's result of more than one text comes back as a list.
	mcpOutput = contentShape{text: true, tag: "type", shapes: map[string]fields{
		"output_text": leaves("type", "text"), "input_text": leaves("type", "text")}}
	safetyChecks = listShape{leaves("id", "code", "message")}
	// The items of a tool that either the client or OpenAI runs, most of which state how far they came.
	executedItem   = each(stringValue, "type", "id", "call_id", "execution")
	executedStatus = executedItem.and(each(stringValue, "status"))
	itemFields     = leaves("type", "id", "status")
	clientOutput   = itemFields.and(cacheControlFields, callerFields, leaves("call_id", "name"), fields{"output": responsesOutput})
	clientCall     = itemFields.and(cacheControlFields, callerFields, leaves("call_id", "name", "namespace", "async"))

	// responsesItems are the items of an input. Replies hold most of them, and a client sends them back.
	responsesItems = map[string]fields{
		// The role decides who speaks to the model, for policies too.
		"message":                 itemFields.and(leaves("phase"), fields{"role": oneOf{"assistant", "developer", "system", "user"}, "content": responsesContent}),
		"function_call":           clientCall.and(leaves("arguments", "encrypted_function_args")),
		"function_call_output":    clientOutput.and(leaves("namespace")),
		"custom_tool_call":        clientCall.and(leaves("input")),
		"custom_tool_call_output": clientOutput,
		"reasoning": itemFields.and(leaves("role", "format"), each(stringValue, "signature"),
			fields{"encrypted_content": returned(intactReasoning), "summary": textsOf("summary_text"), "content": textsOf("reasoning_text")}),
		"agent_message": leaves("type", "id", "author", "recipient").and(fields{"content": listShape{taggedShape{tag: "type",
			shapes: map[string]fields{"input_text": leaves("type", "text"), EncryptedPart: leaves("type", "encrypted_content")}}}}),
		"compaction":          leaves("type", "id", "encrypted_content", "created_by"),
		CompactionTriggerItem: leaves("type", "id"),
		// What an item that declares tools or settings holds joins the request (takeSettingItems).
		additionalToolsItem:     leaves("type", "id", "role").and(fields{"tools": responsesTools}),
		configurationUpdateItem: leaves("type", "id").and(fields{"reasoning": exact{fields{"effort": effortWords}}, "text": exact{fields{"format": responsesFormat}}}),

		"shell_call": itemFields.and(leaves("call_id"), callerFields, fields{"action": each(integerValue, "timeout_ms", "max_output_length").and(each(stringValues, "commands")),
			"environment": leaves("type", "container_id")}),
		"shell_call_output": itemFields.and(leaves("call_id", "max_output_length"), callerFields, fields{"output": listShape{
			each(stringValue, "stdout", "stderr").and(fields{"outcome": exact{fields{"type": stringValue, "exit_code": integerValue}}})}}),
		"apply_patch_call":        itemFields.and(leaves("call_id"), callerFields, fields{"operation": leaves("type", "path", "diff")}),
		"apply_patch_call_output": itemFields.and(leaves("call_id", "output"), callerFields),
		"computer_call": itemFields.and(leaves("call_id"), fields{"action": computerAction, "actions": listShape{computerAction},
			"pending_safety_checks": safetyChecks}),
		"computer_call_output": itemFields.and(leaves("call_id"), fields{"output": exact{taggedShape{tag: "type", shapes: map[string]fields{
			"computer_screenshot": each(stringValue, "type", "image_url", "file_id", "detail")}}}, "acknowledged_safety_checks": safetyChecks}),
		// The model asks for a video's properties and for a piece of it. A result that failed is a text.
		"video_metadata_call":        executedItem.and(videoReference),
		"video_metadata_call_output": executedItem.and(fields{"output": textOrObject{object: leaves("duration_seconds", "width", "height", "source_fps", "has_audio")}}),
		"video_read_call": executedStatus.and(videoReference, leaves("start_seconds", "end_seconds", "modalities", "compression"), fields{
			"frames": leaves("fps").and(fields{"size": leaves("width", "height"), "crop": leaves("x", "y", "width", "height")})}),
		"video_read_call_output": executedStatus.and(fields{"output": textOrObject{object: exact{fields{
			"frames": listShape{leaves("timestamp_seconds").and(each(stringValue, "image_url"))}, "audio": leaves("start_seconds").and(each(stringValue, "audio_url")),
			"prompt_cache_breakpoint": cacheBreakpoint}}}}),
		// Claude's own search holds the names of the tools that it loaded, or its error. The typed decoding keeps
		// both items as they came, so it would name no value of another type.
		"tool_search_call": executedStatus.and(each(stringValue, "name"), each(stringValues, "tool_references"), leaves("arguments"), fields{
			"tool_caller": hostedCaller, "error": exact{each(stringValue, "type", "code", "message")}}),
		"tool_search_output": executedStatus.and(fields{"tools": exact{responsesLoadedTools}}),

		// A program that the model wrote to call the request's tools, and what it wrote.
		"program":        leaves("type", "id").and(each(stringValue, "call_id", "code", "fingerprint")),
		"program_output": itemFields.and(each(stringValue, "call_id", "result")),

		"mcp_list_tools":        leaves("type", "id", "server_label", "tools").and(fields{"error": mcpError}),
		"mcp_call":              itemFields.and(leaves("server_label", "name", "arguments", "approval_request_id"), fields{"output": mcpOutput, "error": mcpError}),
		"mcp_approval_request":  leaves("type", "id", "server_label", "name", "arguments"),
		"mcp_approval_response": leaves("type", "id", "approval_request_id", "approve", "reason"),

		"web_search_call": itemFields.and(leaves("call_id"), fields{"tool_caller": hostedCaller, "error": exact{each(stringValue, "type", "code")},
			"action": exact{leaves("type", "query", "queries", "url", "pattern").and(fields{
				"sources": listShape{leaves("type", "url", "name", "title", "encrypted_content", "page_age")}})},
			"results": listShape{leaves("type", "url", "title", "snippet", "image_url", "thumbnail_url", "source_website_url",
				"caption", "image_width", "image_height", "thumbnail_width", "thumbnail_height")}}),
		"web_fetch_call": itemFields.and(leaves("call_id", "web_fetch_result_type", "web_fetch_result_url", "web_fetch_retrieved_at", "web_fetch_error_code"),
			fields{"tool_caller": hostedCaller, "action": exact{leaves("url").and(fields{"type": oneOf{"fetch"}})}, "web_fetch_document": leaves("type", "title").and(fields{
				"source": leaves("type", "media_type", "data")})}),
		"file_search_call": itemFields.and(leaves("queries"), fields{"results": listShape{leaves("file_id", "vector_store_id", "filename", "text", "score", "attributes")}}),
		// OpenAI's code interpreter, and Claude's code execution, which also runs shell commands and works on files.
		"code_interpreter_call": itemFields.and(leaves("call_id", "code", "container_id", "code_execution_tool_name",
			"code_execution_result_type", "code_execution_stdout", "code_execution_stderr", "code_execution_return_code",
			"code_execution_encrypted_stdout", "code_execution_abort_reason", "code_execution_error_code", "code_execution_error_message",
			"code_execution_container_expires_at", "code_execution_file_type", "code_execution_file_content", "code_execution_start_line",
			"code_execution_num_lines", "code_execution_total_lines", "code_execution_is_file_update", "code_execution_old_start",
			"code_execution_old_lines", "code_execution_new_start", "code_execution_new_lines"), each(stringValues, "code_execution_lines"), fields{
			"outputs": exact{listShape{taggedShape{tag: "type", shapes: map[string]fields{
				"logs": each(stringValue, "type", "logs"), "image": each(stringValue, "type", "url")}}}}, "code_execution_caller": hostedCaller,
			"code_execution_input": returned(isJSONObject), "code_execution_files": listShape{leaves("file_id")}}),
		// Only the ID of a generated image goes on (keepImageCallIDs), so the image and its settings can come
		// back in any form.
		"image_generation_call": anyFields,
	}
)

var (
	domainFilters   = leaves("allowed_domains", "blocked_domains")
	responsesFormat = taggedShape{tag: "type", open: leaves("type", "name", "description", "schema", "strict")}
	namedTool       = leaves("type").and(each(stringValue, "name", "description"))
	responsesNeeds  = map[string][]string{"function": {"name"}, "custom": {"name"}, "namespace": {"name"}, "allowed_tools": {"tools"}}
	// Who may call a tool of the client's: the model and its programs, which only OpenAI's models write.
	toolCallers        = fields{"allowed_callers": listShape{oneOf{callerModel, callerProgram}}}
	functionToolFields = namedTool.and(toolCallers, leaves("parameters", "strict", "output_schema"), each(boolValue, "defer_loading", "async"))
	customToolFields   = namedTool.and(toolCallers, each(boolValue, "defer_loading", "async"), fields{"format": leaves("type", "definition", "syntax")})
	clientTool         = taggedShape{needs: responsesNeeds, tag: "type", shapes: map[string]fields{"function": functionToolFields, "custom": customToolFields}}
	containerFields    = leaves("type", "file_ids", "memory_limit").and(fields{"network_policy": leaves("type", "allowed_domains").and(
		fields{"domain_secrets": listShape{leaves("domain", "name", "value")}})})
	// What a tool search loaded comes back in an item, which holds only what the gateway knows.
	responsesLoadedTools = listShape{taggedShape{needs: responsesNeeds, tag: "type", shapes: joinShapes(clientTool.shapes, map[string]fields{
		"namespace": namedTool.and(fields{"tools": listShape{clientTool}})})}}
	webSearch      = leaves("type").and(fields{"user_location": approximateLocation.and(leaves("type"))})
	searchPreview  = webSearch.and(leaves("search_context_size"))
	openAISearch   = searchPreview.and(leaves("external_web_access", "search_content_types"), fields{"filters": domainFilters, "image_settings": leaves("max_results", "caption")})
	claudeWeb      = leaves("type", "max_uses", "allowed_callers", "response_inclusion").and(each(stringValue, "name"), cacheControlFields, fields{"filters": domainFilters})
	claudeSearch   = claudeWeb.and(webSearch)
	webFetchFields = claudeWeb.and(leaves("max_content_tokens", "use_cache"), fields{"citations": fields{"enabled": boolValue}})
	mcpFilter      = leaves("tool_names", "read_only")
	// Claude's own tool searches, and those of its tools that the client runs, whose names Anthropic fixes.
	claudeToolSearch = leaves("type").and(each(stringValue, "name"), cacheControlFields)
	claudeCode       = claudeToolSearch.and(fields{"container": containerFields})
	claudeClientTool = claudeToolSearch.and(each(boolValue, "defer_loading"))

	responsesToolShapes = joinShapes(claudeVersions(claudeSearch, webFetchFields, claudeCode), map[string]fields{
		"function":  functionToolFields.and(cacheControlFields),
		"custom":    customToolFields.and(cacheControlFields),
		"namespace": namedTool.and(fields{"tools": listShape{toolShape{clientTool}}}),
		"mcp": leaves("type", "server_label", "server_url", "connector_id", "tunnel_id", "server_description", "authorization", "headers").and(toolCallers, each(boolValue, "defer_loading"), fields{"allowed_tools": mcpFilter,
			"require_approval": fields{"always": mcpFilter, "never": mcpFilter}}),
		"tool_search":               leaves("type", "execution", "parameters").and(each(stringValue, "description")),
		"programmatic_tool_calling": leaves("type"),

		"web_search":                    openAISearch.and(claudeSearch),
		"web_search_preview":            searchPreview,
		"web_search_preview_2025_03_11": searchPreview,
		"web_search_2025_08_26":         openAISearch,
		"web_fetch":                     webFetchFields,
		"file_search": leaves("type", "vector_store_ids", "max_num_results").and(fields{"filters": exact{fileFilter{}},
			"ranking_options": leaves("ranker", "score_threshold").and(fields{"hybrid_search": leaves("embedding_weight", "text_weight")})}),
		"code_interpreter": leaves("type").and(toolCallers, fields{"container": containerFields}),
		"image_generation": leaves("type", "action", "background", "complexity", "frame_count", "frame_duration_ms", "input_fidelity",
			"model", "moderation", "output_compression", "output_format", "partial_images", "quality", "size").and(fields{
			"input_image_mask": exact{each(stringValue, "image_url", "file_id")}, "svg": fields{"model": anyValue, "reasoning": leaves("effort")}}),
		"shell": leaves("type").and(toolCallers, fields{"environment": taggedShape{tag: "type", shapes: map[string]fields{
			"local":               leaves("type").and(fields{"skills": listShape{leaves("name", "description", "path")}}),
			"container_reference": leaves("type", "container_id"),
			"container_auto": containerFields.and(fields{"skills": listShape{taggedShape{tag: "type", shapes: map[string]fields{
				"skill_reference": leaves("type", "skill_id", "version"),
				"inline":          leaves("type", "name", "description").and(fields{"source": leaves("type", "media_type", "data")}),
			}}}}),
		}}}),
		"apply_patch":                     leaves("type").and(toolCallers),
		"computer":                        leaves("type"),
		"video_read":                      each(stringValue, "type", "execution"),
		"tool_search_tool_bm25":           claudeToolSearch,
		"tool_search_tool_bm25_20251119":  claudeToolSearch,
		"tool_search_tool_regex":          claudeToolSearch,
		"tool_search_tool_regex_20251119": claudeToolSearch,
		AnthropicBashToolType:             claudeClientTool,
		AnthropicTextEditorToolType:       claudeClientTool.and(each(integerValue, "max_characters")),
		AnthropicMemoryToolType:           claudeClientTool,

		string(ResponsesToolTypeEnterpriseWebSearch): leaves("type"),
		string(ResponsesToolTypeGoogleMaps):          leaves("type"),
		string(ResponsesToolTypeVertexAISearch):      leaves("type", "datastore", "engine", "filter", "max_results"),
	})
	responsesTools = listShape{toolShape{taggedShape{needs: responsesNeeds, tag: "type", shapes: responsesToolShapes}}}
	// A selector names a function, a custom tool or a namespace by its name, an MCP server by its label and any
	// other tool by its type.
	responsesSelectors = func() map[string]fields {
		selectors := map[string]fields{}
		for kind := range responsesToolShapes {
			// Claude's own tools of the client are chosen as functions.
			if _, own := AnthropicClientToolName(kind); !own {
				selectors[kind] = leaves("type")
			}
		}
		named := leaves("type", "name")
		return joinShapes(selectors, map[string]fields{"function": named, "custom": named, "namespace": named,
			"mcp": leaves("type", "server_label", "name")})
	}()

	responsesBody = leaves(
		"store", "user", "safety_identifier", "instructions", "previous_response_id",
		"max_output_tokens", "max_tool_calls", "temperature", "top_p", "top_k", "frequency_penalty", "presence_penalty", "top_logprobs",
		"parallel_tool_calls", "truncation", "prompt_cache_key", "prompt_cache_retention", "request_country",
	).and(sharedFields, refusedOnResponses, cacheControlFields, fields{
		"background":            refusedShape{message: "Unsupported parameter: 'background'. Keep the connection open until the response ends."},
		"max_completion_tokens": refusedShape{message: "Unsupported parameter: 'max_completion_tokens'. In the Responses API, use 'max_output_tokens' instead."},
		"max_tokens":            refusedShape{message: "Unsupported parameter: 'max_tokens'. In the Responses API, use 'max_output_tokens' instead."},
		"prompt":                refusedShape{message: "Unsupported parameter: 'prompt'. Send its text in 'instructions' and 'input' instead."},
		"reasoning_effort":      refusedShape{message: "Unsupported parameter: 'reasoning_effort'. In the Responses API, use 'reasoning.effort' instead."},
		"reasoning_max_tokens":  refusedShape{message: "Unsupported parameter: 'reasoning_max_tokens'. In the Responses API, use 'reasoning.max_tokens' instead."},
		"response_format":       refusedShape{message: "Unsupported parameter: 'response_format'. In the Responses API, use 'text.format' instead."},
		"stop":                  refusedShape{message: "Unsupported parameter: 'stop'. The Responses API has no stop sequences."},
		"verbosity":             refusedShape{message: "Unsupported parameter: 'verbosity'. In the Responses API, use 'text.verbosity' instead."},
		"storage_routing":       refusedShape{message: "Unsupported parameter: 'storage_routing'."},
		"web_search_options":    refusedShape{message: "Unsupported parameter: 'web_search_options'. In the Responses API, use a web_search tool instead."},

		"context_management": exact{eitherShape{list: listShape{leaves("type", "compact_threshold")}, object: contextEdits}},
		"input": contentShape{text: true, taggedShape: taggedShape{tag: "type", untagged: "message", shapes: responsesItems, native: nativeItem,
			needs: map[string][]string{"custom_tool_call_output": {"call_id"}, "mcp_approval_response": {"approve"}}}},
		"tools": responsesTools,
		"tool_choice": textOrObject{choiceWords, taggedShape{needs: responsesNeeds, tag: "type", native: nativeItem,
			shapes: joinShapes(responsesSelectors, map[string]fields{"allowed_tools": {"type": anyValue, "mode": listModes,
				"tools": listShape{taggedShape{needs: responsesNeeds, tag: "type", native: nativeItem, shapes: responsesSelectors}}}})}},
		"text":                 exact{leaves("verbosity").and(fields{"format": responsesFormat})},
		"reasoning":            exact{leaves("max_tokens", "summary", "generate_summary", "context").and(fields{"effort": effortWords, "mode": modeWords})},
		"reasoning.effort":     effortWords,
		"client_metadata":      textMap,
		"conversation":         leaves("id"),
		"access_programs":      leaves("cyber"),
		"image":                leaves("context_compression"),
		"prompt_cache_options": cacheOptions.and(leaves("prewarm", "comparison_response_id")),
		"stream_options":       leaves("include_obfuscation"),
		"include":              listShape{included},
	})
)

// claudeVersions gives each version of Claude's web search, web fetch and code execution that the gateway knows the
// shape of its tool.
func claudeVersions(search, fetch, code fields) map[string]fields {
	versions := map[string]fields{}
	for tool, shape := range map[HostedTool]fields{HostedToolWebSearch: search, HostedToolWebFetch: fetch, HostedToolCodeInterpreter: code} {
		for _, version := range ClaudeToolVersions[tool] {
			versions[version] = shape
		}
	}
	return versions
}

// textsOf is a list of texts that all have one type.
func textsOf(tag string) shape {
	return exact{listShape{taggedShape{tag: "type", shapes: map[string]fields{tag: each(stringValue, "type", "text")}}}}
}

// fileFilter is a filter of file search: a comparison, or and or or of more filters. Core knows no other.
type fileFilter struct{}

func (fileFilter) misfit(raw json.RawMessage, pass pass) *misfit {
	return fileFilters.misfit(raw, pass)
}

var fileFilters = func() taggedShape {
	filters := taggedShape{tag: "type", shapes: map[string]fields{}, needs: map[string][]string{}}
	for _, comparison := range []string{"eq", "ne", "gt", "gte", "lt", "lte", "in", "nin"} {
		filters.shapes[comparison], filters.needs[comparison] = fields{"type": anyValue, "key": stringValue, "value": anyValue}, []string{"key", "value"}
	}
	for _, compound := range []string{"and", "or"} {
		filters.shapes[compound], filters.needs[compound] = fields{"type": anyValue, "filters": listShape{fileFilter{}}}, []string{"filters"}
	}
	return filters
}()

// joinShapes returns the shapes of each map in one map.
func joinShapes(shapes ...map[string]fields) map[string]fields {
	joined := map[string]fields{}
	for _, each := range shapes {
		maps.Copy(joined, each)
	}
	return joined
}

// requestBodies are the bodies of the interfaces that name a problem in OpenAI's words.
var requestBodies = map[Route]fields{RouteChat: chatBody, RouteResponses: responsesBody}

// KnownFields names the top-level fields of a request on route. Callers copy the set before they change it.
func KnownFields(route Route) map[string]bool { return knownFields[route] }

var knownFields = map[Route]map[string]bool{RouteChat: namesOf(chatBody), RouteResponses: namesOf(responsesBody)}

func namesOf(object fields) map[string]bool {
	names := make(map[string]bool, len(object))
	for name := range object {
		names[name] = true
	}
	return names
}

// checkRequestFields refuses a request without a prompt, and the first place that its interface does not take, in
// OpenAI's words. It returns what no shape lists (unvetted), and leaves out the refused fields whose values ask for
// nothing. A Messages request has passed messagesBody in Anthropic's.
func checkRequestFields(rawData map[string]json.RawMessage, route Route) (unvetted, error) {
	prompt := map[Route]string{RouteChat: "messages", RouteResponses: "input"}[route]
	switch raw := rawData[prompt]; {
	case !rawJSONValueSet(raw):
		return unvetted{}, invalidRequest(prompt, "Missing required parameter: '"+prompt+"'.")
	case rawJSONNullOrEmptyArray(raw):
		return unvetted{}, invalidRequest(prompt, "Invalid '"+prompt+"': empty array. Expected an array with minimum length 1, but got an empty array instead.")
	}
	body := requestBodies[route]
	taken, strange, found := body.take(rawData, false)
	if found != nil {
		return unvetted{}, requestFieldError(found)
	}
	if strange != nil {
		taken.nativeRefusal(strange, requestFieldError(strange), requestPlace(strange))
	}
	maps.DeleteFunc(rawData, func(name string, _ json.RawMessage) bool {
		_, refused := body[name].(refusedShape)
		return refused
	})
	return taken, nil
}

// requestPlace is the path of a misfit as OpenAI writes one, such as tools[0].type.
func requestPlace(found *misfit) string {
	var path strings.Builder
	for _, step := range slices.Backward(found.path) {
		switch {
		case step.tag:
		case step.name == "":
			path.WriteString("[" + strconv.Itoa(step.index) + "]")
		default:
			if path.Len() > 0 {
				path.WriteByte('.')
			}
			path.WriteString(step.name)
		}
	}
	return path.String()
}

// requestFieldError writes a misfit in the words of OpenAI's API.
func requestFieldError(found *misfit) error {
	switch place := requestPlace(found); found.problem {
	case missingTag:
		return invalidRequest(place, "Missing required parameter: '"+place+"'.")
	case unknownTag:
		if found.there != nil {
			return invalidField(place, found.there, "a string")
		}
		return unsupportedValue(place, found.value, found.supported)
	case otherKind:
		return invalidField(place, found.there, found.types()...)
	case alteredValue:
		return invalidRequest(place, "Invalid value for '"+place+"'. Send it back unchanged.")
	default:
		return invalidRequest(place, found.value)
	}
}
