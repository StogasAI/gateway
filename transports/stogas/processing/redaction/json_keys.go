package redaction

import (
	"bytes"
)

type jsonKeyKind uint8

const (
	jsonKeyOther jsonKeyKind = iota
	// jsonKeyIdentifier is a key whose value is an identifier, jsonKeyWord one whose value is of a
	// list of the protocol, and jsonKeyOpaque one whose string only its provider reads.
	jsonKeyIdentifier
	jsonKeyWord
	jsonKeyOpaque
	jsonKeyEncryptedContent
	jsonKeyName
	jsonKeyType
	jsonKeySignature
	jsonKeyData
	jsonKeyMedia
	jsonKeyURL
	jsonKeyLogProbs
	jsonKeySchema
	jsonKeyAttributes
	jsonKeyToolSetting
	// jsonKeyVideoFiles is a key of the output of a call that read a part of a video.
	jsonKeyVideoFiles
	jsonKeyReasoning
	jsonKeyReasoningDetails
	jsonKeySummary
	jsonKeyContent
	jsonKeyOutput
	jsonKeyFile
	jsonKeyAction
	jsonKeySources
	jsonKeyArguments
	jsonKeyCallResult
	// The keys below matter only in a response.
	jsonKeyChoices
	jsonKeyMessage
	jsonKeyDelta
	jsonKeyCitations
	jsonKeyItem
	jsonKeyPart
	jsonKeyResponse
	jsonKeyResult
	jsonKeyExtraFields
	jsonKeySearchSuggestions
	// The keys below matter only in Claude's reply to a Messages request.
	jsonKeyContentBlock
	jsonKeyInput
	jsonKeyText
	jsonKeyStopSequence
)

func classifyJSONKey(key []byte) jsonKeyKind {
	switch string(key) {
	case "content":
		return jsonKeyContent
	case "text":
		return jsonKeyText
	case "type":
		return jsonKeyType
	case "name":
		return jsonKeyName
	case "output":
		return jsonKeyOutput
	case "arguments", "input_examples":
		return jsonKeyArguments
	case "reasoning", "reasoning_content":
		return jsonKeyReasoning
	case "reasoning_details":
		return jsonKeyReasoningDetails
	case "parameters", "input_schema", "output_schema", "schema":
		return jsonKeySchema
	case "file":
		return jsonKeyFile
	case "file_data", "file_url", "image_url", "input_audio", "audio_url", "input_image_mask", "images":
		return jsonKeyMedia
	case "frames", "audio":
		return jsonKeyVideoFiles
	case "url":
		return jsonKeyURL
	case "data":
		return jsonKeyData
	case "signature":
		return jsonKeySignature
	case "encrypted_content":
		return jsonKeyEncryptedContent
	case "encrypted_index", "encrypted_function_args", "code_execution_encrypted_stdout",
		"thought_signature", "thoughtSignature", "b64_json", "partial_image_b64", "obfuscation", "fingerprint":
		return jsonKeyOpaque
	case "summary":
		return jsonKeySummary
	case "action":
		return jsonKeyAction
	case "sources":
		return jsonKeySources
	case "attributes", "as_written":
		return jsonKeyAttributes
	case "outputs", "results", "error", "web_fetch_document":
		return jsonKeyCallResult
	case "logprobs":
		return jsonKeyLogProbs
	case "server_url", "connector_id", "tunnel_id", "authorization", "headers",
		"allowed_tools", "allowed_callers", "require_approval", "container", "environment":
		return jsonKeyToolSetting
	case "id", "item_id", "call_id", "caller_id", "tool_call_id", "tool_use_id", "tool_id", "file_id", "video_id", "container_id", "conversation_id",
		"request_id", "session_id", "skill_id", "previous_response_id", "prompt_cache_key", "prompt_cache_isolation_key",
		"approval_request_id", "model", "namespace", "server_label", "server_name", "tool_name", "code_execution_tool_name",
		"toolset_name", "tab_id", "download_id", "datastore", "engine":
		return jsonKeyIdentifier
	case "role", "status", "phase", "execution", "detail", "format", "syntax", "media_type", "ttl", "scope", "mode", "verbosity", "effort",
		"search_context_size", "search_content_types", "response_inclusion", "ranker", "quality", "size", "background", "complexity",
		"moderation", "output_format", "input_fidelity", "memory_limit", "version", "button", "keys", "modalities",
		"file_ids", "vector_store_ids", "exclude_tools", "clear_tool_inputs", "tool_references",
		"code_execution_result_type", "code_execution_abort_reason", "code_execution_error_code", "code_execution_container_expires_at",
		"code_execution_file_type",
		"web_fetch_result_type", "web_fetch_error_code", "web_fetch_retrieved_at":
		return jsonKeyWord
	case "choices":
		return jsonKeyChoices
	case "message":
		return jsonKeyMessage
	case "delta":
		return jsonKeyDelta
	case "annotations", "citations", "citation", "search_results", "videos", "context", "safeguard_results":
		return jsonKeyCitations
	case "item":
		return jsonKeyItem
	case "part":
		return jsonKeyPart
	case "response":
		return jsonKeyResponse
	case "result":
		return jsonKeyResult
	case "provider_extra_fields":
		return jsonKeyExtraFields
	case "search_suggestions":
		return jsonKeySearchSuggestions
	case "content_block":
		return jsonKeyContentBlock
	case "input":
		return jsonKeyInput
	case "stop_sequence":
		return jsonKeyStopSequence
	}
	return jsonKeyOther
}

// protocolWord reports whether the inside of a JSON string can be one of the values that the protocol
// lists, such as in_progress, 24h, 1024x1024 or application/pdf. Free text in the place of one is
// read like any other.
func protocolWord(value []byte) bool {
	letter := false
	for _, character := range value {
		switch {
		case isASCIILetter(character):
			letter = true
		case !isASCIIDigit(character) && bytes.IndexByte([]byte("_-.:/+"), character) < 0:
			return false
		}
	}
	return letter && len(value) <= 64
}

// schemaMember says how the walk reads the value of a key of a JSON Schema. A schema's names,
// references and constraints have to stay as they are for it to mean the same, and its examples and
// descriptions are text.
func schemaMember(key []byte) (jsonValueContext, bool) {
	switch string(key) {
	case "$ref", "$dynamicRef", "$recursiveRef", "$id", "$schema", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary",
		"type", "format", "required", "dependentRequired", "contentEncoding", "contentMediaType", "propertyOrdering", "discriminator":
		return jsonContextGeneral, false
	case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
		return jsonContextSchemas, true
	case "default", "const", "enum", "example", "examples":
		return jsonContextDocument, true
	}
	return jsonContextSchema, true
}
