package catalog

import (
	"encoding/json"
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/maximhq/bifrost/transports/stogas/tokenizer"
)

// Holds count visible text with the tokenizer and take one figure for what no request shows,
// which every provider and model shares, so that the gateway tracks no provider's own counts and
// no count goes stale when a provider changes its templates. Each figure covers the largest count
// that a capture or a provider's documentation shows, and a figure that runs above a count holds
// a fraction of a cent more, which settlement returns.
const (
	// A chat template wraps the request, each message, each content block, each tool definition
	// and each tool call or result in its own tokens.
	inputHoldBaseTokens      = 128
	inputHoldMessageTokens   = 20
	inputHoldBlockTokens     = 12
	inputHoldToolTokens      = 48
	inputHoldToolEventTokens = 24
	// A model that gets tools also gets instructions for calling them: Anthropic documents up to
	// 804 tokens for its tool use system prompt
	// (https://platform.claude.com/docs/en/agents-and-tools/tool-use/overview#pricing, read
	// December 4, 2026), and open models' templates add their own.
	inputHoldToolPreambleTokens = 1000
	// A tool that a provider defines comes with the provider's own instructions, which the request
	// does not show: from 237 tokens for OpenAI's shell to 1,483 for its file search (captures
	// openai/hosted-shell, openai/code-interpreter, openai/computer-use, openai/file-search and
	// openai/image-generation), and 974 for Anthropic's text editor.
	inputHoldProviderToolTokens = 1500
	// A skill that a container loads adds its name and its description, of at most 1,024 characters
	// (https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview), which a request
	// that names the skill does not show: 306 tokens for each of Anthropic's own (capture
	// anthropic/agent-skills). The figure of the container's tool covers the instructions for skills.
	inputHoldSkillTokens = 500
	// A toolset declares dozens of functions in one entry: Claude's computer toolset added 4,236 tokens
	// and its browser toolset 6,874 with every member on (capture anthropic/memory-and-toolsets).
	inputHoldToolsetTokens = 8000
	// An image holds a token for each square of its pixels (inputfiles.ImageSquare), within these bounds, and
	// ImageHoldTokens where the request does not show its size. Gemini counts 1,120 tokens for an image of any
	// size (https://ai.google.dev/gemini-api/docs/media-resolution), so a small one holds at least half of that.
	// Claude counts at most 4,784 (https://platform.claude.com/docs/en/build-with-claude/vision), and open models
	// scale images to their own limits. OpenAI's models from GPT-5.6 on scale none, and take images of up to
	// 36,000 tokens (https://developers.openai.com/api/docs/guides/images-vision, December 30, 2026).
	leastImageHoldTokens  = 560
	ImageHoldTokens       = 8000
	openAIImageHoldTokens = 36000
	// FileHoldTokens is what a file holds whose length the request does not show, such as a document behind a URL,
	// and a conversation that the provider keeps. No number bounds one: ten PDFs of 2 to 492 pages came to 860 to
	// 4,770 tokens a page on GPT-6 Luna, 2,370 to 4,130 on Claude Haiku 5.5 and 560 on Gemini 3.8 Flash, and to 0.01
	// to 0.22 for each byte (December 30, 2026). So the figure covers about 20 pages for Claude, and settlement
	// charges the rest. The model's whole input would refuse any such file under an ordinary limit.
	FileHoldTokens = 50_000
	// AudioHoldTokensPerSecond is what a second of audio holds. OpenAI counts 20 tokens for a
	// second (https://developers.openai.com/api/docs/guides/audio, capture
	// openai/audio-understanding) and Gemini 32
	// (https://ai.google.dev/gemini-api/docs/audio, December 17, 2026).
	AudioHoldTokensPerSecond = 50
)

type inputHoldStats struct {
	TextFields []string
	// FileNames are the names of files, which a model can read beside what withMediaHold counts.
	FileNames []string
	// OpaqueBytes are the bytes of provider ciphertext that the provider reads as text: encrypted
	// reasoning and Claude's encrypted search results.
	OpaqueBytes int

	Messages        int
	ContentBlocks   int
	ToolDefinitions int
	ToolEvents      int
	// ToolPromptTokens is what the provider's own instructions for the declared tools add.
	ToolPromptTokens int
}

// estimateInputContent counts visible text once, independent of the candidate
// model, and adds opaque reasoning separately. The limit only clips the hold;
// it never rejects, truncates or modifies the submitted content.
func estimateInputContent(stats inputHoldStats, limit int) (int, error) {
	// Provider ciphertext is not text for the model tokenizer. One token per
	// encoded byte remains an empirical allowance, not a bound guaranteed by
	// the provider's undocumented encrypted representation.
	estimate := stats.OpaqueBytes
	if limit > 0 && estimate >= limit {
		return limit, nil
	}
	for _, text := range stats.TextFields {
		remaining := 0
		if limit > 0 {
			remaining = limit - estimate
		}
		count, err := tokenizer.EstimateAtMost(text, remaining)
		if err != nil {
			return 0, APIError{StatusCode: 400, Type: ErrorTypeInvalidRequest, Message: "The input tokens of this request cannot be counted: " + err.Error()}
		}
		estimate += count
		if limit > 0 && estimate >= limit {
			return limit, nil
		}
	}
	return estimate, nil
}

// Each immutable post-redaction body shares one content estimate across all
// routing candidates. Candidate-specific framing and input ceilings are cheap
// additions; a small candidate's ceiling must not cap a later larger candidate.
//
// beside are the texts and messages that the provider reads beside those of the body: the texts of
// the text files that stay files, and the configuration updates that stay in the input.
func requestTokenEstimator(rawData map[string]json.RawMessage, beside inputHoldStats, route Route, selections []routingSelection) func(Deployment) (int, error) {
	stats := requestInputHoldStats(rawData, route)
	stats.TextFields = slices.Concat(stats.TextFields, stats.FileNames, beside.TextFields)
	stats.Messages += beside.Messages
	maxInput := 0
	for _, selection := range selections {
		limit := selection.deployment.MaxInputTokens
		if limit <= 0 {
			maxInput = 0
			break
		}
		maxInput = max(maxInput, limit)
	}
	var content int
	var contentErr error
	counted := false
	return func(deployment Deployment) (int, error) {
		if deployment.snapshot == nil {
			return 0, ErrModelUnavailable
		}
		if _, ok := deployment.snapshot.graph.Models[deployment.ModelID]; !ok {
			return 0, ErrModelUnavailable
		}
		if !counted {
			content, contentErr = estimateInputContent(stats, maxInput)
			counted = true
		}
		if contentErr != nil {
			return 0, contentErr
		}
		estimate := content + inputHoldFraming(stats)
		if limit := deployment.MaxInputTokens; limit > 0 {
			estimate = min(estimate, limit)
		}
		return estimate, nil
	}
}

// imageHoldTokens is what one image of this size (inputfiles.Stats) holds on a model of the author. Without a size, it is
// the most that an image costs there for the account that pays for whatever the file turns out to be.
func imageHoldTokens(size int, author string, ours bool) int {
	most := ImageHoldTokens
	if author == "openai" {
		most = openAIImageHoldTokens
	}
	switch {
	case size > 0:
		return min(max(size, leastImageHoldTokens), most)
	case ours:
		return most
	}
	return ImageHoldTokens
}

// withMediaHold adds what the model reads of images, audio, files and the conversation that the provider keeps, if any,
// to a text estimate, within the deployment's input limit. A customer's own account can pay more than it holds, as for
// hosted tools, and our fee is all that is at risk. On our own accounts a file of unknown length holds the whole input.
func withMediaHold(text func(Deployment) (int, error), files inputfiles.Stats, keptConversation bool) func(routingSelection) (int, error) {
	unmeasured := files.Unmeasured
	if keptConversation {
		unmeasured++
	}
	return func(pair routingSelection) (int, error) {
		estimate, err := text(*pair.deployment)
		limit := pair.deployment.MaxInputTokens
		if err != nil || pair.ours && unmeasured > 0 {
			return limit, err
		}
		estimate += files.AudioSeconds*AudioHoldTokensPerSecond + unmeasured*FileHoldTokens
		for _, size := range files.Images {
			estimate += imageHoldTokens(size, pair.deployment.AuthorID, pair.ours)
		}
		if limit > 0 {
			estimate = min(estimate, limit)
		}
		return estimate, nil
	}
}

func requestInputHoldStats(rawData map[string]json.RawMessage, route Route) inputHoldStats {
	stats := inputHoldStats{}
	appendTopLevelTextFields(&stats, rawData, "instructions", "system", "developer")
	collectMessageList(rawData["messages"], &stats)
	collectResponsesInput(rawData["input"], &stats)
	appendToolDefinitions(rawData["tools"], &stats)
	stats.ToolPromptTokens += skillPromptTokens(rawData[containerField])
	appendCompactJSONText(rawData["web_search_options"], &stats)
	appendCompactJSONText(rawData["response_format"], &stats)
	appendCompactJSONText(rawData["context_management"], &stats)
	appendCompactJSONText(rawData["task_budget"], &stats)
	appendCompactJSONText(rawData["stop_sequences"], &stats)
	if route == RouteResponses {
		appendCompactJSONText(rawData["text"], &stats)
	}
	return stats
}

// requestTextTokens is request.standardTextTokens: the UTF-8 bytes of the text that the hold
// counts, divided by four and rounded up, without encrypted content, provider framing or tool
// prompts, which depend on the deployment. Four bytes a token is the common rule of thumb for
// English, and it estimated the benchmark text best of the fixed formulas compared
// (benchmarks/tokenizer/results/2026-10-04-pareto.json). A fixed formula keeps a policy's
// threshold the same on every deployment and in every release.
func requestTextTokens(rawData map[string]json.RawMessage, route Route) int {
	size := 0
	for _, text := range requestInputHoldStats(rawData, route).TextFields {
		size += len(text)
	}
	return (size + 3) / 4
}

func inputHoldFraming(stats inputHoldStats) int {
	tokens := stats.ToolPromptTokens + inputHoldBaseTokens +
		inputHoldMessageTokens*stats.Messages +
		inputHoldBlockTokens*stats.ContentBlocks +
		inputHoldToolTokens*stats.ToolDefinitions +
		inputHoldToolEventTokens*stats.ToolEvents
	if stats.ToolDefinitions > 0 {
		tokens += inputHoldToolPreambleTokens
	}
	return tokens
}

func appendTopLevelTextFields(stats *inputHoldStats, rawData map[string]json.RawMessage, keys ...string) {
	for _, key := range keys {
		appendStringValue(rawData[key], stats)
	}
}

func collectMessageList(raw json.RawMessage, stats *inputHoldStats) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	messages, err := rawjson.Array(raw)
	if err != nil {
		collectTextLike(raw, stats)
		return
	}
	for _, message := range messages {
		stats.Messages++
		collectMessageObject(message, stats)
	}
}

func collectResponsesInput(raw json.RawMessage, stats *inputHoldStats) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	if appendStringValue(raw, stats) {
		stats.Messages++
		stats.ContentBlocks++
		return
	}
	items, err := rawjson.Array(raw)
	if err != nil {
		collectMessageObject(raw, stats)
		return
	}
	for _, item := range items {
		stats.Messages++
		collectMessageObject(item, stats)
	}
}

func collectMessageObject(raw json.RawMessage, stats *inputHoldStats) {
	object, err := rawjson.Object(raw)
	if err != nil {
		collectTextLike(raw, stats)
		return
	}
	// OpenAI's compaction is provider ciphertext too.
	if kind := rawStringValue(object["type"]); kind == "reasoning" || kind == "compaction" {
		collectReasoningObject(object, "encrypted_content", stats)
		return
	}
	if rawStringValue(object["role"]) == "tool" {
		stats.ToolEvents++
	}
	itemType := rawStringValue(object["type"])
	switch itemType {
	case "input_text", "output_text":
		stats.ContentBlocks++
	case "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output", "tool_call", "tool_result",
		"shell_call", "shell_call_output", "apply_patch_call", "apply_patch_call_output", "computer_call", "computer_call_output",
		"web_search_call", "web_fetch_call", "file_search_call", "tool_search_call", "tool_search_output",
		"code_interpreter_call", "image_generation_call", "mcp_list_tools", "mcp_call", "mcp_approval_request", "mcp_approval_response",
		"program", "program_output", "video_metadata_call", "video_metadata_call_output", "video_read_call", "video_read_call_output":
		stats.ToolEvents++
	}
	if rawToolCalls, ok := object["tool_calls"]; ok {
		stats.ToolEvents += rawArrayLen(rawToolCalls)
		collectTextLike(rawToolCalls, stats)
	}
	if rawContent, ok := object["content"]; ok {
		collectContent(rawContent, stats)
	}
	for key, value := range object {
		switch key {
		// A program's fingerprint and the caller of a call are for the provider, and no model reads them.
		case "content", "role", "type", "tool_calls", "response_format", "metadata", "fingerprint", "caller":
			continue
		case "tools":
			// The tools that a tool search loaded, or that an MCP server listed, reach the model as
			// the request's own tools do.
			appendToolDefinitions(value, stats)
		case "reasoning":
			// Anthropic history repeats the visible summary beside signed details.
			// The authenticated envelope supplies the actual thinking input.
			if _, signed := object["reasoning_details"]; !signed {
				collectTextLike(value, stats)
			}
		case "reasoning_details":
			collectReasoningDetails(value, stats)
		case "output":
			// A screenshot, and the frames and the audio of a video, count as images and audio (withMediaHold).
			if itemType != "computer_call_output" && itemType != "video_read_call_output" || rawjson.Kind(value) != '{' {
				collectOutput(value, stats)
			}
		case "web_fetch_document":
			collectFetched(value, stats)
		case "action":
			if itemType == "web_search_call" {
				collectSearchAction(value, stats)
			} else {
				collectTextLike(value, stats)
			}
		default:
			collectTextLike(value, stats)
		}
	}
}

// collectSearchAction counts the action of a web search that a reply returned. Claude reads each
// result's encrypted content as the page text that it holds.
func collectSearchAction(raw json.RawMessage, stats *inputHoldStats) {
	action, err := rawjson.Object(raw)
	if err != nil {
		collectTextLike(raw, stats)
		return
	}
	for key, value := range action {
		sources, err := rawjson.Array(value)
		if key != "sources" || err != nil {
			collectTextLike(value, stats)
			continue
		}
		for _, sourceRaw := range sources {
			source, err := rawjson.Object(sourceRaw)
			if err != nil {
				collectTextLike(sourceRaw, stats)
				continue
			}
			for field, value := range source {
				if opaque := rawStringValue(value); field == "encrypted_content" && opaque != "" {
					stats.OpaqueBytes += len(opaque)
					continue
				}
				collectTextLike(value, stats)
			}
		}
	}
}

func collectContent(raw json.RawMessage, stats *inputHoldStats) {
	if appendStringValue(raw, stats) {
		stats.ContentBlocks++
		return
	}
	if blocks, err := rawjson.Array(raw); err == nil {
		for _, block := range blocks {
			stats.ContentBlocks++
			object, err := rawjson.Object(block)
			if err != nil {
				collectTextLike(block, stats)
				continue
			}
			switch rawStringValue(object["type"]) {
			case "thinking":
				collectReasoningObject(object, "signature", stats)
			case "redacted_thinking":
				collectReasoningObject(object, "data", stats)
			case EncryptedPart:
				collectReasoningObject(object, "encrypted_content", stats)
			case string(schemas.ResponsesInputMessageContentBlockTypeToolAddition):
				// A tool that a system message defines reaches the model as one of the request's own does.
				appendToolDefinitions(definedTool(object), stats)
			default:
				collectPart(object, stats)
			}
		}
		return
	}
	collectTextLike(raw, stats)
}

// collectOutput counts the output of a tool: a text or a list of parts.
func collectOutput(raw json.RawMessage, stats *inputHoldStats) {
	parts, err := rawjson.Array(raw)
	if err != nil {
		collectTextLike(raw, stats)
		return
	}
	for _, raw := range parts {
		if part, err := rawjson.Object(raw); err == nil {
			collectPart(part, stats)
		} else {
			collectTextLike(raw, stats)
		}
	}
}

// collectPart counts a part of a message or of a tool's output. An attachment holds no text but its name:
// withMediaHold covers what the model reads of an image, of audio and of a file, and the text of a text file that
// stays a file comes from file processing. Anywhere else an object that calls itself an attachment is text.
func collectPart(part map[string]json.RawMessage, stats *inputHoldStats) {
	switch rawStringValue(part["type"]) {
	case "image_url", "input_image", "input_audio":
		return
	case "file":
		part, _ = rawObjectValue(part["file"])
	case "input_file":
	default:
		collectTextObject(part, stats)
		return
	}
	if name := rawStringValue(part["filename"]); name != "" {
		stats.FileNames = append(stats.FileNames, name)
	}
}

// collectFetched counts a document that Claude fetched: the text of a page, and the name of any other document, which
// is an attachment.
func collectFetched(raw json.RawMessage, stats *inputHoldStats) {
	document, _ := rawObjectValue(raw)
	if source, _ := rawObjectValue(document["source"]); rawStringValue(source["type"]) != "text" {
		delete(document, "source")
	}
	collectTextObject(document, stats)
}

func collectReasoningDetails(raw json.RawMessage, stats *inputHoldStats) {
	details, err := rawjson.Array(raw)
	if err != nil {
		collectTextLike(raw, stats)
		return
	}
	for _, rawDetail := range details {
		detail, err := rawjson.Object(rawDetail)
		if err != nil {
			collectTextLike(rawDetail, stats)
			continue
		}
		field := "signature"
		if rawStringValue(detail["type"]) == "reasoning.encrypted" && rawStringValue(detail["data"]) != "" {
			field = "data"
		}
		collectReasoningObject(detail, field, stats)
	}
}

// Called only at declared reasoning positions. A similarly named property in
// a tool argument or schema remains ordinary input text.
func collectReasoningObject(object map[string]json.RawMessage, opaqueField string, stats *inputHoldStats) {
	if opaque := rawStringValue(object[opaqueField]); opaque != "" {
		stats.OpaqueBytes += len(opaque)
		return
	}
	for field, value := range object {
		switch field {
		case "id", "type", "index", "format", opaqueField:
			// Message/block framing is counted separately.
		default:
			collectTextLike(value, stats)
		}
	}
}

func collectTextLike(raw json.RawMessage, stats *inputHoldStats) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	if appendStringValue(raw, stats) {
		return
	}
	if object, err := rawjson.Object(raw); err == nil {
		collectTextObject(object, stats)
		return
	}
	if array, err := rawjson.Array(raw); err == nil {
		for _, child := range array {
			collectTextLike(child, stats)
		}
	}
}

func collectTextObject(object map[string]json.RawMessage, stats *inputHoldStats) {
	for childKey, child := range object {
		if childKey != "authorization_token" && childKey != "metadata" {
			collectTextLike(child, stats)
		}
	}
}

func appendToolDefinitions(raw json.RawMessage, stats *inputHoldStats) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	if tools, err := rawjson.Array(raw); err == nil {
		for _, tool := range tools {
			if !appendNamespaceToolDefinitions(tool, stats) {
				stats.ToolDefinitions++
				stats.ToolPromptTokens += toolPromptTokens(tool)
				appendCompactJSONText(tool, stats)
			}
		}
		return
	}
	stats.ToolDefinitions++
	appendCompactJSONText(raw, stats)
}

// toolPromptTokens is what the provider's own instructions for a tool add to the input: the
// standard figure for a tool that the provider defines, and nothing for a client's own function
// or custom tool, whose definition the request shows.
func toolPromptTokens(raw json.RawMessage) int {
	tool, err := rawjson.Object(raw)
	if err != nil {
		return 0
	}
	switch rawStringValue(tool["type"]) {
	case "", string(schemas.ResponsesToolTypeFunction), string(schemas.ResponsesToolTypeCustom):
		return 0
	case AnthropicComputerToolsetType, AnthropicBrowserToolsetType:
		return inputHoldToolsetTokens
	}
	return inputHoldProviderToolTokens + skillPromptTokens(tool["environment"])
}

// skillPromptTokens is what the skills that a container loads add to the input.
func skillPromptTokens(container json.RawMessage) int {
	options, _ := rawObjectValue(container)
	return inputHoldSkillTokens * rawArrayLen(options["skills"])
}

// appendNamespaceToolDefinitions counts each tool of a namespace as a tool with the namespace's
// name and description, as an interface without namespaces gets it, and reports whether the tool
// is a namespace.
func appendNamespaceToolDefinitions(raw json.RawMessage, stats *inputHoldStats) bool {
	namespace, err := rawjson.Object(raw)
	if err != nil || CanonicalResponsesToolType(rawStringValue(namespace["type"])) != schemas.ResponsesToolTypeNamespace {
		return false
	}
	members, err := rawjson.Array(namespace["tools"])
	if err != nil {
		return false
	}
	for _, member := range members {
		stats.ToolDefinitions++
		appendCompactJSONText(member, stats)
		appendStringValue(namespace["name"], stats)
		appendStringValue(namespace["description"], stats)
	}
	return true
}

func appendCompactJSONText(raw json.RawMessage, stats *inputHoldStats) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return
	}
	dropToolFiles(value)
	// encoding/json sorts object keys. The reservation must not change when a
	// client writes the same tool schema in a different key order.
	encoded, err := json.Marshal(value)
	if err != nil {
		return
	}
	appendText(string(encoded), stats)
}

// dropToolFiles removes the files of a tool that the model does not read as text: the archive of
// each inline skill of a hosted shell, which the model reads only in the container, and the mask of
// image generation, which only the image model reads.
func dropToolFiles(tool any) {
	object, _ := tool.(map[string]any)
	if mask, ok := object["input_image_mask"].(map[string]any); ok {
		delete(mask, "image_url")
	}
	environment, _ := object["environment"].(map[string]any)
	skills, _ := environment["skills"].([]any)
	for _, skill := range skills {
		if skill, ok := skill.(map[string]any); ok {
			if source, ok := skill["source"].(map[string]any); ok {
				delete(source, "data")
			}
		}
	}
}

func appendStringValue(raw json.RawMessage, stats *inputHoldStats) bool {
	value := rawStringValue(raw)
	if value == "" {
		return false
	}
	appendText(value, stats)
	return true
}

func appendText(text string, stats *inputHoldStats) {
	stats.TextFields = append(stats.TextFields, text)
}

func rawArrayLen(raw json.RawMessage) int {
	array, err := rawjson.Array(raw)
	if err != nil {
		return 0
	}
	return len(array)
}
