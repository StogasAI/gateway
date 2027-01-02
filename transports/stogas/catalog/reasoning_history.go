package catalog

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/bridge"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
)

// KeepReadableHistory leaves out the history that the deployment does not take back: reasoning
// (ReadsReasoning), the calls of hosted tools that it does not read (readsHostedCall), and an assistant
// message that says nothing, which only OpenAI's models get back, on Responses (emptyAssistantMessage). A run
// of code or a call of an MCP server that it does not read goes as a note (callAsText), and a call of a tool that
// only OpenAI's models call by its type as one of a function (bridge.CallAsFunction). No record names what goes,
// because a conversation that moves to another provider loses its reasoning whatever the client sends. The
// request's checks have refused history that no deployment takes back, and an approval that
// lets a call run where no server can (checkMCPCalls). Any model but Claude also gets the tools that hold at the end of a
// conversation that changes them (bridge.ApplyToolChanges), and none of what only Claude takes out of one
// (withoutClaudesOwn). It also puts each output behind a call
// where the deployment wants one (bridge.CallsForOutputs), and right behind it where the interface wants that order
// (bridge.ResultsBehindCalls). Translate reads what remains.
func (r *ResolvedRequest) KeepReadableHistory() error {
	switch {
	case r == nil:
	case r.chat != nil:
		r.chat.Messages = r.readableChatMessages(r.chat.Messages)
	case r.responses != nil && r.responses.Input.OpenAIResponsesRequestInputArray != nil:
		input := r.responses.Input.OpenAIResponsesRequestInputArray
		if reads := r.readsClientSearches(); !reads || r.UsesClaudeWire() {
			tools, err := bridge.WithLoadedTools(r.responses.Tools, input, reads)
			if err != nil {
				return invalidLoadedTool(input)
			}
			r.responses.Tools = tools
		}
		if !r.UsesClaudeWire() {
			if r.Messages {
				changes, _ := r.messagesContext[toolChangesKey{}].(toolChanges)
				input = bridge.ApplyToolChanges(&r.responses.ResponsesParameters, input, changes.searched)
			}
			input = withoutClaudesOwn(input)
		}
		// On OpenAI's Responses core does so, once it has made a search of OpenAI's own of what it can.
		if r.Bridged() || r.Deployment.toolWire() == toolWireGemini {
			input = bridge.ToolReferencesAsText(input)
		}
		input = r.readableResponsesInput(input)
		if !r.takesUnaskedOutputs() {
			input = bridge.CallsForOutputs(input)
		}
		if r.WireRoute() != RouteResponses || r.UsesClaudeWire() {
			input = bridge.ResultsBehindCalls(input)
		}
		r.responses.Input.OpenAIResponsesRequestInputArray = input
	}
	return nil
}

// withoutClaudesOwn is an input as another author's model reads it, without what only Claude's API knows:
//   - A system message for one turn (clear_at) goes once a user message follows it, and so does one that only offered or
//     withdrew tools that this model lacks (withoutToolChanges).
//   - A call of Claude's computer or browser toolset becomes one of a function, and a search result of the client's text.
//   - A summary of Claude's (compact_20260112) stands for everything before it but the system prompt
//     (https://platform.claude.com/docs/en/build-with-claude/compaction-threshold), so it is the message with which the
//     conversation starts.
//   - The line with which Claude Code names itself (claudeCodeAttribution) differs in each conversation, so no other
//     provider's prompt cache could read the system prompt and the tools after it again.
func withoutClaudesOwn(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	input = bridge.WrittenBlocksAsText(bridge.ToolsetCallsAsFunctions(anthropicprovider.WithoutClearedMessages(input)))
	if empty := func(item schemas.ResponsesMessage) bool {
		return systemMessage(&item) && item.OutputConfig == nil && item.Content != nil && item.Content.ContentStr == nil && len(item.Content.ContentBlocks) == 0
	}; slices.ContainsFunc(input, empty) {
		input = slices.DeleteFunc(slices.Clone(input), empty)
	}
	for index, item := range slices.Backward(input) {
		if item.Content == nil {
			continue
		}
		blocks := item.Content.ContentBlocks
		at := len(blocks) - 1
		for at >= 0 && blocks[at].ResponsesOutputMessageContentCompaction == nil {
			at--
		}
		if at < 0 {
			continue
		}
		start := 0
		for start < index && systemMessage(&input[start]) {
			start++
		}
		summary := blocks[at].ResponsesOutputMessageContentCompaction.Summary
		opening := []schemas.ResponsesMessage{{
			Type: new(schemas.ResponsesMessageTypeMessage), Role: new(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentStr: &summary},
		}}
		if rest := blocks[at+1:]; len(rest) > 0 {
			item.Content = &schemas.ResponsesMessageContent{ContentBlocks: rest}
			opening = append(opening, item)
		}
		input = slices.Concat(input[:start], opening, input[index+1:])
		break
	}
	if len(input) == 0 || input[0].Content == nil {
		return input
	}
	// Core takes the line out in place, and every candidate shares the input.
	request := schemas.BifrostResponsesRequest{Input: slices.Clone(input)}
	content := *input[0].Content
	content.ContentBlocks = slices.Clone(content.ContentBlocks)
	request.Input[0].Content = &content
	request.ExtractAnthropicBillingHeader()
	return request.Input
}

func systemMessage(item *schemas.ResponsesMessage) bool {
	return item.Role != nil && (*item.Role == schemas.ResponsesInputMessageRoleSystem || *item.Role == schemas.ResponsesInputMessageRoleDeveloper)
}

// invalidLoadedTool names the value that keeps a tool of the client's own searches from decoding.
func invalidLoadedTool(input []schemas.ResponsesMessage) error {
	loaded := map[string]json.RawMessage{}
	for index, item := range input {
		if len(item.ToolSearchOutputTools) > 0 {
			loaded["input["+strconv.Itoa(index)+"].tools"] = item.ToolSearchOutputTools
		}
	}
	return invalidTypedField(loaded, func(part map[string]json.RawMessage) error {
		for _, tools := range part {
			if err := schemas.Unmarshal(tools, new([]schemas.ResponsesTool)); err != nil {
				return err
			}
		}
		return nil
	})
}

// readsClientSearches reports whether the deployment takes back the tool searches that the client ran. Claude
// takes one as the call of a function, which only the request's own tool_search declares. A model that does not
// gets the tools that they loaded as tools of the request, so a conversation can go on with it.
func (r *ResolvedRequest) readsClientSearches() bool {
	return r.Deployment.Capabilities.ToolSearch && (!r.UsesClaudeWire() || slices.ContainsFunc(r.responses.Tools, func(tool schemas.ResponsesTool) bool {
		return tool.IsClientToolSearch()
	}))
}

// takesUnaskedOutputs reports whether the deployment takes the output of a function that no call asked for
// (capture openai/outputs-without-calls).
func (r *ResolvedRequest) takesUnaskedOutputs() bool {
	return r.WireRoute() == RouteResponses && (r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && r.RunsOpenAIModel())
}

// WithoutInput reports a request that holds no message or item.
func (r *ResolvedRequest) WithoutInput() bool {
	return r.chat != nil && len(r.chat.Messages) == 0 ||
		r.responses != nil && r.responses.Input.OpenAIResponsesRequestInputStr == nil && len(r.responses.Input.OpenAIResponsesRequestInputArray) == 0
}

// readableResponsesInput is the input with only the reasoning and hosted tool items that the
// deployment takes back. Claude binds each thinking block to everything before it in its reply,
// so it gets only the thinking that starts a turn, as core sends it (leaveOutLaterThinking). A reasoning
// item that follows a left-out item goes too: a search that Codex sends back without its results
// would otherwise leave the thinking after it at the start of the turn, where Claude refuses it
// (capture anthropic/search-left-out). A Messages request keeps the thinking after everything that
// goes back as it was. A left-out tool list is the exception: Claude does not bind the thinking
// after it to the list (capture anthropic/mcp-tool-listing).
func (r *ResolvedRequest) readableResponsesInput(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	var kept []schemas.ResponsesMessage
	shells, programs := hostedShellCalls(input), r.ownPrograms(input)
	claude := r.UsesClaudeWire()
	bound := false // Whether the turn's thinking is bound to an item that does not go back as it was.
	for index := range input {
		item, keep, changed := r.readableProgramItem(input[index], programs)
		if keep {
			var differs bool
			item, keep, differs = r.readableResponsesItem(item, shells)
			changed = changed || differs
		}
		reasoning := item.Type != nil && *item.Type == schemas.ResponsesMessageTypeReasoning
		switch {
		case bridge.ClientTurnItem(&input[index]):
			bound = false
		case reasoning && bound && claude:
			keep, changed = false, true
		case !reasoning && !mcpToolList(&input[index]) && (changed || !r.Messages):
			bound = true
		}
		if kept == nil {
			if !changed {
				continue
			}
			kept = append(make([]schemas.ResponsesMessage, 0, len(input)), input[:index]...)
		}
		if keep {
			kept = append(kept, item)
		}
	}
	if kept == nil {
		return input
	}
	return kept
}

func mcpToolList(item *schemas.ResponsesMessage) bool {
	return item.Type != nil && *item.Type == schemas.ResponsesMessageTypeMCPListTools
}

// readsMCPToolList reports whether the deployment takes back the tool list of an MCP server. Claude's connector
// does from the listing version on, and without the list asks the server again. It refuses the list of a server that
// the request does not declare (capture anthropic/mcp-tool-listing), which a Responses client sends when it drops the
// tool or keeps a list from another conversation. A Messages request keeps its own blocks.
func (r *ResolvedRequest) readsMCPToolList(item *schemas.ResponsesMessage) bool {
	offer, runs := r.Deployment.HostedTools[HostedToolMCP]
	switch {
	case !runs || r.UsesClaudeWire() && !offer.RunsMCPToolListing():
		return false
	case !r.UsesClaudeWire() || r.Messages:
		return true
	case r.responses == nil || item.ResponsesToolMessage == nil || item.ResponsesToolMessage.ServerLabel == nil || !r.claudeGets(HostedToolMCP):
		return false
	}
	return slices.ContainsFunc(r.responses.Tools, func(tool schemas.ResponsesTool) bool {
		return tool.ResponsesToolMCP != nil && tool.ResponsesToolMCP.ServerLabel == *item.ResponsesToolMessage.ServerLabel
	})
}

// callAsText is an earlier call of a hosted tool as a note for the model (bridge.CallAsText), which says when the
// request does not give it the tool. Gemini's own run, which alone has no container, stays in its turn, on whose last
// text Google takes the turn's signature (capture google-cloud/generate-content-code-sent-back).
func (r *ResolvedRequest) callAsText(item *schemas.ResponsesMessage, tool HostedTool) (schemas.ResponsesMessage, bool) {
	if tool == HostedToolCodeInterpreter && r.RunsGeminiModel() && item.ResponsesToolMessage != nil {
		if run := item.ResponsesCodeInterpreterToolCall; run != nil && run.ContainerID == "" {
			return bridge.OwnCodeAsText(run)
		}
	}
	return bridge.CallAsText(item, slices.Contains(r.tools.listed, tool))
}

// readableResponsesItem returns an input item as the deployment gets it, bound reasoning with the
// provider's own content, whether the deployment gets it at all, and whether
// either differs from the item. A reasoning item goes without its summary, which no provider reads
// back but Claude's, whose thinking it is: OpenAI and Azure bill encrypted reasoning the same with its
// summary as returned, empty or changed (testdata/provider/openai/encrypted-reasoning-summary.json), and
// Chat Completions history has no place for one. Redaction keeps the summary of an item with encrypted
// content as the client sent it, so it must not reach another provider.
func (r *ResolvedRequest) readableResponsesItem(item schemas.ResponsesMessage, shells map[string]bool) (schemas.ResponsesMessage, bool, bool) {
	if tool, hosted := hostedCallTool(&item, shells); hosted {
		if r.readsHostedCall(&item, tool) {
			return item, true, false
		}
		if note, ran := r.callAsText(&item, tool); ran {
			return note, true, true
		}
		return item, false, true
	}
	if item.IsClientToolSearchItem() && !r.readsClientSearches() {
		return item, false, true
	}
	// A server's tool list is only a record of what the provider fetched, which no model misses.
	if mcpToolList(&item) && !r.readsMCPToolList(&item) {
		return item, false, true
	}
	if !r.takesResponsesControls() {
		if emptyAssistantMessage(&item) {
			return item, false, true
		}
		if call, typed := bridge.CallAsFunction(&item); typed {
			return call, true, true
		}
	}
	if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeAgentMessage {
		message, changed := r.readableAgentMessage(item)
		return message, true, changed
	}
	if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCall {
		call, changed := readableFunctionCall(item)
		return call, true, changed
	}
	if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeCompaction {
		// The request's checks refused another account's compaction for the account that they knew.
		// An Azure pair whose hold then chose another deployment sends the item as it came, and
		// Azure refuses it.
		if item.ResponsesReasoning == nil || item.ResponsesReasoning.EncryptedContent == nil {
			return item, true, false
		}
		content, ok := r.OwnCiphertext(*item.ResponsesReasoning.EncryptedContent)
		if !ok {
			return item, true, false
		}
		compaction := *item.ResponsesReasoning
		compaction.EncryptedContent = &content
		item.ResponsesReasoning = &compaction
		return item, true, true
	}
	if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeReasoning {
		return item, true, false
	}
	format := responsesReasoningFormat(&item)
	bound := slices.Contains(boundFormats[:], format)
	switch {
	case bound:
	case !r.ReadsReasoning(format):
		return item, false, true
	case format == ClaudeReasoning, item.ResponsesReasoning == nil || len(item.ResponsesReasoning.Summary) == 0:
		return item, true, false
	}
	reasoning := *item.ResponsesReasoning
	reasoning.Summary = []schemas.ResponsesReasoningSummary{}
	if bound {
		content, ok := r.ownBoundReasoning(reasoning.EncryptedContent, format)
		if !ok {
			return item, false, true
		}
		reasoning.EncryptedContent = &content
	}
	item.ResponsesReasoning = &reasoning
	return item, true, true
}

// emptyAssistantMessage reports whether an item is an assistant message without a compaction whose
// text and refusals hold no visible character. OpenAI's reply holds one after an image, and OpenAI
// takes it back (capture openai/image-generation), where a reasoning item can need it as the item
// that follows. Claude refuses a text block without a visible character, and the message holds
// nothing for any model to read.
func emptyAssistantMessage(item *schemas.ResponsesMessage) bool {
	if item.Role == nil || *item.Role != schemas.ResponsesInputMessageRoleAssistant || item.Content == nil ||
		item.Type != nil && *item.Type != schemas.ResponsesMessageTypeMessage {
		return false
	}
	if text := item.Content.ContentStr; text != nil {
		return strings.TrimSpace(*text) == ""
	}
	for _, block := range item.Content.ContentBlocks {
		if block.Text != nil && strings.TrimSpace(*block.Text) != "" ||
			block.ResponsesOutputMessageContentRefusal != nil && strings.TrimSpace(block.Refusal) != "" ||
			block.ResponsesOutputMessageContentCompaction != nil || block.AsWritten != nil {
			return false
		}
	}
	return true
}

// readableChatMessages is the messages with only the reasoning history that the deployment takes
// back. An assistant message that says nothing, as a model's empty reply, or that held only reasoning that
// the deployment leaves out, goes too, since some providers refuse one (capture openai/blank-messages).
func (r *ResolvedRequest) readableChatMessages(messages []openaiprovider.OpenAIMessage) []openaiprovider.OpenAIMessage {
	var kept []openaiprovider.OpenAIMessage
	for index, message := range messages {
		assistant, changed := r.readableAssistantReasoning(message.OpenAIChatAssistantMessage)
		message.OpenAIChatAssistantMessage = assistant
		empty := message.Role == schemas.ChatMessageRoleAssistant && chatAssistantMessageEmpty(message)
		if kept == nil {
			if !changed && !empty {
				continue
			}
			kept = append(make([]openaiprovider.OpenAIMessage, 0, len(messages)), messages[:index]...)
		}
		if !empty {
			kept = append(kept, message)
		}
	}
	if kept == nil {
		return messages
	}
	return kept
}

// readableAssistantReasoning is the assistant message with only the reasoning details that the
// deployment takes back, bound reasoning with the provider's own content, and whether
// it differs. The reasoning text goes with the details: it stays when the deployment takes every
// detail or, for a message without details, plain reasoning.
func (r *ResolvedRequest) readableAssistantReasoning(message *openaiprovider.OpenAIChatAssistantMessage) (*openaiprovider.OpenAIChatAssistantMessage, bool) {
	if message == nil || message.Reasoning == nil && message.ReasoningAlias == nil && len(message.ReasoningDetails) == 0 {
		return message, false
	}
	var details []schemas.ChatReasoningDetails
	unbound := false
	for _, detail := range message.ReasoningDetails {
		switch format := chatReasoningDetailFormat(detail); {
		case slices.Contains(boundFormats[:], format):
			content, ok := r.ownBoundReasoning(detail.Data, format)
			if !ok {
				continue
			}
			detail.Data, unbound = &content, true
		case !r.ReadsReasoning(format):
			continue
		}
		detail.Index = len(details)
		details = append(details, detail)
	}
	every := len(details) == len(message.ReasoningDetails)
	textKept := every && (len(details) > 0 || r.ReadsReasoning(PlainReasoning))
	if !unbound && every && (textKept || message.Reasoning == nil && message.ReasoningAlias == nil) {
		return message, false
	}
	readable := *message
	readable.ReasoningDetails = details
	if !textKept {
		readable.Reasoning, readable.ReasoningAlias = nil, nil
	}
	return &readable, true
}

// chatAssistantMessageEmpty reports whether an assistant message holds nothing that a provider
// reads: no text, refusal, annotations, tool calls or reasoning.
func chatAssistantMessageEmpty(message openaiprovider.OpenAIMessage) bool {
	if content := message.Content; content != nil {
		if content.ContentStr != nil && strings.TrimSpace(*content.ContentStr) != "" {
			return false
		}
		for _, block := range content.ContentBlocks {
			if block.Type != schemas.ChatContentBlockTypeText || block.Text != nil && strings.TrimSpace(*block.Text) != "" {
				return false
			}
		}
	}
	assistant := message.OpenAIChatAssistantMessage
	return assistant == nil || assistant.Refusal == nil && assistant.Reasoning == nil && assistant.ReasoningAlias == nil &&
		len(assistant.ReasoningDetails) == 0 && len(assistant.Annotations) == 0 && len(assistant.ToolCalls) == 0
}
