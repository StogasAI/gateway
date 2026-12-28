package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/bridge"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// ReasoningFormat is the format of reasoning history, the reasoning of an earlier reply that a
// client sends back. Each kind of deployment returns one format and takes back only that format.
type ReasoningFormat uint8

const (
	// ClaudeReasoning is Claude's signed thinking and its redacted thinking.
	ClaudeReasoning ReasoningFormat = iota + 1
	// EncryptedReasoning is OpenAI's encrypted reasoning, which belongs to the ID of its item, and
	// which only the provider account that produced it can decrypt.
	EncryptedReasoning
	// PlainReasoning is reasoning text without a signature.
	PlainReasoning
	// GeminiReasoning is Gemini's thought signatures, each of a function call or of the text of a
	// reply, which only the provider account that produced them takes back (BindGeminiSignature).
	GeminiReasoning
	// ModelReasoning is the encrypted reasoning of Meta's Muse models, and of Grok and OpenAI's models
	// on Bedrock, which only the model and the provider account that produced it take back
	// (BindEncryptedReasoning).
	ModelReasoning
)

// ReadsReasoning reports whether the deployment takes back reasoning history of the format. The
// gateway leaves out the history that the deployment does not take back, as Anthropic leaves out
// thinking that the current model cannot read, so that a conversation can move to another model or
// account. Of encrypted reasoning and Gemini's signatures, it takes back only what its own account
// produced, and of ModelReasoning only what its own model produced (BindEncryptedReasoning,
// BindGeminiSignature).
func (r *ResolvedRequest) ReadsReasoning(format ReasoningFormat) bool {
	if r == nil {
		return false
	}
	switch format {
	case ClaudeReasoning:
		return r.UsesClaudeWire()
	case EncryptedReasoning:
		// Only OpenAI's own models return it, and they take it back only on Responses.
		return r.RunsOpenAIModel() && !r.runsOpenAIOnBedrock() && r.Deployment.ReasoningSupported && r.WireRoute() == RouteResponses
	case GeminiReasoning:
		// Every Gemini model takes the signatures of another and drops the thoughts that it cannot
		// read, as Flash-Lite models do with those of other models
		// (testdata/provider/google-cloud/generate-content-thought-signatures.json).
		return r.RunsGeminiModel()
	case ModelReasoning:
		return r.RunsMetaModel() || r.runsBedrockGrok() || r.runsOpenAIOnBedrock() && r.Deployment.ReasoningSupported
	case PlainReasoning:
		// The other models return reasoning as text, and Azure's and Chutes' take it back after an
		// answer and beside a tool call (testdata/provider/azure/open-model-reasoning-history.json,
		// testdata/provider/chutes/reasoning-history.json). Models that think between tool calls,
		// such as DeepSeek's, read it, and the others ignore it
		// (testdata/provider/azure/open-model-reasoning-tool-loop.json). A model that does not reason
		// gets none, which Mistral Large 3 on Azure also refuses
		// (testdata/provider/azure/mistral-reasoning-history.json).
		// Gemini continues from its signatures, and core sends it no reasoning text. Meta's Muse
		// models refuse reasoning that is not their own encrypted reasoning
		// (testdata/provider/google-cloud/responses-reasoning.json). Bedrock's Responses API gets
		// none: Grok continues from its encrypted reasoning, and AWS says to leave out what Gemma
		// thought in earlier turns, which can degrade its answers.
		return r.Deployment.ReasoningSupported && !r.UsesClaudeWire() && !r.RunsOpenAIModel() &&
			!r.RunsGeminiModel() && !r.RunsMetaModel() && r.CoreProvider() != CoreProviderAWSResponses
	}
	return false
}

// runsBedrockGrok reports whether the request runs one of SpaceXSI's models on Bedrock's Responses API, which
// returns their reasoning encrypted.
func (r *ResolvedRequest) runsBedrockGrok() bool {
	return r.CoreProvider() == CoreProviderAWSResponses && r.Deployment.AuthorID == "spacex"
}

// encryptedReasoningPrefix starts OpenAI's encrypted reasoning as the gateway returns it: the
// prefix, the tag of the provider account that produced it, a colon and the provider's own content.
// Each account decrypts only its own: on November 11, 2026, OpenAI and Azure each refused the
// other's with invalid_encrypted_content, while every model of one OpenAI account took it.
const encryptedReasoningPrefix = "openai:"

// geminiSignaturePrefix starts Gemini's thought signatures in the same form. The Gemini models of one
// account take each other's, at any location (captures google-cloud/generate-content-thought-signatures
// and google-cloud/generate-content-signatures-across-generations). The Gemini Developer API refuses
// those of Agent Platform (capture google-ai-studio/count-tokens-foreign-signatures), so each goes back
// only to its own account, and a model on another one continues without it.
const geminiSignaturePrefix = "gemini:"

// modelReasoningPrefix starts encrypted reasoning that belongs to one model of an account in the
// same form, whose account tag also names the model (boundAccount). Each of Meta's Muse models
// refused the reasoning of the others with invalid_reasoning_replay (capture
// google-cloud/responses-reasoning), and Bedrock refuses reasoning that "was created for a different
// account or model". Each of its endpoints reads only its own of OpenAI's models, whose names there
// differ, as global.openai.gpt-6-luna and openai.gpt-6-luna do.
const modelReasoningPrefix = "model:"

// boundFormats are the formats of reasoning that the gateway binds.
var boundFormats = [...]ReasoningFormat{EncryptedReasoning, GeminiReasoning, ModelReasoning}

// boundReasoningPrefix is the prefix of the reasoning of a format that the gateway binds.
func boundReasoningPrefix(format ReasoningFormat) string {
	switch format {
	case EncryptedReasoning:
		return encryptedReasoningPrefix
	case GeminiReasoning:
		return geminiSignaturePrefix
	case ModelReasoning:
		return modelReasoningPrefix
	}
	return ""
}

// boundFormat is the format of reasoning that the gateway bound, by its prefix, or 0.
func boundFormat(content string) ReasoningFormat {
	for _, format := range boundFormats {
		if strings.HasPrefix(content, boundReasoningPrefix(format)) {
			return format
		}
	}
	return 0
}

// boundReasoning reports whether content has the prefix of reasoning that the gateway binds.
func boundReasoning(content string) bool {
	return boundFormat(content) != 0
}

// boundAccount is the account that reasoning of a bound format names: the pair's account, and for
// reasoning that belongs to one model also the upstream model, which alone takes it back.
func (r *ResolvedRequest) boundAccount(format ReasoningFormat) string {
	if format == ModelReasoning && r.accountTag != "" {
		return r.accountTag + "." + r.Deployment.Upstream.Model
	}
	return r.accountTag
}

// encryptedFormat is the format of the encrypted reasoning that the deployment returns in a
// Responses reply, or 0 for none that the gateway binds: Claude's blocks bind themselves.
func (r *ResolvedRequest) encryptedFormat() ReasoningFormat {
	for _, format := range [...]ReasoningFormat{EncryptedReasoning, ModelReasoning} {
		if r.ReadsReasoning(format) {
			return format
		}
	}
	return 0
}

// SetAccountTag names the provider account that the pair's credential reaches
// (billing.KeyConfigSnapshot.AccountTag), before the request's checks. Without one, the pair takes
// back no encrypted reasoning.
func (r *ResolvedRequest) SetAccountTag(tag string) {
	r.accountTag = tag
}

// RebindAccount names the account that serves the pair after its checks, when it can differ from
// the one that SetAccountTag named, and reports whether it did. For another account, the pair
// leaves out the encrypted reasoning that its checks kept: that carries the provider's own content,
// which no account claims.
func (r *ResolvedRequest) RebindAccount(tag string) bool {
	if r == nil || r.accountTag == tag {
		return false
	}
	r.accountTag = tag
	if r.wire != nil {
		r.wire.accountTag = tag
	}
	_ = r.KeepReadableHistory() // The checks have read the same items.
	return true
}

// BindEncryptedReasoning returns encrypted reasoning that the deployment returned, bound to the
// account that produced it, and ModelReasoning also to the model, so that a later request sends it
// only to that account and model (KeepReadableHistory). Without an account, it returns the content as
// it is, which no deployment takes back.
func (r *ResolvedRequest) BindEncryptedReasoning(content string) string {
	if r == nil || r.accountTag == "" || content == "" || boundReasoning(content) {
		return content
	}
	format := r.encryptedFormat()
	if format == 0 {
		return content
	}
	return boundReasoningPrefix(format) + r.boundAccount(format) + ":" + content
}

// BindGeminiSignature returns a thought signature that the deployment returned, bound to the account
// that produced it (geminiSignaturePrefix), and false without an account, when no deployment would
// take it back.
func (r *ResolvedRequest) BindGeminiSignature(signature string) (string, bool) {
	if r == nil || r.accountTag == "" || signature == "" || !r.ReadsReasoning(GeminiReasoning) {
		return "", false
	}
	return geminiSignaturePrefix + r.accountTag + ":" + signature, true
}

// intactReasoning reports whether encrypted reasoning that a client sent back reads as a reply gave it: a
// block of Claude's, or content in the form that BindEncryptedReasoning or BindGeminiSignature gave it. Content
// without a prefix of either is not the gateway's.
func intactReasoning(content string) bool {
	if anthropicprovider.HoldsThinkingBlock(content) {
		_, intact := anthropicprovider.DecodeThinkingBlock(content)
		return intact
	}
	format := boundFormat(content)
	if format == 0 {
		return true
	}
	_, _, bound := cutBoundReasoning(content, boundReasoningPrefix(format))
	return bound
}

// cutBoundReasoning returns the account tag and the provider's content of reasoning that the
// gateway bound with prefix.
func cutBoundReasoning(content, prefix string) (account, provider string, ok bool) {
	rest, ok := strings.CutPrefix(content, prefix)
	if !ok {
		return "", "", false
	}
	account, provider, ok = strings.Cut(rest, ":")
	return account, provider, ok && account != "" && provider != ""
}

// ownBoundReasoning returns the provider's content of reasoning of a bound format that the pair's
// account produced, and false for any other: another account's, and content that the gateway did
// not bind.
func (r *ResolvedRequest) ownBoundReasoning(content *string, format ReasoningFormat) (string, bool) {
	if content == nil {
		return "", false
	}
	account, provider, ok := cutBoundReasoning(*content, boundReasoningPrefix(format))
	if !ok || r.accountTag == "" || account != r.boundAccount(format) || !r.ReadsReasoning(format) {
		return "", false
	}
	return provider, true
}

// OtherAccountError refuses history that only another provider account reads and that the request
// cannot go without, such as a compaction. It rules out the pair alone: another credential of the
// same deployment can reach the account that produced the history.
type OtherAccountError struct{ APIError }

func (e OtherAccountError) Unwrap() error { return e.APIError }

// ciphertextFormat is the form that binds what a model on OpenAI's Responses API encrypts beside its
// reasoning, a compaction or a message to an agent: that of its reasoning, which the same server encrypts
// and reads.
func (r *ResolvedRequest) ciphertextFormat() ReasoningFormat {
	if r.RunsOpenAIModel() && !r.runsOpenAIOnBedrock() {
		return EncryptedReasoning
	}
	return ModelReasoning
}

// BindCiphertext returns the encrypted content of a compaction or of a message to an agent that the
// deployment returned, bound to what reads it (ciphertextFormat), so that a later request sends it only
// there (OwnCiphertext).
func (r *ResolvedRequest) BindCiphertext(content string) string {
	if r == nil || r.accountTag == "" || content == "" || boundReasoning(content) ||
		!r.Deployment.speaksOpenAIResponses(r.Provider, r.Route) {
		return content
	}
	format := r.ciphertextFormat()
	return boundReasoningPrefix(format) + r.boundAccount(format) + ":" + content
}

// OwnCiphertext returns the provider's content of a compaction or of a message to an agent that the
// pair encrypted (BindCiphertext). Each account decrypts only its own, and a request cannot go without
// the conversation that a compaction replaced, or without an agent's message, as it can without
// reasoning.
func (r *ResolvedRequest) OwnCiphertext(content string) (string, bool) {
	if r == nil || r.accountTag == "" || !r.Deployment.speaksOpenAIResponses(r.Provider, r.Route) {
		return "", false
	}
	format := r.ciphertextFormat()
	account, provider, ok := cutBoundReasoning(content, boundReasoningPrefix(format))
	return provider, ok && account == r.boundAccount(format)
}

// OpenRouter names the provider whose reasoning an entry holds in its format: Claude's is
// openRouterClaudeFormat, and an absent format or "unknown" names none. The gateway's own replies
// carry no format, and its markers, the account binding of encrypted reasoning and of Gemini's
// signatures and the Claude block in encrypted content, decide before any format.
const openRouterClaudeFormat = "anthropic-claude-v1"

// otherProviderFormat reports whether an OpenRouter format names a provider other than Claude, such
// as OpenAI, xAI or Gemini, whose signed or encrypted reasoning no deployment takes back unbound.
func otherProviderFormat(format string) bool {
	return format != "" && format != "unknown" && format != openRouterClaudeFormat
}

// chatReasoningDetailFormat is the format of a Chat Completions reasoning detail. Claude's thinking
// is signed text and its redacted thinking is encrypted data without an ID. OpenAI's encrypted
// reasoning keeps the ID of its item or the account that BindEncryptedReasoning bound it to, so a
// client can drop the ID, which OpenAI takes it back without. ModelReasoning keeps the account and
// model, and Gemini's signatures the account, that the gateway bound them to.
// OpenRouter's format overrides the shape: its Claude data may carry an ID, and another provider's
// data may lack one. Text without a signature is plain. Signed or encrypted reasoning of another
// provider's format, and a detail of another type, have no format, and no deployment takes them
// back: redaction leaves signed and encrypted reasoning as the client sent it, so it may reach
// only the provider that checks it.
func chatReasoningDetailFormat(detail schemas.ChatReasoningDetails) ReasoningFormat {
	format := ""
	if detail.Format != nil {
		format = *detail.Format
	}
	switch detail.Type {
	case schemas.BifrostReasoningDetailsTypeText:
		switch {
		case detail.Signature == nil || *detail.Signature == "":
			return PlainReasoning
		case otherProviderFormat(format):
			return 0
		}
		return ClaudeReasoning
	case schemas.BifrostReasoningDetailsTypeEncrypted:
		if detail.Data != nil {
			if bound := boundFormat(*detail.Data); bound != 0 {
				return bound
			}
		}
		switch {
		case format == openRouterClaudeFormat:
			return ClaudeReasoning
		case otherProviderFormat(format):
			return 0
		case detail.ID != nil && *detail.ID != "":
			return EncryptedReasoning
		}
		return ClaudeReasoning
	}
	return 0
}

// responsesReasoningFormat is the format of a Responses reasoning item. Its encrypted content holds
// a Claude block, Gemini's signature, EncryptedReasoning or ModelReasoning, and an item without it
// holds plain reasoning text in its content. An item with neither has no format, and no deployment
// takes it back: a summary is what a client shows, not reasoning that a model continues from.
func responsesReasoningFormat(item *schemas.ResponsesMessage) ReasoningFormat {
	if reasoning := item.ResponsesReasoning; reasoning != nil && reasoning.EncryptedContent != nil && *reasoning.EncryptedContent != "" {
		switch content := *reasoning.EncryptedContent; {
		case strings.HasPrefix(content, geminiSignaturePrefix):
			return GeminiReasoning
		case strings.HasPrefix(content, modelReasoningPrefix):
			return ModelReasoning
		case anthropicprovider.HoldsThinkingBlock(content):
			return ClaudeReasoning
		}
		return EncryptedReasoning
	}
	if item.Content == nil || len(item.Content.ContentBlocks) == 0 {
		return 0
	}
	return PlainReasoning
}

// claudeBlocksFromOpenRouter gives each reasoning item that holds a Claude block as OpenRouter
// returns it the form that the gateway's own replies give one: the whole block in encrypted content,
// so that only Claude deployments take it back. OpenRouter returns Claude's thinking as the text of
// one content block with the block's signature beside it, and its redacted thinking as encrypted
// content with Claude's format. Encrypted content that the gateway bound or that holds a Claude block
// already stays as it is. An item signed in another provider's format loses its content, so that
// no deployment takes it back: redaction leaves a signed item as the client sent it. The one signature of
// an item covers the text of all its blocks.
func claudeBlocksFromOpenRouter(raw json.RawMessage, input []schemas.ResponsesMessage) {
	items, err := rawjson.Array(raw)
	if err != nil || len(items) != len(input) {
		return
	}
	for index := range input {
		item := &input[index]
		if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeReasoning {
			continue
		}
		fields, err := rawjson.Object(items[index])
		if err != nil {
			continue
		}
		var format, signature string
		_ = sonic.Unmarshal(fields["format"], &format)
		_ = sonic.Unmarshal(fields["signature"], &signature)
		block := anthropicprovider.AnthropicContentBlock{Type: anthropicprovider.AnthropicContentBlockTypeThinking, Signature: &signature}
		if reasoning := item.ResponsesReasoning; reasoning != nil && reasoning.EncryptedContent != nil && *reasoning.EncryptedContent != "" {
			data := *reasoning.EncryptedContent
			if format != openRouterClaudeFormat || anthropicprovider.HoldsThinkingBlock(data) || boundReasoning(data) {
				continue
			}
			block = anthropicprovider.AnthropicContentBlock{Type: anthropicprovider.AnthropicContentBlockTypeRedactedThinking, Data: &data}
		} else {
			if signature == "" {
				continue
			}
			if otherProviderFormat(format) {
				item.Content = nil
				continue
			}
			thinking := ""
			if item.Content != nil {
				for _, part := range item.Content.ContentBlocks {
					if part.Text != nil {
						thinking += *part.Text
					}
				}
			}
			block.Thinking = &thinking
		}
		encoded, ok := anthropicprovider.EncodeThinkingBlock(block)
		if !ok {
			continue
		}
		item.Content = nil
		item.ResponsesReasoning = &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}, EncryptedContent: &encoded}
	}
}

// joinStreamedReasoningDetails joins the parts of each reasoning detail that a client sends back as
// a stream gave them. A Chat stream sends a detail's text in parts and then its signature, each with
// the detail's index, and some clients keep every part as a detail of its own. Joined, the text is
// whole beside its signature again, so Claude takes it back and no other model reads it as plain
// reasoning. Only consecutive text parts with the same explicit index, format and ID join, and
// only up to a part with a signature, which a stream sends last.
func joinStreamedReasoningDetails(rawData map[string]json.RawMessage) error {
	raw := rawData["messages"]
	if !bytes.Contains(raw, []byte("reasoning_details")) {
		return nil
	}
	messages, err := rawjson.Array(raw)
	if err != nil {
		return nil
	}
	changed := false
	for index, messageRaw := range messages {
		message, err := rawjson.Object(messageRaw)
		if err != nil {
			continue
		}
		details, err := rawjson.Array(message["reasoning_details"])
		if err != nil || len(details) < 2 {
			continue
		}
		joined, ok := joinStreamedParts(details)
		if !ok {
			continue
		}
		message["reasoning_details"] = joinRawArray(joined)
		if messages[index], err = sonic.Marshal(message); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		rawData["messages"] = joinRawArray(messages)
	}
	return nil
}

// streamedPart is a reasoning.text detail with an explicit index, the form in which a Chat stream
// sends each part of one.
type streamedPart struct {
	Type      schemas.BifrostReasoningDetailsType `json:"type"`
	Index     int                                 `json:"index"`
	Text      *string                             `json:"text,omitempty"`
	Signature *string                             `json:"signature,omitempty"`
	Format    *string                             `json:"format,omitempty"`
	ID        *string                             `json:"id,omitempty"`
}

// parseStreamedPart reads a detail as a streamed part. A detail with another key or value type is
// none, and the request's checks name what is wrong with it.
func parseStreamedPart(raw json.RawMessage) (streamedPart, bool) {
	fields, err := rawjson.Object(raw)
	if err != nil || rawStringValue(fields["type"]) != string(schemas.BifrostReasoningDetailsTypeText) {
		return streamedPart{}, false
	}
	if _, ok := fields["index"]; !ok {
		return streamedPart{}, false
	}
	for key := range fields {
		switch key {
		case "type", "index", "text", "signature", "format", "id":
		default:
			return streamedPart{}, false
		}
	}
	var part streamedPart
	if sonic.Unmarshal(raw, &part) != nil {
		return streamedPart{}, false
	}
	return part, true
}

// joinStreamedParts joins each run of parts of one detail, and reports whether any joined.
func joinStreamedParts(details []json.RawMessage) ([]json.RawMessage, bool) {
	joined := make([]json.RawMessage, 0, len(details))
	var open streamedPart
	opened, changed := false, false
	for _, raw := range details {
		part, ok := parseStreamedPart(raw)
		if ok && opened && part.Index == open.Index && equalStrings(part.Format, open.Format) && equalStrings(part.ID, open.ID) &&
			(open.Signature == nil || *open.Signature == "") {
			if part.Text != nil {
				text := *part.Text
				if open.Text != nil {
					text = *open.Text + text
				}
				open.Text = &text
			}
			if part.Signature != nil {
				open.Signature = part.Signature
			}
			encoded, err := sonic.Marshal(open)
			if err != nil {
				return nil, false
			}
			joined[len(joined)-1] = encoded
			changed = true
			continue
		}
		joined = append(joined, raw)
		open, opened = part, ok
	}
	return joined, changed
}

func equalStrings(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// chatEncryptedReasoningHistory reports whether a message of a Chat Completions request carries
// OpenAI's encrypted reasoning bound to an account, which only Responses take back. Unbound content
// goes to no deployment, so it leaves the request on the interface that the client called.
func chatEncryptedReasoningHistory(raw json.RawMessage) bool {
	messages, err := rawjson.Array(raw)
	if err != nil {
		return false
	}
	for _, message := range messages {
		object, err := rawjson.Object(message)
		if err != nil || len(object["reasoning_details"]) == 0 || rawJSONNullOrEmptyArray(object["reasoning_details"]) {
			continue
		}
		var details []schemas.ChatReasoningDetails
		if err := sonic.Unmarshal(object["reasoning_details"], &details); err != nil {
			continue
		}
		for _, detail := range details {
			if chatReasoningDetailFormat(detail) != EncryptedReasoning || detail.Data == nil {
				continue
			}
			if _, _, bound := cutBoundReasoning(*detail.Data, encryptedReasoningPrefix); bound {
				return true
			}
		}
	}
	return false
}

// KeepReadableHistory leaves out the history that the deployment does not take back: reasoning
// (ReadsReasoning), the calls of hosted tools that it does not read (readsHostedCall), and an assistant
// message that says nothing, which only OpenAI's models get back, on Responses (emptyAssistantMessage). A run
// of code or a call of an MCP server that it does not read goes as a note (callAsText), and a call of a tool that
// only OpenAI's models call by its type as one of a function (bridge.CallAsFunction). DroppedHistory names what the
// model misses. The request's checks have refused history that no deployment takes back, and an approval that
// lets a call run where no server can (checkMCPCalls). It also puts each output behind a call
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
				return invalidField("input")
			}
			r.responses.Tools = tools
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

// readsClientSearches reports whether the deployment takes back the tool searches that the client ran. Claude
// takes one as the call of a function, which only the request's own tool_search declares. A model that does not
// gets the tools that they loaded as tools of the request, so a conversation can go on with it.
func (r *ResolvedRequest) readsClientSearches() bool {
	return r.Deployment.Capabilities.ToolSearch && (!r.UsesClaudeWire() || slices.ContainsFunc(r.responses.Tools, func(tool schemas.ResponsesTool) bool {
		return tool.IsClientToolSearch()
	}))
}

// reasoningHistory names left out reasoning in DroppedHistory, beside the hosted tools.
const reasoningHistory = "reasoning"

// DroppedHistory lists the kinds of the conversation's items that the deployment got the request without, in
// order: reasoning, and the hosted tools whose calls or results it does not take back. Another provider, model
// or account wrote them, or the client kept too little of them. It leaves out what no model misses: a list of
// tools, a summary of reasoning, and the text of reasoning whose signature the model gets.
func (r *ResolvedRequest) DroppedHistory() []string {
	if r == nil {
		return nil
	}
	return sortedNames(slices.Clone(r.droppedHistory))
}

func (r *ResolvedRequest) dropHistory(kind string) {
	if !slices.Contains(r.droppedHistory, kind) {
		r.droppedHistory = append(r.droppedHistory, kind)
	}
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
			r.dropHistory(reasoningHistory)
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

// BindProgram returns a program (HostedToolPrograms) that the deployment ran with its fingerprint, the state that OpenAI
// goes on from, bound to the account and to the code. OpenAI refuses a program whose code is another, as a redaction or
// the client can make it, and it goes on as text then (ownProgram).
func (r *ResolvedRequest) BindProgram(item schemas.ResponsesMessage) schemas.ResponsesMessage {
	return item.WithProgramFingerprint(r.BindCiphertext(programDigest(&item) + ":" + item.ProgramFingerprint()))
}

// ownProgram returns the provider's fingerprint of a program that the account ran and whose code is as it was.
func (r *ResolvedRequest) ownProgram(item *schemas.ResponsesMessage) (string, bool) {
	content, own := r.OwnCiphertext(item.ProgramFingerprint())
	digest, fingerprint, _ := strings.Cut(content, ":")
	return fingerprint, own && digest == programDigest(item)
}

// programDigest tells the code of one program from another's.
func programDigest(item *schemas.ResponsesMessage) string {
	code := ""
	if call := item.ResponsesToolMessage; call != nil && call.ResponsesCodeInterpreterToolCall != nil && call.Code != nil {
		code = *call.Code
	}
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:8])
}

// ownPrograms returns the call IDs of the input's programs that the deployment takes back. The account that ran a
// program goes on with it on any of its models that runs programs, where the request declares the tool (capture
// openai/programmatic-tool-calling).
func (r *ResolvedRequest) ownPrograms(input []schemas.ResponsesMessage) map[string]bool {
	if !r.Deployment.Capabilities.ProgrammaticToolCalling || !slices.Contains(r.tools.listed, HostedToolPrograms) {
		return nil
	}
	var own map[string]bool
	for index := range input {
		item := &input[index]
		if !programItem(item) || item.CallID == nil {
			continue
		}
		if _, ran := r.ownProgram(item); !ran {
			continue
		}
		if own == nil {
			own = make(map[string]bool)
		}
		own[*item.CallID] = true
	}
	return own
}

// programItem reports whether an item is a program or what it wrote.
func programItem(item *schemas.ResponsesMessage) bool {
	return item.Type != nil && (*item.Type == schemas.ResponsesMessageTypeProgram || *item.Type == schemas.ResponsesMessageTypeProgramOutput)
}

// readableProgramItem returns a program, what it wrote, and a call that it made or the call's output as the deployment
// gets them, and any other item as it is. Like readableResponsesItem it says whether the deployment gets the item and
// whether that differs. Another account or model reads a program and what it wrote as notes (callAsText), and the
// program's calls as its own, because GPT-5.4 reads no call that names a program (capture
// openai/programmatic-tool-calling). It also refuses the output of a search that loaded a tool for programs.
func (r *ResolvedRequest) readableProgramItem(item schemas.ResponsesMessage, programs map[string]bool) (schemas.ResponsesMessage, bool, bool) {
	call := item.ResponsesToolMessage
	switch {
	case !r.Deployment.Capabilities.ProgrammaticToolCalling && bytes.Contains(item.ToolSearchOutputTools, []byte(`"allowed_callers"`)):
		var loaded []schemas.ResponsesTool
		if sonic.Unmarshal(item.ToolSearchOutputTools, &loaded) != nil {
			break
		}
		if tools, err := sonic.Marshal(withoutProgramSettings(loaded)); err == nil {
			return item.WithSearchedTools(tools), true, true
		}
	case call == nil:
	case programItem(&item):
		if call.CallID == nil || !programs[*call.CallID] {
			note, says := r.callAsText(&item, HostedToolPrograms)
			return note, says, true
		}
		if fingerprint, own := r.ownProgram(&item); own {
			return item.WithProgramFingerprint(fingerprint), true, true
		}
	case call.ItemCaller != nil && call.ItemCaller.CallerID != nil && !programs[*call.ItemCaller.CallerID]:
		freed := *call
		freed.ItemCaller = nil
		item.ResponsesToolMessage = &freed
		return item, true, true
	}
	return item, true, false
}

// readableResponsesItem returns an input item as the deployment gets it, bound reasoning with the
// provider's own content, whether the deployment gets it at all, and whether
// either differs from the item. A reasoning item goes without its summary, which no provider reads
// back: OpenAI and Azure bill encrypted reasoning the same with its summary as returned, empty or
// changed (testdata/provider/openai/encrypted-reasoning-summary.json), Claude's block comes back
// whole from encrypted content, and Chat Completions history has no place for one. Redaction keeps
// the summary of an item with encrypted content as the client sent it, so it must not reach a
// provider.
func (r *ResolvedRequest) readableResponsesItem(item schemas.ResponsesMessage, shells map[string]bool) (schemas.ResponsesMessage, bool, bool) {
	if tool, hosted := hostedCallTool(&item, shells); hosted {
		if r.readsHostedCall(&item, tool) {
			return item, true, false
		}
		if note, ran := r.callAsText(&item, tool); ran {
			return note, true, true
		}
		r.dropHistory(string(tool))
		return item, false, true
	}
	if item.IsClientToolSearchItem() && !r.readsClientSearches() {
		r.dropHistory(string(HostedToolToolSearch))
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
		if format != 0 {
			r.dropHistory(reasoningHistory)
		}
		return item, false, true
	case item.ResponsesReasoning == nil || len(item.ResponsesReasoning.Summary) == 0:
		return item, true, false
	}
	reasoning := *item.ResponsesReasoning
	reasoning.Summary = []schemas.ResponsesReasoningSummary{}
	if bound {
		content, ok := r.ownBoundReasoning(reasoning.EncryptedContent, format)
		if !ok {
			r.dropHistory(reasoningHistory)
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
			block.ResponsesOutputMessageContentCompaction != nil {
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
	if len(details) == 0 && holdsReasoning(message) {
		r.dropHistory(reasoningHistory)
	}
	readable := *message
	readable.ReasoningDetails = details
	if !textKept {
		readable.Reasoning, readable.ReasoningAlias = nil, nil
	}
	return &readable, true
}

// holdsReasoning reports whether an assistant message holds reasoning that some model reads, unlike a summary.
func holdsReasoning(message *openaiprovider.OpenAIChatAssistantMessage) bool {
	return message.Reasoning != nil && *message.Reasoning != "" || message.ReasoningAlias != nil && *message.ReasoningAlias != "" ||
		slices.ContainsFunc(message.ReasoningDetails, func(detail schemas.ChatReasoningDetails) bool {
			return detail.Type != schemas.BifrostReasoningDetailsTypeSummary
		})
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
