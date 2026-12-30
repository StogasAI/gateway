package catalog

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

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
		data := ""
		if detail.Data != nil {
			data = *detail.Data
		}
		if bound := boundFormat(data); bound != 0 {
			return bound
		}
		switch {
		case claudeReasoning(data), format == openRouterClaudeFormat:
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
// a Claude block's signature or data, Gemini's signature, EncryptedReasoning or ModelReasoning, and an
// item without it holds reasoning text in its content, which Claude signed in a Messages request and
// which is plain otherwise. An item with neither has no format, and no deployment takes it back: a
// summary is what a client shows, not reasoning that a model continues from.
func responsesReasoningFormat(item *schemas.ResponsesMessage) ReasoningFormat {
	if reasoning := item.ResponsesReasoning; reasoning != nil && reasoning.EncryptedContent != nil && *reasoning.EncryptedContent != "" {
		switch content := *reasoning.EncryptedContent; {
		case strings.HasPrefix(content, geminiSignaturePrefix):
			return GeminiReasoning
		case strings.HasPrefix(content, modelReasoningPrefix):
			return ModelReasoning
		case claudeReasoning(content):
			return ClaudeReasoning
		}
		return EncryptedReasoning
	}
	if item.Content == nil || len(item.Content.ContentBlocks) == 0 {
		return 0
	}
	if slices.ContainsFunc(item.Content.ContentBlocks, func(block schemas.ResponsesMessageContentBlock) bool { return block.Signature != nil }) {
		return ClaudeReasoning
	}
	return PlainReasoning
}

// claudeBlocksFromOpenRouter gives each reasoning item that holds a Claude block as OpenRouter
// returns it core's label, so that only Claude deployments take it back. OpenRouter returns Claude's
// thinking as the text of the item's content with the block's signature beside it, and its redacted
// thinking as encrypted content with Claude's format. Encrypted content that the gateway bound or that
// has the label already stays as it is. An item signed in another provider's format loses its content,
// so that no deployment takes it back: redaction leaves a signed item as the client sent it.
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
		format, kind, token := rawStringValue(fields["format"]), schemas.ReasoningTokenKindSignature, rawStringValue(fields["signature"])
		if reasoning := item.ResponsesReasoning; reasoning != nil && reasoning.EncryptedContent != nil && *reasoning.EncryptedContent != "" {
			kind, token = schemas.ReasoningTokenKindRedacted, *reasoning.EncryptedContent
			if format != openRouterClaudeFormat || claudeReasoning(token) || boundReasoning(token) {
				continue
			}
			item.Content = nil
		}
		switch {
		case token == "":
			continue
		case kind == schemas.ReasoningTokenKindSignature && otherProviderFormat(format):
			item.Content = nil
			continue
		}
		labelled := schemas.LabelClaudeReasoningToken(kind, token)
		item.ResponsesReasoning = &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}, EncryptedContent: &labelled}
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
		if messages[index], err = rawjson.Encode(message); err != nil {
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
