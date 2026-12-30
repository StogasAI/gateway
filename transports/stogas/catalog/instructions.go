package catalog

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// emptyLine stands between two texts of a system prompt.
const emptyLine = "\n\n"

// claudeCodeAttribution opens the block with which Claude Code starts its system prompt to name itself. The Claude API
// takes it out of the prompt only from the first place. Behind another block the model reads it, and because it differs
// in each conversation, the rest of the system prompt is then never read from the cache.
const claudeCodeAttribution = "x-anthropic-billing-header:"

// addInstructions puts the text of a request's policies in front of its system prompt. On Responses that is the
// field instructions, which core puts before the input on every wire. On Chat Completions it is the system message
// that opens the conversation, because the chat templates of some open models refuse a second one, and so it is for a
// Responses request that its deployment serves there (bridged). A request without a system prompt gets one.
func addInstructions(fields map[string]json.RawMessage, route Route, bridged bool, text string) (err error) {
	list, part := "messages", "text"
	if route == RouteResponses {
		list, part = "input", "input_text"
	}
	type textPart struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	var added []byte
	content, opens := openingSystemMessage(fields[list])
	attribution := gjson.GetBytes(content, "0")
	attributed := opens && strings.HasPrefix(attribution.Get("text").Str, claudeCodeAttribution)
	if own, _ := rawjson.String(fields["instructions"]); route == RouteResponses && !attributed && (own != "" || !opens || !bridged) {
		fields["instructions"], err = sonic.Marshal(above(text, own))
		return err
	}
	own, isText := rawjson.String(content)
	switch {
	case attributed:
		if added, err = sonic.Marshal(textPart{part, text}); err == nil {
			end := attribution.Index + len(attribution.Raw)
			added = slices.Concat(content[:end], []byte{','}, added, content[end:])
		}
	case !opens:
		if added, err = sonic.Marshal(message{"system", text}); err == nil {
			fields[list] = prepended(fields[list], added)
		}
		return err
	case isText:
		added, err = sonic.Marshal(above(text, own))
	default:
		if added, err = sonic.Marshal(textPart{part, text + emptyLine}); err == nil {
			added = prepended(content, added)
		}
	}
	if err == nil {
		fields[list], err = sjson.SetRawBytes(fields[list], "0.content", added)
	}
	return err
}

// above is the text of a request's policies with the client's own below it.
func above(text, own string) string {
	if own == "" {
		return text
	}
	return text + emptyLine + own
}

// AddedInstructions is the text that the request's policies put in front of its system prompt, or "".
func (r *ResolvedRequest) AddedInstructions() string {
	if r == nil {
		return ""
	}
	return r.instructions
}

// ClientInstructions returns the instructions that the client itself wrote out of those that the provider got, or nil
// where it wrote none.
func (r *ResolvedRequest) ClientInstructions(sent *string) *string {
	if sent == nil || r.instructions == "" {
		return sent
	}
	if own, found := strings.CutPrefix(*sent, r.instructions+emptyLine); found {
		return &own
	}
	return nil
}

// openingSystemMessage returns the content of the system or developer message that opens a conversation, a text or a
// list of parts, and whether one with content does.
func openingSystemMessage(messages json.RawMessage) (content json.RawMessage, opens bool) {
	message := gjson.GetBytes(messages, "0")
	role, value := message.Get("role").Str, message.Get("content")
	return json.RawMessage(value.Raw), (role == "system" || role == "developer") &&
		(value.Type == gjson.String || value.IsArray() && len(value.Array()) > 0)
}

// prepended returns a JSON list with an item in front of its own. Anything else stays as it is, for the check of the
// request's types to refuse.
func prepended(list, item []byte) []byte {
	list = bytes.TrimSpace(list)
	if len(list) == 0 || list[0] != '[' {
		return list
	}
	rest := bytes.TrimSpace(list[1:])
	separator := []byte{','}
	if rest[0] == ']' {
		separator = nil
	}
	return slices.Concat([]byte{'['}, item, separator, rest)
}
