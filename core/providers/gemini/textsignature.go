package gemini

import (
	"encoding/base64"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// signLastText puts the signature of an assistant message's text back on the last text part. Gemini
// signs that part of a reply that calls no function, and the reply's conversion carries the
// signature in an encrypted reasoning detail that names no tool call. Gemini does not require it
// back, but reasons better with it.
func signLastText(parts []*Part, details []schemas.ChatReasoningDetails) {
	var signature []byte
	for _, detail := range details {
		if detail.Type != schemas.BifrostReasoningDetailsTypeEncrypted || detail.Signature == nil ||
			detail.ID != nil && strings.HasPrefix(*detail.ID, "tool_call_") {
			continue
		}
		if decoded, err := base64.StdEncoding.DecodeString(*detail.Signature); err == nil && len(decoded) > 0 {
			signature = decoded
		}
	}
	if signature == nil {
		return
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i].Text != "" && !parts[i].Thought {
			parts[i].ThoughtSignature = signature
			return
		}
	}
}
