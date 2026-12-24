package schemas

import (
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// joinContentParts gives a delta whose content is a list of parts the content and the reasoning that
// those parts hold, or returns nil for any other delta. Mistral's models stream their reasoning as such
// parts, and the event of its last piece also starts the answer and can end the reply. A part of any
// other type is left out, as Azure leaves out of a whole reply the parts with which Mistral Large 3
// refers to a tool's result.
func joinContentParts(delta []byte) []byte {
	parts := gjson.GetBytes(delta, "content")
	if !parts.IsArray() {
		return nil
	}
	var text, reasoning strings.Builder
	for _, part := range parts.Array() {
		switch part.Get("type").String() {
		case "text":
			text.WriteString(part.Get("text").String())
		case "thinking":
			for _, piece := range part.Get("thinking").Array() {
				reasoning.WriteString(piece.Get("text").String())
			}
		}
	}
	joined, err := sjson.DeleteBytes(delta, "content")
	if err == nil && text.Len() > 0 {
		joined, err = sjson.SetBytes(joined, "content", text.String())
	}
	if err == nil {
		joined, err = sjson.SetBytes(joined, "reasoning", reasoning.String())
	}
	if err != nil {
		return nil
	}
	return joined
}
