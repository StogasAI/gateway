package inputfiles

import (
	"bytes"
	"encoding/json"

	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// DescribeReply describes the files that a reply, or an event of a stream, holds inline, as Describe does those of
// a request: in the output of a Responses reply, the choices of a Chat Completions reply and the content of
// Claude's. The audio of a chunk is a piece of a file, so it stays. The gateway encodes body, which spells each
// type and member name plainly, and gets body itself back when it holds no file.
func DescribeReply(body []byte) ([]byte, error) {
	holds := func(part string) bool { return bytes.Contains(body, []byte(part)) }
	if !holds(`"data:`) && !holds(`"base64"`) && !holds(`"audio"`) && !holds("image_generation_call") {
		return body, nil
	}
	calls, blocks := each(object(describeCall)), each(object(describeBlock))
	described, err := object(func(reply map[string]json.RawMessage, path string) (json.RawMessage, error) {
		return editMembers(reply, path,
			member{"output", calls}, member{"item", object(describeCall)}, member{"response", within(member{"output", calls})},
			member{"choices", each(within(member{"message", within(images, member{"audio", within(member{"data", inline("")})})}, member{"delta", within(images)}))},
			member{"content", blocks}, member{"content_block", object(describeBlock)})
	})(body, "")
	if err != nil || described == nil {
		return body, err
	}
	return described, nil
}

// images are those that a model of the Chat Completions API made, and document is the web page or PDF that Claude
// fetched.
var (
	images   = member{"images", each(within(member{"image_url", within(member{"url", dataURL})}))}
	document = member{"source", object(describeSource)}
)

// describeCall describes the image of an image generation call, which a call that failed or that max_tool_calls
// stopped has none of, the images and files that a run of code wrote, the images that a tool of an MCP server
// returned to Claude, the frames and the audio of a video that OpenAI read, and the document that Claude fetched.
func describeCall(item map[string]json.RawMessage, path string) (json.RawMessage, error) {
	switch stringField(item, "type") {
	case "image_generation_call":
		return editMembers(item, path, member{"result", inline("")})
	case "code_interpreter_call":
		return editMembers(item, path, member{"outputs", each(within(member{"url", dataURL}))})
	case "mcp_call":
		return editMembers(item, path, member{"output", each(within(member{"image_url", dataURL}))})
	case "video_read_call_output":
		return editMembers(item, path, member{"output", within(
			member{"frames", each(within(member{"image_url", dataURL}))}, member{"audio", within(member{"audio_url", dataURL})})})
	case "web_fetch_call":
		return editMembers(item, path, member{"web_fetch_document", within(document)})
	}
	return nil, nil
}

// describeBlock describes the files that a tool returned to Claude: the images of an MCP server's tool, which are
// parts of its result, and a document that Claude fetched, which is the content of one.
func describeBlock(block map[string]json.RawMessage, path string) (json.RawMessage, error) {
	result := each(within(document))
	if rawjson.Kind(block["content"]) == '{' {
		result = within(member{"content", within(document)})
	}
	return editMembers(block, path, member{"content", result})
}

// describeSource describes the file of a source in Claude's form, which names its type.
func describeSource(source map[string]json.RawMessage, path string) (json.RawMessage, error) {
	if stringField(source, "type") != "base64" {
		return nil, nil
	}
	return editMembers(source, path, member{"data", inline(stringField(source, "media_type"))})
}

// within edits members of an object, and no other value.
func within(members ...member) edit {
	return object(func(fields map[string]json.RawMessage, path string) (json.RawMessage, error) {
		return editMembers(fields, path, members...)
	})
}

// inline describes base64 of a declared type.
func inline(declared string) edit {
	return func(raw json.RawMessage, _ string) (json.RawMessage, error) {
		data, _ := rawjson.String(raw)
		if data == "" {
			return nil, nil
		}
		return DescribeInline(data, declared)
	}
}

// dataURL describes the file of a data URL. A file at another URL stays as sent.
func dataURL(raw json.RawMessage, path string) (json.RawMessage, error) {
	if !bytes.HasPrefix(raw, []byte(`"data:`)) {
		return nil, nil
	}
	return inline("")(raw, path)
}
