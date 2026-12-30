package bridge

import (
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
)

// mediaForm is one of the two forms in which a conversation holds tool results and messages of the user.
type mediaForm[Message, Part any] struct {
	// result and user return the parts of a tool's result and of a message of the user, and false for any other message.
	result, user func(Message) ([]Part, bool)
	with         func(Message, []Part) Message
	write        func([]Part) Message // write is a message of the user.
	text         func(string) Part
	// media is image, file or audio, with the URL that the part names it by, or empty for any other part.
	media func(Part) (kind, url string)
}

// behindResults moves the parts of tool results whose kind a model reads in a message of the user alone. They go into the
// user's message behind all results of the turn, or into one of their own: every result has to follow its call at once,
// and some chat templates take no two messages of the user in a row. A line in either place says which part belongs to
// which result, and that the user did not send it, because a model trusts the user more than a tool. Bifrost does so for
// Bedrock's Converse API, and LiteLLM, LLM Gateway, CLIProxyAPI and claude-code-router do for Chat Completions.
func (f mediaForm[Message, Part]) behindResults(messages []Message, moves func(kind, url string) bool) []Message {
	var written []Message // nil until something moves.
	var moved []Part
	count := 0
	for index, message := range messages {
		parts, result := f.result(message)
		own, users := f.user(message)
		switch {
		case result:
			var kept []Part
			for at, part := range parts {
				kind, url := f.media(part)
				if kind == "" || !moves(kind, url) {
					if kept != nil {
						kept = append(kept, part)
					}
					continue
				}
				if kept == nil {
					kept = slices.Clone(parts[:at])
				}
				if written == nil {
					written = append(make([]Message, 0, len(messages)+1), messages[:index]...)
				}
				count++
				name := kind + " " + strconv.Itoa(count)
				kept = append(kept, f.text("["+name+" is in the next user message]"))
				moved = append(moved, f.text("["+name+", returned by a tool and not sent by the user]"), part)
			}
			if kept != nil {
				message = f.with(message, kept)
			}
		case len(moved) > 0 && users:
			message, moved, count = f.with(message, append(moved, own...)), nil, 0
		case len(moved) > 0:
			written, moved, count = append(written, f.write(moved)), nil, 0
		}
		if written != nil {
			written = append(written, message)
		}
	}
	if len(moved) > 0 {
		written = append(written, f.write(moved))
	}
	if written == nil {
		return messages
	}
	return written
}

// ChatMediaBehindResults is behindResults for a request on Chat Completions.
func ChatMediaBehindResults(messages []schemas.ChatMessage, moves func(kind, url string) bool) []schemas.ChatMessage {
	text := func(value string) schemas.ChatContentBlock {
		return schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeText, Text: &value}
	}
	parts := func(role schemas.ChatMessageRole) func(schemas.ChatMessage) ([]schemas.ChatContentBlock, bool) {
		return func(message schemas.ChatMessage) ([]schemas.ChatContentBlock, bool) {
			if message.Role != role || message.Content == nil {
				return nil, message.Role == role
			}
			if whole := message.Content.ContentStr; whole != nil && role == schemas.ChatMessageRoleUser {
				return []schemas.ChatContentBlock{text(*whole)}, true
			}
			return message.Content.ContentBlocks, true
		}
	}
	with := func(message schemas.ChatMessage, blocks []schemas.ChatContentBlock) schemas.ChatMessage {
		message.Content = &schemas.ChatMessageContent{ContentBlocks: blocks}
		return message
	}
	return mediaForm[schemas.ChatMessage, schemas.ChatContentBlock]{
		result: parts(schemas.ChatMessageRoleTool), user: parts(schemas.ChatMessageRoleUser), with: with, text: text,
		write: func(blocks []schemas.ChatContentBlock) schemas.ChatMessage {
			return with(schemas.ChatMessage{Role: schemas.ChatMessageRoleUser}, blocks)
		},
		media: func(block schemas.ChatContentBlock) (kind, url string) {
			switch block.Type {
			case schemas.ChatContentBlockTypeImage:
				if block.ImageURLStruct != nil {
					url = block.ImageURLStruct.URL
				}
				return "image", url
			case schemas.ChatContentBlockTypeFile:
				if block.File != nil && block.File.FileURL != nil {
					url = *block.File.FileURL
				}
				return "file", url
			case schemas.ChatContentBlockTypeInputAudio:
				return "audio", ""
			}
			return "", ""
		},
	}.behindResults(messages, moves)
}

// MediaBehindResults is behindResults for a request on Responses.
func MediaBehindResults(input []schemas.ResponsesMessage, moves func(kind, url string) bool) []schemas.ResponsesMessage {
	text := func(value string) schemas.ResponsesMessageContentBlock {
		return schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: &value}
	}
	return mediaForm[schemas.ResponsesMessage, schemas.ResponsesMessageContentBlock]{
		result: func(item schemas.ResponsesMessage) ([]schemas.ResponsesMessageContentBlock, bool) {
			if item.ResponsesToolMessage == nil || item.Output == nil {
				return nil, false
			}
			return item.Output.ResponsesFunctionToolCallOutputBlocks, true
		},
		user: func(item schemas.ResponsesMessage) ([]schemas.ResponsesMessageContentBlock, bool) {
			if item.Role == nil || *item.Role != schemas.ResponsesInputMessageRoleUser || item.Content == nil {
				return nil, false
			}
			if whole := item.Content.ContentStr; whole != nil {
				return []schemas.ResponsesMessageContentBlock{text(*whole)}, true
			}
			return item.Content.ContentBlocks, true
		},
		with: func(item schemas.ResponsesMessage, blocks []schemas.ResponsesMessageContentBlock) schemas.ResponsesMessage {
			if item.ResponsesToolMessage == nil || item.Output == nil {
				item.Content = &schemas.ResponsesMessageContent{ContentBlocks: blocks}
				return item
			}
			call, output := *item.ResponsesToolMessage, *item.Output
			output.ResponsesFunctionToolCallOutputBlocks = blocks
			call.Output, item.ResponsesToolMessage = &output, &call
			return item
		},
		write: func(blocks []schemas.ResponsesMessageContentBlock) schemas.ResponsesMessage {
			return schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
				Content: &schemas.ResponsesMessageContent{ContentBlocks: blocks}}
		},
		text: text, media: mediaPart,
	}.behindResults(input, moves)
}

// mediaPart is image, file or audio, with the URL that the part names it by, or empty for any other part.
func mediaPart(part schemas.ResponsesMessageContentBlock) (kind, url string) {
	switch part.Type {
	case schemas.ResponsesInputMessageContentBlockTypeImage:
		if part.ResponsesInputMessageContentBlockImage != nil && part.ImageURL != nil {
			url = *part.ImageURL
		}
		return "image", url
	case schemas.ResponsesInputMessageContentBlockTypeFile:
		if part.ResponsesInputMessageContentBlockFile != nil && part.FileURL != nil {
			url = *part.FileURL
		}
		return "file", url
	case schemas.ResponsesInputMessageContentBlockTypeAudio:
		if part.AudioURL != nil {
			url = *part.AudioURL
		}
		return "audio", url
	}
	return "", ""
}
