package bridge

import (
	"slices"
	"strings"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
)

// WrittenBlocksAsText returns input with each block of a message or a result that only Claude's API has, and core no type
// for, as text, for another author's model: a search result of the client's as its title, its source and its texts, and
// any other, such as the state of a browser, as its JSON.
func WrittenBlocksAsText(input []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	shared := true
	for index, item := range input {
		content, output := item.Content, item.ResponsesToolMessage
		switch {
		case content != nil && hasWrittenBlock(content.ContentBlocks):
			content = &schemas.ResponsesMessageContent{ContentBlocks: writtenBlocksAsText(content.ContentBlocks)}
		case output != nil && output.Output != nil && hasWrittenBlock(output.Output.ResponsesFunctionToolCallOutputBlocks):
			result, blocks := *output, *output.Output
			blocks.ResponsesFunctionToolCallOutputBlocks = writtenBlocksAsText(blocks.ResponsesFunctionToolCallOutputBlocks)
			result.Output = &blocks
			output = &result
		default:
			continue
		}
		if shared {
			input, shared = slices.Clone(input), false
		}
		input[index].Content, input[index].ResponsesToolMessage = content, output
	}
	return input
}

func hasWrittenBlock(blocks []schemas.ResponsesMessageContentBlock) bool {
	return slices.ContainsFunc(blocks, func(block schemas.ResponsesMessageContentBlock) bool { return block.AsWritten != nil })
}

func writtenBlocksAsText(blocks []schemas.ResponsesMessageContentBlock) []schemas.ResponsesMessageContentBlock {
	blocks = slices.Clone(blocks)
	for at, block := range blocks {
		if block.AsWritten == nil {
			continue
		}
		text := string(block.AsWritten)
		if written := gjson.ParseBytes(block.AsWritten); written.Get("type").String() == "search_result" {
			text = searchResultText(written)
		}
		blocks[at] = schemas.ResponsesMessageContentBlock{
			Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: &text, CacheControl: block.CacheControl,
		}
	}
	return blocks
}

func searchResultText(result gjson.Result) string {
	var lines []string
	for _, line := range []struct{ name, value string }{{"Title: ", result.Get("title").String()}, {"Source: ", result.Get("source").String()}} {
		if line.value != "" {
			lines = append(lines, line.name+line.value)
		}
	}
	for _, text := range result.Get("content.#.text").Array() {
		lines = append(lines, text.String())
	}
	return strings.Join(lines, "\n")
}
