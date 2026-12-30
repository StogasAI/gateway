package anthropic

import (
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Results of another provider's hosted tools in Claude's form. Anthropic's API always states some fields of a result
// that other providers don't have, and a client that checks each reply, such as Vercel's AI SDK, refuses one without
// them (https://platform.claude.com/docs/en/api/messages).

// isClaudesCall reports the ID of a call that Claude made of a tool that Anthropic runs, or of an MCP server's.
func isClaudesCall(id string) bool {
	return strings.HasPrefix(id, anthropicServerToolUseIDPrefix) || strings.HasPrefix(id, "mcptoolu_")
}

// searchQuery is what a web_search call looks for. A model of OpenAI's can also open a page or look for a text in one,
// which Claude's search cannot, so the page's address stands as the query.
func searchQuery(action *schemas.ResponsesWebSearchToolCallAction) *string {
	switch {
	case action == nil:
		return nil
	case action.Query == nil && len(action.Queries) > 0:
		return &action.Queries[0]
	case action.Query == nil:
		return action.URL
	}
	return action.Query
}

// completeSearchResult fills in the web_search_tool_result of a finished search. A search that failed has an error in
// place of its pages, and a page that the model opened is its own result.
func completeSearchResult(result *AnthropicContentBlock, call *schemas.ResponsesMessage, action *schemas.ResponsesWebSearchToolCallAction) {
	if result.Content == nil || result.Content.ContentObj != nil {
		return
	}
	if call.Status != nil && *call.Status == "failed" {
		result.Content = &AnthropicContent{ContentObj: &AnthropicContentBlock{
			Type: AnthropicContentBlockTypeWebSearchToolResultError, ErrorCode: schemas.Ptr("unavailable")}}
		return
	}
	pages := slices.DeleteFunc(result.Content.ContentBlocks, func(page AnthropicContentBlock) bool { return page.URL == nil || *page.URL == "" })
	if len(pages) == 0 && action != nil && action.URL != nil {
		pages = append(pages, AnthropicContentBlock{Type: AnthropicContentBlockTypeWebSearchResult, URL: action.URL, Title: action.URL})
	}
	for index := range pages {
		if pages[index].EncryptedContent == nil {
			pages[index].EncryptedContent = schemas.Ptr("")
		}
	}
	result.Content.ContentBlocks = pages
}

// pagesFollow reports another provider's search that ended before its pages were named. Gemini names them at the end of a
// stream.
func pagesFollow(call *schemas.ResponsesMessage, action *schemas.ResponsesWebSearchToolCallAction) bool {
	return action != nil && action.Sources == nil && action.URL == nil && (call.Status == nil || *call.Status != "failed") &&
		call.ID != nil && !isClaudesCall(*call.ID)
}

// finishLateSearches gives the searches whose pages the finished reply names their results, after the text.
func (state *anthropicToResponsesStreamState) finishLateSearches(reply *schemas.BifrostResponsesResponse) []*AnthropicStreamEvent {
	var events []*AnthropicStreamEvent
	for _, call := range state.lateSearches {
		if reply != nil {
			for index := range reply.Output {
				if item := &reply.Output[index]; item.ID != nil && *item.ID == *call.ID && item.ResponsesToolMessage != nil && item.Action != nil {
					call = item
				}
			}
		}
		index := state.allocBlockIndex("")
		events = append(events,
			&AnthropicStreamEvent{Type: AnthropicStreamEventTypeContentBlockStart, Index: index, ContentBlock: webSearchToolResultStreamBlock(call, call.Action.ResponsesWebSearchToolCallAction)},
			&AnthropicStreamEvent{Type: AnthropicStreamEventTypeContentBlockStop, Index: index},
		)
	}
	state.lateSearches = nil
	return events
}

// unreadPage is why a page could not be read. Claude has one word for all of Gemini's reasons.
func unreadPage(code *string) *string {
	if code != nil && strings.HasPrefix(*code, "URL_RETRIEVAL_STATUS_") {
		return schemas.Ptr("url_not_accessible")
	}
	return code
}

// oneCallAtATime holds the blocks behind a hosted call back until the call closed. Claude opens its blocks one after
// another, and clients read them so, while Gemini starts several page fetches before it ends the first.
func (state *anthropicToResponsesStreamState) oneCallAtATime(events []*AnthropicStreamEvent) []*AnthropicStreamEvent {
	if state.passthrough {
		return events
	}
	var ready []*AnthropicStreamEvent
	for len(events) > 0 {
		event := events[0]
		events = events[1:]
		switch {
		case event == nil || event.Index == nil:
			if event != nil && event.Type == AnthropicStreamEventTypeMessageDelta {
				ready, state.laterEvents = append(ready, state.laterEvents...), nil
			}
		case state.openCall != nil && *event.Index > *state.openCall:
			state.laterEvents = append(state.laterEvents, event)
			continue
		case event.Type == AnthropicStreamEventTypeContentBlockStart && event.ContentBlock != nil && event.ContentBlock.Type == AnthropicContentBlockTypeServerToolUse:
			state.openCall = event.Index
		case event.Type == AnthropicStreamEventTypeContentBlockStop && state.openCall != nil && *event.Index == *state.openCall:
			events, state.openCall, state.laterEvents = append(state.laterEvents, events...), nil, nil
		}
		ready = append(ready, event)
	}
	return ready
}

// runResult is what a run of another provider's code tool wrote. Its logs hold what Claude splits into stdout and
// stderr, so the logs of a run that failed stand as stderr. No provider states a return code, only whether the run ended.
func runResult(call *schemas.ResponsesMessage, run *schemas.ResponsesCodeInterpreterToolCall) (stdout, stderr *string, returnCode *int) {
	var logs []string
	for _, output := range run.Outputs {
		if output.ResponsesCodeInterpreterOutputLogs != nil {
			logs = append(logs, output.ResponsesCodeInterpreterOutputLogs.Logs)
		}
	}
	wrote := strings.Join(logs, "\n")
	if call.Status == nil || *call.Status == "completed" {
		return &wrote, schemas.Ptr(""), schemas.Ptr(0)
	}
	return schemas.Ptr(""), &wrote, schemas.Ptr(1)
}

// citesOwnFile reports a citation that has no place in Claude's form: a file that OpenAI's search found or its code
// wrote. Claude cites pages of the web and places in the documents of the request.
func citesOwnFile(annotation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
	return annotation.Type == "file_citation" || annotation.Type == "container_file_citation" || annotation.Type == "file_path"
}

// citationsOf are the citations of a text in Claude's form, or nil without one.
func citationsOf(annotations []schemas.ResponsesOutputMessageContentTextAnnotation) *AnthropicCitations {
	var citations []AnthropicTextCitation
	for _, annotation := range annotations {
		if !citesOwnFile(annotation) {
			citations = append(citations, convertAnnotationToAnthropicCitation(annotation))
		}
	}
	if citations == nil {
		return nil
	}
	return &AnthropicCitations{TextCitations: citations}
}
