package anthropic

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
)

// Blocks of Claude's own tools and of one client tool, as an assistant message holds them.
const (
	clientCall   = `{"type":"tool_use","id":"toolu_01","name":"kubectl","input":{"args":"get pods"}}`
	fetchCall    = `{"type":"server_tool_use","id":"srvtoolu_01fetch","name":"web_fetch","input":{"url":"https://example.com"}}`
	fetchResult  = `{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_01fetch","content":{"type":"web_fetch_result","url":"https://example.com","content":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"Page."},"title":"A"},"retrieved_at":"2026-12-15T07:51:01+00:00"}}`
	fetchError   = `{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_01fetch","content":{"type":"web_fetch_tool_result_error","error_code":"url_not_allowed"}}`
	searchCall   = `{"type":"server_tool_use","id":"srvtoolu_01search","name":"web_search","input":{"query":"pods"}}`
	searchResult = `{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01search","content":[{"type":"web_search_result","title":"A","url":"https://example.com/a","encrypted_content":"enc"}]}`
	searchNone   = `{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01search","content":[]}`
	searchError  = `{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01search","content":{"type":"web_search_tool_result_error","error_code":"max_uses_exceeded"}}`
	codeCall     = `{"type":"server_tool_use","id":"srvtoolu_01code","name":"code_execution","input":{"code":"print(1)"}}`
	codeResult   = `{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_01code","content":{"type":"code_execution_result","stdout":"1\n","stderr":"","return_code":0,"abort_reason":"timeout","content":[]}}`
	codeFetch    = `{"type":"server_tool_use","id":"srvtoolu_01fetch","name":"web_fetch","input":{"url":"https://example.com"},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_01code"}}`
	codeFetched  = `{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_01fetch","content":{"type":"web_fetch_tool_result_error","error_code":"url_not_allowed"},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_01code"}}`
	editorCall   = `{"type":"server_tool_use","id":"srvtoolu_01edit","name":"text_editor_code_execution","input":{"command":"view","path":"/tmp/a.txt"},"caller":{"type":"direct"}}`
	editorError  = `{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_01edit","content":{"type":"text_editor_code_execution_tool_result_error","error_code":"unavailable","error_message":"No such file."}}`
	toolSearch   = `{"type":"server_tool_use","id":"srvtoolu_01tools","name":"tool_search_tool_regex","input":{"pattern":"pods"},"caller":{"type":"direct"}}`
	toolsFound   = `{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_01tools","content":{"type":"tool_search_tool_search_result","tool_references":[{"type":"tool_reference","tool_name":"kubectl"}]}}`
	toolsNone    = `{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_01tools","content":{"type":"tool_search_tool_search_result","tool_references":[]}}`
	toolsError   = `{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_01tools","content":{"type":"tool_search_tool_result_error","error_code":"invalid_tool_input","error_message":"The pattern is not valid."}}`
	advisorCall  = `{"type":"server_tool_use","id":"srvtoolu_01advice","name":"advisor","input":{},"caller":{"type":"direct"}}`
	advice       = `{"type":"advisor_tool_result","tool_use_id":"srvtoolu_01advice","content":{"type":"advisor_redacted_result","encrypted_content":"enc","stop_reason":"end_turn"}}`
	adviceError  = `{"type":"advisor_tool_result","tool_use_id":"srvtoolu_01advice","content":{"type":"advisor_tool_result_error","error_code":"overloaded"}}`
	mcpCall      = `{"type":"mcp_tool_use","id":"mcptoolu_01","name":"ask","server_name":"wiki","input":{"q":"pods"}}`
	mcpResult    = `{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","is_error":false,"content":[{"type":"text","text":"Answer."}]}`
	cutSearch    = `{"type":"server_tool_use","id":"srvtoolu_01search","name":"web_search","input":{}}`
	finalText    = `{"type":"text","text":"Done."}`
	thought      = `{"type":"thinking","thinking":"Next.","signature":"sig-next"}`
)

// serverCallStream gives the events that stream a message: each call's input in a delta, each
// result whole, and no end for a call that the output limit cut.
func serverCallStream(t *testing.T, stopReason string, blocks []string) []string {
	t.Helper()
	marshal := func(value any) string {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	events := []string{`{"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}`}
	for index, raw := range blocks {
		var block map[string]any
		if err := json.Unmarshal([]byte(raw), &block); err != nil {
			t.Fatal(err)
		}
		var delta map[string]any
		switch input := block["input"].(type) {
		case map[string]any:
			if len(input) > 0 {
				delta = map[string]any{"type": "input_json_delta", "partial_json": marshal(input)}
			}
			block["input"] = map[string]any{}
		default:
			if text, ok := block["text"]; ok {
				delta = map[string]any{"type": "text_delta", "text": text}
				block["text"] = ""
			}
		}
		events = append(events, marshal(map[string]any{"type": "content_block_start", "index": index, "content_block": block}))
		if delta != nil {
			events = append(events, marshal(map[string]any{"type": "content_block_delta", "index": index, "delta": delta}))
		}
		if cut := stopReason == "max_tokens" && index == len(blocks)-1 && block["input"] != nil; !cut {
			events = append(events, marshal(map[string]any{"type": "content_block_stop", "index": index}))
		}
	}
	return append(events,
		`{"type":"message_delta","delta":{"stop_reason":"`+stopReason+`","stop_sequence":null},"usage":{"output_tokens":20}}`,
		`{"type":"message_stop"}`)
}

// serverCallItems lists the items of a reply with their status and with the blocks that a call holds.
func serverCallItems(items []schemas.ResponsesMessage) string {
	var list []string
	for index := range items {
		item := &items[index]
		entry := string(*item.Type)
		if item.Status != nil {
			entry += " " + *item.Status
		}
		if *item.Type == schemas.ResponsesMessageTypeToolSearchCall && (item.Execution == nil || *item.Execution != "server") {
			entry += " that names no server"
		}
		if strings.HasSuffix(string(*item.Type), "_call") && *item.Type != schemas.ResponsesMessageTypeFunctionCall {
			switch call, result := ServerCallBlocks(item); {
			case call && !result:
				entry += " call"
			case result && !call:
				entry += " result"
			}
		}
		list = append(list, entry)
	}
	return strings.Join(list, ", ")
}

// Claude can start several calls of its own tools before the first result, leaves a call unrun
// beside a client tool's call or in a paused turn, and opens the next message with its result. A
// reply gives each call one item, whole and streamed, whose status says what became of the call:
// in_progress for one that the next request runs, incomplete for one that the output limit cut,
// and failed for one whose result is an error.
func TestServerCallsBecomeItems(t *testing.T) {
	for name, test := range map[string]struct {
		stopReason string
		blocks     []string
		want       string
	}{
		"two calls at once": {"end_turn", []string{fetchCall, searchCall, fetchResult, searchResult, finalText},
			"web_fetch_call completed, web_search_call completed, message completed"},
		"calls that fail": {"end_turn", []string{fetchCall, searchCall, fetchError, searchError, finalText},
			"web_fetch_call failed, web_search_call failed, message completed"},
		"calls left unrun": {"tool_use", []string{clientCall, fetchCall, searchCall, codeCall, toolSearch, advisorCall, mcpCall},
			"function_call completed, web_fetch_call in_progress call, web_search_call in_progress call, code_interpreter_call in_progress call, tool_search_call in_progress call, advisor_call in_progress call, mcp_call in_progress call"},
		"a paused turn": {"pause_turn", []string{fetchCall, searchCall, fetchResult},
			"web_fetch_call completed, web_search_call in_progress call"},
		"late results": {"end_turn", []string{fetchResult, searchResult, codeResult, toolsFound, advice, mcpResult, finalText},
			"web_fetch_call completed result, web_search_call completed result, code_interpreter_call completed result, tool_search_call completed result, advisor_call completed result, mcp_call completed result, message completed"},
		"late results that failed": {"end_turn", []string{fetchError, searchError, toolsError, adviceError, finalText},
			"web_fetch_call failed result, web_search_call failed result, tool_search_call failed result, advisor_call failed result, message completed"},
		"advice between two others": {"end_turn", []string{searchCall, advisorCall, searchResult, advice, finalText},
			"web_search_call completed, advisor_call completed, message completed"},
		"advice that failed": {"end_turn", []string{advisorCall, adviceError, finalText}, "advisor_call failed, message completed"},
		"a tool search between two others": {"end_turn", []string{searchCall, toolSearch, searchResult, toolsFound, finalText},
			"web_search_call completed, tool_search_call completed, message completed"},
		"a tool search that failed":        {"end_turn", []string{toolSearch, toolsError, finalText}, "tool_search_call failed, message completed"},
		"a tool search that found nothing": {"end_turn", []string{toolSearch, toolsNone, finalText}, "tool_search_call completed, message completed"},
		"a late one that found nothing":    {"end_turn", []string{toolsNone, finalText}, "tool_search_call completed result, message completed"},
		"a late search that found nothing": {"end_turn", []string{searchNone, finalText}, "web_search_call completed result, message completed"},
		"a search that found nothing":      {"end_turn", []string{searchCall, searchNone, finalText}, "web_search_call completed, message completed"},
		"code that fetches for this reply": {"end_turn", []string{codeFetch, codeFetched, codeResult, finalText},
			"web_fetch_call failed, code_interpreter_call completed result, message completed"},
		"a search that the limit cut":  {"max_tokens", []string{finalText, cutSearch}, "message completed, web_search_call incomplete"},
		"a fetch that ended the reply": {"max_tokens", []string{fetchCall, fetchResult}, "web_fetch_call completed"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := schemas.NewBifrostContextWithCancel(context.Background())
			defer cancel()
			var whole AnthropicMessageResponse
			if err := json.Unmarshal([]byte(`{"id":"msg_01","type":"message","role":"assistant","model":"claude-haiku-5-5","stop_reason":"`+test.stopReason+
				`","usage":{"input_tokens":5,"output_tokens":20},"content":[`+strings.Join(test.blocks, ",")+`]}`), &whole); err != nil {
				t.Fatal(err)
			}
			if got := serverCallItems(whole.ToBifrostResponsesResponse(ctx).Output); got != test.want {
				t.Errorf("whole: %s\nwant   %s", got, test.want)
			}

			state := AcquireAnthropicResponsesStreamState()
			defer ReleaseAnthropicResponsesStreamState(state)
			sequence := 0
			done := map[int]*schemas.ResponsesMessage{}
			for _, raw := range serverCallStream(t, test.stopReason, test.blocks) {
				var event AnthropicStreamEvent
				if err := json.Unmarshal([]byte(raw), &event); err != nil {
					t.Fatal(err)
				}
				chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, state)
				if bifrostErr != nil {
					t.Fatal(bifrostErr.Error.Message)
				}
				sequence += len(chunks)
				for _, chunk := range chunks {
					switch chunk.Type {
					case schemas.ResponsesStreamResponseTypeOutputItemDone:
						if done[*chunk.OutputIndex] != nil {
							t.Errorf("item %d ends twice", *chunk.OutputIndex)
						}
						done[*chunk.OutputIndex] = chunk.Item
					case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
						if got := serverCallItems(chunk.Response.Output); got != test.want {
							t.Errorf("streamed: %s\nwant      %s", got, test.want)
						}
						if len(done) != len(chunk.Response.Output) {
							t.Errorf("%d of %d items end in the stream", len(done), len(chunk.Response.Output))
						}
					}
				}
			}
		})
	}
}

// A request gives Claude each block where the client sent it, because Claude checks a thinking block
// against every block before it. A result that does not follow its call stays in its own place.
func TestServerCallsKeepTheirPlaceInARequest(t *testing.T) {
	const clientResult = `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"3 pods"}]}`
	const thanks = `{"role":"user","content":"thanks"}`
	for name, test := range map[string]struct {
		followUp string
		blocks   []string
	}{
		"two calls at once":           {thanks, []string{fetchCall, searchCall, fetchResult, searchResult, finalText}},
		"each result after its call":  {thanks, []string{fetchCall, fetchResult, searchCall, searchError, finalText}},
		"calls left unrun":            {clientResult, []string{clientCall, fetchCall, searchCall, codeCall, toolSearch, advisorCall, mcpCall}},
		"late results":                {thanks, []string{fetchError, searchResult, codeResult, toolsFound, advice, mcpResult, finalText}},
		"advice":                      {thanks, []string{advisorCall, advice, clientCall}},
		"advice that failed":          {thanks, []string{advisorCall, adviceError, finalText}},
		"tool searches":               {thanks, []string{searchCall, toolSearch, searchResult, toolsFound, clientCall}},
		"a tool search that failed":   {thanks, []string{toolSearch, toolsError, finalText}},
		"one that found no tool":      {thanks, []string{toolSearch, toolsNone, finalText}},
		"late, and it found no tool":  {thanks, []string{toolsNone, finalText}},
		"late, and it failed":         {thanks, []string{toolsError, finalText}},
		"a search that found nothing": {thanks, []string{searchCall, searchNone, finalText}},
		"code that fetched":           {thanks, []string{codeCall, codeFetch, codeFetched, codeResult, finalText}},
		// Claude says who made a run on the call alone, and refuses the caller on its result.
		"a text editor that failed":   {thanks, []string{editorCall, editorError, finalText}},
		"a search that the limit cut": {"", []string{finalText, cutSearch}},
		"thinking between calls": {thanks, []string{
			searchCall, searchResult, thought, fetchCall, fetchResult, thought, codeCall, codeResult, thought, mcpCall, mcpResult, thought, finalText,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			_, blocks := webSearchRequestRoundTrip(t, webSearchTurnBody("claude-haiku-5-5", "["+strings.Join(test.blocks, ",")+"]", test.followUp))
			if len(blocks) != len(test.blocks) {
				t.Fatalf("Claude gets %v, want %d blocks", webSearchBlockTypes(blocks), len(test.blocks))
			}
			for index, block := range blocks {
				encoded, err := json.Marshal(block)
				if err != nil {
					t.Fatal(err)
				}
				var got, want map[string]any
				if json.Unmarshal(encoded, &got) != nil || json.Unmarshal([]byte(test.blocks[index]), &want) != nil {
					t.Fatalf("block %d: %s", index, encoded)
				}
				for _, field := range []string{"type", "id", "tool_use_id", "name", "input", "content", "caller", "signature"} {
					gotField, _ := json.Marshal(got[field])
					wantField, _ := json.Marshal(want[field])
					if string(gotField) != string(wantField) {
						t.Errorf("block %d has %s %s, want %s", index, field, gotField, wantField)
					}
				}
			}
		})
	}
}

// A request keeps the cache mark of a hosted tool's blocks on the last of them: a result's, or the call's
// where only that has one.
func TestARequestKeepsTheCacheMarkOfAHostedCall(t *testing.T) {
	marked := func(block string) string {
		return strings.TrimSuffix(block, "}") + `,"cache_control":{"type":"ephemeral"}}`
	}
	for name, test := range map[string]struct {
		blocks []string
		marked int
	}{
		"the result":           {[]string{searchCall, marked(searchResult), finalText}, 1},
		"the call alone":       {[]string{marked(fetchCall), fetchResult, finalText}, 1},
		"both":                 {[]string{marked(codeCall), marked(codeResult), finalText}, 1},
		"an MCP result":        {[]string{mcpCall, marked(mcpResult), finalText}, 1},
		"a tool search":        {[]string{toolSearch, marked(toolsFound), finalText}, 1},
		"a result by itself":   {[]string{marked(searchResult), finalText}, 0},
		"the second of a pair": {[]string{searchCall, searchResult, fetchCall, marked(fetchResult), finalText}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			_, blocks := webSearchRequestRoundTrip(t, webSearchTurnBody("claude-haiku-5-5", "["+strings.Join(test.blocks, ",")+"]", `{"role":"user","content":"thanks"}`))
			if len(blocks) != len(test.blocks) {
				t.Fatalf("Claude gets %v, want %d blocks", webSearchBlockTypes(blocks), len(test.blocks))
			}
			for index, block := range blocks {
				if (block.CacheControl != nil) != (index == test.marked) {
					t.Errorf("block %d, %s, has the mark %v", index, block.Type, block.CacheControl)
				}
			}
		})
	}
}

// OpenAI defers every tool of an MCP server with one setting. Claude has it among the defaults of the toolset, where
// the list of allowed tools stands too, and the client's own toolset wins over both.
func TestADeferredServerDefersItsTools(t *testing.T) {
	for settings, want := range map[string]string{
		``:                         `{}`,
		`,"defer_loading":false`:   `{}`,
		`,"defer_loading":true`:    `{"default_config":{"defer_loading":true}}`,
		`,"allowed_tools":["ask"]`: `{"default_config":{"enabled":false},"configs":{"ask":{"enabled":true}}}`,
		`,"allowed_tools":["ask"],"defer_loading":true`:                  `{"default_config":{"enabled":false,"defer_loading":true},"configs":{"ask":{"enabled":true}}}`,
		`,"default_config":{"defer_loading":false},"defer_loading":true`: `{"default_config":{"defer_loading":false}}`,
	} {
		tool := responsesToolFromJSON(t, `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com"`+settings+`}`)
		_, toolset := convertBifrostMCPToolToAnthropicNew(&tool)
		want = strings.Replace(want, "{", `{"type":"mcp_toolset","mcp_server_name":"wiki",`, 1)
		assert.JSONEq(t, strings.Replace(want, ",}", "}", 1), mustJSON(t, toolset), "a server with %s", settings)
	}
}

// A tool_choice that selects a web tool by its type names that tool for Claude, whatever the version
// of the type.
func TestAToolSelectorNamesClaudesTool(t *testing.T) {
	for selector, want := range map[string]string{
		"web_search": "web_search", "web_search_20250305": "web_search", "web_search_20260209": "web_search",
		"web_fetch": "web_fetch", "web_fetch_20250910": "web_fetch",
		"tool_search_tool_regex": "tool_search_tool_regex", "tool_search_tool_bm25_20251119": "tool_search_tool_bm25",
		"tool_search": "tool_search_tool_bm25", "advisor": "advisor", "advisor_20260301": "advisor",
	} {
		got := convertResponsesToolChoiceToAnthropic(&schemas.ResponsesToolChoice{
			ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{Type: schemas.ResponsesToolChoiceType(selector)},
		})
		if got == nil || got.Type != "tool" || got.Name != want {
			t.Errorf("%s: Claude gets %+v, want the tool %s", selector, got, want)
		}
	}
}

// Claude takes an earlier call of the advisor, or its result, only under the tool's beta, also in a request that no
// longer lists the tool (capture anthropic/advisor).
func TestAHistoryWithAdviceNamesTheAdvisorsBeta(t *testing.T) {
	call := AnthropicContentBlock{Type: AnthropicContentBlockTypeServerToolUse, ID: schemas.Ptr("srvtoolu_1"), Name: schemas.Ptr("advisor")}
	result := AnthropicContentBlock{Type: AnthropicContentBlockTypeAdvisorToolResult, ToolUseID: schemas.Ptr("srvtoolu_1")}
	search := AnthropicContentBlock{Type: AnthropicContentBlockTypeServerToolUse, ID: schemas.Ptr("srvtoolu_2"), Name: schemas.Ptr("web_search")}
	for _, test := range []struct {
		name   string
		blocks []AnthropicContentBlock
		want   bool
	}{
		{"a call that waits", []AnthropicContentBlock{call}, true},
		{"a result that opened a reply", []AnthropicContentBlock{result}, true},
		{"another tool's call", []AnthropicContentBlock{search}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			AddMissingBetaHeadersToContext(ctx, &AnthropicMessageRequest{Model: "claude-haiku-5-5",
				Messages: []AnthropicMessage{{Role: AnthropicMessageRoleAssistant, Content: AnthropicContent{ContentBlocks: test.blocks}}}}, schemas.Anthropic)
			headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
			if got := slices.Contains(headers[AnthropicBetaHeader], AnthropicAdvisorBetaHeader); got != test.want {
				t.Errorf("the betas are %v", headers[AnthropicBetaHeader])
			}
		})
	}
}

// Claude streams a text block's citations before its text, so their events wait for the block's
// end, where the indexes are known: the place of the URL in the text, or the whole text.
func TestStreamedCitationsSpanTheirText(t *testing.T) {
	const text, second = "Read https://example.com/second today.", "https://example.com/second"
	index := 0
	delta := func(delta AnthropicStreamDelta) *AnthropicStreamEvent {
		return &AnthropicStreamEvent{Type: AnthropicStreamEventTypeContentBlockDelta, Index: &index, Delta: &delta}
	}
	citation := func(url string) *AnthropicStreamEvent {
		return delta(AnthropicStreamDelta{Type: AnthropicStreamDeltaTypeCitations, Citation: &AnthropicTextCitation{
			Type: AnthropicCitationTypeWebSearchResultLocation, CitedText: "cited", URL: &url, Title: schemas.Ptr("Source"),
		}})
	}
	want := [][2]int{{0, len(text)}, {5, 5 + len(second)}}
	check := func(place string, annotations []schemas.ResponsesOutputMessageContentTextAnnotation) {
		t.Helper()
		if len(annotations) != len(want) {
			t.Fatalf("%s has %d citations, want %d", place, len(annotations), len(want))
		}
		for i, annotation := range annotations {
			if annotation.StartIndex == nil || annotation.EndIndex == nil || [2]int{*annotation.StartIndex, *annotation.EndIndex} != want[i] {
				t.Errorf("%s: citation %d spans %v to %v, want %v", place, i, annotation.StartIndex, annotation.EndIndex, want[i])
			}
		}
	}
	annotationsOf := func(item *schemas.ResponsesMessage) []schemas.ResponsesOutputMessageContentTextAnnotation {
		return item.Content.ContentBlocks[0].ResponsesOutputMessageContentText.Annotations
	}
	var added []schemas.ResponsesOutputMessageContentTextAnnotation
	for _, event := range driveResponsesStream(t, []*AnthropicStreamEvent{
		{Type: AnthropicStreamEventTypeMessageStart, Message: &AnthropicMessageResponse{ID: "msg_01", Model: "claude-haiku-5-5"}},
		{Type: AnthropicStreamEventTypeContentBlockStart, Index: &index, ContentBlock: &AnthropicContentBlock{Type: AnthropicContentBlockTypeText}},
		citation("https://example.com/first"),
		citation(second),
		delta(AnthropicStreamDelta{Type: AnthropicStreamDeltaTypeText, Text: schemas.Ptr(text)}),
		{Type: AnthropicStreamEventTypeContentBlockStop, Index: &index},
		{Type: AnthropicStreamEventTypeMessageStop},
	}) {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded:
			if event.AnnotationIndex == nil || *event.AnnotationIndex != len(added) {
				t.Errorf("citation %d has index %v", len(added), event.AnnotationIndex)
			}
			added = append(added, *event.Annotation)
		case schemas.ResponsesStreamResponseTypeContentPartDone:
			check("content_part.done", event.Part.ResponsesOutputMessageContentText.Annotations)
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			check("output_item.done", annotationsOf(event.Item))
		case schemas.ResponsesStreamResponseTypeCompleted:
			check("response.completed", annotationsOf(&event.Response.Output[0]))
		}
	}
	check("annotation.added", added)
}
