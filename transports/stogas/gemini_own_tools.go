package stogas

import (
	"cmp"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/bridge"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/gjson"
)

// geminiHostedCalls are the calls that Gemini makes to its own tools. Core leaves them out of a reply and
// writes the code that Gemini runs into its text. The gateway gives each an item, as a call of OpenAI's or
// Claude's tools has, and a line in the request's record.
type geminiHostedCalls struct {
	// started are the items that start in the last event.
	started []bridge.HostedCall
	// waiting are the calls without a result so far.
	waiting []*geminiHostedCall
	// ran is the run of code whose result came last, behind which its files stand, and outcome is the status
	// that it ends with.
	ran     *geminiHostedCall
	outcome string
	// search is the reply's first web search, and searches and places are the queries for the web and for
	// Google Maps.
	search           *schemas.ResponsesMessage
	searches, places geminiQueries
	// searched reports a search of the web or of Google Maps, and consumed another tool, such as a page
	// fetch, whose results Google bills as input.
	searched, consumed bool
	// at is when the last event came, which is zero for a whole reply, and place is how many bytes of its text
	// stand before the part that is read.
	at    time.Time
	place int
}

// geminiHostedCall is a call, whose result has the same id from Google.
type geminiHostedCall struct {
	id     string
	logged providerResponsesItem
	item   *schemas.ResponsesMessage // nil for a tool that has no item in OpenAI's format
}

func (c *geminiHostedCall) runsCode() bool {
	return c.item != nil && c.item.ResponsesCodeInterpreterToolCall != nil
}

// geminiRunID is the ID that code shares with its result, which core does not read, in a part of a reply.
func geminiRunID(reply string, part int) string {
	path := "candidates.0.content.parts." + strconv.Itoa(part)
	return cmp.Or(gjson.Get(reply, path+".executableCode.id").Str, gjson.Get(reply, path+".codeExecutionResult.id").Str)
}

// read takes a part of the reply that stands behind place bytes of the event's text, and the ID of a run of
// code (geminiRunID).
func (c *geminiHostedCalls) read(state *State, part *geminiprovider.Part, run string, place int, at time.Time) {
	if part.Thought {
		return
	}
	c.place, c.at = place, at
	if file := part.InlineData; file != nil {
		c.write(state, file)
		return
	}
	c.endRun()
	switch {
	case part.ToolCall != nil:
		c.call(state, part.ToolCall)
	case part.ToolResponse != nil:
		c.answer(state, part.ToolResponse)
	case part.ExecutableCode != nil:
		c.wait(run, c.startRun(state, &part.ExecutableCode.Code))
	case part.CodeExecutionResult != nil:
		c.endCode(state, run, part.CodeExecutionResult)
	}
}

// close ends what the reply left open: a run whose files could follow, and calls without a result.
func (c *geminiHostedCalls) close() {
	c.endRun()
	for _, call := range c.waiting {
		switch {
		case call.runsCode():
			call.item.Status = schemas.Ptr(schemas.ResponsesResponseStatusIncomplete)
		case call.item != nil:
			call.item.Status = schemas.Ptr("failed")
		}
	}
	c.waiting = nil
}

// call takes a call of a tool other than code.
func (c *geminiHostedCalls) call(state *State, made *geminiprovider.ToolCall) {
	queries := geminiTexts(made.Args["queries"])
	switch {
	case strings.HasPrefix(made.ToolType, "GOOGLE_SEARCH"):
		// Google gives a search of a data store the name of a web search, and beside a web search one call
		// runs each of its queries in both (capture google-cloud/generate-content-data-store).
		if web := geminiWebSearchTool(state); web != "" {
			c.searches.add(queries)
			first := ""
			if len(queries) > 0 {
				first = queries[0]
			}
			search := c.start(state, web, &schemas.ResponsesToolMessage{Action: &schemas.ResponsesToolMessageActionStruct{
				ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{Type: "search", Query: &first, Queries: queries},
			}})
			c.search = cmp.Or(c.search, search.item)
			c.wait(made.ID, search)
		}
		if geminiGroundsWithDataStore(state) {
			c.wait(made.ID, c.start(state, catalog.HostedToolVertexAISearch, nil))
		}
	case made.ToolType == "GOOGLE_MAPS":
		c.places.add(queries)
		c.wait(made.ID, c.start(state, catalog.HostedToolGoogleMaps, nil))
	case made.ToolType == "URL_CONTEXT":
		for _, address := range geminiTexts(made.Args["urls"]) {
			c.wait(made.ID, c.start(state, catalog.HostedToolWebFetch, &schemas.ResponsesToolMessage{Action: &schemas.ResponsesToolMessageActionStruct{
				ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{Type: "fetch", URL: address},
			}}))
		}
	}
}

// wait keeps a call until the result with its id comes.
func (c *geminiHostedCalls) wait(id string, call *geminiHostedCall) {
	call.id = id
	c.waiting = append(c.waiting, call)
}

// answer ends the calls that a result names.
func (c *geminiHostedCalls) answer(state *State, result *geminiprovider.ToolResponse) {
	var ended []*geminiHostedCall
	c.waiting = slices.DeleteFunc(c.waiting, func(call *geminiHostedCall) bool {
		ends := call.id == result.ID && !call.runsCode()
		if ends {
			ended = append(ended, call)
		}
		return ends
	})
	unread := geminiUnreadPages(result, len(ended))
	for _, call := range ended {
		state.finishResponsesToolCall(call.logged, time.Now())
		if call.item == nil {
			continue
		}
		call.item.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
		if fetch := call.item.Action.ResponsesWebFetchToolCallAction; fetch != nil && unread[fetch.URL] != "" {
			// The event that started the item can still hold its message.
			message := *call.item.ResponsesToolMessage
			message.ResponsesWebFetchCall = &schemas.ResponsesWebFetchCall{ResultType: "web_fetch_tool_result_error", ErrorCode: schemas.Ptr(unread[fetch.URL])}
			call.item.Status, call.item.ResponsesToolMessage = schemas.Ptr("failed"), &message
		}
	}
}

// startRun starts a run of code, which has no container that a client could name.
func (c *geminiHostedCalls) startRun(state *State, code *string) *geminiHostedCall {
	return c.start(state, catalog.HostedToolCodeInterpreter, &schemas.ResponsesToolMessage{
		ResponsesCodeInterpreterToolCall: &schemas.ResponsesCodeInterpreterToolCall{Code: code, Outputs: []schemas.ResponsesCodeInterpreterOutput{}},
	})
}

// endCode gives the code of an ID its result, or a result alone a run without code.
func (c *geminiHostedCalls) endCode(state *State, id string, result *geminiprovider.CodeExecutionResult) {
	at := slices.IndexFunc(c.waiting, func(call *geminiHostedCall) bool { return call.id == id && call.runsCode() })
	if at < 0 {
		c.ran = c.startRun(state, nil)
	} else {
		c.ran = c.waiting[at]
		c.waiting = slices.Delete(c.waiting, at, at+1)
	}
	state.finishResponsesToolCall(c.ran.logged, time.Now())
	output := result.Output
	if c.outcome = schemas.ResponsesResponseStatusCompleted; result.Outcome != geminiprovider.OutcomeOK {
		c.outcome, output = "failed", cmp.Or(output, string(result.Outcome))
	}
	if output != "" {
		c.ran.output(geminiCodeOutput(output))
	}
}

// write adds a file to the run whose result came last, else to the run that waits for its result, else to a run
// without code.
func (c *geminiHostedCalls) write(state *State, file *geminiprovider.Blob) {
	run := c.ran
	for _, call := range c.waiting {
		if c.ran == nil && call.runsCode() {
			run = call
		}
	}
	if run == nil {
		run = c.startRun(state, nil)
		c.ran, c.outcome = run, schemas.ResponsesResponseStatusCompleted
	}
	if file.Data != "" {
		run.output(geminiCodeFile(file))
	}
}

func (c *geminiHostedCall) output(output schemas.ResponsesCodeInterpreterOutput) {
	run := c.item.ResponsesCodeInterpreterToolCall
	run.Outputs = append(run.Outputs, output)
}

func (c *geminiHostedCalls) endRun() {
	if c.ran != nil {
		c.ran.item.Status, c.ran = schemas.Ptr(c.outcome), nil
	}
}

// start records a call, which is output of the model as those of a Responses stream are (responsesItemOutput),
// and, with a message, starts its item.
func (c *geminiHostedCalls) start(state *State, tool catalog.HostedTool, message *schemas.ResponsesToolMessage) *geminiHostedCall {
	kind := schemas.ResponsesMessageType(tool + "_call")
	if tool == catalog.HostedToolEnterpriseWebSearch {
		kind = schemas.ResponsesMessageTypeWebSearchCall
	}
	switch tool {
	case catalog.HostedToolWebSearch, catalog.HostedToolEnterpriseWebSearch, catalog.HostedToolGoogleMaps:
		c.searched = true
	default:
		c.consumed = true
	}
	state.responsesToolCalls++
	state.recordHostedCall(tool)
	state.observeProviderOutput(answerOutput)
	call := &geminiHostedCall{logged: providerResponsesItem{id: strconv.Itoa(state.responsesToolCalls), itemType: kind}}
	state.observeResponsesToolCall(call.logged, c.at)
	if message != nil {
		call.item = &schemas.ResponsesMessage{Type: &kind, Status: schemas.Ptr(schemas.ResponsesResponseStatusInProgress), ResponsesToolMessage: message}
		c.started = append(c.started, bridge.HostedCall{At: c.place, Item: call.item})
	}
	return call
}

// geminiCallsOwnTool reports whether Gemini calls a tool of its own in an event of a stream. Core shows
// only the runs of code, as text.
func geminiCallsOwnTool(chunk *schemas.BifrostChatResponse) bool {
	event, kept := chunk.ExtraFields.RawResponse.(string)
	return kept && strings.Contains(event, `"toolCall"`)
}

// geminiUnreadPages gives the addresses of a call whose page Google could not read, each with the reason.
// The list begins with how the fetch of each address ended. Where an address leads elsewhere, as
// https://go.dev does to https://go.dev/, Google Cloud keeps that of the call, and Google AI Studio lists
// the page under its own and, behind all pages, that of the call as an error (captures
// google-cloud/generate-content-url-context and google-ai-studio/generate-content-url-context). Google AI
// Studio shows an address that the model repeats once in the call and twice in the list, so beside one, the
// failure of another page can pass for a success.
func geminiUnreadPages(result *geminiprovider.ToolResponse, addresses int) map[string]string {
	unread := map[string]string{}
	pages, _ := result.Response["url_metadata"].([]any)
	for _, entry := range pages[:min(len(pages), addresses)] {
		page, _ := entry.(map[string]any)
		address, _ := page["retrieved_url"].(string)
		if status, _ := page["url_retrieval_status"].(string); status != "URL_RETRIEVAL_STATUS_SUCCESS" {
			unread[address] = status
		}
	}
	return unread
}

func geminiCodeOutput(text string) schemas.ResponsesCodeInterpreterOutput {
	return schemas.ResponsesCodeInterpreterOutput{ResponsesCodeInterpreterOutputLogs: &schemas.ResponsesCodeInterpreterOutputLogs{Type: "logs", Logs: text}}
}

// geminiCodeFile is a file that code wrote. OpenAI's format has only output and images, so a file of text,
// such as a table, goes as output, which a client shows and every check of the reply reads, and any other as
// an image, whose data URL states its type.
func geminiCodeFile(file *geminiprovider.Blob) schemas.ResponsesCodeInterpreterOutput {
	if text, err := base64.StdEncoding.DecodeString(file.Data); err == nil && utf8.Valid(text) {
		return geminiCodeOutput(string(text))
	}
	return schemas.ResponsesCodeInterpreterOutput{ResponsesCodeInterpreterOutputImage: &schemas.ResponsesCodeInterpreterOutputImage{
		Type: "image", URL: "data:" + file.MIMEType + ";base64," + file.Data,
	}}
}

// geminiTexts are the texts in a list of a call's arguments, without blank ones.
func geminiTexts(list any) []string {
	values, _ := list.([]any)
	var texts []string
	for _, value := range values {
		if text, _ := value.(string); strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	return texts
}

// geminiQueries are the queries that Google bills, each once in a reply.
type geminiQueries map[string]struct{}

func (q *geminiQueries) add(queries []string) {
	if *q == nil {
		*q = geminiQueries{}
	}
	for _, query := range queries {
		(*q)[strings.TrimSpace(query)] = struct{}{}
	}
}

// geminiWebSearchTool is the tool that a request's web searches run, of which it takes one
// (GeminiAdapter.ValidateRequest), or "" for a request without one.
func geminiWebSearchTool(state *State) catalog.HostedTool {
	for _, hosted := range state.Resolution.ReachedHostedTools() {
		if hosted == catalog.HostedToolWebSearch || hosted == catalog.HostedToolEnterpriseWebSearch {
			return hosted
		}
	}
	return ""
}

// geminiOwnToolParts reads the parts of Gemini's own tools that a client sent back as encrypted
// reasoning (geminiReply.ownToolDetails), or nil for a signature, which is base64 and never a list.
// Google reads such a part only from its signature: another address or result in it changes nothing
// (capture google-cloud/generate-content-tool-combination).
func geminiOwnToolParts(data string) ([]*geminiprovider.Part, error) {
	if !strings.HasPrefix(data, "[") {
		return nil, nil
	}
	var parts []*geminiprovider.Part
	err := sonic.UnmarshalString(data, &parts)
	for index, part := range parts {
		if part == nil || (part.ToolCall == nil) == (part.ToolResponse == nil) || len(part.ThoughtSignature) == 0 {
			err = errors.New("not a signed part of a tool")
			break
		}
		parts[index] = &geminiprovider.Part{ToolCall: part.ToolCall, ToolResponse: part.ToolResponse, ThoughtSignature: part.ThoughtSignature}
	}
	if err != nil || len(parts) == 0 {
		return nil, invalidRequest("Encrypted reasoning must be sent back unchanged")
	}
	return parts, nil
}

// geminiMayCite reports whether Gemini can have named the source of a citation: a page that it quotes or
// that one of its own tools found, or a document of a data store, whose address can also be a file in Cloud
// Storage or a resource name.
func geminiMayCite(state *State, source string) bool {
	if strings.HasPrefix(source, "gs://") || strings.HasPrefix(source, "projects/") {
		return slices.Contains(geminiBuiltInTools(state), catalog.GeminiRetrievalTool) && validProviderText(source, 16*1024, false) && !strings.ContainsAny(source, "\r\n")
	}
	return stateRunsGemini(state) && validProviderHTTPURL(source)
}
