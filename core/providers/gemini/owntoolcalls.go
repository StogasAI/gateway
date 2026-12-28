package gemini

import (
	"cmp"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/bridge"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Gemini's own tools, by the names that a request gives them.
const (
	OwnToolSearch           = "googleSearch"
	OwnToolEnterpriseSearch = "enterpriseWebSearch"
	OwnToolRetrieval        = "retrieval" // a data store
	OwnToolMaps             = "googleMaps"
	OwnToolURLContext       = "urlContext"
	OwnToolCodeExecution    = "codeExecution"
	OwnToolFileSearch       = "fileSearch"
)

// OwnToolCall is the start or the end of a call that Gemini makes to one of its own tools.
type OwnToolCall struct {
	Key   string // of the call in its reply
	Tool  string // such as googleSearch
	Ended bool
}

// OwnToolCalls returns the calls that start and end in the last event, in order.
func (r *ChatReplies) OwnToolCalls() []OwnToolCall {
	if r == nil {
		return nil
	}
	return r.calls.seen
}

// StartedItems returns the items of the calls that start in the last event, for the conversion to Responses. A
// call to Google Maps or a data store has no item in OpenAI's format.
func (r *ChatReplies) StartedItems() []bridge.HostedCall {
	if r == nil {
		return nil
	}
	return r.calls.started
}

// BilledPlaceQueries is the number of queries for Google Maps in the reply, each of which Google bills.
func (r *ChatReplies) BilledPlaceQueries() int {
	if r == nil {
		return 0
	}
	return len(r.calls.places)
}

// CallsOwnTool reports whether Gemini calls a tool of its own in the event of a chunk that ReadChunk has not
// read. The conversion shows only the runs of code, as text.
func CallsOwnTool(chunk *schemas.BifrostChatResponse) bool {
	event, kept := chunk.ExtraFields.RawResponse.(string)
	return kept && strings.Contains(event, `"toolCall"`)
}

// ownToolCalls are the calls that Gemini makes to its own tools. The conversion to Chat Completions leaves them
// out of a reply and writes the code that Gemini runs into its text. Each gets an item here, as a call of
// OpenAI's or Claude's tools has.
type ownToolCalls struct {
	// started are the items that start in the last event, and seen the calls that start and end there.
	started []bridge.HostedCall
	seen    []OwnToolCall
	count   int
	// waiting are the calls without a result so far.
	waiting []*ownToolCall
	// ran is the run of code whose result came last, behind which its files stand, and outcome is the status
	// that it ends with.
	ran     *ownToolCall
	outcome string
	// search and fileSearch are the reply's first web search and file search, and searches and places are the
	// queries for the web and for Google Maps.
	search, fileSearch *schemas.ResponsesMessage
	searches, places   queries
	// searched reports a search of the web or of Google Maps, and consumed another tool, such as a page
	// fetch, whose results Google bills as input.
	searched, consumed bool
	// place is how many bytes of the last event's text stand before the part that is read.
	place int
}

// ownToolCall is a call, whose result has the same id from Google.
type ownToolCall struct {
	id, key, tool string
	item          *schemas.ResponsesMessage // nil for a tool that has no item in OpenAI's format
}

func (c *ownToolCall) runsCode() bool {
	return c.item != nil && c.item.ResponsesCodeInterpreterToolCall != nil
}

// codeRunID is the ID that code shares with its result, which the types of this package do not have, in a part
// of a reply.
func codeRunID(reply string, part int) string {
	path := "candidates.0.content.parts." + strconv.Itoa(part)
	return cmp.Or(gjson.Get(reply, path+".executableCode.id").Str, gjson.Get(reply, path+".codeExecutionResult.id").Str)
}

func (c *ownToolCalls) begin() {
	c.started, c.seen = nil, nil
}

// read takes a part of the reply to a request with these tools. The part stands behind place bytes of the
// event's text, and run is the ID of a run of code (codeRunID).
func (c *ownToolCalls) read(tools []string, part *Part, run string, place int) {
	if part.Thought {
		return
	}
	c.place = place
	if file := part.InlineData; file != nil {
		c.write(file)
		return
	}
	c.endRun()
	switch {
	case part.ToolCall != nil:
		c.call(tools, part.ToolCall)
	case part.ToolResponse != nil:
		c.answer(part.ToolResponse)
	case part.ExecutableCode != nil:
		c.wait(run, c.startRun(&part.ExecutableCode.Code))
	case part.CodeExecutionResult != nil:
		c.endCode(run, part.CodeExecutionResult)
	}
}

// close ends what the reply left open: a run whose files could follow, and calls without a result.
func (c *ownToolCalls) close() {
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
func (c *ownToolCalls) call(tools []string, made *ToolCall) {
	written := textsOf(made.Args["queries"])
	switch {
	case strings.HasPrefix(made.ToolType, "GOOGLE_SEARCH"):
		// Google gives a search of a data store the name of a web search, and beside a web search one call
		// runs each of its queries in both (capture google-cloud/generate-content-data-store).
		for _, tool := range tools {
			switch tool {
			case OwnToolSearch, OwnToolEnterpriseSearch:
				c.searches.add(written)
				first := ""
				if len(written) > 0 {
					first = written[0]
				}
				search := c.start(tool, &schemas.ResponsesMessage{
					Type: schemas.Ptr(schemas.ResponsesMessageTypeWebSearchCall),
					ResponsesToolMessage: &schemas.ResponsesToolMessage{Action: &schemas.ResponsesToolMessageActionStruct{
						ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{Type: "search", Query: &first, Queries: written},
					}},
				})
				c.search = cmp.Or(c.search, search.item)
				c.wait(made.ID, search)
			case OwnToolRetrieval:
				c.wait(made.ID, c.start(tool, nil))
			}
		}
	case made.ToolType == "FILE_SEARCH":
		// Google names neither the queries nor what each search found.
		search := c.start(OwnToolFileSearch, &schemas.ResponsesMessage{
			Type:                 schemas.Ptr(schemas.ResponsesMessageTypeFileSearchCall),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{ResponsesFileSearchToolCall: &schemas.ResponsesFileSearchToolCall{Queries: []string{}}},
		})
		c.fileSearch = cmp.Or(c.fileSearch, search.item)
		c.wait(made.ID, search)
	case made.ToolType == "GOOGLE_MAPS":
		c.places.add(written)
		c.wait(made.ID, c.start(OwnToolMaps, nil))
	case made.ToolType == "URL_CONTEXT":
		for _, address := range textsOf(made.Args["urls"]) {
			c.wait(made.ID, c.start(OwnToolURLContext, &schemas.ResponsesMessage{
				Type: schemas.Ptr(schemas.ResponsesMessageTypeWebFetchCall),
				ResponsesToolMessage: &schemas.ResponsesToolMessage{Action: &schemas.ResponsesToolMessageActionStruct{
					ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{Type: "fetch", URL: address},
				}},
			}))
		}
	}
}

// wait keeps a call until the result with its id comes.
func (c *ownToolCalls) wait(id string, call *ownToolCall) {
	call.id = id
	c.waiting = append(c.waiting, call)
}

// answer ends the calls that a result names.
func (c *ownToolCalls) answer(result *ToolResponse) {
	var ended []*ownToolCall
	c.waiting = slices.DeleteFunc(c.waiting, func(call *ownToolCall) bool {
		ends := call.id == result.ID && !call.runsCode()
		if ends {
			ended = append(ended, call)
		}
		return ends
	})
	unread := unreadPages(result, len(ended))
	for _, call := range ended {
		c.end(call)
		if call.item == nil {
			continue
		}
		call.item.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
		if call.item.Action == nil {
			continue
		}
		if fetch := call.item.Action.ResponsesWebFetchToolCallAction; fetch != nil && unread[fetch.URL] != "" {
			// The event that started the item can still hold its message.
			message := *call.item.ResponsesToolMessage
			message.ResponsesWebFetchCall = &schemas.ResponsesWebFetchCall{ResultType: "web_fetch_tool_result_error", ErrorCode: schemas.Ptr(unread[fetch.URL])}
			call.item.Status, call.item.ResponsesToolMessage = schemas.Ptr("failed"), &message
		}
	}
}

// startRun starts a run of code, which has no container that a client could name.
func (c *ownToolCalls) startRun(code *string) *ownToolCall {
	return c.start(OwnToolCodeExecution, &schemas.ResponsesMessage{
		Type: schemas.Ptr(schemas.ResponsesMessageTypeCodeInterpreterCall),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{
			ResponsesCodeInterpreterToolCall: &schemas.ResponsesCodeInterpreterToolCall{Code: code, Outputs: []schemas.ResponsesCodeInterpreterOutput{}},
		},
	})
}

// endCode gives the code of an ID its result, or a result alone a run without code.
func (c *ownToolCalls) endCode(id string, result *CodeExecutionResult) {
	at := slices.IndexFunc(c.waiting, func(call *ownToolCall) bool { return call.id == id && call.runsCode() })
	if at < 0 {
		c.ran = c.startRun(nil)
	} else {
		c.ran = c.waiting[at]
		c.waiting = slices.Delete(c.waiting, at, at+1)
	}
	c.end(c.ran)
	output := result.Output
	if c.outcome = schemas.ResponsesResponseStatusCompleted; result.Outcome != OutcomeOK {
		c.outcome, output = "failed", cmp.Or(output, string(result.Outcome))
	}
	if output != "" {
		c.ran.output(codeOutput(output))
	}
}

// write adds a file to the run whose result came last, else to the run that waits for its result, else to a run
// without code.
func (c *ownToolCalls) write(file *Blob) {
	run := c.ran
	for _, call := range c.waiting {
		if c.ran == nil && call.runsCode() {
			run = call
		}
	}
	if run == nil {
		run = c.startRun(nil)
		c.ran, c.outcome = run, schemas.ResponsesResponseStatusCompleted
	}
	if file.Data != "" {
		run.output(codeFile(file))
	}
}

func (c *ownToolCall) output(output schemas.ResponsesCodeInterpreterOutput) {
	run := c.item.ResponsesCodeInterpreterToolCall
	run.Outputs = append(run.Outputs, output)
}

func (c *ownToolCalls) endRun() {
	if c.ran != nil {
		c.ran.item.Status, c.ran = schemas.Ptr(c.outcome), nil
	}
}

// start notes a call, and its item where it has one.
func (c *ownToolCalls) start(tool string, item *schemas.ResponsesMessage) *ownToolCall {
	switch tool {
	case OwnToolSearch, OwnToolEnterpriseSearch, OwnToolMaps:
		c.searched = true
	default:
		c.consumed = true
	}
	c.count++
	call := &ownToolCall{key: strconv.Itoa(c.count), tool: tool, item: item}
	c.seen = append(c.seen, OwnToolCall{Key: call.key, Tool: tool})
	if item != nil {
		item.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
		c.started = append(c.started, bridge.HostedCall{At: c.place, Item: item})
	}
	return call
}

func (c *ownToolCalls) end(call *ownToolCall) {
	c.seen = append(c.seen, OwnToolCall{Key: call.key, Tool: call.tool, Ended: true})
}

// unreadPages gives the addresses of a call whose page Google could not read, each with the reason.
// The list begins with how the fetch of each address ended. Where an address leads elsewhere, as
// https://go.dev does to https://go.dev/, Agent Platform keeps that of the call, and Google AI Studio lists
// the page under its own and, behind all pages, that of the call as an error (captures
// google-cloud/generate-content-url-context and google-ai-studio/generate-content-url-context). Google AI
// Studio shows an address that the model repeats once in the call and twice in the list, so beside one, the
// failure of another page can pass for a success.
func unreadPages(result *ToolResponse, addresses int) map[string]string {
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

func codeOutput(text string) schemas.ResponsesCodeInterpreterOutput {
	return schemas.ResponsesCodeInterpreterOutput{ResponsesCodeInterpreterOutputLogs: &schemas.ResponsesCodeInterpreterOutputLogs{Type: "logs", Logs: text}}
}

// codeFile is a file that code wrote. OpenAI's format has only output and images, so a file of text,
// such as a table, goes as output, which a client shows and every check of the reply reads, and any other as
// an image, whose data URL states its type.
func codeFile(file *Blob) schemas.ResponsesCodeInterpreterOutput {
	if text, err := base64.StdEncoding.DecodeString(file.Data); err == nil && utf8.Valid(text) {
		return codeOutput(string(text))
	}
	return schemas.ResponsesCodeInterpreterOutput{ResponsesCodeInterpreterOutputImage: &schemas.ResponsesCodeInterpreterOutputImage{
		Type: "image", URL: "data:" + file.MIMEType + ";base64," + file.Data,
	}}
}

// textsOf are the texts in a list of a call's arguments, without blank ones.
func textsOf(list any) []string {
	values, _ := list.([]any)
	var texts []string
	for _, value := range values {
		if text, _ := value.(string); strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	return texts
}

// queries are the queries that Google bills, each once in a reply.
type queries map[string]struct{}

func (q *queries) add(written []string) {
	if *q == nil {
		*q = queries{}
	}
	for _, query := range written {
		(*q)[strings.TrimSpace(query)] = struct{}{}
	}
}
