package stogas

import (
	"cmp"
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/gjson"
)

// Core leaves out of a reply of Gemini what its own tools called, the markup of Google's search
// suggestions, which Google's terms have a client show beside a grounded answer, the sources of what
// Gemini quotes, which they name as the attribution that a customer can owe, and which filter stopped it.
// It also cites web pages alone, at Google's bytes. The gateway reads all of it from Gemini's own reply,
// which core keeps beside its conversion (keepRawReply).

// geminiReply collects over a reply what core leaves out of it.
type geminiReply struct {
	details     geminiDetailIndexes
	suggestions []string
	// answer is the text that the client has so far, and blocks are the places in it of the code that Gemini
	// ran and of what it printed, which Google does not count in the text. ran is the text of the last event,
	// or nil when Gemini ran no code in it.
	answer strings.Builder
	blocks []geminiBlock
	ran    *string
	// sources is what Gemini grounded the answer in, and supports are the places that it grounds in
	// them, each until the reply has named all of its sources.
	sources  []*geminiprovider.GroundingChunk
	supports []*geminiprovider.GroundingSupport
	// quotes are the passages that the last event names, which the next one can lengthen, and quoted are
	// the whole ones that the client does not have yet.
	quotes, quoted []geminiQuote
	cited          map[geminiCitation]struct{}
	// searches and places are the queries that Gemini's calls name for a search and for Google Maps, and
	// listed are the ones that its grounding lists for a search.
	searches, places, listed geminiQueries
	// ownTools are the signed parts of Gemini's own tools, and called reports a function call.
	ownTools []*geminiprovider.Part
	called   bool
	// finish is why Gemini ended the reply. begun reports that a stream had sent an event before that one,
	// and before is the usage that it had reported.
	finish geminiprovider.FinishReason
	begun  bool
	before geminiprovider.GenerateContentResponseUsageMetadata
}

// read takes Gemini's own reply, or one event of its stream, from the extra fields of core's
// conversion, where core leaves an event as its text and a whole reply as the value that it decoded.
func (r *geminiReply) read(fields *schemas.BifrostResponseExtraFields) error {
	raw := fields.RawResponse
	fields.RawResponse, fields.RawResponseFormat, r.quoted, r.ran = nil, "", nil, nil
	if raw == nil {
		return nil
	}
	own, event := raw.(string)
	if !event {
		var err error
		if own, err = sonic.MarshalString(raw); err != nil {
			return ErrProviderResponseMalformed
		}
	}
	var reply geminiprovider.GenerateContentResponse
	if err := sonic.UnmarshalString(own, &reply); err != nil {
		return ErrProviderResponseMalformed
	}
	r.end(&reply)
	if len(reply.Candidates) == 0 || reply.Candidates[0] == nil {
		return nil
	}
	candidate := reply.Candidates[0]
	if err := r.quote(gjson.Get(own, "candidates.0.citationMetadata")); err != nil {
		return err
	}
	if grounding := candidate.GroundingMetadata; grounding != nil {
		if grounding.SearchEntryPoint != nil {
			r.suggest(grounding.SearchEntryPoint.RenderedContent)
		}
		for _, query := range grounding.WebSearchQueries {
			r.listed.add(query)
		}
		r.ground(grounding)
	}
	if candidate.Content == nil {
		return nil
	}
	r.run(candidate.Content.Parts)
	for _, part := range candidate.Content.Parts {
		if part == nil || part.ToolCall == nil && part.ToolResponse == nil {
			continue
		}
		if call := part.ToolCall; call != nil {
			switch {
			case strings.HasPrefix(call.ToolType, "GOOGLE_SEARCH"):
				r.searches.addAll(call.Args["queries"])
			case call.ToolType == "GOOGLE_MAPS":
				r.places.addAll(call.Args["queries"])
			}
		}
		if part.ToolResponse != nil {
			suggestions, _ := part.ToolResponse.Response["search_suggestions"].(string)
			r.suggest(suggestions)
		}
		if len(part.ThoughtSignature) > 0 {
			r.ownTools = append(r.ownTools, part)
		}
	}
	return nil
}

// geminiBlockedPrompt is the end of a reply to a prompt that Google blocked, which has no candidate to state one.
const geminiBlockedPrompt geminiprovider.FinishReason = "PROMPT_BLOCKED"

// end notes why an event ends the reply, or that the stream goes on, and what it has reported so far. An event
// can follow the one that ends the reply, and give another reason.
func (r *geminiReply) end(event *geminiprovider.GenerateContentResponse) {
	if len(event.Candidates) > 0 {
		if event.Candidates[0] != nil && event.Candidates[0].FinishReason != "" {
			r.finish = event.Candidates[0].FinishReason
		}
		r.begun = r.begun || r.finish == ""
	} else if feedback := event.PromptFeedback; feedback != nil && feedback.BlockReason != "" && feedback.BlockReason != "BLOCK_REASON_UNSPECIFIED" {
		r.finish = geminiBlockedPrompt
	}
	if usage := event.UsageMetadata; usage != nil && r.finish == "" {
		r.before = *usage
	}
}

// billed returns what Google AI Studio bills of the usage that a reply reported. A reply that Google
// stopped costs the output of the events before its end alone, and nothing at all when its first event
// ends it, but the input where the safety filters did. Google reports the rest too and says so only in
// its documentation (https://aistudio.google.com/docs/billing). Google Cloud's price list charges every
// answer with status 200 alike.
func (r *geminiReply) billed(reported Signals) Signals {
	switch r.finish {
	case "", geminiprovider.FinishReasonStop, geminiprovider.FinishReasonMaxTokens, geminiprovider.FinishReasonContinuation:
		return reported
	}
	if reported == nil || !r.begun && r.finish != geminiprovider.FinishReasonSafety {
		return nil
	}
	return &StandardSignals{
		Prompt: reported.PromptTokens(), Cached: reported.CachedInputTokens(),
		Completion: int(r.before.CandidatesTokenCount + r.before.ThoughtsTokenCount), Reasoning: int(r.before.ThoughtsTokenCount),
	}
}

// geminiQuote is a passage of the answer that Gemini took from a page or a repository.
type geminiQuote struct {
	StartIndex int    `json:"startIndex"`
	EndIndex   int    `json:"endIndex"`
	URI        string `json:"uri"`
	Title      string `json:"title"`
	License    string `json:"license"`
	unit       geminiUnit
}

// title names the source of a quote, with the license of code, which has no field of its own in a
// citation and which whoever uses the code must know.
func (q geminiQuote) title() string {
	title := cmp.Or(q.Title, q.URI)
	if q.License != "" {
		title += " (" + q.License + ")"
	}
	return title
}

// quote takes the passages that an event names. A stream names a passage again in each event that
// lengthens it, so a passage is whole once an event leaves it out or ends the reply.
func (r *geminiReply) quote(metadata gjson.Result) error {
	var named struct {
		// Google Cloud counts UTF-16 code units (capture google-cloud/generate-content-quotes), and Google
		// AI Studio documents bytes.
		Citations       []geminiQuote `json:"citations"`
		CitationSources []geminiQuote `json:"citationSources"`
	}
	if metadata.IsObject() {
		if err := sonic.UnmarshalString(metadata.Raw, &named); err != nil {
			return ErrProviderResponseMalformed
		}
	}
	for index := range named.Citations {
		named.Citations[index].unit = geminiCodeUnits
	}
	quotes := append(named.Citations, named.CitationSources...)
	for _, earlier := range r.quotes {
		if !slices.ContainsFunc(quotes, func(quote geminiQuote) bool {
			return quote.StartIndex == earlier.StartIndex && quote.URI == earlier.URI
		}) {
			r.quoted = append(r.quoted, earlier)
		}
	}
	if r.quotes = quotes; r.finish != "" {
		r.quoted, r.quotes = append(r.quoted, r.quotes...), nil
	}
	return nil
}

// geminiBlock is a Markdown block of the answer (run), from its first byte to the one behind it.
type geminiBlock struct{ start, end int }

// run writes the text of an event in which Gemini ran code. The code and its output stand in the answer
// as Markdown blocks. Core writes the code without the line break that ends a block, and the output as
// text.
func (r *geminiReply) run(parts []*geminiprovider.Part) {
	var text strings.Builder
	block := func(language, content string) {
		start, before := r.answer.Len()+text.Len(), text.String()
		if before == "" {
			before = r.answer.String()
		}
		if before != "" && !strings.HasSuffix(before, "\n") {
			text.WriteString("\n")
		}
		fence := "```"
		for strings.Contains(content, fence) {
			fence += "`"
		}
		text.WriteString(fence + language + "\n" + strings.TrimSuffix(content, "\n") + "\n" + fence + "\n")
		r.blocks = append(r.blocks, geminiBlock{start, r.answer.Len() + text.Len()})
	}
	ran := false
	for _, part := range parts {
		switch {
		case part == nil || part.Thought:
		case part.ExecutableCode != nil:
			ran = true
			block(strings.ToLower(part.ExecutableCode.Language), part.ExecutableCode.Code)
		case part.CodeExecutionResult != nil:
			ran = true
			output := part.CodeExecutionResult.Output
			if outcome := part.CodeExecutionResult.Outcome; outcome != geminiprovider.OutcomeOK {
				output = "Error: " + cmp.Or(strings.TrimLeft(output, "\n"), string(outcome))
			}
			if output != "" {
				block("output", output)
			}
		default:
			text.WriteString(part.Text)
		}
	}
	if ran {
		r.ran = schemas.Ptr(text.String())
	}
}

// content returns the content of a whole reply as one string, as a stream gives it. Core makes a block
// of each part of the text.
func (r *geminiReply) content(content *schemas.ChatMessageContent) *schemas.ChatMessageContent {
	if r.ran != nil {
		return &schemas.ChatMessageContent{ContentStr: r.ran}
	}
	if content == nil || len(content.ContentBlocks) == 0 {
		return content
	}
	var text strings.Builder
	for _, block := range content.ContentBlocks {
		if block.Type != schemas.ChatContentBlockTypeText || block.Text == nil {
			return content
		}
		text.WriteString(*block.Text)
	}
	return &schemas.ChatMessageContent{ContentStr: schemas.Ptr(text.String())}
}

// ground takes the sources of an event and the places that it grounds in them. By Google's definition a
// stream names each source once and counts on over its events, so one that names the first source again
// names them all.
func (r *geminiReply) ground(grounding *geminiprovider.GroundingMetadata) {
	if len(r.sources) > 0 && len(grounding.GroundingChunks) > 0 && reflect.DeepEqual(r.sources[0], grounding.GroundingChunks[0]) {
		r.sources = nil
	}
	r.sources = append(r.sources, grounding.GroundingChunks...)
	r.supports = append(r.supports, grounding.GroundingSupports...)
}

// geminiCitation is a place in the answer, in characters, and the address of a source for it.
type geminiCitation struct {
	start, end int
	source     string
}

// annotations adds the text of the last event to the answer and cites its sources there, each once at a
// place: what Gemini grounded it in, and what it quotes. Any source is one that Google's terms have a
// client show, a web page, a place of Google Maps, or a document of a data store, which has a link when it
// is a web page or a stored file, and only its resource name when it was written in.
func (r *geminiReply) annotations(state *State, choice *schemas.BifrostResponseChoice) []schemas.ChatAssistantMessageAnnotation {
	chatOutputText(choice, func(source textSource, text string, _ bool) {
		if source.kind == chatContent {
			r.answer.WriteString(text)
		}
	})
	var annotations []schemas.ChatAssistantMessageAnnotation
	cite := func(start, end int, source, title string) {
		citation := geminiCitation{start, end, source}
		if _, cited := r.cited[citation]; cited || !geminiMayCite(state, source) {
			return
		}
		if r.cited == nil {
			r.cited = map[geminiCitation]struct{}{}
		}
		r.cited[citation] = struct{}{}
		annotations = append(annotations, schemas.ChatAssistantMessageAnnotation{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
			StartIndex: start, EndIndex: end, Title: title, URL: &source,
		}})
	}
	var waiting []*geminiprovider.GroundingSupport
	for _, support := range r.supports {
		if support == nil || support.Segment == nil {
			continue
		}
		if slices.ContainsFunc(support.GroundingChunkIndices, func(index int32) bool { return int(index) >= len(r.sources) }) {
			waiting = append(waiting, support)
		}
		start, end := r.place(int(support.Segment.StartIndex), int(support.Segment.EndIndex), geminiBytes, support.Segment.Text)
		for _, index := range support.GroundingChunkIndices {
			if index < 0 || int(index) >= len(r.sources) || r.sources[index] == nil {
				continue
			}
			var source, title string
			switch chunk := r.sources[index]; {
			case chunk.Web != nil:
				source, title = chunk.Web.URI, chunk.Web.Title
			case chunk.Maps != nil:
				source, title = chunk.Maps.URI, chunk.Maps.Title
			case chunk.RetrievedContext != nil:
				source, title = chunk.RetrievedContext.URI, chunk.RetrievedContext.Title
				if !geminiMayCite(state, source) {
					source = chunk.RetrievedContext.DocumentName
				}
			}
			cite(start, end, source, title)
		}
	}
	r.supports = waiting
	for _, quote := range r.quoted {
		// A reply that Google withheld names its passages without holding them.
		if start, end := r.place(quote.StartIndex, quote.EndIndex, quote.unit, ""); start < end {
			cite(start, end, quote.URI, quote.title())
		}
	}
	return annotations
}

// geminiUnit is what Google counts the places of Gemini's text in.
type geminiUnit int

const (
	geminiBytes geminiUnit = iota
	geminiCodeUnits
)

// geminiSegmentSlack is how many bytes Google's offsets of a segment are at times too large.
const geminiSegmentSlack = 4

// place returns where the answer holds a passage of Gemini's text, in characters, as OpenAI counts. The
// passage stands where Google counts it, or right before when its text does.
func (r *geminiReply) place(startIndex, endIndex int, unit geminiUnit, text string) (start, end int) {
	answer := r.answer.String()
	from, to := r.byteAt(startIndex, unit, true), r.byteAt(endIndex, unit, false)
	if text != "" {
		near := max(from-geminiSegmentSlack, 0)
		if at := strings.Index(answer[near:], text); at >= 0 {
			from, to = near+at, near+at+len(text)
		}
	}
	start = utf8.RuneCountInString(answer[:from])
	return start, start + utf8.RuneCountInString(answer[from:max(from, to)])
}

// byteAt returns the byte of the answer at which the character stands that holds an index of Gemini's own
// text. The answer also holds the blocks of the code that Gemini ran. A passage starts behind a block that
// stands at its index and ends before one.
func (r *geminiReply) byteAt(index int, unit geminiUnit, start bool) int {
	answer, blocks := r.answer.String(), r.blocks
	for at, counted := 0, 0; at < len(answer); {
		if len(blocks) > 0 && blocks[0].start == at {
			if counted >= index && !start {
				return at
			}
			at, blocks = blocks[0].end, blocks[1:]
			continue
		}
		character, width := utf8.DecodeRuneInString(answer[at:])
		size := width
		if unit == geminiCodeUnits {
			size = max(utf16.RuneLen(character), 1)
		}
		if counted+size > index {
			return at
		}
		at, counted = at+width, counted+size
	}
	return len(answer)
}

func (r *geminiReply) suggest(markup string) {
	if markup != "" && !slices.Contains(r.suggestions, markup) {
		r.suggestions = append(r.suggestions, markup)
	}
}

// geminiQueries are the queries that Google bills: each once in a reply, and no empty one.
type geminiQueries map[string]struct{}

func (q *geminiQueries) add(query string) {
	if query = strings.TrimSpace(query); query == "" {
		return
	}
	if *q == nil {
		*q = geminiQueries{}
	}
	(*q)[query] = struct{}{}
}

// addAll takes the queries that the arguments of a call name.
func (q *geminiQueries) addAll(queries any) {
	list, _ := queries.([]any)
	for _, query := range list {
		text, _ := query.(string)
		q.add(text)
	}
}

// countSearches states in the usage the web searches that this reply ran, each of which Google bills.
// The grounding of a reply lists them, but names an earlier step's again once the request sends its
// calls back, so a request that asks for the calls counts those. Core counts one for a model whose name
// states no version, such as Gemini Helium. Google calls a search of a data store by the name of a web
// search, so a request without a web search ran none.
func (r *geminiReply) countSearches(state *State, usage *schemas.BifrostLLMUsage) {
	if usage == nil || len(geminiBuiltInTools(state)) == 0 {
		return
	}
	details := schemas.ChatCompletionTokensDetails{}
	if usage.CompletionTokensDetails != nil {
		details = *usage.CompletionTokensDetails
	}
	searches := 0
	if hosted := state.Resolution.ReachedHostedTools(); slices.Contains(hosted, catalog.HostedToolWebSearch) ||
		slices.Contains(hosted, catalog.HostedToolEnterpriseWebSearch) {
		searches = len(r.listed)
		if geminiAsksForCalls(state) {
			searches = len(r.searches)
		}
	}
	details.NumSearchQueries = &searches
	usage.CompletionTokensDetails, usage.ToolUsage = &details, nil
	if searches > 0 {
		usage.ToolUsage = &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: searches}}
	}
}

// ownToolDetails returns the reasoning details of a reply, or of a stream's delta, without the bare
// signatures of the parts of Gemini's own tools, which core makes details of. The last details of a
// reply that calls functions gain one with those parts, which the next step needs. Any other reply ends
// its turn, and Google reads nothing of the parts in a later one (capture
// google-cloud/generate-content-tool-combination). The detail has an ID, so that its translation to
// Responses gives it a reasoning item of its own.
func (r *geminiReply) ownToolDetails(details []schemas.ChatReasoningDetails, calls, last bool) ([]schemas.ChatReasoningDetails, error) {
	if len(r.ownTools) == 0 {
		return details, nil
	}
	details = slices.DeleteFunc(details, func(detail schemas.ChatReasoningDetails) bool {
		return detail.ID == nil && detail.Signature != nil && slices.ContainsFunc(r.ownTools, func(part *geminiprovider.Part) bool {
			return *detail.Signature == base64.StdEncoding.EncodeToString(part.ThoughtSignature)
		})
	})
	r.called = r.called || calls
	if !r.called || !last {
		return details, nil
	}
	parts, err := sonic.MarshalString(r.ownTools)
	if err != nil {
		return nil, err
	}
	id := "own_tools"
	if first := r.ownTools[0].ToolCall; first != nil && first.ID != "" {
		id = first.ID
	}
	return append(details, schemas.ChatReasoningDetails{ID: &id, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Signature: &parts}), nil
}

// extraFields holds what the reply says that OpenAI's format has no field for, under core's names.
func (r *geminiReply) extraFields() map[string]any {
	if len(r.suggestions) == 0 {
		return nil
	}
	return map[string]any{"search_suggestions": r.suggestions}
}
