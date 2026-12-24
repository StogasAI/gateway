package stogas

import (
	"cmp"
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/schemaforms"
	"github.com/tidwall/gjson"
)

// Core leaves out of a reply of Gemini what its own tools called, the markup of Google's search
// suggestions, which Google's terms have a client show beside a grounded answer, the sources of what
// Gemini quotes, which they name as the attribution that a customer can owe, and which filter stopped it.
// It writes the code that Gemini ran and what the code wrote into the answer, and it cites web pages alone,
// at Google's bytes. The gateway reads all of it from Gemini's own reply, which core keeps beside its
// conversion (keepRawReply).

// SchemaBytes is the size of the schemas that the request keeps to read its reply.
func (s *State) SchemaBytes() int { return s.gemini.forms.Bytes() }

// geminiReply collects over a reply what core leaves out of it.
type geminiReply struct {
	details geminiDetailIndexes
	// suggestions are the markups of Google's search suggestions that came with the results of searches, and
	// entryPoints those that came with the grounding.
	suggestions, entryPoints []string
	// early is what core gave of an event in the chunks before the one that has the event (read).
	early schemas.ChatStreamResponseChoiceDelta
	// answer is the text that the client has so far, and text is what the last event adds to it.
	answer strings.Builder
	text   string
	// forms reads what Gemini writes in another form than the client's, and held is what a stream has brought of
	// an answer in one, which the client gets once it is whole.
	forms *schemaforms.Forms
	held  strings.Builder
	// answered reports that a call gave the answer, and asked that the client got a call (take).
	answered, asked bool
	// calls are the calls of Gemini's own tools.
	calls geminiHostedCalls
	// sources is what Gemini grounded the answer in, and supports are the places that it grounds in
	// them, each until the reply has named all of its sources.
	sources  []*geminiprovider.GroundingChunk
	supports []*geminiprovider.GroundingSupport
	// quotes are the passages that the last event names, which the next one can lengthen, and quoted are
	// the whole ones that the client does not have yet.
	quotes, quoted []geminiQuote
	cited          map[geminiCitation]struct{}
	// ownTools are the signed parts of Gemini's own tools, and called reports whether Gemini called a function.
	ownTools []*geminiprovider.Part
	called   bool
	// finish is why Gemini ended the reply, and stopped is what Google says of it. begun reports that a stream
	// had sent an event before that one, and before is the usage that it had reported.
	finish  geminiprovider.FinishReason
	stopped schemas.ResponsesStopDetails
	begun   bool
	before  geminiprovider.GenerateContentResponseUsageMetadata
	// toolTokens is what Gemini's own tools gave it to read, by the last report.
	toolTokens int
	// kept is the usage at the last event from which Google can continue a stream that breaks off. Google AI
	// Studio bills such a stream up to there, and nothing of one that broke off before the first
	// (https://aistudio.google.com/docs/long-decode?generate-content=true#understand-billing). Gemini 4 Carbon
	// has the first after 32,768 tokens of output, and no other model has one within a request.
	kept *schemas.BifrostLLMUsage
}

// read takes Gemini's own reply, or one event of its stream, from the extra fields of core's
// conversion, where core leaves an event as its text and a whole reply as the value that it decoded. Core
// can make several chunks of an event and leaves it on the last one, which then has all of its text. at is
// when an event came, and zero for a whole reply.
func (r *geminiReply) read(state *State, fields *schemas.BifrostResponseExtraFields, at time.Time) error {
	raw := fields.RawResponse
	fields.RawResponse, fields.RawResponseFormat, r.text, r.calls.started = nil, "", "", nil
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
	r.called = reply.FinishCalls(r.called)
	if len(reply.Candidates) == 0 || reply.Candidates[0] == nil {
		return nil
	}
	candidate := reply.Candidates[0]
	if err := r.quote(gjson.Get(own, "candidates.0.citationMetadata")); err != nil {
		return err
	}
	if grounding := candidate.GroundingMetadata; grounding != nil {
		if grounding.SearchEntryPoint != nil {
			suggest(&r.entryPoints, grounding.SearchEntryPoint.RenderedContent)
		}
		r.ground(grounding)
	}
	var parts []*geminiprovider.Part
	if candidate.Content != nil {
		parts = candidate.Content.Parts
	}
	for index, part := range parts {
		if part == nil {
			continue
		}
		if !part.Thought {
			r.text += part.Text
		}
		if part.ToolResponse != nil {
			markup, _ := part.ToolResponse.Response["search_suggestions"].(string)
			suggest(&r.suggestions, markup)
		}
		if (part.ToolCall != nil || part.ToolResponse != nil) && len(part.ThoughtSignature) > 0 {
			r.ownTools = append(r.ownTools, part)
		}
		run := ""
		if part.ExecutableCode != nil || part.CodeExecutionResult != nil {
			run = geminiRunID(own, index)
		}
		r.calls.read(state, part, run, len(r.text), at)
	}
	if !event {
		r.calls.close()
	}
	if candidate.FinishReason.Withholds() {
		r.text, r.calls.started = "", nil
	}
	if len(r.calls.started) > 0 {
		state.unsentOutput = answerOutput
	}
	if r.forms.ChangesAnswer() {
		r.held.WriteString(r.text)
		if event && r.finish == "" {
			state.observeProviderOutput(answer(&r.text))
			r.text = ""
			return nil
		}
		r.text = r.forms.Answer(r.held.String())
		r.held.Reset()
	}
	return nil
}

// join keeps the reasoning and the calls of an event's chunk until the last one, which gets those of all.
func (r *geminiReply) join(delta *schemas.ChatStreamResponseChoiceDelta, last bool) {
	r.early.ReasoningDetails = append(r.early.ReasoningDetails, delta.ReasoningDetails...)
	r.early.ToolCalls = append(r.early.ToolCalls, delta.ToolCalls...)
	delta.ReasoningDetails, delta.ToolCalls = nil, nil
	if last {
		delta.ReasoningDetails, delta.ToolCalls = r.early.ReasoningDetails, r.early.ToolCalls
		r.early = schemas.ChatStreamResponseChoiceDelta{}
	}
}

// geminiBlockedPrompt is the end of a reply to a prompt that Google blocked, which has no candidate to state one.
const geminiBlockedPrompt geminiprovider.FinishReason = "PROMPT_BLOCKED"

// end notes why an event ends the reply, or that the stream goes on, and what it has reported so far. An event
// can follow the one that ends the reply, and give another reason.
func (r *geminiReply) end(event *geminiprovider.GenerateContentResponse) {
	if len(event.Candidates) > 0 {
		if candidate := event.Candidates[0]; candidate != nil && candidate.FinishReason != "" {
			r.finish = candidate.FinishReason
			r.stop(string(r.finish), candidate.FinishMessage)
		}
		r.begun = r.begun || r.finish == ""
	} else if feedback := event.PromptFeedback; feedback != nil && feedback.BlockReason != "" && feedback.BlockReason != "BLOCK_REASON_UNSPECIFIED" {
		r.finish = geminiBlockedPrompt
		r.stop(feedback.BlockReason, cmp.Or(feedback.BlockReasonMessage, "Google blocked the prompt."))
	}
	if event.UsageMetadata != nil {
		r.toolTokens = int(event.UsageMetadata.ToolUsePromptTokenCount)
	}
	if usage := event.UsageMetadata; usage != nil && r.finish == "" {
		r.before = *usage
		if len(event.Candidates) > 0 && event.Candidates[0] != nil && event.Candidates[0].ContinuationToken != "" {
			r.kept = geminiprovider.ConvertGeminiUsageMetadataToChatUsage(usage)
		}
	}
}

// stop notes Google's name for the end of a reply, and its message.
func (r *geminiReply) stop(reason, message string) {
	r.stopped = schemas.ResponsesStopDetails{Type: "refusal", Category: &reason}
	if message != "" {
		r.stopped.Explanation = &message
	}
}

// refusal says why Google blocked the prompt or withheld the answer of a reply that ended for reason, as Claude
// says of its refusals. OpenAI's formats have one word for all of Google's reasons, one of which is that Google
// limits the account.
func (r *geminiReply) refusal(reason string) *schemas.ResponsesStopDetails {
	if reason != "content_filter" || r.stopped.Category == nil {
		return nil
	}
	return &r.stopped
}

// finished reports a reply that Google did not stop, which therefore holds all that Gemini wrote and called.
func (r *geminiReply) finished() bool {
	switch r.finish {
	case geminiprovider.FinishReasonStop, geminiprovider.FinishReasonMaxTokens, geminiprovider.FinishReasonContinuation:
		return true
	}
	return false
}

// billed returns what Google AI Studio bills of the usage that a reply reported. A reply that Google
// stopped costs the output of the events before its end alone, and nothing at all when its first event
// ends it, but the input where the safety filters did. Google reports the rest too and says so only in
// its documentation (https://aistudio.google.com/docs/billing). Google Cloud's price list charges every
// answer with status 200 alike.
func (r *geminiReply) billed(reported Signals) Signals {
	if r.finish == "" || r.finished() {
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
		// Google Cloud's name for the list, and Google AI Studio's. The places of both count UTF-16 code units,
		// although Google AI Studio's reference says bytes (capture google-ai-studio/generate-content-quotes).
		Citations       []geminiQuote `json:"citations"`
		CitationSources []geminiQuote `json:"citationSources"`
	}
	if metadata.IsObject() {
		if err := sonic.UnmarshalString(metadata.Raw, &named); err != nil {
			return ErrProviderResponseMalformed
		}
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
func (r *geminiReply) annotations(state *State) []schemas.ChatAssistantMessageAnnotation {
	if r.held.Len() > 0 {
		return nil
	}
	r.answer.WriteString(r.text)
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
		start, end := r.place(quote.StartIndex, quote.EndIndex, geminiCodeUnits, "")
		if r.forms.ChangesAnswer() {
			// Google counts in Gemini's form of the answer.
			start, end = 0, utf8.RuneCountInString(r.answer.String())
		}
		// A reply that Google withheld names its passages without holding them.
		if start < end {
			cite(start, end, quote.URI, quote.title())
		}
	}
	r.quoted = nil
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
	from, to := r.byteAt(startIndex, unit), r.byteAt(endIndex, unit)
	if text != "" {
		near := max(from-geminiSegmentSlack, 0)
		if at := strings.Index(answer[near:], text); at >= 0 {
			from, to = near+at, near+at+len(text)
		}
	}
	start = utf8.RuneCountInString(answer[:from])
	return start, start + utf8.RuneCountInString(answer[from:max(from, to)])
}

// byteAt returns the byte of the answer at which the character stands that holds an index in units.
func (r *geminiReply) byteAt(index int, unit geminiUnit) int {
	answer := r.answer.String()
	for at, counted := 0, 0; at < len(answer); {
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

// suggest adds the markup of search suggestions to a list, once.
func suggest(suggestions *[]string, markup string) {
	if markup != "" && !slices.Contains(*suggestions, markup) {
		*suggestions = append(*suggestions, markup)
	}
}

// correctUsage states in the usage the web searches that the reply ran, each of which Google bills. The
// grounding of a reply lists them too, but it lists those of an earlier step again. Core counts one for a
// model whose name states no version, such as Gemini Helium. It also drops a count of cached tokens above
// the whole input, as the settlement does (normalizeUsagePartitions), because clients subtract the one from
// the other. LangChain's client guards against such counts on grounded replies.
func (r *geminiReply) correctUsage(state *State, usage *schemas.BifrostLLMUsage) {
	if usage == nil {
		return
	}
	if state.Resolution.Provider == catalog.ProviderGoogleAIStudio && r.calls.searched && !r.calls.consumed {
		// Google AI Studio counts what a search found with the input of its tools, although it bills none of
		// it (https://aistudio.google.com/docs/pricing). Google Cloud does not count it (capture
		// google-cloud/generate-content-built-in-tools). No count tells it from what another tool read.
		usage.PromptTokens -= r.toolTokens
		usage.TotalTokens -= r.toolTokens
	}
	if prompt := usage.PromptTokensDetails; prompt != nil && prompt.CachedReadTokens > usage.PromptTokens {
		prompt.CachedReadTokens = 0
	}
	if len(geminiBuiltInTools(state)) == 0 {
		return
	}
	details := schemas.ChatCompletionTokensDetails{}
	if usage.CompletionTokensDetails != nil {
		details = *usage.CompletionTokensDetails
	}
	searches := len(r.calls.searches)
	details.NumSearchQueries = &searches
	usage.CompletionTokensDetails, usage.ToolUsage = &details, nil
	if searches > 0 {
		usage.ToolUsage = &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: searches}}
	}
}

// nameSources adds the pages that the reply is grounded in to its first web search, as core does. A stream
// names them at its end, so there only the last event, which holds the whole reply, shows them on the search.
func (r *geminiReply) nameSources(state *State) {
	if r.calls.search == nil {
		return
	}
	// The events that started and ended the search can still hold its message.
	message, search := *r.calls.search.ResponsesToolMessage, *r.calls.search.Action.ResponsesWebSearchToolCallAction
	for _, chunk := range r.sources {
		if chunk != nil && chunk.Web != nil && geminiMayCite(state, chunk.Web.URI) {
			search.Sources = append(search.Sources, schemas.ResponsesWebSearchToolCallActionSearchSource{
				Type: "url", URL: chunk.Web.URI, Title: &chunk.Web.Title,
			})
		}
	}
	message.Action = &schemas.ResponsesToolMessageActionStruct{ResponsesWebSearchToolCallAction: &search}
	r.calls.search.ResponsesToolMessage = &message
}

// ownToolDetails returns the reasoning details of a reply, or of a stream's delta, without the bare
// signatures of the parts of Gemini's own tools, which core makes details of. The last details of a
// reply that calls functions gain one with those parts, which the next step needs. Any other reply ends
// its turn, and Google reads nothing of the parts in a later one (capture
// google-cloud/generate-content-tool-combination). The detail has an ID, so that its translation to
// Responses gives it a reasoning item of its own.
func (r *geminiReply) ownToolDetails(details []schemas.ChatReasoningDetails, last bool) ([]schemas.ChatReasoningDetails, error) {
	if len(r.ownTools) == 0 {
		return details, nil
	}
	details = slices.DeleteFunc(details, func(detail schemas.ChatReasoningDetails) bool {
		return detail.Signature != nil && slices.ContainsFunc(r.ownTools, func(part *geminiprovider.Part) bool {
			return *detail.Signature == base64.StdEncoding.EncodeToString(part.ThoughtSignature)
		})
	})
	if !r.asked || !last {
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

// extraFields holds what the reply says that OpenAI's format has no field for, under core's names. Google
// shows a search beside its result and again with the grounding, which in a whole reply leaves out all but the
// last call and in a stream has other links. The grounding alone shows the searches of an earlier step, which
// the answer still rests on.
func (r *geminiReply) extraFields() map[string]any {
	suggestions := r.suggestions
	if len(suggestions) == 0 {
		suggestions = r.entryPoints
	}
	if len(suggestions) == 0 {
		return nil
	}
	return map[string]any{"search_suggestions": suggestions}
}
