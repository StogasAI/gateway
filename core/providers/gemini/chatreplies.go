package gemini

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// ChatReplies completes the conversion of Gemini's reply to one Chat request, on the reply that
// ToBifrostChatResponse and ToBifrostChatCompletionStream give. They leave out what Gemini's own tools called,
// the markup of Google's search suggestions, which Google's terms have a client show beside a grounded answer,
// the sources of what Gemini quotes, which they name as the attribution that a customer can owe, and which
// filter stopped the reply. They write the code that Gemini ran and what the code wrote into the answer, and
// cite web pages alone, at Google's bytes. All of it is read from Gemini's own reply, so the caller has the
// provider keep that beside the conversion (schemas.BifrostContextKeySendBackRawResponse).
type ChatReplies struct {
	ChatRepliesConfig
	details detailIndexes
	// suggestions are the markups of Google's search suggestions that came with the results of searches, and
	// entryPoints those that came with the grounding.
	suggestions, entryPoints []string
	// early is what the conversion gave of an event in the chunks before the one that has the event (read).
	early schemas.ChatStreamResponseChoiceDelta
	// answer is the text that the client has so far, and text is what the last event adds to it.
	answer strings.Builder
	text   string
	calls  ownToolCalls
	// sources is what Gemini grounded the answer in, and supports are the places that it grounds in
	// them, each until the reply has named all of its sources.
	sources  []*GroundingChunk
	supports []*GroundingSupport
	// quotes are the passages that the last event names, which the next one can lengthen, and quoted are
	// the whole ones that the client does not have yet.
	quotes, quoted []quote
	cited          map[citation]struct{}
	// ownTools are the signed parts of Gemini's own tools, and called reports whether Gemini called a function.
	ownTools []*Part
	called   bool
	// finish is why Gemini ended the reply, and stopped is what Google says of it.
	finish  FinishReason
	stopped schemas.ResponsesStopDetails
	// toolTokens is what Gemini's own tools gave it to read, by the last report, and reported says that the
	// last event has a report.
	toolTokens int
	reported   bool
}

// ChatRepliesConfig is what a reply does not say.
type ChatRepliesConfig struct {
	// Tools are Gemini's own tools that the request runs, by the names that it gives them, such as googleSearch.
	Tools []string
	// CountsSearchResults is for Google AI Studio, which counts what a search found with the input of its
	// tools, although it bills none of it (https://aistudio.google.com/docs/pricing). Agent Platform does not
	// count it (capture google-cloud/generate-content-built-in-tools).
	CountsSearchResults bool
	// Signature gives the encrypted reasoning that the client gets for a thought signature, and false for a
	// signature that no later request could bring back.
	Signature func(signature string) (string, bool)
}

// NewChatReplies returns the reader of the reply to one request.
func NewChatReplies(config ChatRepliesConfig) *ChatReplies {
	return &ChatReplies{ChatRepliesConfig: config}
}

// ReadReply completes a whole reply.
func (r *ChatReplies) ReadReply(reply *schemas.BifrostChatResponse) error {
	if err := r.read(&reply.ExtraFields); err != nil {
		return err
	}
	for index := range reply.Choices {
		choice := &reply.Choices[index]
		whole := choice.ChatNonStreamResponseChoice
		if whole == nil || whole.Message == nil {
			continue
		}
		message, assistant := whole.Message, whole.Message.ChatAssistantMessage
		if assistant == nil {
			assistant = &schemas.ChatAssistantMessage{}
			message.ChatAssistantMessage = assistant
		}
		r.take(assistant.ToolCalls)
		choice.FinishReason = r.finishReason(choice.FinishReason)
		if content := message.Content; content != nil && content.ContentStr == nil && len(content.ContentBlocks)+len(assistant.ToolCalls) == 0 &&
			choice.FinishReason != nil && *choice.FinishReason == string(schemas.BifrostFinishReasonStop) {
			// The conversion ends a reply without a candidate as a finished one, although nothing says why it ended.
			choice.FinishReason = nil
		}
		// As in OpenAI's replies, only calls stand without content.
		message.Content = &schemas.ChatMessageContent{}
		if text := r.text; text != "" || len(assistant.ToolCalls) == 0 {
			message.Content.ContentStr = &text
		}
		details, err := r.ownToolDetails(assistant.ReasoningDetails, true)
		if err != nil {
			return err
		}
		assistant.Annotations = r.annotations()
		r.nameSources()
		assistant.Reasoning, assistant.ReasoningDetails = r.reasoning(details, true)
	}
	r.correctUsage(reply.Usage)
	return nil
}

// ReadChunk completes a chunk of a stream.
func (r *ChatReplies) ReadChunk(chunk *schemas.BifrostChatResponse) error {
	last := chunk.ExtraFields.RawResponse != nil // of its event
	if err := r.read(&chunk.ExtraFields); err != nil {
		return err
	}
	for index := range chunk.Choices {
		choice := &chunk.Choices[index]
		stream := choice.ChatStreamResponseChoice
		if stream == nil || stream.Delta == nil {
			continue
		}
		delta := stream.Delta
		r.join(delta, last)
		r.take(delta.ToolCalls)
		choice.FinishReason = r.finishReason(choice.FinishReason)
		if choice.FinishReason != nil {
			r.calls.close()
			r.nameSources()
		}
		delta.Content, delta.Audio = nil, nil
		if text := r.text; text != "" {
			delta.Content = &text
		}
		delta.Annotations = r.annotations()
		details, err := r.ownToolDetails(delta.ReasoningDetails, choice.FinishReason != nil)
		if err != nil {
			return err
		}
		delta.Reasoning, delta.ReasoningDetails = r.reasoning(details, false)
		delta.ReasoningDetails = r.details.number(delta.ReasoningDetails)
	}
	r.correctUsage(chunk.Usage)
	return nil
}

// ReportsUsage reports whether the last event says how much the reply uses so far. Once one of Gemini's own
// tools has run, the events count the output anew, and only the last one has the whole count and says what
// Gemini searched.
func (r *ChatReplies) ReportsUsage() bool {
	return r.reported && len(r.Tools) == 0
}

// Refusal says why Google blocked the prompt or withheld the answer of a reply that ended for reason, as Claude
// says of its refusals. OpenAI's formats have one word for all of Google's reasons, one of which is that Google
// limits the account.
func (r *ChatReplies) Refusal(reason string) *schemas.ResponsesStopDetails {
	if r == nil || reason != "content_filter" || r.stopped.Category == nil {
		return nil
	}
	return &r.stopped
}

// Finished reports a reply that Google did not stop, which therefore holds all that Gemini wrote and called.
func (r *ChatReplies) Finished() bool {
	if r == nil {
		return false
	}
	switch r.finish {
	case FinishReasonStop, FinishReasonMaxTokens, FinishReasonContinuation:
		return true
	}
	return false
}

// ExtraFields holds what the reply says that OpenAI's format has no field for, under the names of the
// Responses conversion. Google shows a search beside its result and again with the grounding, which in a whole
// reply leaves out all but the last call and in a stream has other links. The grounding alone shows the searches
// of an earlier step, which the answer still rests on.
func (r *ChatReplies) ExtraFields() map[string]any {
	if r == nil {
		return nil
	}
	suggestions := r.suggestions
	if len(suggestions) == 0 {
		suggestions = r.entryPoints
	}
	if len(suggestions) == 0 {
		return nil
	}
	return map[string]any{"search_suggestions": suggestions}
}

// read takes Gemini's own reply, or one event of its stream, from the extra fields of the conversion, which
// leaves an event as its text and a whole reply as the value that it decoded. The conversion can make several
// chunks of an event and leaves it on the last one, which then has all of its text.
func (r *ChatReplies) read(fields *schemas.BifrostResponseExtraFields) error {
	raw := fields.RawResponse
	fields.RawResponse, fields.RawResponseFormat, r.text, r.reported = nil, "", "", false
	r.calls.begin()
	if raw == nil {
		return nil
	}
	own, event := raw.(string)
	if !event {
		var err error
		if own, err = sonic.MarshalString(raw); err != nil {
			return fmt.Errorf("%s: %w", schemas.ErrProviderResponseUnmarshal, err)
		}
	}
	var reply GenerateContentResponse
	if err := sonic.UnmarshalString(own, &reply); err != nil {
		return fmt.Errorf("%s: %w", schemas.ErrProviderResponseUnmarshal, err)
	}
	r.end(&reply)
	r.reported = event && reply.UsageMetadata != nil && reply.UsageMetadata.PromptTokenCount > 0
	if len(reply.Candidates) == 0 || reply.Candidates[0] == nil {
		return nil
	}
	candidate := reply.Candidates[0]
	r.quote(gjson.Get(own, "candidates.0.citationMetadata"))
	if grounding := candidate.GroundingMetadata; grounding != nil {
		if grounding.SearchEntryPoint != nil {
			suggest(&r.entryPoints, grounding.SearchEntryPoint.RenderedContent)
		}
		r.ground(grounding)
	}
	var parts []*Part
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
			run = codeRunID(own, index)
		}
		r.calls.read(r.Tools, part, run, len(r.text))
	}
	if !event {
		r.calls.close()
	}
	if candidate.FinishReason.Withholds() {
		r.text, r.calls.started = "", nil
	}
	return nil
}

// join keeps the reasoning and the calls of an event's chunk until the last one, which gets those of all.
func (r *ChatReplies) join(delta *schemas.ChatStreamResponseChoiceDelta, last bool) {
	r.early.ReasoningDetails = append(r.early.ReasoningDetails, delta.ReasoningDetails...)
	r.early.ToolCalls = append(r.early.ToolCalls, delta.ToolCalls...)
	delta.ReasoningDetails, delta.ToolCalls = nil, nil
	if last {
		delta.ReasoningDetails, delta.ToolCalls = r.early.ReasoningDetails, r.early.ToolCalls
		r.early = schemas.ChatStreamResponseChoiceDelta{}
	}
}

// take gives each function call the ID without the thought signature that the conversion joins to it, which
// would not fit another provider's limit, and which the call's reasoning detail carries. The conversion leaves
// the arguments empty where Gemini states none, and OpenAI gives an empty object there.
func (r *ChatReplies) take(calls []schemas.ChatAssistantMessageToolCall) {
	for index := range calls {
		call := &calls[index]
		if call.ID != nil {
			call.ID = schemas.Ptr(providerUtils.StripThoughtSignature(*call.ID))
		}
		if call.Custom == nil && (call.Function.Arguments == "" || call.Function.Arguments == "null") {
			call.Function.Arguments = "{}"
		}
		r.called = true
	}
}

// promptBlocked is the end of a reply to a prompt that Google blocked, which has no candidate to state one.
const promptBlocked FinishReason = "PROMPT_BLOCKED"

// end notes why an event ends the reply. An event can follow the one that does, and give another reason.
func (r *ChatReplies) end(event *GenerateContentResponse) {
	if len(event.Candidates) > 0 {
		if candidate := event.Candidates[0]; candidate != nil && candidate.FinishReason != "" {
			r.finish = candidate.FinishReason
			r.stop(string(r.finish), candidate.FinishMessage)
		}
	} else if feedback := event.PromptFeedback; feedback != nil && feedback.BlockReason != "" && feedback.BlockReason != "BLOCK_REASON_UNSPECIFIED" {
		r.finish = promptBlocked
		r.stop(feedback.BlockReason, cmp.Or(feedback.BlockReasonMessage, "Google blocked the prompt."))
	}
	if event.UsageMetadata != nil {
		r.toolTokens = int(event.UsageMetadata.ToolUsePromptTokenCount)
	}
}

// stop notes Google's name for the end of a reply, and its message.
func (r *ChatReplies) stop(reason, message string) {
	r.stopped = schemas.ResponsesStopDetails{Type: "refusal", Category: &reason}
	if message != "" {
		r.stopped.Explanation = &message
	}
}

// The conversion returns a reason that it does not know as Google wrote it: for a reply that the project's Model
// Armor filters blocked, that an escalation rule of Google's did, or that ended because Google limits the
// account for a breach of its Prohibited Use Policy, and Google's default value, which says nothing.
const (
	finishReasonModelArmor     FinishReason = "MODEL_ARMOR"
	finishReasonEscalation     FinishReason = "ESCALATION"
	finishReasonAccountLimited FinishReason = "PUP_LIMITED_DISABLED"
	finishReasonUnspecified    FinishReason = "FINISH_REASON_UNSPECIFIED"
)

// finishReason gives those reasons, and the end of an output segment, OpenAI's words. A segment holds fewer
// tokens without streaming than with it, and Google continues such a reply only for a request that repeats the
// whole prompt with the reply's token, which no field of OpenAI's formats carries, so the reply ended at an
// output limit. A reply that Gemini could not finish ends with the calls that it holds, and with Google's reason
// where it holds none: after "stop", an agent would take the turn for finished.
func (r *ChatReplies) finishReason(reason *string) *string {
	if reason == nil {
		return nil
	}
	if r.finish.unfinished() {
		if r.called {
			return schemas.Ptr(string(schemas.BifrostFinishReasonToolCalls))
		}
		return schemas.Ptr(string(r.finish))
	}
	switch *reason {
	case ConvertGeminiFinishReasonToBifrost(FinishReasonContinuation):
		return schemas.Ptr(string(schemas.BifrostFinishReasonLength))
	case string(finishReasonModelArmor), string(finishReasonEscalation), string(finishReasonAccountLimited):
		return schemas.Ptr("content_filter")
	case string(finishReasonUnspecified):
		return schemas.Ptr(string(schemas.BifrostFinishReasonStop))
	}
	return reason
}

// quote is a passage of the answer that Gemini took from a page or a repository.
type quote struct {
	StartIndex int    `json:"startIndex"`
	EndIndex   int    `json:"endIndex"`
	URI        string `json:"uri"`
	Title      string `json:"title"`
	License    string `json:"license"`
}

// title names the source of a quote, with the license of code, which has no field of its own in a
// citation and which whoever uses the code must know.
func (q quote) title() string {
	title := cmp.Or(q.Title, q.URI)
	if q.License != "" {
		title += " (" + q.License + ")"
	}
	return title
}

// quote takes the passages that an event names. A stream names a passage again in each event that
// lengthens it, so a passage is whole once an event leaves it out or ends the reply.
func (r *ChatReplies) quote(metadata gjson.Result) {
	var named struct {
		// Agent Platform's name for the list, and Google AI Studio's. The places of both count UTF-16 code
		// units, although Google AI Studio's reference says bytes (capture google-ai-studio/generate-content-quotes).
		Citations       []quote `json:"citations"`
		CitationSources []quote `json:"citationSources"`
	}
	if metadata.IsObject() {
		_ = sonic.UnmarshalString(metadata.Raw, &named)
	}
	quotes := append(named.Citations, named.CitationSources...)
	for _, earlier := range r.quotes {
		if !slices.ContainsFunc(quotes, func(other quote) bool {
			return other.StartIndex == earlier.StartIndex && other.URI == earlier.URI
		}) {
			r.quoted = append(r.quoted, earlier)
		}
	}
	if r.quotes = quotes; r.finish != "" {
		r.quoted, r.quotes = append(r.quoted, r.quotes...), nil
	}
}

// ground takes the sources of an event and the places that it grounds in them. By Google's definition a
// stream names each source once and counts on over its events, so one that names the first source again
// names them all.
func (r *ChatReplies) ground(grounding *GroundingMetadata) {
	if len(r.sources) > 0 && len(grounding.GroundingChunks) > 0 && reflect.DeepEqual(r.sources[0], grounding.GroundingChunks[0]) {
		r.sources = nil
	}
	r.sources = append(r.sources, grounding.GroundingChunks...)
	r.supports = append(r.supports, grounding.GroundingSupports...)
}

// citation is a place in the answer, in characters, and the address of a source for it.
type citation struct {
	start, end int
	source     string
}

// The kinds of citations. Chat Completions has none of a file, which takes the fields of a page's without a link,
// with its name as the title, for the conversion to Responses.
const (
	pageCitation = "url_citation"
	fileCitation = "file_citation"
)

// annotations adds the text of the last event to the answer and cites its sources there, each once at a
// place: what Gemini grounded it in, and what it quotes. Any source is one that Google's terms have a
// client show, a web page, a place of Google Maps, or a document of a data store, which has a link when it
// is a web page or a stored file, and only its resource name when it was written in. A file that a file search
// found has only its name.
func (r *ChatReplies) annotations() []schemas.ChatAssistantMessageAnnotation {
	r.answer.WriteString(r.text)
	var annotations []schemas.ChatAssistantMessageAnnotation
	cite := func(start, end int, kind, source, title string) {
		place := citation{start, end, source}
		if _, cited := r.cited[place]; cited || source == "" {
			return
		}
		if r.cited == nil {
			r.cited = map[citation]struct{}{}
		}
		r.cited[place] = struct{}{}
		annotation := schemas.ChatAssistantMessageAnnotation{Type: kind, URLCitation: schemas.ChatAssistantMessageAnnotationCitation{StartIndex: start, EndIndex: end, Title: title}}
		if kind == pageCitation {
			annotation.URLCitation.URL = &source
		}
		annotations = append(annotations, annotation)
	}
	var waiting []*GroundingSupport
	for _, support := range r.supports {
		if support == nil || support.Segment == nil {
			continue
		}
		if slices.ContainsFunc(support.GroundingChunkIndices, func(index int32) bool { return int(index) >= len(r.sources) }) {
			waiting = append(waiting, support)
		}
		start, end := r.place(int(support.Segment.StartIndex), int(support.Segment.EndIndex), utf8Bytes)
		for _, index := range support.GroundingChunkIndices {
			if index < 0 || int(index) >= len(r.sources) || r.sources[index] == nil {
				continue
			}
			var source, title string
			kind := pageCitation
			switch chunk := r.sources[index]; {
			case chunk.Web != nil:
				source, title = chunk.Web.URI, chunk.Web.Title
			case chunk.Maps != nil:
				source, title = chunk.Maps.URI, chunk.Maps.Title
			case chunk.file() != nil:
				kind, title = fileCitation, chunk.file().Title
				source = chunk.file().FileSearchStore + "/" + title
			case chunk.RetrievedContext != nil:
				source, title = cmp.Or(chunk.RetrievedContext.URI, chunk.RetrievedContext.DocumentName), chunk.RetrievedContext.Title
			}
			cite(start, end, kind, source, title)
		}
	}
	r.supports = waiting
	for _, passage := range r.quoted {
		start, end := r.place(passage.StartIndex, passage.EndIndex, utf16CodeUnits)
		// A reply that Google withheld names its passages without holding them.
		if start < end {
			cite(start, end, pageCitation, passage.URI, passage.title())
		}
	}
	r.quoted = nil
	return annotations
}

// textUnit is what Google counts the places of Gemini's text in.
type textUnit int

const (
	utf8Bytes textUnit = iota
	utf16CodeUnits
)

// place returns where the answer holds a passage of Gemini's text, in characters, as OpenAI counts.
func (r *ChatReplies) place(startIndex, endIndex int, unit textUnit) (start, end int) {
	answer := r.answer.String()
	from, to := byteAt(answer, startIndex, unit), byteAt(answer, endIndex, unit)
	start = utf8.RuneCountInString(answer[:from])
	return start, start + utf8.RuneCountInString(answer[from:max(from, to)])
}

// byteAt returns the byte of the answer at which the character stands that holds an index in units.
func byteAt(answer string, index int, unit textUnit) int {
	for at, counted := 0, 0; at < len(answer); {
		character, width := utf8.DecodeRuneInString(answer[at:])
		size := width
		if unit == utf16CodeUnits {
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
// grounding of a reply lists them too, but it lists those of an earlier step again. The conversion counts one
// for a model whose name states no version.
func (r *ChatReplies) correctUsage(usage *schemas.BifrostLLMUsage) {
	if usage == nil {
		return
	}
	if r.CountsSearchResults && r.calls.searched && !r.calls.consumed {
		// No count tells what a search found from what another tool read.
		usage.PromptTokens -= r.toolTokens
		usage.TotalTokens -= r.toolTokens
	}
	if len(r.Tools) == 0 {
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

// nameSources adds the pages that the reply is grounded in to its first web search, as the Responses conversion
// does, and what it found in files to its first file search. A stream names them at its end, so there only the
// last event, which holds the whole reply, shows them on the search.
func (r *ChatReplies) nameSources() {
	// The events that started and ended a search can still hold its message.
	if item := r.calls.search; item != nil {
		message, search := *item.ResponsesToolMessage, *item.Action.ResponsesWebSearchToolCallAction
		for _, chunk := range r.sources {
			if chunk != nil && chunk.Web != nil {
				search.Sources = append(search.Sources, schemas.ResponsesWebSearchToolCallActionSearchSource{
					Type: "url", URL: chunk.Web.URI, Title: &chunk.Web.Title,
				})
			}
		}
		message.Action = &schemas.ResponsesToolMessageActionStruct{ResponsesWebSearchToolCallAction: &search}
		item.ResponsesToolMessage = &message
	}
	if item := r.calls.fileSearch; item != nil {
		message, search := *item.ResponsesToolMessage, *item.ResponsesFileSearchToolCall
		for _, chunk := range r.sources {
			if file := chunk.file(); file != nil {
				search.Results = append(search.Results, fileResult(file))
			}
		}
		message.ResponsesFileSearchToolCall = &search
		item.ResponsesToolMessage = &message
	}
}

// ownToolDetails returns the reasoning details of a reply, or of a stream's delta, without the bare
// signatures of the parts of Gemini's own tools, which the conversion makes details of. The last details of a
// reply that calls functions gain one with those parts, which the next step needs (ownToolParts). Any other
// reply ends its turn, and Google reads nothing of the parts in a later one (capture
// google-cloud/generate-content-tool-combination). The detail has an ID, so that its translation to
// Responses gives it a reasoning item of its own.
func (r *ChatReplies) ownToolDetails(details []schemas.ChatReasoningDetails, last bool) ([]schemas.ChatReasoningDetails, error) {
	if len(r.ownTools) == 0 {
		return details, nil
	}
	details = slices.DeleteFunc(details, func(detail schemas.ChatReasoningDetails) bool {
		return detail.Signature != nil && slices.ContainsFunc(r.ownTools, func(part *Part) bool {
			return *detail.Signature == base64.StdEncoding.EncodeToString(part.ThoughtSignature)
		})
	})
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

// reasoning returns the reasoning text and details of a reply or a stream's delta in the form in which a client
// sends them back. Gemini returns summaries of its thoughts, so each thought text becomes a summary, which no
// model reads back, and the reasoning text holds them. Each thought signature becomes the data of encrypted
// reasoning (Signature). A reply lists the signature of its text before those of its tool calls, which name
// their call, so that its translation to Responses gives each signature a reasoning item of its own.
func (r *ChatReplies) reasoning(details []schemas.ChatReasoningDetails, whole bool) (*string, []schemas.ChatReasoningDetails) {
	var text strings.Builder
	var kept, calls []schemas.ChatReasoningDetails
	for _, detail := range details {
		switch {
		case detail.Type == schemas.BifrostReasoningDetailsTypeText && detail.Text != nil && detail.Signature == nil:
			text.WriteString(*detail.Text)
			detail.Type, detail.Summary, detail.Text = schemas.BifrostReasoningDetailsTypeSummary, detail.Text, nil
		case detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Signature != nil:
			data, returned := *detail.Signature, true
			if r.Signature != nil {
				data, returned = r.Signature(data)
			}
			if !returned {
				continue
			}
			detail.Data, detail.Signature = &data, nil
			if whole && detail.ID != nil {
				calls = append(calls, detail)
				continue
			}
		}
		kept = append(kept, detail)
	}
	kept = append(kept, calls...)
	if whole {
		for index := range kept {
			kept[index].Index = index
		}
	}
	var reasoning *string
	if text.Len() > 0 {
		reasoning = schemas.Ptr(text.String())
	}
	return reasoning, kept
}

// detailIndexes numbers the reasoning details of a stream, which a client joins by index: the
// thought text of the whole stream keeps one index, and each signature takes the next. The conversion starts
// at 0 in every chunk, so a client would join thoughts and signatures.
type detailIndexes struct {
	thought *int
	next    int
}

// number gives a delta's details their indexes in the stream. It joins the thought parts of the
// delta, which holds each index once.
func (indexes *detailIndexes) number(details []schemas.ChatReasoningDetails) []schemas.ChatReasoningDetails {
	take := func() int {
		indexes.next++
		return indexes.next - 1
	}
	var numbered []schemas.ChatReasoningDetails
	for _, detail := range details {
		if detail.Type != schemas.BifrostReasoningDetailsTypeSummary || detail.Summary == nil {
			detail.Index = take()
			numbered = append(numbered, detail)
			continue
		}
		if indexes.thought == nil {
			indexes.thought = schemas.Ptr(take())
		}
		detail.Index = *indexes.thought
		if at := slices.IndexFunc(numbered, func(other schemas.ChatReasoningDetails) bool { return other.Index == detail.Index }); at >= 0 {
			numbered[at].Summary = schemas.Ptr(*numbered[at].Summary + *detail.Summary)
			continue
		}
		numbered = append(numbered, detail)
	}
	return numbered
}
