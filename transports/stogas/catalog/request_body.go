package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

// bodyFor prepares the request's body for a pair: its deployment, which decides which text files,
// Office files and PDFs stay files where extraction is auto, and its policy.
func (v *requestVariants) bodyFor(selection routingSelection, value RequestPolicy) (*requestBodyVariant, error) {
	opened, err := v.open(value)
	if err != nil {
		return nil, err
	}
	b := &bodyPreparation{
		request: v, selection: selection, value: value, opened: opened, surface: redaction.SurfaceChat,
		redactor: redaction.NewWithPolicy(opened.redaction), classifiers: value.Config.Classification(), check: value.Config.InputCheck(),
		requestBodyVariant: &requestBodyVariant{
			exports: opened.exports, screenings: opened.screenings, refusers: opened.refusers(), redaction: opened.redaction,
			fields: copyRawRequestData(selection.params.fields), instructions: opened.Config.Instructions(),
		},
	}
	if v.route == RouteResponses {
		b.surface = redaction.SurfaceResponses
	}
	if b.check == "" && opened.redaction.ChangesRequest() {
		b.check = "redaction"
	}
	if v.reserveBody != nil {
		b.expand = func(bytes int) error { return v.reserve(v.inputBytes, bytes) }
	}
	if slices.Contains(b.classifiers, policy.ClassifierHiddenCharacters) {
		b.redactor.CountHidden()
	}
	for _, step := range []func() error{b.placeUpdates, b.readFiles, b.checkText, v.step, b.redact, v.step, b.addInstructions, b.classify, v.step, b.decode} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return b.requestBodyVariant, nil
}

// openedPolicy is a pair's policy with what the request's encryption keys open in it.
type openedPolicy struct {
	RequestPolicy
	redaction  *redaction.Policy
	exports    *exportconfig.Config
	screenings *screeningconfig.Config
}

// open opens the encrypted parts of a pair's policy and compiles its processing sections.
func (v *requestVariants) open(value RequestPolicy) (openedPolicy, error) {
	opened := openedPolicy{RequestPolicy: value}
	if value.LoadActiveProcessing != nil {
		active, err := value.LoadActiveProcessing(value.Config)
		if sections := (*policy.SectionsError)(nil); errors.As(err, &sections) && sections.Scope != "" {
			err = refusalBy(err, value.refusedBy(sections.Origin, true))
		}
		if err != nil {
			return opened, err
		}
		opened.Config, opened.redaction, opened.exports, opened.screenings = active.Config, active.Redaction, active.Export, active.Screening
		return opened, nil
	}
	opened.exports, opened.screenings = value.Config.ExportConfig(), value.Config.ScreeningConfig()
	var err error
	opened.redaction, err = v.plainRedaction(value)
	return opened, err
}

// plainRedaction returns the redaction of a policy without encrypted parts, and of the request's own policy.
func (v *requestVariants) plainRedaction(value RequestPolicy) (*redaction.Policy, error) {
	compiled, activated := value.RedactionPolicy, value.Config.Activated()
	var err error
	switch {
	case !activated && value.LoadRedactionPolicy != nil:
		if compiled, err = value.LoadRedactionPolicy(); err == nil && compiled == nil {
			err = errors.New("the redaction policy is missing")
		}
		if err != nil {
			return nil, err
		}
	case activated, compiled == nil && value.Config != nil:
		if compiled, err = policy.CompileRedaction(value.Config); err != nil {
			return nil, requestPolicyError(err)
		}
	}
	// An activated policy holds the request's own already.
	if activated || v.requestPolicy == nil {
		return compiled, nil
	}
	own, err := v.requestPolicy.CompileRedaction()
	if err == nil {
		compiled, err = redaction.CombinePolicies([]*redaction.Policy{compiled, own})
	}
	if err != nil {
		return nil, requestPolicyError(err)
	}
	return compiled, nil
}

// bodyPreparation takes a request's body through the steps that its pair needs, in their order. Each step reads what the
// ones before it left.
type bodyPreparation struct {
	*requestBodyVariant
	request   *requestVariants
	selection routingSelection
	// value is the pair's policy, and opened the same with what the request's keys open.
	value       RequestPolicy
	opened      openedPolicy
	surface     redaction.Surface
	redactor    *redaction.Redactor
	classifiers []string
	// check names the setting that reads all input text, as routing named it, or is "".
	check string
	// expand admits the bytes that the text of the request's files adds to its body. Nil admits any.
	expand func(int) error
	// beside is what the provider reads beside the texts of the body, for the token hold: the texts of the text files that
	// stay files, and the configuration updates that stay in the input.
	beside inputHoldStats
	// labels replaces the metadata that labels the stored reply at its provider, where a redaction changed it.
	labels  *map[string]any
	labeled bool
}

// placeUpdates decides which of the request's configuration updates stay in its input.
func (b *bodyPreparation) placeUpdates() error {
	read := b.check != "" || b.redaction.ReadsRequest() || b.exports != nil || b.screenings != nil || len(b.classifiers) > 0
	b.stay = b.request.updates.stay(b.selection, b.fields, read)
	if err := b.request.updates.refusal(b.stay); err != nil {
		return err
	}
	b.request.updates.hold(b.stay, &b.beside)
	return nil
}

// readFiles puts the text of the request's text files, Office files and PDFs into its body. One that the deployment
// reads stays a file, unless the policy always extracts it or a check must read it.
func (b *bodyPreparation) readFiles() error {
	extraction := b.value.Config.TextExtraction()
	options := inputfiles.Options{Reserve: b.expand, ReadPDF: b.request.readPDF, PDFTime: b.request.pdfTime, Extract: extraction.Extracts}
	if b.check == "" {
		options.File = b.staysFile(extraction)
		options.Text = func(text string) { b.beside.TextFields = append(b.beside.TextFields, text) }
		options.AsText = b.selection.deployment.UsesClaudeWire()
	}
	if b.value.Config.MediaTypes() != nil {
		options.Check = func(path string, mediaType inputfiles.MediaType) error {
			return b.value.mediaTypeRefusal(path, checkedMediaType(*b.selection.deployment, mediaType), nil)
		}
	}
	files, err := inputfiles.Process(b.fields, b.request.route == RouteResponses, options)
	b.files = files
	b.request.clock.Add(processing.TextExtraction, files.ExtractionTime)
	switch {
	case StopsPlan(err):
		return err
	// Another pair would wait for the same readers, or miss the same reader.
	case errors.Is(err, inputfiles.ErrPDFBusy), errors.Is(err, inputfiles.ErrPDFUnavailable):
		return capacityError{err}
	case err != nil:
		return partRefusal(err)
	}
	if files.Opaque != "" && b.check != "" {
		refusal := PublicError(b.value.inputCheckRefusal(files.Opaque, b.check))
		if i := slices.IndexFunc(b.request.files, func(file Attachment) bool { return file.Path == files.Opaque }); i >= 0 {
			refusal.Message += textExtractionHint(b.request.files[i].extractable, extraction)
		}
		return refusal
	}
	return nil
}

// staysFile returns what tells whether the file at a path goes to the deployment as a file, and the media type that a
// text file then declares.
func (b *bodyPreparation) staysFile(extraction policy.TextExtraction) func(path string) (string, bool) {
	attached := make(map[string]Attachment, len(b.request.files))
	for _, attachment := range b.request.files {
		attached[attachment.Path] = attachment
	}
	provider, deployment := b.selection.provider, *b.selection.deployment
	return func(path string) (string, bool) {
		attachment, found := attached[path]
		switch {
		case !found, extraction.Mode(attachment.extractable) == policy.TextExtractionAlways:
			return "", false
		case attachment.extractable.Family == filetype.Text:
			return textFileDeclaration(provider, deployment, attachment)
		default:
			return "", attachmentError(provider, deployment, attachment, routingSubject) == nil
		}
	}
}

// checkText refuses the log probabilities that a policy cannot allow and text outside ASCII.
func (b *bodyPreparation) checkText() error {
	// Log probabilities repeat the reply token by token, so they would give back what a
	// redaction of the response replaces.
	if b.redaction.ChangesResponse() && requestsLogProbs(b.fields) {
		return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "logprobs", Message: "Log probabilities are not available while a policy redacts responses. Remove 'logprobs'.",
			RefusedBy: b.opened.refusedBy(b.opened.Config.RedactionOrigin(redaction.PartsOf(redaction.PartResponse)))}
	}
	if config := b.value.Config; config == nil || config.Input == nil || !config.Input.ASCIIOnly {
		return nil
	}
	err := redaction.ValidateASCII(b.fields, b.surface)
	if errors.Is(err, redaction.ErrNonASCII) {
		return APIError{Code: "input_ascii_required", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "A policy blocked this request because its input has characters outside ASCII.",
			RefusedBy: b.value.refusedBy(b.value.Config.ASCIIOrigin())}
	}
	return b.redactionError(err)
}

// redactionError is the refusal for a request whose text a redaction refused or could not read, or nil.
func (b *bodyPreparation) redactionError(err error) error {
	if err == nil {
		return nil
	}
	return piiRedactionError(err, b.refusers)
}

// redact replaces what the pair's redactions match in the request, its identifiers and its labels.
func (b *bodyPreparation) redact() error {
	if b.redaction.ExportsKeep() {
		b.unredacted = maps.Clone(b.fields)
	}
	err := b.redactor.RedactRequestFields(b.fields, b.surface, b.expand)
	if err == nil {
		err = b.redactor.RedactIdentifiers(b.fields)
	}
	if err == nil {
		b.labels, b.labeled, err = b.request.storedMetadata(b.redactor, b.fields["metadata"])
	}
	return b.redactionError(err)
}

// addInstructions puts the policies' instructions in front of the system prompt, which no redaction changes, and admits
// the body in its final size.
func (b *bodyPreparation) addInstructions() error {
	for _, fields := range []map[string]json.RawMessage{b.fields, b.unredacted} {
		if b.instructions == "" || fields == nil {
			continue
		}
		if err := addInstructions(fields, b.request.route, b.selection.deployment.bridges(b.request.route), b.instructions); err != nil {
			return err
		}
	}
	b.restored, b.unredacted = b.redactor.Restorer(), changedFields(b.unredacted, b.fields)
	if b.request.reserveBody == nil {
		return nil
	}
	return b.request.reserve(fieldsBytes(b.fields), b.restored.Bytes()+fieldsBytes(b.unredacted))
}

// changedFields returns what has to change in one version of a request's fields to make the other, with nil for a field
// that the other has not, or nil when they are the same or there is no other.
func changedFields(other, one map[string]json.RawMessage) map[string]json.RawMessage {
	if other == nil {
		return nil
	}
	changed := map[string]json.RawMessage{}
	for name, value := range other {
		if !bytes.Equal(value, one[name]) {
			changed[name] = value
		}
	}
	for name := range one {
		if _, kept := other[name]; !kept {
			changed[name] = nil
		}
	}
	if len(changed) == 0 {
		return nil
	}
	return changed
}

// classify records what the redactions and the classifiers of the policy found, and the time that they took.
func (b *bodyPreparation) classify() error {
	b.summary, b.kept, b.textBytes = b.redactor.Summary(), b.redactor.Kept(), b.redactor.InputTextBytes()+len(b.instructions)
	if b.summary != nil {
		b.request.clock.Add(processing.Redaction, time.Duration(b.summary.DurationUS)*time.Microsecond)
	}
	var took time.Duration
	b.hidden, took = b.redactor.HiddenCharacters()
	b.request.clock.Add(processing.Classification, took)
	if slices.Contains(b.classifiers, policy.ClassifierLanguage) {
		b.language, took = b.request.inputLanguage()
		b.request.clock.Add(processing.Classification, took)
	}
	return nil
}

// decode reads the body as the request that the pair sends, with what it holds of the deployment's input.
func (b *bodyPreparation) decode() (err error) {
	b.estimate = withMediaHold(requestTokenEstimator(b.fields, b.beside, b.request.route, b.request.selections), b.files, b.request.providerState.Held != "")
	if b.request.route == RouteChat {
		if b.chat, err = typedChat(b.fields); err == nil && b.labeled {
			b.chat.ChatParameters.Metadata = b.labels
		}
	} else if b.responses, err = typedResponses(b.fields); err == nil {
		claudeBlocksFromOpenRouter(b.fields["input"], b.responses.Input.OpenAIResponsesRequestInputArray)
		if b.labeled {
			b.responses.ResponsesParameters.Metadata = b.labels
		}
	}
	if err != nil {
		// The body is valid JSON, so a value has a type that the request does not take.
		return invalidRequestField(b.request.route, b.fields)
	}
	return nil
}

type requestBodyVariant struct {
	exports    *exportconfig.Config
	screenings *screeningconfig.Config
	refusers   refusers
	fields     map[string]json.RawMessage
	// unredacted are the fields that an export keeps otherwise (ResolvedRequest.ExportBody).
	unredacted map[string]json.RawMessage
	chat       *openaiprovider.OpenAIChatRequest
	responses  *openaiprovider.OpenAIResponsesRequest
	estimate   func(routingSelection) (int, error)
	summary    *redaction.Summary
	// redaction and kept are those of a ResolvedRequest, and restored holds the values that the
	// request's restoring redactions replaced, which its reply gets back.
	redaction *redaction.Policy
	restored  *redaction.Restorer
	kept      bool
	textBytes int
	files     inputfiles.Stats
	// language and hidden are what the policy's classifiers found in the input.
	language string
	hidden   int
	// stay are the parameters of the request's configuration updates that stay in its input.
	stay updatedSettings
	// instructions is the text that the policies put in front of the request's system prompt.
	instructions string
}

// storedMetadata returns the metadata that labels the stored reply at its provider, when a redaction
// leaves some of it out. The request record and the reply keep the client's, from the request's
// fields.
func (v *requestVariants) storedMetadata(redactor *redaction.Redactor, raw json.RawMessage) (metadata *map[string]any, changed bool, err error) {
	if !v.providerState.Store {
		return nil, false, nil
	}
	kept, changed, err := redactor.RedactLabels("metadata", raw)
	if err != nil || len(kept) == 0 {
		return nil, changed, err
	}
	labels := make(map[string]any, len(kept))
	for name, value := range kept {
		labels[name] = value
	}
	return &labels, changed, nil
}

// requestsLogProbs reports whether a request asks for the log probabilities of its reply:
// logprobs or top_logprobs in either interface, or the Responses include value.
func requestsLogProbs(fields map[string]json.RawMessage) bool {
	var enabled bool
	if json.Unmarshal(fields["logprobs"], &enabled) == nil && enabled {
		return true
	}
	var top int
	if json.Unmarshal(fields["top_logprobs"], &top) == nil && top > 0 {
		return true
	}
	var include []string
	return json.Unmarshal(fields["include"], &include) == nil && slices.Contains(include, "message.output_text.logprobs")
}
