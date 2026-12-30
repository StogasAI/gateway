package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type requestBodyVariant struct {
	exports    *exportconfig.Config
	screenings *screeningconfig.Config
	refusers   refusers
	fields     map[string]json.RawMessage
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

type requestPolicyResult struct {
	value RequestPolicy
	err   error
}
type credentialCandidate struct {
	provider schemas.ModelProvider
	index    int
}
type requestVariants struct {
	base          RequestPolicy
	load          func(schemas.ModelProvider, int) (RequestPolicy, error)
	requestPolicy *policy.Request
	// names are the names of the catalog that the request reads.
	names *policy.Names
	// policies and applied keep each policy once it is read, for every group of deployments (groupPlanner).
	policies    map[credentialCandidate]requestPolicyResult
	applied     map[*policy.Config]requestPolicyResult
	fields      map[string]json.RawMessage
	route       Route
	selections  []routingSelection
	reserveBody func(body, beside int) error
	// pause and readPDF are RequestInput.Pause and RequestInput.ReadPDF.
	pause   func() error
	readPDF func(func(context.Context)) error
	// pdfTime is the processor time that the PDFs of the request have left. Every pair reads
	// them again, one pair at a time, so the pairs share it.
	pdfTime    time.Duration
	inputBytes int
	// clock adds up the time that the plugins take on each body.
	clock *plugins.Clock
	// attachments are the request's attachments, where they can narrow the candidates.
	attachments []Attachment
	// files are its inline text files, Office files and PDFs, which stay files where a pair's
	// deployment reads them, unless the pair's policy always extracts them.
	files []Attachment
	// tools are the hosted tools that the request lists, lets the model call and lets reach its
	// content, whose data handling joins each candidate's.
	tools hostedToolUse
	// providerState is what the request keeps or reads in its provider account.
	providerState ProviderState
	// settingItems are the input items that the checks of the request do not see.
	settingItems settingItems
	// ciphertexts are what only the pair that wrote it reads (boundCiphertexts).
	ciphertexts []accountCiphertext
	// updates are the configuration updates of a Responses request.
	updates *configurationUpdates
	// params are what the request sets beside its prompt.
	params *requestParams
	// tier is the tier that the request's service_tier names (ResolvedRequest.RequestedTier).
	tier string
	// facts are what policies read about the request's tools and messages.
	facts *requestFacts
	// ruledOut are the deployments that the request's parameters or hosted tools ruled out.
	ruledOut []ruledOut
	// routedOut names the policies that ruled deployments out before the plan (routingQuery.routedOut).
	routedOut func() []billing.RefusedBy
	// inputLanguage finds the language of the client's newest user message that holds prose, which every
	// pair whose policy classifies languages records, and how long that took, once.
	inputLanguage func() (string, time.Duration)
}

// ruledOutError gives the error of the first deployment that the request's own content ruled
// out and that an available credential reaches, or nil when the credentials reach none.
func (v *requestVariants) ruledOutError(input RequestInput) error {
	for _, out := range v.ruledOut {
		if input.reaches(out.selection) {
			return out.err
		}
	}
	return nil
}

// orderSeed returns the value that the request's weighted orders draw from, which its policies'
// routing.affinity chooses, or nil where the input gives no seed. No credential's policy sets the
// affinity, so the saved policies above the credentials and the request's own decide it once.
func (v *requestVariants) orderSeed(seed func(conversation bool) uint64) func() uint64 {
	if seed == nil {
		return nil
	}
	return sync.OnceValue(func() uint64 {
		value := v.base
		// A request policy that its saved policies refuse fails the request when its first
		// pair reads the policy, so the draw keeps conversations together until then.
		config, err := v.applyRequest(value)
		return seed(err != nil || config.Config == nil || config.Config.Routing.Conversation())
	})
}

// applyRequest adds the request's own policy to one candidate's saved policies.
func (v *requestVariants) applyRequest(value RequestPolicy) (RequestPolicy, error) {
	if v.requestPolicy == nil {
		return value, nil
	}
	original := value.Config
	if applied, ok := v.applied[original]; ok {
		value.Config = applied.value.Config
		return value, applied.err
	}
	applied, err := policy.ApplyRequest(original, v.requestPolicy)
	if err == nil {
		err = v.requestPolicy.CheckNames(v.names)
	}
	switch {
	case errors.Is(err, policy.ErrRequestPolicyDenied):
		err = refusalBy(requestPolicyError(err), value.refusedBy(original.RequestOrigin(v.requestPolicy)))
	default:
		err = requestPolicyError(err)
	}
	value.Config = applied
	v.applied[original] = requestPolicyResult{value, err}
	return value, err
}

func (v *requestVariants) policyFor(provider schemas.ModelProvider, index int) (RequestPolicy, error) {
	key := credentialCandidate{provider, index}
	if v.load == nil {
		key = credentialCandidate{}
	}
	if result, ok := v.policies[key]; ok {
		return result.value, result.err
	}
	value := v.base
	var err error
	if v.load != nil {
		value, err = v.load(provider, index)
	}
	if err == nil {
		value, err = v.applyRequest(value)
	}
	v.policies[key] = requestPolicyResult{value, err}
	return value, err
}

// step lets other requests run before the next step of the preparation.
func (v *requestVariants) step() error {
	if v.pause == nil {
		return nil
	}
	return v.pause()
}

// reserve marks a failed reservation so the plan stops instead of preparing
// another pair.
func (v *requestVariants) reserve(body, beside int) error {
	if err := v.reserveBody(body, beside); err != nil {
		return capacityError{err}
	}
	return nil
}

// bodyFor prepares the request's body for a pair: its deployment, which decides which text files,
// Office files and PDFs stay files where extraction is auto, and its policy.
func (v *requestVariants) bodyFor(selection routingSelection, value RequestPolicy) (*requestBodyVariant, error) {
	surface := redaction.SurfaceChat
	if v.route == RouteResponses {
		surface = redaction.SurfaceResponses
	}
	return v.prepareBody(selection, value, surface)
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

func (v *requestVariants) prepareBody(selection routingSelection, value RequestPolicy, surface redaction.Surface) (*requestBodyVariant, error) {
	exports, err := value.Config.ExportConfig()
	if err != nil {
		return nil, requestPolicyError(err)
	}
	screenings, err := value.Config.ScreeningConfig()
	if err != nil {
		return nil, requestPolicyError(err)
	}
	compiled := value.RedactionPolicy
	extraction := value.Config.TextExtraction()
	// opened are the policies with the plugins that the request's keys open.
	opened := value
	if value.LoadActivePlugins != nil {
		active, err := value.LoadActivePlugins(value.Config)
		if sections := (*policy.SectionsError)(nil); errors.As(err, &sections) && sections.Scope != "" {
			err = refusalBy(err, value.refusedBy(sections.Origin, true))
		}
		if err != nil {
			return nil, err
		}
		compiled, opened.Config = active.Redaction, active.Config
		exports, screenings = active.Export, active.Screening
	} else if value.Config.Activated() {
		var err error
		compiled, err = policy.CompileRedaction(value.Config)
		if err != nil {
			return nil, requestPolicyError(err)
		}
	} else if value.LoadRedactionPolicy != nil {
		var err error
		compiled, err = value.LoadRedactionPolicy()
		if err == nil && compiled == nil {
			err = errors.New("the redaction policy is missing")
		}
		if err != nil {
			return nil, err
		}
	} else if compiled == nil && value.Config != nil {
		var err error
		compiled, err = policy.CompileRedaction(value.Config)
		if err != nil {
			return nil, requestPolicyError(err)
		}
	}
	if v.requestPolicy != nil && value.LoadActivePlugins == nil && !value.Config.Activated() {
		requestRedaction, err := v.requestPolicy.CompileRedaction()
		if err != nil {
			return nil, requestPolicyError(err)
		}
		compiled, err = redaction.CombinePolicies([]*redaction.Policy{compiled, requestRedaction})
		if err != nil {
			return nil, requestPolicyError(err)
		}
	}
	redactor := redaction.NewWithPolicy(compiled)
	classifiers := value.Config.Classification()
	if slices.Contains(classifiers, policy.ClassifierHiddenCharacters) {
		redactor.CountHidden()
	}
	fields := copyRawRequestData(selection.params.fields)
	var reserveExpansion func(int) error
	if v.reserveBody != nil {
		reserveExpansion = func(bytes int) error { return v.reserve(v.inputBytes, bytes) }
	}
	asciiOnly := value.Config != nil && value.Config.Input != nil && value.Config.Input.ASCIIOnly
	// check names the setting that reads all input text, as routing named it.
	check := value.Config.InputCheck()
	if check == "" && compiled.ChangesRequest() {
		check = "plugins.redaction"
	}
	options := inputfiles.Options{Reserve: reserveExpansion, ReadPDF: v.readPDF, PDFTime: &v.pdfTime}
	options.Extract = extraction.Extracts
	// A text file, Office file or PDF that the deployment reads stays a file, unless the policy
	// always extracts it or the check must read it. beside are the texts of the text files that
	// stay, for the token hold.
	var beside inputHoldStats
	if check == "" {
		attached := make(map[string]Attachment, len(v.files))
		for _, attachment := range v.files {
			attached[attachment.Path] = attachment
		}
		options.File = func(path string) (string, bool) {
			attachment, found := attached[path]
			switch {
			case !found, extraction.Mode(attachment.extractable) == policy.TextExtractionAlways:
				return "", false
			case attachment.extractable.Family == filetype.Text:
				return textFileDeclaration(selection.provider, *selection.deployment, attachment)
			default:
				return "", attachmentError(selection.provider, *selection.deployment, attachment, routingSubject) == nil
			}
		}
		options.Text = func(text string) { beside.TextFields = append(beside.TextFields, text) }
	}
	stay := v.updates.stay(selection, fields, check != "" || compiled.ReadsRequest() || exports != nil || screenings != nil || len(classifiers) > 0)
	if err := v.updates.refusal(stay); err != nil {
		return nil, err
	}
	v.updates.hold(stay, &beside)
	if value.Config.MediaTypes() != nil {
		options.Check = func(path string, mediaType inputfiles.MediaType) error {
			return value.mediaTypeRefusal(path, checkedMediaType(*selection.deployment, mediaType), nil)
		}
	}
	files, err := inputfiles.Process(fields, v.route == RouteResponses, options)
	v.clock.Add(plugins.TextExtraction, files.ExtractionTime)
	switch {
	case StopsPlan(err):
		return nil, err
	// Another pair would wait for the same readers, or miss the same reader.
	case errors.Is(err, inputfiles.ErrPDFBusy), errors.Is(err, inputfiles.ErrPDFUnavailable):
		return nil, capacityError{err}
	case err != nil:
		return nil, partRefusal(err)
	}
	if files.Opaque != "" && check != "" {
		refusal := PublicError(value.inputCheckRefusal(files.Opaque, check))
		if i := slices.IndexFunc(v.files, func(file Attachment) bool { return file.Path == files.Opaque }); i >= 0 {
			refusal.Message += textExtractionHint(v.files[i].extractable, extraction)
		}
		return nil, refusal
	}
	// Log probabilities repeat the reply token by token, so they would give back what a
	// redaction of the response replaces.
	if compiled.ChangesResponse() && requestsLogProbs(fields) {
		return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "logprobs", Message: "Log probabilities are unavailable while a policy redacts responses",
			RefusedBy: opened.refusedBy(opened.Config.RedactionOrigin(redaction.PartsOf(redaction.PartResponse)))}
	}
	refusers := opened.refusers()
	if asciiOnly {
		switch err := redaction.ValidateASCII(fields, surface); {
		case errors.Is(err, redaction.ErrNonASCII):
			return nil, APIError{Code: "input_ascii_required", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Policy requires ASCII input text",
				RefusedBy: value.refusedBy(value.Config.ASCIIOrigin())}
		case err != nil:
			return nil, piiRedactionError(err, refusers)
		}
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	if err := redactor.RedactRequestFields(fields, surface, reserveExpansion); err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	if err := redactor.RedactIdentifiers(fields); err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	metadata, relabeled, err := v.storedMetadata(redactor, fields["metadata"])
	if err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	instructions := opened.Config.Instructions()
	if instructions != "" {
		if err := addInstructions(fields, v.route, selection.deployment.bridges(v.route), instructions); err != nil {
			return nil, err
		}
	}
	size, restored := fieldsBytes(fields), redactor.Restorer()
	if v.reserveBody != nil {
		if err := v.reserve(size, restored.Bytes()); err != nil {
			return nil, err
		}
	}
	variant := &requestBodyVariant{exports: exports, screenings: screenings, refusers: refusers, fields: fields, summary: redactor.Summary(), textBytes: redactor.InputTextBytes() + len(instructions), stay: stay, instructions: instructions}
	variant.redaction, variant.restored, variant.kept = compiled, restored, redactor.Kept()
	variant.files = files
	if summary := variant.summary; summary != nil {
		v.clock.Add(plugins.Redaction, time.Duration(summary.DurationUS)*time.Microsecond)
	}
	var took time.Duration
	variant.hidden, took = redactor.HiddenCharacters()
	v.clock.Add(plugins.Classification, took)
	if slices.Contains(classifiers, policy.ClassifierLanguage) {
		variant.language, took = v.inputLanguage()
		v.clock.Add(plugins.Classification, took)
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	variant.estimate = withMediaHold(requestTokenEstimator(fields, beside, v.route, v.selections), files, v.providerState.Held != "")
	if v.route == RouteChat {
		if variant.chat, err = typedChat(fields); err == nil && relabeled {
			variant.chat.ChatParameters.Metadata = metadata
		}
	} else if variant.responses, err = typedResponses(fields); err == nil {
		claudeBlocksFromOpenRouter(fields["input"], variant.responses.Input.OpenAIResponsesRequestInputArray)
		if relabeled {
			variant.responses.ResponsesParameters.Metadata = metadata
		}
	}
	if err != nil {
		// The body is valid JSON, so a value has a type that the request does not take.
		return nil, invalidRequestField(v.route, fields)
	}
	return variant, nil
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
