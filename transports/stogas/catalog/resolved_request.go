package catalog

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

type ResolvedRequest struct {
	policyBodyBytes int
	policyTime      time.Time
	policyBudget    *policy.CELBudget
	// policyModel lists the terms of the request's model field, as request.model reads them.
	policyModel []string
	// policyFacts are what policies read about the request's tools and messages.
	policyFacts *requestFacts
	// policyArrival is how the request arrived, or nil for a candidate without a request.
	policyArrival *policy.Arrival
	Route         Route
	// Messages marks a request on Anthropic's Messages API, which the gateway checks in its
	// Responses form: Route is RouteResponses, and policies and records name the interface
	// messages (Interface).
	Messages bool
	// ResponseHealing marks a request that asks the gateway to repair the JSON text of a whole
	// reply (takeRequestPlugins).
	ResponseHealing bool
	// messagesContext holds what core's conversion of a Messages request keeps on its context to
	// write the client's thinking, effort and tools back into each hosting's body. ToBifrost gives
	// it to each provider call.
	messagesContext map[any]any
	// AnthropicBeta holds the anthropic-beta values of a Messages request.
	AnthropicBeta []string
	// StandardOnly marks a Messages request that sends service_tier standard_only, which keeps
	// Claude off a Priority Tier commitment of the account that a Standard request runs on first.
	StandardOnly    bool
	RequestType     schemas.RequestType
	Provider        schemas.ModelProvider
	CredentialIndex int
	Model           string
	// Deployment is the catalog's deployment with its storage in the place where the pair's
	// credential target keeps data at rest (RequestInput.CredentialTarget).
	Deployment   Deployment
	ExportConfig *exportconfig.Config
	// Redaction is what the policies redact, and RedactionKept says that the request, as an export keeps it
	// (ExportBody), still holds a match of it (redaction.Redactor.Kept).
	Redaction     *redaction.Policy
	RedactionKept bool
	// ScreeningConfig names the services that must allow the request before the pair's provider gets
	// it, and its response before the client does.
	ScreeningConfig *screeningconfig.Config

	// The catalog model that Model named before SetWireModel bound a customer's deployment.
	reportedModel string
	// accountTag names the provider account that the pair's credential reaches (SetAccountTag).
	accountTag string
	// boundArguments are the ciphertexts that BindArguments bound in the calls of the reply.
	boundArguments []string
	// tools are the hosted tools that the request lists, lets the model call and lets reach its
	// content.
	tools hostedToolUse
	// clientCalls reports whether the request's input holds a call of a function or a custom tool.
	clientCalls bool
	// accountOptions are the account options of the pair's credential that apply to the deployment.
	accountOptions []string
	// credentialKind is the kind of the pair's credential (RequestInput.CredentialKind).
	credentialKind string
	// checked reports that a policy must read all that the request says (policy.Config.RequestCheck).
	checked bool
	// providerState is what the request keeps or reads in its provider account.
	providerState ProviderState
	// requestedTier is the tier that the request's service_tier names, or empty when the request
	// leaves the tier to the model. Fast and Ultrafast run lower where a route lacks them
	// (servingTiers), so the deployment can name another tier.
	requestedTier string
	// params are what the request sets beside its prompt, or nil where no request is served, and dropped those that
	// the deployment serves it without (DroppedParams).
	params  *requestParams
	dropped []string
	// capped are the parameters that a policy's cap lowered (CappedParams), and instructions the text that the
	// policies put in front of the request's system prompt.
	capped       []string
	instructions string

	chat             *openaiprovider.OpenAIChatRequest
	inputTokens      int
	inputTextBytes   *int
	inputFiles       inputfiles.Stats
	outputTokenLimit int
	pricing          requestPricingContext
	redactionSummary *redaction.Summary
	restored         *redaction.Restorer
	// unredacted are the fields of the request that its export keeps otherwise than its provider gets them, with nil
	// for one that the export leaves out (ExportBody).
	unredacted map[string]json.RawMessage
	// classifiers are the classifiers that the pair's policy runs, and inputLanguage and
	// inputHidden what they found in the input.
	classifiers   []string
	inputLanguage string
	inputHidden   int
	// modelClassifiers are the models that the pair's policy asks to classify the request.
	modelClassifiers []*policy.ModelClassifier
	// clock adds up the time that the processing of the request's content takes, which every pair shares.
	clock     *processing.Clock
	responses *openaiprovider.OpenAIResponsesRequest
	// settingItems are the input items that the checks of the request do not see.
	settingItems settingItems
	// updates are the configuration updates of a Responses request, and ownSettings the settings that
	// its provider gets at the top where it gets the updates in the input.
	updates     *configurationUpdates
	ownSettings *ownSettings
	// wireBody is the body of a bridged request on the interface that its provider takes, and wire
	// is the request as its provider gets it, which alone is translated. Translate makes both.
	wireBody   map[string]json.RawMessage
	wire       *ResolvedRequest
	translated bool
	// clientTools holds what a Responses request's tools became on Chat Completions (ClientTools).
	clientTools *schemas.BifrostResponsesRequest
	// policy is the candidate's activated policy, and refusers its settings that can refuse the content
	// of the request or its reply.
	policy         RequestPolicy
	refusers       refusers
	activeLimits   []policy.LimitMatch
	retries        int
	policyTimeouts *policy.Timeouts
	waits          CallWaits
	pacing         policy.Pacing
	// padding is the mode that the policies set, and obfuscation what the request says about the padding
	// of its stream.
	padding       string
	obfuscation   *bool
	promptCaching string
	metadata      policy.PolicyMetadata
	plan          *requestPlan
	// reportOnlyRules are the report-only rules of the candidate's policies that would have removed
	// it, and reportOnlyFailures those of them whose expression failed.
	reportOnlyRules, reportOnlyFailures []reportOnlyRule
}

// CredentialManaged is the kind of Stogas's own credentials, and CredentialStored the kind of a
// customer's own credential that Stogas stores. A customer's credential can also be encrypted with
// the customer's encryption key.
const (
	CredentialManaged = "managed"
	CredentialStored  = "stored"
)

// Inference retains the names of the selected limits, not the source graph, redaction
// dictionaries or unused credential policies that were needed for selection.
func (r *ResolvedRequest) retainPolicyDecision(config *policy.Config) {
	r.waits = callWaits(config, r.Streams())
	if config != nil {
		r.activeLimits = append([]policy.LimitMatch(nil), config.ActiveLimits...)
		r.policyTimeouts = config.Timeouts
		r.pacing = config.Pacing()
		r.padding = config.Padding()
		r.retries = config.Routing.Retries
		r.promptCaching = config.PromptCaching()
		r.classifiers, r.modelClassifiers = config.Classification(), config.ModelClassifiers()
		r.metadata = config.PolicyMetadata()
	}
}

func (r *ResolvedRequest) retainVariant(variant *requestBodyVariant, config *policy.Config, input RequestInput) {
	textBytes := variant.textBytes
	r.inputTextBytes = &textBytes
	r.inputFiles = variant.files
	r.redactionSummary = variant.summary
	r.Redaction, r.restored, r.unredacted = variant.redaction, variant.restored, variant.unredacted
	r.RedactionKept = variant.kept || variant.unredacted != nil
	r.instructions = variant.instructions
	r.inputLanguage, r.inputHidden = variant.language, variant.hidden
	r.clock = input.clock
	r.ExportConfig, r.ScreeningConfig, r.refusers = variant.exports, variant.screenings, variant.refusers
	r.retainPolicyDecision(config)
	r.policyTime, r.policyBudget = input.now, input.policyBudget
	r.policyBodyBytes = input.bodyBytes
	r.Messages, r.messagesContext, r.AnthropicBeta = input.messages, input.messagesContext, input.AnthropicBeta
	r.StandardOnly = input.standardOnly
	r.ResponseHealing = input.responseHealing
	r.obfuscation = input.obfuscation
}

// Interface is the interface that the client called, as policies and records name it.
func (r *ResolvedRequest) Interface() string {
	switch {
	case r == nil:
		return ""
	case r.Messages:
		return RouteMessages.Interface()
	}
	return r.Route.Interface()
}

func (r *ResolvedRequest) CatalogIdentity() Identity {
	if r == nil || r.Deployment.snapshot == nil {
		return Identity{}
	}
	return r.Deployment.snapshot.identity
}

// RecordedMetadata is the metadata of the request's record: what the request sent, and what its policies add
// and replace.
func (r *ResolvedRequest) RecordedMetadata(sent map[string]string) map[string]string {
	return r.metadata.Record(sent)
}

// AccountOptions lists, in the provider's order, the account options of the pair's credential
// that apply to the deployment.
func (r *ResolvedRequest) AccountOptions() []string {
	if r == nil {
		return nil
	}
	return r.accountOptions
}

// RequestedTier is the tier that the request's service_tier names, or "" when the request leaves
// the tier to the model.
func (r *ResolvedRequest) RequestedTier() string {
	if r == nil {
		return ""
	}
	return r.requestedTier
}

// ProviderState is what the request keeps or reads in its provider account.
func (r *ResolvedRequest) ProviderState() ProviderState {
	if r == nil {
		return ProviderState{}
	}
	return r.providerState
}

// ActiveLimits names the limits that count the request because its candidate matches them.
// Source indexes refer to the selected credential's immutable policy snapshot.
func (r *ResolvedRequest) ActiveLimits() []policy.LimitMatch {
	if r == nil {
		return nil
	}
	return r.activeLimits
}

// RefusedBy names the first of the pair's policies that holds one of the settings that
// refused the content of the request or its reply (policy.RefusingSetting).
func (r *ResolvedRequest) RefusedBy(settings ...[64]byte) billing.RefusedBy {
	if r == nil {
		return billing.RefusedBy{}
	}
	return r.refusers.first(settings...)
}

// Pacing returns how the request's policies pace its stream.
func (r *ResolvedRequest) Pacing() policy.Pacing {
	if r == nil {
		return policy.Pacing{}
	}
	return r.pacing
}

// PadsCall reports whether the gateway pads the body of a call to a provider.
func (r *ResolvedRequest) PadsCall() bool { return r == nil || r.padding != policy.PaddingOff }

// PadsReply reports whether the gateway pads the reply. What a request says about its own stream goes
// before the policies, unless one of them sets padding on. A paced stream and an encrypted session are
// padded in any case.
func (r *ResolvedRequest) PadsReply() bool {
	if r != nil && r.obfuscation != nil && r.padding != policy.PaddingOn {
		return *r.obfuscation
	}
	return r.PadsCall()
}

func (r *ResolvedRequest) RequestTimeouts() *policy.Timeouts {
	if r == nil {
		return nil
	}
	return r.policyTimeouts
}

// CallWaits is how long the pair's policies wait for a call of it.
func (r *ResolvedRequest) CallWaits() CallWaits {
	if r == nil {
		return callWaits(nil, false)
	}
	return r.waits
}

// Streams reports whether the client gets its reply as a stream.
func (r *ResolvedRequest) Streams() bool {
	return r.RequestType == schemas.ChatCompletionStreamRequest || r.RequestType == schemas.ResponsesStreamRequest
}

// Retries is how many more times this pair may be called after a failure
// another call can fix.
func (r *ResolvedRequest) Retries() int {
	if r == nil {
		return 0
	}
	return r.retries
}

// EstimatedInputTokens is what the prompt holds, at most the deployment's input limit: an estimate
// taken after redaction and before the request is prepared for its provider. Opaque reasoning
// counts a token for each byte.
func (r *ResolvedRequest) EstimatedInputTokens() int {
	if r == nil {
		return 0
	}
	return r.inputTokens
}

// InputTextBytes is decoded UTF-8 request text after redaction and before
// provider conversion. It excludes framing and opaque reasoning replay.
func (r *ResolvedRequest) InputTextBytes() (int, bool) {
	if r == nil || r.inputTextBytes == nil {
		return 0, false
	}
	return *r.inputTextBytes, true
}

func (r *ResolvedRequest) InputFiles() inputfiles.Stats {
	if r == nil {
		return inputfiles.Stats{}
	}
	return r.inputFiles
}

func (r *ResolvedRequest) StructuredPIIRedactionSummary() *redaction.Summary {
	if r == nil {
		return nil
	}
	return r.redactionSummary
}

// ReplyRedactor returns the redactor of the response that answers the request, or nil when no
// policy changes it: the request's redactions restore no value and none reads responses. It leaves
// ciphertext in the arguments of a call as it is, because the agent that it is for would lose its
// message, and its provider account alone reads it.
func (r *ResolvedRequest) ReplyRedactor() *redaction.Redactor {
	if r == nil {
		return nil
	}
	redactor := redaction.NewReply(r.Redaction, r.restored)
	redactor.LeaveSealed(func(text []byte) bool {
		return len(r.boundArguments) > 0 && slices.Contains(r.boundArguments, string(text))
	})
	return redactor
}

// Classifiers are the classifiers that the pair's policy runs, sorted.
func (r *ResolvedRequest) Classifiers() []string {
	if r == nil {
		return nil
	}
	return r.classifiers
}

// InputClassification returns what the classifiers found in the input: the language of the
// newest user message that holds prose, or "" without one, and the hidden characters of the
// input text, with the time that the classifiers took on the input. The hidden characters are
// counted in the scan of the request's text that every request runs.
func (r *ResolvedRequest) InputClassification() (language string, hidden int) {
	if r == nil {
		return "", 0
	}
	return r.inputLanguage, r.inputHidden
}

// ModelClassifiers are the models that the pair's policy asks to classify the request, in the order in which their
// answers count.
func (r *ResolvedRequest) ModelClassifiers() []*policy.ModelClassifier {
	if r == nil {
		return nil
	}
	return r.modelClassifiers
}

// ClassifiedMetadata is the metadata of the request's record with the answers of models that classified it
// (policy.PolicyMetadata.Classify).
func (r *ResolvedRequest) ClassifiedMetadata(recorded map[string]string, answers []map[string]string) map[string]string {
	return r.metadata.Classify(recorded, answers)
}

// ProcessingClock adds up the time that the processing of the request's content takes, for every pair.
func (r *ResolvedRequest) ProcessingClock() *processing.Clock {
	if r == nil {
		return nil
	}
	return r.clock
}

func (r *ResolvedRequest) RawBody() map[string]json.RawMessage {
	if r == nil {
		return nil
	}
	return r.pricing.RawBody
}

// ExportBody returns the fields of the request as its export keeps them: as the provider gets them, but with the
// text that a redaction replaced and lets exports keep (redaction.Options.ExportsKeep).
func (r *ResolvedRequest) ExportBody() map[string]json.RawMessage {
	body := r.RawBody()
	if r == nil || r.unredacted == nil {
		return body
	}
	body = maps.Clone(body)
	for name, value := range r.unredacted {
		if body[name] = value; value == nil {
			delete(body, name)
		}
	}
	return body
}

// ExportValues are the values that the request's redactions restore, for an export whose request holds text that one
// of them replaced, or nil.
func (r *ResolvedRequest) ExportValues() *redaction.Restorer {
	if r == nil || r.unredacted == nil {
		return nil
	}
	return r.restored.ForExports()
}

// ReleaseInput drops the request's input once its provider body is final. What reads the reply and
// settles the request keeps copies of the other fields, which no longer refer to the client's body.
// The plan keeps that body for the pairs that may follow (ReleasePlan).
func (r *ResolvedRequest) ReleaseInput() {
	if r == nil {
		return
	}
	r.chat, r.responses, r.ownSettings, r.params, r.unredacted = nil, nil, nil, nil, nil
	r.pricing, r.updates = r.pricing.withoutInput(), r.updates.withoutItems()
	// Only a reply of Claude's holds the results of calls that the input left waiting. The first
	// call reads them and lets go of the input.
	if r.tools.waiting != nil && r.UsesClaudeWire() {
		r.tools.waiting()
	} else {
		r.tools.waiting = nil
	}
	if r.wire != nil {
		r.wireBody = cloneParameters(r.wireBody)
		r.wire = r.wireView()
	}
}

// KeptJSON is the size of the JSON that the request keeps after ReleaseInput, and the number of the
// values that it keeps apart and of the objects among them: the fields of the client's request and
// of the one that its provider takes, without the input, with each tool's own fields, the format that
// a configuration update replaced, and the typed parameters that the provider's call keeps, without
// the tools.
func (r *ResolvedRequest) KeptJSON() (bytes, values, objects int) {
	decoded := func(value []byte) {
		inside, maps := rawjson.Values(value)
		bytes, values, objects = bytes+len(value), values+inside, objects+maps
	}
	// The smallest map of Go takes more than the fields of a small tool.
	split := func(tools []map[string]json.RawMessage) {
		for _, tool := range tools {
			values += 2 + len(tool)
		}
	}
	sent := r.pricing.RawBody
	bytes, values = fieldsBytes(sent), len(sent)
	split(r.pricing.RawTools)
	for _, tool := range r.pricing.LoadedTools {
		bytes += fieldsBytes(tool)
	}
	split(r.pricing.LoadedTools)
	if r.wire != nil {
		sent = r.wireBody
		bytes, values = bytes+fieldsBytes(sent), values+len(sent)
		split(r.wire.RawTools())
	}
	for name, value := range sent {
		if name != "tools" {
			decoded(value)
		}
	}
	if r.updates != nil {
		decoded(r.updates.ownFormat)
	}
	return bytes, values, objects
}

// RestoredBytes is the memory of the values that go back into the request's reply.
func (r *ResolvedRequest) RestoredBytes() int { return r.restored.Bytes() }

// PlanBytes is the memory of the JSON that the request's plan keeps for the pairs that may follow.
// The fields of a Messages request are not parts of its body, but have buffers of their own, which
// can be longer than what they hold. The models of a request share a field that none of them
// changed.
func (r *ResolvedRequest) PlanBytes() (bytes int) {
	if r == nil || r.plan == nil {
		return 0
	}
	counted := map[*byte]bool{}
	count := func(variants *requestVariants) {
		for _, value := range variants.fields {
			if len(value) > 0 && !counted[&value[0]] {
				counted[&value[0]] = true
				bytes += cap(value)
			}
		}
	}
	count(r.plan.variants)
	for _, choice := range r.plan.choices {
		if choice.variants != r.plan.variants {
			count(choice.variants)
		}
	}
	return bytes
}
