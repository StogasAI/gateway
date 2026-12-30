package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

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
	// policies and applied keep each policy once it is read, for every model of the request and group of its
	// deployments (groupPlanner).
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
	pdfTime    *time.Duration
	inputBytes int
	// clock adds up the time that the processing of each body takes.
	clock *processing.Clock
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
