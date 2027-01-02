package catalog

import (
	"context"
	"encoding/json"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

type RequestInput struct {
	now time.Time
	// state is the catalog state in effect at now, which every step reads, whatever is installed
	// meanwhile.
	state        *snapshot
	policyBudget *policy.CELBudget
	// clock adds up the time that the processing of the request's content takes, for every pair.
	clock *processing.Clock
	// simulated marks the plan of a simulation (SimulateRouting).
	simulated bool
	// messages marks a request on Anthropic's Messages API, which planning reads in its Responses
	// form, and messagesContext holds what core's conversion of it keeps on its context
	// (messagesToResponses).
	messages        bool
	messagesContext map[any]any
	// Classifier marks a request of the gateway's own that has a model classify another one, to which only a part of its
	// policies applies (policy.Config.ForClassifier).
	Classifier bool
	// standardOnly marks a Messages request that sends service_tier standard_only (StandardOnly).
	standardOnly bool
	// responseHealing marks a request that turns on the response-healing plugin.
	responseHealing bool
	// obfuscation is what the request says about the padding of its stream (takeObfuscation).
	obfuscation *bool
	// AnthropicBeta holds the anthropic-beta values of a Messages request (Betas).
	AnthropicBeta []string
	// unvetted is what else the request holds that the gateway does not know.
	unvetted unvetted
	Body     []byte
	// Fields, when supplied, must come from DecodeRequestBody for this Body. The Messages route
	// replaces both with the request's Responses form.
	Fields map[string]json.RawMessage
	// bodyBytes is the size of the body that the client sent.
	bodyBytes int
	Path      string
	// Arrival is how the request reached the gateway and proved its key.
	Arrival policy.Arrival
	Policy  *policy.Config
	// PolicyVersions names the resources of Policy (RequestPolicy.Versions).
	PolicyVersions      *billing.PolicyVersions
	RedactionPolicy     *redaction.Policy
	LoadRedactionPolicy func() (*redaction.Policy, error)
	CredentialPolicy    func(schemas.ModelProvider, int) (RequestPolicy, error)
	// AvailableCredentials lists eligible assignment indexes in preference order.
	// Nil leaves provider eligibility to the caller; an empty map denies all.
	AvailableCredentials map[string][]int
	// OrderSeed gives the value that the request's weighted orders follow, which the same request
	// always gets: random() in a routing sort and a balanced credential list. conversation is
	// whether the request's policies keep the requests of one conversation together
	// (routing.affinity). Nil, as in a simulation, orders random() by weight.
	OrderSeed func(conversation bool) uint64
	// OrderCredentials orders the available indexes of a provider, which a balanced list ranks by
	// the request's seed. Nil keeps the preference order.
	OrderCredentials func(provider schemas.ModelProvider, indexes []int, seed func() uint64) []int
	// CredentialTarget reads a credential's cached target metadata without secrets: whether its
	// target serves the deployment, and the place where the target keeps data at rest when it
	// states one, as an Azure resource keeps it in its geography, or "". That place narrows the
	// deployment's storage for the pair. Nil serves every deployment from the deployment's own
	// places.
	CredentialTarget func(schemas.ModelProvider, int, Deployment) (storage string, serves bool)
	// CredentialAccount gives the tag of the provider account that a credential reaches for a deployment,
	// to which the gateway binds what only that account reads (BindCiphertext). Nil leaves the account to
	// the checks of each pair.
	CredentialAccount func(schemas.ModelProvider, int, Deployment) string
	// CredentialAccess gives the models that a credential's owner says its account can call, or
	// nil for every model. A credential serves no deployment that its access leaves out, as it
	// serves none outside its target. Nil means that no credential states an access.
	CredentialAccess func(schemas.ModelProvider, int) *policy.NodeLists
	// CredentialClass numbers the class of a credential. Credentials of one class have the same
	// kind, account options, encryption key and policy, and the same target where the provider has
	// no holders, so the first ones of a class show what the others could do. Nil puts each in a
	// class of its own.
	CredentialClass func(schemas.ModelProvider, int) int
	// CredentialHolders lists the only credentials whose targets can serve a deployment, for a
	// provider whose accounts hold deployments of their own, and reports false for any other. Nil
	// asks CredentialTarget about every credential.
	CredentialHolders func(schemas.ModelProvider, Deployment) (holders []billing.CredentialHolder, only bool)
	// CredentialKind gives a credential's kind, which policies read as credential.kind:
	// CredentialManaged for Stogas's own, or stored or encrypted for a customer's own. Routing
	// pairs each credential only with the deployments that Stogas serves with its kind, and only a
	// customer's own reads provider file IDs, so a request that sends one skips the other pairs.
	// Nil counts every credential as a customer's stored one.
	CredentialKind func(schemas.ModelProvider, int) string
	// CredentialOptions gives the account options that a credential holds for requests to a
	// deployment. Nil means that no credential holds an option that changes a fact, and leaves
	// the options that a deployment requires to the caller.
	CredentialOptions    func(schemas.ModelProvider, int, Deployment) []string
	CompileRequestPolicy func([]byte) (*policy.Request, error)
	// CheckCandidate prepares local credential prerequisites after metadata
	// routing. An explicit fallback allowance permits another candidate only for
	// non-cryptographic failures. Invalid encryption keys or content are terminal.
	// It runs before any redaction or tokenization and must not place a hold.
	CheckCandidate func(schemas.ModelProvider, int, Deployment) error
	// PairWaits refuses a planned pair whose earlier calls failed, with the cause of their
	// failure, for a request whose policies wait this long for a call. The plan asks only while
	// another pair remains, and the refusal uses the pair's place, so the request's last pair still
	// gets its call.
	PairWaits func(schemas.ModelProvider, int, Deployment, CallWaits) (FailureCause, error)
	// PairSkipped receives, in order, each failure of a planned pair before
	// its call: a credential check or preparation that refused it, or its
	// earlier calls. The caller ranks these with its calls' failures.
	PairSkipped func(schemas.ModelProvider, int, Deployment, error)
	// Prefers reports whether a caller does better to get err than kept, an
	// earlier pair's failure. Nil prefers an error whose wait ends sooner.
	Prefers func(err, kept error) bool
	// CheckRoots receives pairs before any is prepared and fails, naming the
	// labels, when one needs a root the request did not send. Planning leaves
	// out each pair that lacks one, and then passes it every pair that the
	// request may try, with plan set. Only that check covers the whole plan;
	// planning that fails earlier never makes it.
	CheckRoots func(pairs []PlannedPair, plan bool) error
	// ReserveBody accounts for a body of so many bytes before it is decoded, and for the bytes that
	// stand beside it, such as the text of a file that it holds and the values that a redaction
	// keeps for the reply. Each call replaces the last one's amounts.
	ReserveBody func(body, beside int) error
	// Pause lets other requests run between two steps of the preparation, where it holds no lock.
	// Its error, such as that the caller left, ends the request. Nil never pauses.
	Pause func() error
	// ReadPDF calls read, which waits for a separate program to read a PDF, once the gateway has
	// room for one more. Its error ends the request. Nil calls read at once.
	ReadPDF func(read func(context.Context)) error
}

// CallWaits are how long the policies of a pair wait for a call of it: for its first output, and for
// the start of its stream while another pair is left, which is zero where it may start at any time
// before that output.
type CallWaits struct{ Output, Start time.Duration }

func callWaits(config *policy.Config, stream bool) CallWaits {
	if config == nil {
		return CallWaits{Output: (*policy.Timeouts)(nil).FirstOutput()}
	}
	waits := CallWaits{Output: config.Timeouts.FirstOutput()}
	if start := config.Routing.FallbackAfter(); stream && start < waits.Output {
		waits.Start = start
	}
	return waits
}

// PlannedPair is a deployment and credential pair the request may try, with
// its activated policy.
type PlannedPair struct {
	Provider   schemas.ModelProvider
	Credential int
	Policy     *policy.Config
}
