package stogashttp

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// acceptPoliciesHeader names the policies that the caller accepts for the request, as hashes
// that the caller computes from the policies it reviewed. The caller holds the values, so nobody
// who can change a saved policy can also change what the caller accepts: a request whose
// policies are anything else reaches no provider and no export destination.
//
// Each member is one hash with the name of what it is. "chain" is a policy_versions_sha512,
// which names every policy of the request in order with the resource that holds it, and the
// request's policies must be one of the chains. "policy" is the hash of one policy, and every
// saved policy that applies must be one of them.
const acceptPoliciesHeader = "Stogas-Accept-Policies"

// maxAcceptedPolicies is the most policies that one request can have, so a caller can name each
// policy of the longest chain.
const maxAcceptedPolicies = policy.MaxSources

const (
	policyChainMismatchCode = "policy_chain_mismatch"
	policyNotAcceptedCode   = "policy_not_accepted"
)

// emptyPolicySHA512 is the hash of a resource that holds no policy. Such an entry adds nothing to
// a request, so a caller that names single policies does not have to name it.
var emptyPolicySHA512 = func() string {
	sum := sha512.Sum512([]byte("{}"))
	return hex.EncodeToString(sum[:])
}()

var errAcceptPoliciesHeader = catalog.APIError{
	Code: "invalid_request", StatusCode: http.StatusBadRequest, Type: "invalid_request_error",
	Message: fmt.Sprintf("Invalid %s header. Send it once, with 1 to %d entries separated by commas, each chain=<SHA-512> or policy=<SHA-512> in lowercase hexadecimal.", acceptPoliciesHeader, maxAcceptedPolicies),
}

// acceptedPolicies holds what the caller accepts. A kind without values accepts anything.
type acceptedPolicies struct {
	chains   []string
	policies []string
}

// readAcceptedPolicies reads the Stogas-Accept-Policies header.
func readAcceptedPolicies(header http.Header) (acceptedPolicies, error) {
	var accepted acceptedPolicies
	values := header.Values(acceptPoliciesHeader)
	if len(values) == 0 {
		return accepted, nil
	}
	members := strings.Split(values[0], ",")
	if len(values) > 1 || len(members) > maxAcceptedPolicies {
		return acceptedPolicies{}, errAcceptPoliciesHeader
	}
	for _, member := range members {
		kind, value, _ := strings.Cut(strings.TrimSpace(member), "=")
		if !isLowerHexSHA512(value) {
			return acceptedPolicies{}, errAcceptPoliciesHeader
		}
		switch kind {
		case "chain":
			accepted.chains = append(accepted.chains, value)
		case "policy":
			accepted.policies = append(accepted.policies, value)
		default:
			return acceptedPolicies{}, errAcceptPoliciesHeader
		}
	}
	return accepted, nil
}

func isLowerHexSHA512(value string) bool {
	if len(value) != 128 {
		return false
	}
	for _, c := range []byte(value) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// check refuses a pair whose policies the caller does not accept. Each kind that the caller sent
// must hold. A refusal names the hashes that apply and nothing else about the policies, which
// the caller may not be allowed to read.
func (a acceptedPolicies) check(versions *billing.LoggedPolicyVersions) error {
	var list billing.LoggedPolicyVersions
	if versions != nil {
		list = *versions
	}
	if len(a.chains) > 0 {
		if actual := list.SHA512(); !slices.Contains(a.chains, actual) {
			return policyRefusal(policyChainMismatchCode, "The policies of this request do not match any chain in %s. Their policy_versions_sha512 is %s.", acceptPoliciesHeader, actual)
		}
	}
	if len(a.policies) == 0 {
		return nil
	}
	var refused []string
	for _, version := range list {
		// The caller wrote the request's own policy, and an empty policy changes nothing.
		if version.Scope == policy.RequestScope || version.SHA512 == emptyPolicySHA512 ||
			slices.Contains(a.policies, version.SHA512) || slices.Contains(refused, version.SHA512) {
			continue
		}
		refused = append(refused, version.SHA512)
	}
	if len(refused) == 0 {
		return nil
	}
	return policyRefusal(policyNotAcceptedCode, "This request uses policies that are not in %s. Their SHA-512 hashes are %s.", acceptPoliciesHeader, strings.Join(refused, ", "))
}

func policyRefusal(code, format string, arguments ...any) error {
	return catalog.APIError{
		Code: code, StatusCode: http.StatusPreconditionFailed, Type: "invalid_request_error",
		Message: fmt.Sprintf(format, arguments...),
	}
}

func refusesPolicies(err error) bool {
	var refusal catalog.APIError
	return errors.As(err, &refusal) && (refusal.Code == policyChainMismatchCode || refusal.Code == policyNotAcceptedCode)
}
