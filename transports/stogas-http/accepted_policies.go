package stogashttp

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// policyVersionsHeader names the policy lists that the caller accepts for the request, each by
// the policy_versions_sha512 that a receipt signs. The caller holds the values, so nobody who
// can change a saved policy can also change what the caller accepts: a request whose policies
// are any other list reaches no provider and no export destination.
const policyVersionsHeader = "Stogas-Policy-Versions"

// maxAcceptedPolicyVersions covers the lists of a key whose credentials have policies of their
// own, and the old and the new list while a policy change rolls out.
const maxAcceptedPolicyVersions = 16

const policyVersionsMismatchCode = "policy_versions_mismatch"

var errPolicyVersionsHeader = catalog.APIError{
	Code: "invalid_request", StatusCode: http.StatusBadRequest, Type: "invalid_request_error",
	Message: fmt.Sprintf("Send %s once, as 1 to %d policy_versions_sha512 values separated by commas", policyVersionsHeader, maxAcceptedPolicyVersions),
}

// acceptedPolicyVersions reads the Stogas-Policy-Versions header.
func acceptedPolicyVersions(header http.Header) ([]string, error) {
	values := header.Values(policyVersionsHeader)
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > 1 {
		return nil, errPolicyVersionsHeader
	}
	accepted := strings.Split(values[0], ",")
	if len(accepted) > maxAcceptedPolicyVersions {
		return nil, errPolicyVersionsHeader
	}
	for i, value := range accepted {
		accepted[i] = strings.TrimSpace(value)
		if !isLowerHexSHA512(accepted[i]) {
			return nil, errPolicyVersionsHeader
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

// checkPolicyVersions refuses a pair whose policies are not a list that the caller accepts. The
// refusal names the pair's list, which the caller's own receipts would show.
func checkPolicyVersions(accepted []string, versions *billing.LoggedPolicyVersions) error {
	if len(accepted) == 0 {
		return nil
	}
	var list billing.LoggedPolicyVersions
	if versions != nil {
		list = *versions
	}
	actual := list.SHA512()
	if slices.Contains(accepted, actual) {
		return nil
	}
	return catalog.APIError{
		Code: policyVersionsMismatchCode, StatusCode: http.StatusPreconditionFailed, Type: "invalid_request_error",
		Message: fmt.Sprintf("The policies that apply to this request are not a list that %s names. Their policy_versions_sha512 is %s.", policyVersionsHeader, actual),
	}
}

func refusesPolicyVersions(err error) bool {
	var refusal catalog.APIError
	return errors.As(err, &refusal) && refusal.Code == policyVersionsMismatchCode
}
