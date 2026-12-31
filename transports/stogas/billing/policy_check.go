package billing

import (
	"strings"
	"time"
)

const (
	policyCheckGrantPrefix      = "stogas_policy_check_v1."
	policyCheckGrantAudience    = "stogas-policy-check"
	policyCheckGrantScope       = "policy-check"
	policyCheckGrantMaxLifetime = 5 * time.Minute
)

var ErrPolicyCheckGrant = &RequestError{"invalid_check_grant", "The policy check grant is invalid or expired. Run the check again.", 401}

// PolicyCheckGrant names the member and organization that Control let check policy text. A
// member's check needs no API key: it reads nothing that the request does not send, and opens
// only the envelopes whose keys the request sends, as the organization's.
type PolicyCheckGrant struct {
	ActorUserID    string
	OrganizationID string
}

type policyCheckGrantClaims struct {
	tokenTerms
	Organization string `json:"org"`
	Subject      string `json:"sub"`
}

func IsPolicyCheckGrant(raw string) bool {
	return strings.HasPrefix(raw, policyCheckGrantPrefix)
}

func parsePolicyCheckGrant(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*PolicyCheckGrant, error) {
	token, ok := strings.CutPrefix(raw, policyCheckGrantPrefix)
	if !ok {
		return nil, ErrPolicyCheckGrant
	}
	claims, err := readToken[policyCheckGrantClaims](publicKey, token, turn, ErrPolicyCheckGrant)
	if err != nil {
		return nil, err
	}
	if !claims.hold(policyCheckGrantAudience, policyCheckGrantMaxLifetime, now) || claims.Scope != policyCheckGrantScope ||
		!isUUID(claims.Subject) || !isUUID(claims.Organization) {
		return nil, ErrPolicyCheckGrant
	}
	return &PolicyCheckGrant{ActorUserID: claims.Subject, OrganizationID: claims.Organization}, nil
}

// ParsePolicyCheckGrant verifies a grant and admits its check, which counts against the member in
// the organization at the organization's rate, as each grant that Control signs for them does.
func (s *Service) ParsePolicyCheckGrant(raw string, turn Turn) (*PolicyCheckGrant, error) {
	if s == nil {
		return nil, ErrPolicyCheckGrant
	}
	now := time.Now()
	grant, err := parsePolicyCheckGrant(raw, s.inferenceTokenPublicKey, turn, now)
	if err != nil {
		return nil, err
	}
	return grant, s.admitCredential(grant.admissionKey(), grant.OrganizationID, now)
}

func (g *PolicyCheckGrant) admissionKey() string {
	return "policy-check:" + g.ActorUserID + ":" + g.OrganizationID
}
