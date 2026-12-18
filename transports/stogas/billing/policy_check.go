package billing

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	policyCheckGrantPrefix      = "stogas_policy_check_v1."
	policyCheckGrantAudience    = "stogas-policy-check"
	policyCheckGrantScope       = "policy-check"
	policyCheckGrantMaxLifetime = 5 * time.Minute
	pluginTestGrantPrefix       = "stogas_plugin_test_v1."
	pluginTestGrantAudience     = "stogas-plugin-test"
	pluginTestGrantScope        = "plugin-test"
)

// A gateway tests an organization's export destinations and screening services
// at up to one test every six seconds, five at once, so that a member who
// corrects one can try again at once while nobody makes gateways send to
// addresses of their choice at a useful rate. Control limits how many grants
// each member gets as well.
var pluginTestLimit = localRequestLimit{ratePerSecond: 1.0 / 6, burst: 5}

var ErrPolicyCheckGrant = &RequestError{"invalid_check_grant", "The policy check grant is invalid or expired. Run the check again.", 401}

// PolicyCheckGrant names the member and organization that Control let check policy text. A
// member's check needs no API key: it reads nothing that the request does not send, and opens
// only the envelopes whose keys the request sends, as the organization's.
type PolicyCheckGrant struct {
	ActorUserID    string
	OrganizationID string
}

type policyCheckGrantClaims struct {
	Audience     string `json:"aud"`
	ExpiresAt    int64  `json:"exp"`
	IssuedAt     int64  `json:"iat"`
	Issuer       string `json:"iss"`
	JWTID        string `json:"jti"`
	Organization string `json:"org"`
	Scope        string `json:"scope"`
	Subject      string `json:"sub"`
}

func IsPolicyCheckGrant(raw string) bool {
	return strings.HasPrefix(raw, policyCheckGrantPrefix)
}

func parsePolicyCheckGrant(raw string, publicKey *inferenceTokenKey, now time.Time) (*PolicyCheckGrant, error) {
	return parseMemberGrant(raw, policyCheckGrantPrefix, policyCheckGrantAudience, policyCheckGrantScope, publicKey, now)
}

// parseMemberGrant verifies a grant that Control signed for a member of an organization, of the
// kind that the prefix, audience and scope name.
func parseMemberGrant(raw, prefix, audience, scope string, publicKey *inferenceTokenKey, now time.Time) (*PolicyCheckGrant, error) {
	token, ok := strings.CutPrefix(raw, prefix)
	if !ok || publicKey == nil {
		return nil, ErrPolicyCheckGrant
	}
	payload, err := verifySignedToken(token, publicKey)
	if err != nil {
		return nil, ErrPolicyCheckGrant
	}
	var claims policyCheckGrantClaims
	if err := decodeStrictJSON(payload, &claims); err != nil {
		return nil, ErrPolicyCheckGrant
	}
	subject, subjectErr := uuid.Parse(claims.Subject)
	organization, organizationErr := uuid.Parse(claims.Organization)
	jwtID, jwtIDErr := uuid.Parse(claims.JWTID)
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	expiresAt := time.Unix(claims.ExpiresAt, 0).UTC()
	now = now.UTC()
	if claims.Issuer != inferenceTokenIssuer ||
		claims.Audience != audience ||
		claims.Scope != scope ||
		subjectErr != nil || subject == uuid.Nil || subject.String() != claims.Subject ||
		organizationErr != nil || organization == uuid.Nil || organization.String() != claims.Organization ||
		jwtIDErr != nil || jwtID == uuid.Nil ||
		claims.ExpiresAt <= claims.IssuedAt ||
		expiresAt.Sub(issuedAt) > policyCheckGrantMaxLifetime ||
		!now.Before(expiresAt) ||
		issuedAt.After(now.Add(inferenceTokenClockSkew)) {
		return nil, ErrPolicyCheckGrant
	}
	return &PolicyCheckGrant{ActorUserID: claims.Subject, OrganizationID: claims.Organization}, nil
}

// ParsePolicyCheckGrant verifies a grant and admits its check, which counts against the member in
// the organization at the organization's rate, as each grant that Control signs for them does.
func (s *Service) ParsePolicyCheckGrant(raw string) (*PolicyCheckGrant, error) {
	if s == nil {
		return nil, ErrPolicyCheckGrant
	}
	now := time.Now()
	grant, err := parsePolicyCheckGrant(raw, s.inferenceTokenPublicKey, now)
	if err != nil {
		return nil, err
	}
	return grant, s.admitCredential(grant.admissionKey(), grant.OrganizationID, now)
}

func (g *PolicyCheckGrant) admissionKey() string {
	return "policy-check:" + g.ActorUserID + ":" + g.OrganizationID
}

// ParsePluginTestGrant verifies a grant that Control signed for a member who may test plugins in an
// active organization, and admits the test at the organization's rate of them. An API key never
// tests: a test posts to a URL that the request names, which no leaked key should do.
func (s *Service) ParsePluginTestGrant(raw string) (*PolicyCheckGrant, error) {
	if s == nil {
		return nil, ErrPolicyCheckGrant
	}
	now := time.Now()
	grant, err := parseMemberGrant(raw, pluginTestGrantPrefix, pluginTestGrantAudience, pluginTestGrantScope, s.inferenceTokenPublicKey, now)
	if err != nil {
		return nil, err
	}
	if retryAfter := s.credentialRequests.allow("plugin-test:"+grant.OrganizationID, now, pluginTestLimit); retryAfter > 0 {
		return nil, &retryAfterError{ErrRateLimit, retryAfter}
	}
	return grant, nil
}
