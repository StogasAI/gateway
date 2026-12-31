package billing

import (
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	dashboardCredentialPrefix = "stogas_dashboard_v1."
	inferenceTokenAudience    = "stogas-inference"
	inferenceTokenScope       = "inference"
	inferenceTokenMaxLifetime = 15 * time.Minute
	workloadCredentialPrefix  = "stogas_workload_v1."
	workloadTokenAudience     = "stogas-workload"
	workloadTokenMaxLifetime  = 24 * time.Hour
)

// MaxCredentialLength is the longest credential that a request may send: a workload's token
// whose identity names the longest issuer, with its three signatures, is about 7.6 KB.
const MaxCredentialLength = 8 << 10

// TokenCredential names a key through a token that Control signed instead of the key's secret.
// A dashboard session's token acts for its member, who must still be allowed to use the key,
// and a workload's token for one of the key's workload identities, which the key must still
// trust. The database checks either on every request.
type TokenCredential struct {
	KeyID              string
	ActorUserID        string
	SessionID          string
	WorkloadIdentityID string
	// WorkloadIssuer is the issuer whose token the workload identity matched, which never changes
	// for an identity.
	WorkloadIssuer string
	Claims         *APIKeyClaims
	// charged is set once the request took its organization's local allowance.
	charged bool
}

// Authentication names how a request proved that it may use its key. A request without a
// token used the key's secret.
func (c *TokenCredential) Authentication() string {
	switch {
	case c == nil:
		return policy.AuthenticationSecret
	case c.WorkloadIdentityID != "":
		return policy.AuthenticationWorkload
	}
	return policy.AuthenticationDashboard
}

// Bearer names whose token it is: a workload's or a member's dashboard session's.
func (c *TokenCredential) Bearer() string { return tokenAdmissionKey(c) }

// workloadIdentity names the workload identity that the token acts for, or is empty.
func (c *TokenCredential) workloadIdentity() string {
	if c == nil {
		return ""
	}
	return c.WorkloadIdentityID
}

// member names who sent a request of the key that claims describe: a dashboard session's
// member, or else the key's owner, as the request's hold names them.
func (c *TokenCredential) member(claims *APIKeyClaims) string {
	if c.Authentication() == policy.AuthenticationDashboard {
		return c.ActorUserID
	}
	return claims.ResponsibleID
}

// authority is what the database checks for the credential: a dashboard session's member and
// session, or a workload's identity. A nil credential has none.
func (c *TokenCredential) authority() (actorUserID, sessionID, workloadIdentityID *string) {
	switch {
	case c == nil:
	case c.WorkloadIdentityID != "":
		workloadIdentityID = &c.WorkloadIdentityID
	default:
		actorUserID, sessionID = &c.ActorUserID, &c.SessionID
	}
	return
}

// IsTokenCredential reports whether a credential is a signed token instead of an API key: a
// dashboard session's or a workload's.
func IsTokenCredential(raw string) bool {
	return strings.HasPrefix(raw, dashboardCredentialPrefix) || isWorkloadCredential(raw)
}

func isWorkloadCredential(raw string) bool {
	return strings.HasPrefix(raw, workloadCredentialPrefix)
}

func parseTokenCredential(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*TokenCredential, error) {
	if isWorkloadCredential(raw) {
		return parseWorkloadCredential(raw, publicKey, turn, now)
	}
	return parseDashboardCredential(raw, publicKey, turn, now)
}

type dashboardTokenClaims struct {
	tokenTerms
	SessionID string `json:"sid"`
	Subject   string `json:"sub"`
}

func parseDashboardCredential(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*TokenCredential, error) {
	named, ok := strings.CutPrefix(raw, dashboardCredentialPrefix)
	keyID, token, found := strings.Cut(named, ".")
	if !ok || !found || !isUUIDv7(keyID) {
		return nil, ErrInvalidAPIKey
	}
	claims, err := verifyDashboardToken(token, publicKey, turn, now)
	if err != nil {
		return nil, err
	}
	return &TokenCredential{ActorUserID: claims.Subject, KeyID: keyID, SessionID: claims.SessionID}, nil
}

func verifyDashboardToken(token string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*dashboardTokenClaims, error) {
	claims, err := readToken[dashboardTokenClaims](publicKey, token, turn, ErrInvalidAPIKey)
	if err != nil {
		return nil, err
	}
	if !claims.hold(inferenceTokenAudience, inferenceTokenMaxLifetime, now) || claims.Scope != inferenceTokenScope ||
		!isUUID(claims.Subject) || !isUUID(claims.SessionID) {
		return nil, ErrInvalidAPIKey
	}
	return &claims, nil
}

type workloadTokenClaims struct {
	tokenTerms
	Identity       string `json:"identity"`
	IdentityIssuer string `json:"identity_issuer"`
	Subject        string `json:"sub"`
}

// parseWorkloadCredential reads the token that Control issued a workload for one key, after it
// matched the workload's platform token with one of the key's workload identities.
func parseWorkloadCredential(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*TokenCredential, error) {
	claims, err := readToken[workloadTokenClaims](publicKey, strings.TrimPrefix(raw, workloadCredentialPrefix), turn, ErrInvalidAPIKey)
	if err != nil {
		return nil, err
	}
	if !claims.hold(workloadTokenAudience, workloadTokenMaxLifetime, now) || claims.Scope != inferenceTokenScope ||
		!isUUIDv7(claims.Subject) || !isUUIDv7(claims.Identity) || claims.IdentityIssuer == "" {
		return nil, ErrInvalidAPIKey
	}
	return &TokenCredential{KeyID: claims.Subject, WorkloadIdentityID: claims.Identity, WorkloadIssuer: claims.IdentityIssuer}, nil
}
