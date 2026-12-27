package billing

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	dashboardCredentialPrefix = "stogas_dashboard_v1."
	inferenceTokenAudience    = "stogas-inference"
	inferenceTokenIssuer      = "https://control.stogas.ai"
	inferenceTokenScope       = "inference"
	inferenceTokenMaxLifetime = 15 * time.Minute
	inferenceTokenClockSkew   = 30 * time.Second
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
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	Issuer    string `json:"iss"`
	JWTID     string `json:"jti"`
	Scope     string `json:"scope"`
	SessionID string `json:"sid"`
	Subject   string `json:"sub"`
}

func parseDashboardCredential(
	raw string,
	publicKey *inferenceTokenKey,
	turn Turn,
	now time.Time,
) (*TokenCredential, error) {
	if !strings.HasPrefix(raw, dashboardCredentialPrefix) {
		return nil, ErrInvalidAPIKey
	}
	parts := strings.SplitN(strings.TrimPrefix(raw, dashboardCredentialPrefix), ".", 2)
	if len(parts) != 2 {
		return nil, ErrInvalidAPIKey
	}
	keyID, err := uuid.Parse(parts[0])
	if err != nil || keyID == uuid.Nil || keyID.Version() != 7 {
		return nil, ErrInvalidAPIKey
	}
	claims, err := verifyDashboardToken(parts[1], publicKey, turn, now.UTC())
	if err != nil {
		return nil, err
	}
	return &TokenCredential{
		ActorUserID: claims.Subject,
		KeyID:       keyID.String(),
		SessionID:   claims.SessionID,
	}, nil
}

type workloadTokenClaims struct {
	Audience       string `json:"aud"`
	ExpiresAt      int64  `json:"exp"`
	IssuedAt       int64  `json:"iat"`
	Identity       string `json:"identity"`
	IdentityIssuer string `json:"identity_issuer"`
	Issuer         string `json:"iss"`
	JWTID          string `json:"jti"`
	Scope          string `json:"scope"`
	Subject        string `json:"sub"`
}

// parseWorkloadCredential reads the token that Control issued a workload for one key, after it
// matched the workload's platform token with one of the key's workload identities.
func parseWorkloadCredential(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*TokenCredential, error) {
	if !strings.HasPrefix(raw, workloadCredentialPrefix) {
		return nil, ErrInvalidAPIKey
	}
	payload, err := publicKey.open(strings.TrimPrefix(raw, workloadCredentialPrefix), turn, ErrInvalidAPIKey)
	if err != nil {
		return nil, err
	}
	var claims workloadTokenClaims
	if err := decodeStrictJSON(payload, &claims); err != nil {
		return nil, ErrInvalidAPIKey
	}
	now = now.UTC()
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	expiresAt := time.Unix(claims.ExpiresAt, 0).UTC()
	keyID, keyErr := uuid.Parse(claims.Subject)
	identityID, identityErr := uuid.Parse(claims.Identity)
	jwtID, jwtIDErr := uuid.Parse(claims.JWTID)
	if claims.Issuer != inferenceTokenIssuer ||
		claims.Audience != workloadTokenAudience ||
		claims.Scope != inferenceTokenScope ||
		keyErr != nil || keyID.Version() != 7 ||
		identityErr != nil || identityID.Version() != 7 ||
		claims.IdentityIssuer == "" ||
		jwtIDErr != nil || jwtID == uuid.Nil ||
		claims.ExpiresAt <= claims.IssuedAt ||
		expiresAt.Sub(issuedAt) > workloadTokenMaxLifetime ||
		!now.Before(expiresAt) ||
		issuedAt.After(now.Add(inferenceTokenClockSkew)) {
		return nil, ErrInvalidAPIKey
	}
	return &TokenCredential{KeyID: keyID.String(), WorkloadIdentityID: identityID.String(), WorkloadIssuer: claims.IdentityIssuer}, nil
}

func verifyDashboardToken(
	token string,
	publicKey *inferenceTokenKey,
	turn Turn,
	now time.Time,
) (*dashboardTokenClaims, error) {
	payloadBytes, err := publicKey.open(token, turn, ErrInvalidAPIKey)
	if err != nil {
		return nil, err
	}
	var claims dashboardTokenClaims
	if err := decodeStrictJSON(payloadBytes, &claims); err != nil {
		return nil, ErrInvalidAPIKey
	}
	subject, subjectErr := uuid.Parse(claims.Subject)
	sessionID, sessionErr := uuid.Parse(claims.SessionID)
	jwtID, jwtIDErr := uuid.Parse(claims.JWTID)
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	expiresAt := time.Unix(claims.ExpiresAt, 0).UTC()
	if claims.Issuer != inferenceTokenIssuer ||
		claims.Audience != inferenceTokenAudience ||
		claims.Scope != inferenceTokenScope ||
		subjectErr != nil ||
		subject == uuid.Nil ||
		sessionErr != nil ||
		sessionID == uuid.Nil ||
		jwtIDErr != nil ||
		jwtID == uuid.Nil ||
		claims.ExpiresAt <= claims.IssuedAt ||
		expiresAt.Sub(issuedAt) > inferenceTokenMaxLifetime ||
		!now.Before(expiresAt) ||
		issuedAt.After(now.Add(inferenceTokenClockSkew)) {
		return nil, ErrInvalidAPIKey
	}
	return &claims, nil
}

func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrInvalidAPIKey
	}
	return nil
}
