package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
)

// A member checks a customer-encrypted credential through a gateway, the only place that can open
// it, with the key that the member sends. Control signs a short check grant for one credential
// after it finds that the member manages it, and the database finds those rights again when the
// gateway reads the credential and when it records the result. Control checks a stored credential
// through a gateway with its own grant (stored_byok.go). No request starts a check.
const (
	byokCheckGrantPrefix      = "stogas_byok_check_v1."
	byokCheckGrantAudience    = "stogas-byok-check"
	byokCheckGrantScope       = "byok-check"
	byokCheckGrantMaxLifetime = 5 * time.Minute
	byokCheckQueryTimeout     = 5 * time.Second
	// The largest secret that a credential's envelope holds, as requests open it.
	byokCheckMaxSecret = 4096
)

var (
	ErrByokCheckGrant     = &RequestError{"invalid_check_grant", "The credential check grant is invalid or expired. Run the check again.", 401}
	ErrByokCheckNotFound  = &RequestError{"credential_not_found", "No credential with this ID is in the organization, or you are not its member.", 404}
	ErrByokCheckForbidden = &RequestError{"permission_denied", "You do not manage this credential.", 403}
	ErrByokCheckInactive  = &RequestError{"organization_inactive", "The organization is inactive.", 403}
	ErrByokCheckStored    = &RequestError{"credential_stored", "Stogas stores this credential, so check it on the dashboard or with the dashboard API.", 400}
	ErrByokCheckChanged   = &RequestError{"credential_changed", "The credential's secret was replaced during this check, so the result was not saved.", 409}
)

// ByokCheckGrant names the member, organization and credential that Control allowed to be checked.
// ActorUserID is empty for Control's check of a stored credential, which names no member.
type ByokCheckGrant struct {
	ActorUserID    string
	OrganizationID string
	ByokID         string
}

type byokCheckGrantClaims struct {
	Audience     string `json:"aud"`
	Byok         string `json:"byok"`
	ExpiresAt    int64  `json:"exp"`
	IssuedAt     int64  `json:"iat"`
	Issuer       string `json:"iss"`
	JWTID        string `json:"jti"`
	Organization string `json:"org"`
	Scope        string `json:"scope"`
	Subject      string `json:"sub"`
}

func IsByokCheckGrant(raw string) bool {
	return strings.HasPrefix(raw, byokCheckGrantPrefix)
}

func parseByokCheckGrant(raw string, publicKey *inferenceTokenKey, turn Turn, now time.Time) (*ByokCheckGrant, error) {
	if !IsByokCheckGrant(raw) || publicKey == nil {
		return nil, ErrByokCheckGrant
	}
	payload, err := publicKey.open(strings.TrimPrefix(raw, byokCheckGrantPrefix), turn, ErrByokCheckGrant)
	if err != nil {
		return nil, err
	}
	var claims byokCheckGrantClaims
	if err := decodeStrictJSON(payload, &claims); err != nil {
		return nil, ErrByokCheckGrant
	}
	subject, subjectErr := uuid.Parse(claims.Subject)
	organization, organizationErr := uuid.Parse(claims.Organization)
	byok, byokErr := uuid.Parse(claims.Byok)
	jwtID, jwtIDErr := uuid.Parse(claims.JWTID)
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	expiresAt := time.Unix(claims.ExpiresAt, 0).UTC()
	now = now.UTC()
	if claims.Issuer != inferenceTokenIssuer ||
		claims.Audience != byokCheckGrantAudience ||
		claims.Scope != byokCheckGrantScope ||
		subjectErr != nil || subject == uuid.Nil || subject.String() != claims.Subject ||
		organizationErr != nil || organization == uuid.Nil || organization.String() != claims.Organization ||
		byokErr != nil || byok.Version() != 7 || byok.String() != claims.Byok ||
		jwtIDErr != nil || jwtID == uuid.Nil ||
		claims.ExpiresAt <= claims.IssuedAt ||
		expiresAt.Sub(issuedAt) > byokCheckGrantMaxLifetime ||
		!now.Before(expiresAt) ||
		issuedAt.After(now.Add(inferenceTokenClockSkew)) {
		return nil, ErrByokCheckGrant
	}
	return &ByokCheckGrant{ActorUserID: claims.Subject, OrganizationID: claims.Organization, ByokID: claims.Byok}, nil
}

// ParseByokCheckGrant verifies a grant that Control signed for one credential check.
func (s *Service) ParseByokCheckGrant(raw string, turn Turn) (*ByokCheckGrant, error) {
	if s == nil {
		return nil, ErrByokCheckGrant
	}
	return parseByokCheckGrant(raw, s.inferenceTokenPublicKey, turn, time.Now())
}

// ByokCheckTarget is a credential that a gateway checks: a customer-encrypted one for a member or
// a stored one for Control, as the database showed it.
type ByokCheckTarget struct {
	Grant           ByokCheckGrant
	Provider        string
	EncryptedSecret string
	EncryptionKeyID string
	Target          *CloudTarget
	// Registered maps the organization's key labels to the keys that they name.
	Registered map[string]string
}

// ByokCheckTarget reads the customer-encrypted credential that grant names, after the database finds
// again that its member manages it.
func (s *Service) ByokCheckTarget(ctx context.Context, grant *ByokCheckGrant) (*ByokCheckTarget, error) {
	if grant == nil || grant.ActorUserID == "" {
		return nil, ErrGatewayUnavailable
	}
	target, result, err := s.byokCheckTarget(ctx, *grant)
	switch {
	case err != nil:
		return nil, err
	case result == "stored":
		return nil, ErrByokCheckStored
	case result != "ok":
		return nil, byokCheckResultError(result)
	}
	return target, nil
}

// StoredByokCheckTarget reads the stored credential that Control's grant names, for a check or a
// list of its Azure resource's deployments.
func (s *Service) StoredByokCheckTarget(ctx context.Context, grant *StoredByokGrant) (*ByokCheckTarget, error) {
	if grant == nil || grant.Scope != StoredByokCheck && grant.Scope != StoredByokDeployments {
		return nil, ErrStoredByokGrant
	}
	target, result, err := s.byokCheckTarget(ctx, ByokCheckGrant{OrganizationID: grant.OrganizationID, ByokID: grant.ByokID})
	switch {
	case err != nil:
		return nil, err
	case result == "encrypted":
		return nil, ErrStoredByokRequest
	case result != "ok":
		return nil, byokCheckResultError(result)
	case target.Provider != grant.Provider:
		return nil, ErrStoredByokRequest
	}
	return target, nil
}

// byokCheckTarget reads the credential that grant names, with the database's result.
func (s *Service) byokCheckTarget(ctx context.Context, grant ByokCheckGrant) (*ByokCheckTarget, string, error) {
	if s == nil || s.db == nil {
		return nil, "", ErrGatewayUnavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, byokCheckQueryTimeout)
	defer cancel()
	var result string
	var provider, encryptedSecret, encryptionKeyID pgtype.Text
	var cloudTarget, keys []byte
	checked := &ByokCheckTarget{Grant: grant}
	if err := s.db.pool.QueryRow(queryCtx, s.byokCheckTargetQuery, optionalText(grant.ActorUserID), grant.OrganizationID, grant.ByokID).
		Scan(&result, &provider, &encryptedSecret, &encryptionKeyID, &cloudTarget, &keys); err != nil {
		return nil, "", fmt.Errorf("%w: read credential check: %v", ErrGatewayUnavailable, err)
	}
	if result != "ok" {
		return nil, result, nil
	}
	// A stored credential has no key, and a member's has one.
	if !provider.Valid || !encryptedSecret.Valid || encryptionKeyID.Valid != (grant.ActorUserID != "") ||
		json.Unmarshal(keys, &checked.Registered) != nil {
		return nil, "", fmt.Errorf("%w: read credential check: incomplete credential", ErrGatewayUnavailable)
	}
	checked.Provider, checked.EncryptedSecret, checked.EncryptionKeyID = provider.String, encryptedSecret.String, encryptionKeyID.String
	if len(cloudTarget) > 0 && string(cloudTarget) != "null" {
		checked.Target = new(CloudTarget)
		if err := json.Unmarshal(cloudTarget, checked.Target); err != nil {
			return nil, "", fmt.Errorf("%w: read credential check: %v", ErrGatewayUnavailable, err)
		}
	}
	return checked, "ok", nil
}

// byokCheckResultError is the error of a credential that a check cannot read.
func byokCheckResultError(result string) error {
	switch result {
	case "not_found":
		return ErrByokCheckNotFound
	case "inactive":
		return ErrByokCheckInactive
	case "forbidden":
		return ErrByokCheckForbidden
	}
	return fmt.Errorf("%w: read credential check: %s", ErrGatewayUnavailable, result)
}

// Open opens the credential's secret with keys, as a request would: every key must be the one that
// the organization registered under its label, and the key that sealed the credential must be
// registered and among them.
func (t *ByokCheckTarget) Open(keys customerkey.Keys) (string, error) {
	if t == nil {
		return "", ErrGatewayUnavailable
	}
	if !customerkey.Registered(t.Registered, t.EncryptionKeyID) {
		return "", ErrByokKeyUnregistered
	}
	if err := keys.Validate(t.Registered); err != nil {
		return "", err
	}
	if err := keys.Missing(t.Registered, t.EncryptionKeyID); err != nil {
		return "", err
	}
	var envelope customerkey.Envelope
	if json.Unmarshal([]byte(t.EncryptedSecret), &envelope) != nil {
		return "", customerkey.ErrEnvelope
	}
	plaintext, err := keys.Open(envelope, t.Grant.OrganizationID, "byok/"+t.Provider, byokCheckMaxSecret)
	if err != nil {
		return "", err
	}
	secret := string(plaintext)
	clear(plaintext)
	return secret, nil
}

// RecordByokCheck records the check and returns when: failure is empty when the provider accepted
// the credential, and otherwise the message that the dashboard shows.
func (s *Service) RecordByokCheck(ctx context.Context, target *ByokCheckTarget, failure string) (time.Time, error) {
	return s.recordByokCheck(ctx, target, failure, false)
}

// RecordByokCheckFailure records that the check of a stored credential failed for a reason of ours,
// such as a secret that the gateway cannot open, which the credential shows and operators hear of.
func (s *Service) RecordByokCheckFailure(ctx context.Context, target *ByokCheckTarget) (time.Time, error) {
	return s.recordByokCheck(ctx, target, "", true)
}

func (s *Service) recordByokCheck(ctx context.Context, target *ByokCheckTarget, failure string, ours bool) (time.Time, error) {
	if s == nil || s.db == nil || target == nil {
		return time.Time{}, ErrGatewayUnavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, byokCheckQueryTimeout)
	defer cancel()
	var result string
	var checkedAt pgtype.Timestamptz
	grant := target.Grant
	if err := s.db.pool.QueryRow(queryCtx, s.recordByokCheckQuery, optionalText(grant.ActorUserID), grant.OrganizationID, grant.ByokID,
		target.EncryptedSecret, optionalText(failure), ours).Scan(&result, &checkedAt); err != nil {
		return time.Time{}, fmt.Errorf("%w: record credential check: %v", ErrGatewayUnavailable, err)
	}
	switch result {
	case "ok":
		if !checkedAt.Valid {
			return time.Time{}, fmt.Errorf("%w: record credential check: no time", ErrGatewayUnavailable)
		}
		return checkedAt.Time, nil
	case "not_found":
		return time.Time{}, ErrByokCheckNotFound
	case "forbidden":
		return time.Time{}, ErrByokCheckForbidden
	case "changed":
		return time.Time{}, ErrByokCheckChanged
	default:
		return time.Time{}, fmt.Errorf("%w: record credential check: %s", ErrGatewayUnavailable, result)
	}
}

// azureStopTimeout bounds the write that stops an Azure target, which runs beside its request.
const azureStopTimeout = 5 * time.Second

// StopAzureTarget stops the target of an Azure credential whose reply named another model than
// the target declares, observed, so that no later request runs under the wrong model's terms.
// Every gateway's hold refuses the target from then on, and its owner starts it again by saving
// the credential's targets. A target that already stopped changes nothing.
func (s *Service) StopAzureTarget(ctx context.Context, organizationID, bindingID, observed string) error {
	if s == nil || s.db == nil {
		return ErrGatewayUnavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, azureStopTimeout)
	defer cancel()
	var stopped bool
	if err := s.db.pool.QueryRow(queryCtx, s.stopAzureTargetQuery, organizationID, bindingID, observed).Scan(&stopped); err != nil {
		return fmt.Errorf("%w: stop Azure target: %v", ErrGatewayUnavailable, err)
	}
	return nil
}

// optionalText is null for an empty text.
func optionalText(text string) pgtype.Text {
	return pgtype.Text{String: text, Valid: text != ""}
}
