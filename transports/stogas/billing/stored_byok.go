package billing

import (
	"slices"
	"strings"
	"time"
)

// Control asks a gateway to probe a secret with its provider before it stores the secret. The gateway
// seals a secret that the provider accepts, and Control stores only that: no one but a gateway opens
// it again. Nothing is recorded. Control also asks a gateway to check a stored credential, which the
// gateway reads from the database and records the check on. All run here, so they reach the provider
// from the fleet's addresses, which a provider account's IP allowlist can admit, as requests do.
// Which deployments a credential reaches is asked here too, because routing decides it. Control's
// grant names the organization, credential and provider, and the one use that it allows.
const (
	storedByokGrantPrefix   = "stogas_stored_byok_v1."
	storedByokGrantAudience = "stogas-stored-byok"
	// Control signs a grant for each call that it makes at once.
	storedByokGrantMaxLifetime = time.Minute
	// A sealed secret of the largest secret that a credential holds.
	storedByokMaxEnvelope = 8 << 10

	// The uses that a grant allows: probing a secret, checking a stored credential, listing the
	// deployments of a stored Azure credential's resource, and listing which deployments a
	// credential reaches by what its owner states, before or after it is saved.
	StoredByokProbe       = "probe"
	StoredByokCheck       = "check"
	StoredByokDeployments = "deployments"
	StoredByokReach       = "reach"
)

var (
	ErrStoredByokGrant   = &RequestError{"invalid_grant", "The grant is invalid or expired.", 401}
	ErrStoredByokRequest = &RequestError{"invalid_request", "The request has fields that this use of the credential does not take.", 400}
	// The secret was sealed with a key that this gateway does not hold, or for another credential.
	ErrStoredByokSecret = &RequestError{"secret_unreadable", "The gateway could not decrypt the secret of this credential.", 500}
	// The secret cannot serve the target that Control stores beside it, which Control derives from
	// the secret as gateways do, so the two read the secret differently.
	ErrStoredByokTarget = &RequestError{"target_mismatch", "The secret of this credential does not match its saved target.", 500}
)

// StoredByokGrant names the use of a stored credential that Control allowed.
type StoredByokGrant struct {
	OrganizationID string
	ByokID         string
	Provider       string
	Scope          string
}

type storedByokGrantClaims struct {
	tokenTerms
	Byok         string `json:"byok"`
	Organization string `json:"org"`
	Provider     string `json:"provider"`
}

func parseStoredByokGrant(raw string, key *inferenceTokenKey, now time.Time) (*StoredByokGrant, error) {
	token, ok := strings.CutPrefix(raw, storedByokGrantPrefix)
	if !ok {
		return nil, ErrStoredByokGrant
	}
	claims, err := readToken[storedByokGrantClaims](key, token, ErrStoredByokGrant)
	if err != nil {
		return nil, err
	}
	_, knownProvider := credentialProviders[claims.Provider]
	if !claims.hold(storedByokGrantAudience, storedByokGrantMaxLifetime, now) ||
		!slices.Contains([]string{StoredByokProbe, StoredByokCheck, StoredByokDeployments, StoredByokReach}, claims.Scope) ||
		!knownProvider || !isUUID(claims.Organization) || !isUUIDv7(claims.Byok) {
		return nil, ErrStoredByokGrant
	}
	return &StoredByokGrant{OrganizationID: claims.Organization, ByokID: claims.Byok, Provider: claims.Provider, Scope: claims.Scope}, nil
}

// ParseStoredByokGrant verifies a grant that Control signed for one use of a stored credential.
func (s *Service) ParseStoredByokGrant(raw string) (*StoredByokGrant, error) {
	if s == nil {
		return nil, ErrStoredByokGrant
	}
	return parseStoredByokGrant(raw, s.inferenceTokenKey, time.Now())
}

// SealStoredByok seals the secret for the grant's credential, as the credential stores it.
func (s *Service) SealStoredByok(grant *StoredByokGrant, secret string) (string, error) {
	if s == nil || s.byok == nil || grant == nil {
		return "", ErrGatewayUnavailable
	}
	envelope, err := s.byok.encrypt(secret, grant.ByokID, grant.OrganizationID, grant.Provider)
	if err != nil || len(envelope) > storedByokMaxEnvelope {
		return "", ErrStoredByokRequest
	}
	return envelope, nil
}

// OpenStoredByok opens the secret that a gateway sealed for the grant's credential, as requests open
// stored credentials.
func (s *Service) OpenStoredByok(grant *StoredByokGrant, envelope string) (string, error) {
	if s == nil || s.byok == nil || grant == nil {
		return "", ErrGatewayUnavailable
	}
	if len(envelope) > storedByokMaxEnvelope {
		return "", ErrStoredByokSecret
	}
	secret, err := s.byok.decrypt(envelope, grant.ByokID, grant.OrganizationID, grant.Provider)
	if err != nil {
		return "", ErrStoredByokSecret
	}
	return secret, nil
}
