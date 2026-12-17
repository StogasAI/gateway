package billing

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	apiKeyPrefix       = "sk_stogas_v1_"
	apiKeyVersion      = uint32(1)
	apiKeyPayloadBytes = 84
	apiKeyMACBytes     = 24
	apiKeyBodyBytes    = apiKeyPayloadBytes + apiKeyMACBytes
)

var errInvalidAPIKeyShape = errors.New("invalid API key")

type APIKeyClaims struct {
	KeyID          string
	FormatVersion  uint32
	MemberFolderID *string
	OrganizationID string
	ResponsibleID  string
	// admissionKey names the verified secret for refusals. Rotation keeps the
	// key ID, so a replaced secret must not share the new secret's refusals.
	admissionKey string
}

// KeyKind is the kind of key that the claims sign, as request.keyKind reads it: only a member's
// own key names a member folder.
func (c *APIKeyClaims) KeyKind() string {
	if c != nil && c.MemberFolderID != nil {
		return policy.KeyKindMember
	}
	return policy.KeyKindService
}

func parseSignedAPIKey(rawKey string, apiKeyPepper string) (*APIKeyClaims, error) {
	if !hasSignedAPIKeyShape(rawKey) {
		return nil, errInvalidAPIKeyShape
	}
	body, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(rawKey, apiKeyPrefix))
	if err != nil || len(body) != apiKeyBodyBytes {
		return nil, errInvalidAPIKeyShape
	}

	payload := body[:apiKeyPayloadBytes]
	actualMAC := body[apiKeyPayloadBytes:]
	hasher := hmac.New(sha512.New, []byte(apiKeyPepper))
	_, _ = hasher.Write(payload)
	expectedMAC := hasher.Sum(nil)[:apiKeyMACBytes]
	if !hmac.Equal(actualMAC, expectedMAC) {
		return nil, errInvalidAPIKeyShape
	}

	formatVersion := binary.BigEndian.Uint32(payload[0:4])
	if formatVersion != apiKeyVersion {
		return nil, errInvalidAPIKeyShape
	}

	keyID, err := uuid.FromBytes(payload[4:20])
	if err != nil || keyID == uuid.Nil {
		return nil, errInvalidAPIKeyShape
	}
	organizationID, err := uuid.FromBytes(payload[20:36])
	if err != nil || organizationID == uuid.Nil {
		return nil, errInvalidAPIKeyShape
	}
	responsibleID, err := uuid.FromBytes(payload[36:52])
	if err != nil || responsibleID == uuid.Nil {
		return nil, errInvalidAPIKeyShape
	}

	memberFolderID, err := uuid.FromBytes(payload[52:68])
	if err != nil {
		return nil, errInvalidAPIKeyShape
	}
	var memberFolderIDString *string
	if memberFolderID != uuid.Nil {
		value := memberFolderID.String()
		memberFolderIDString = &value
	}
	issuanceEntropyIsZero := true
	for _, value := range payload[68:84] {
		if value != 0 {
			issuanceEntropyIsZero = false
			break
		}
	}
	if issuanceEntropyIsZero {
		return nil, errInvalidAPIKeyShape
	}

	return &APIKeyClaims{
		KeyID:          keyID.String(),
		FormatVersion:  formatVersion,
		MemberFolderID: memberFolderIDString,
		OrganizationID: organizationID.String(),
		ResponsibleID:  responsibleID.String(),
	}, nil
}

func hasSignedAPIKeyShape(rawKey string) bool {
	return len(rawKey) == len(apiKeyPrefix)+base64.RawURLEncoding.EncodedLen(apiKeyBodyBytes) &&
		strings.HasPrefix(rawKey, apiKeyPrefix)
}

// apiKeyPepperFingerprint names a pepper without revealing it: the first eight
// bytes of its HMAC-SHA512 over a fixed label, in hex. Control and the monitor's
// probe key name theirs the same way, so the monitor can see a gateway whose
// pepper differs from Control's and so refuses every key that Control issues.
func apiKeyPepperFingerprint(apiKeyPepper string) string {
	hasher := hmac.New(sha512.New, []byte(apiKeyPepper))
	_, _ = hasher.Write([]byte("stogas api key pepper fingerprint v1"))
	return hex.EncodeToString(hasher.Sum(nil)[:8])
}

func hashAPIKey(token string, apiKeyPepper string) string {
	hasher := hmac.New(sha512.New, []byte(apiKeyPepper))
	_, _ = hasher.Write([]byte(token))
	return hex.EncodeToString(hasher.Sum(nil))
}
