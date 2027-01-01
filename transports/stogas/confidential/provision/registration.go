package provision

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/google/uuid"
)

const registrationAttemptTimeout = 30 * time.Second

type RegistrationChallenge struct {
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Boot is the exact logged boot document, sent as its JSON object.
type BootRegistration struct {
	InstanceID string          `json:"instance_id"`
	Boot       json.RawMessage `json:"boot"`
	CSRDER     string          `json:"csr_der"`
}

// Archive is the boot's public file, which its clients read: the boot with Stogas's signature and
// its log entry. Settings are the boot's startup values that are public. Secrets are the others,
// sealed by whoever keeps them once they verified Archive themselves, so Control cannot read them;
// the node keys check what they are bound to when opening them. RetryAfter is how long Control asks
// a pending boot to wait before asking again.
type RegistrationResponse struct {
	Status         string            `json:"status"`
	NodeID         string            `json:"node_id"`
	Archive        json.RawMessage   `json:"archive,omitempty"`
	CertificatePEM string            `json:"certificate_pem,omitempty"`
	Region         Region            `json:"region,omitempty"`
	Settings       map[string]string `json:"settings,omitempty"`
	Secrets        json.RawMessage   `json:"secrets,omitempty"`
	RetryAfter     time.Duration     `json:"-"`
}

// Region is an operator-declared placement, not a hardware-attested location.
type Region string

const RegionUSVA Region = "US-VA"

func (region Region) Valid() bool {
	return region == RegionUSVA
}

// BootCertificateResponse holds the current certificate of a TLS key, which is an older one while
// Control orders the next. RetryAfter is how long Control asks to wait before asking again.
type BootCertificateResponse struct {
	Status         string        `json:"status"`
	NodeID         string        `json:"node_id"`
	CertificatePEM string        `json:"certificate_pem,omitempty"`
	RetryAfter     time.Duration `json:"-"`
}

// bootRequest is a registered boot's own request. Control reads the boot from its public file.
type bootRequest struct {
	NodeID     string          `json:"node_id"`
	IssuedAtMS int64           `json:"issued_at_ms"`
	Signature  json.RawMessage `json:"signature"`
}

// The node ID comes from this boot's own verified identity.
func newBootRequest(nodeID string, keys *verifier.NodeKeys, purpose verifier.BootRequestPurpose) (bootRequest, error) {
	if keys == nil || nodeID == "" {
		return bootRequest{}, errors.New("boot request requires the node identity and key")
	}
	issued := time.Now()
	signature, err := keys.SignBootRequest(purpose, nodeID, issued)
	if err != nil {
		return bootRequest{}, errors.New("boot request signing failed")
	}
	return bootRequest{nodeID, issued.UnixMilli(), signature}, nil
}

// CompleteBootRegistration acknowledges locally verified installation. Exact retries
// let the authority discard its temporary recovery payload without another secret release.
func (c Client) CompleteBootRegistration(ctx context.Context, nodeID string, keys *verifier.NodeKeys) error {
	request, err := newBootRequest(nodeID, keys, verifier.BootRegistrationComplete)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, registrationAttemptTimeout)
	defer cancel()
	var response struct {
		Status string `json:"status"`
		NodeID string `json:"node_id"`
	}
	if _, err := c.postJSON(ctx, "/api/fleet/registration/complete", request, &response); err != nil {
		return err
	}
	if response.Status != "complete" || response.NodeID != nodeID {
		return errors.New("invalid registration acknowledgement")
	}
	return nil
}

// RenewBootCertificate carries a CSR for one of the boot's existing TLS keys. Control answers with the
// current certificate until a new one is due and issued.
// The caller checks the returned chain, hostname, validity and key before installation.
func (c Client) RenewBootCertificate(ctx context.Context, nodeID string, csrDER []byte, keys *verifier.NodeKeys) (*BootCertificateResponse, error) {
	authorization, err := newBootRequest(nodeID, keys, verifier.BootCertificateRenewal)
	if err != nil {
		return nil, err
	}
	request := struct {
		bootRequest
		CSRDER string `json:"csr_der"`
	}{authorization, base64.RawURLEncoding.EncodeToString(csrDER)}
	ctx, cancel := context.WithTimeout(ctx, registrationAttemptTimeout)
	defer cancel()
	var response BootCertificateResponse
	header, err := c.postJSON(ctx, "/api/fleet/registration/certificate", request, &response)
	if err != nil {
		return nil, err
	}
	if response.NodeID != nodeID {
		return nil, errors.New("certificate returned another node")
	}
	if response.RetryAfter, err = retryAfter(header); err != nil {
		return nil, err
	}
	switch response.Status {
	case "pending":
		if response.CertificatePEM != "" {
			return nil, errors.New("pending certificate included completion material")
		}
	case "ready":
		if response.CertificatePEM == "" || len(response.CertificatePEM) > 32*1024 {
			return nil, errors.New("invalid certificate completion")
		}
	default:
		return nil, errors.New("invalid certificate status")
	}
	return &response, nil
}

func (c Client) RegistrationChallenge(ctx context.Context, instanceID string) (*RegistrationChallenge, error) {
	if !instanceUUID(instanceID) {
		return nil, errors.New("invalid registration instance")
	}
	ctx, cancel := context.WithTimeout(ctx, registrationAttemptTimeout)
	defer cancel()
	var response RegistrationChallenge
	if _, err := c.postJSON(ctx, "/api/fleet/registration/challenge", map[string]string{"instance_id": instanceID}, &response); err != nil {
		return nil, err
	}
	if !isLowerHash(response.Challenge) || !response.ExpiresAt.After(time.Now()) {
		return nil, errors.New("invalid or expired registration challenge")
	}
	return &response, nil
}

// RegisterBoot sends the same boot unchanged on every retry. Ready still requires
// offline verification of the archive and the certificate before the runtime can
// open public admission. No provider credentials are sent. The
// expected node is empty only until a boot that could not appraise itself
// learns it from the first reply that names one.
func (c Client) RegisterBoot(ctx context.Context, request BootRegistration, expectedNodeID string) (*RegistrationResponse, error) {
	if !instanceUUID(request.InstanceID) || !json.Valid(request.Boot) {
		return nil, errors.New("invalid registration identity")
	}
	if csr, err := base64.RawURLEncoding.Strict().DecodeString(request.CSRDER); err != nil || len(csr) == 0 || len(csr) > 16*1024 {
		return nil, errors.New("invalid registration CSR encoding")
	}
	ctx, cancel := context.WithTimeout(ctx, registrationAttemptTimeout)
	defer cancel()
	var response RegistrationResponse
	header, err := c.postJSON(ctx, "/api/fleet/registration", request, &response)
	if err != nil {
		return nil, err
	}
	// Control cannot verify a boot while new evidence is being published, so it names no node yet.
	if response.Status == "pending" && response.NodeID == "" {
		response.NodeID = expectedNodeID
	} else if response.NodeID == "" || expectedNodeID != "" && response.NodeID != expectedNodeID {
		return nil, errors.New("registration returned another node")
	}
	switch response.Status {
	case "pending":
		if response.Secrets != nil || response.Settings != nil || len(response.Archive) != 0 ||
			response.CertificatePEM != "" || response.Region != "" {
			return nil, errors.New("pending registration included completion material")
		}
		if response.RetryAfter, err = retryAfter(header); err != nil {
			return nil, err
		}
	case "ready":
		if absentJSON(response.Secrets) || absentJSON(response.Archive) {
			return nil, errors.New("registration omitted its boot-bound completion")
		}
		if response.CertificatePEM == "" || !response.Region.Valid() || len(response.Settings) == 0 {
			return nil, errors.New("registration omitted its startup values")
		}
	default:
		return nil, errors.New("invalid registration status")
	}
	return &response, nil
}

func instanceUUID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed.String() == value
}

// Keep canonical binary encoding at the call site without exposing the TLS key.
func NewBootRegistration(instanceID string, document, csrDER []byte) BootRegistration {
	return BootRegistration{InstanceID: instanceID, Boot: document, CSRDER: base64.RawURLEncoding.EncodeToString(csrDER)}
}

// retryAfter reads how long Control asks to wait.
func retryAfter(header http.Header) (time.Duration, error) {
	seconds, err := strconv.ParseInt(header.Get("Retry-After"), 10, 32)
	if err != nil || seconds < 1 {
		return 0, errors.New("control omitted its retry delay")
	}
	return time.Duration(seconds) * time.Second, nil
}

func absentJSON(value json.RawMessage) bool {
	return len(value) == 0 || string(value) == "null"
}
