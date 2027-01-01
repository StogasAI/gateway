package stogas

import (
	"context"
	"errors"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// Outcomes of a secret's use with its provider before Control stores it. Accepted may carry a
// problem that leaves the credential usable, such as an Azure resource that lists no models.
// Rejected means that the provider or the secret refused the credential, which trying again does
// not change, and unavailable that the probe could not tell.
const (
	storedByokAccepted    = "accepted"
	storedByokRejected    = "rejected"
	storedByokUnavailable = "unavailable"
)

// StoredByokProbe is how a probe of a secret ended. Message is nil when nothing is wrong. An accepted
// secret comes back sealed, which is what Control stores.
type StoredByokProbe struct {
	Outcome         string  `json:"outcome"`
	Message         *string `json:"message"`
	EncryptedSecret string  `json:"encryptedSecret,omitempty"`
}

// StoredByokProbeRequest probes a secret before Control stores it with what it says: a new secret as
// its owner entered it, or the stored one of a credential that gets other Regions, and for an AWS,
// Azure or Google Cloud credential the target that Control would store beside it.
type StoredByokProbeRequest struct {
	Secret          string               `json:"secret"`
	EncryptedSecret string               `json:"encryptedSecret"`
	Target          *billing.CloudTarget `json:"target,omitempty"`
}

// ParseStoredByokGrant verifies a grant that Control signed for one use of a stored credential.
func (r *Runtime) ParseStoredByokGrant(raw string) (*billing.StoredByokGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrStoredByokGrant
	}
	return r.billing.ParseStoredByokGrant(raw)
}

// storedByokOpener opens the secret that a gateway sealed for a grant's credential.
type storedByokOpener interface {
	OpenStoredByok(*billing.StoredByokGrant, string) (string, error)
}

// storedByokCipher also seals one.
type storedByokCipher interface {
	storedByokOpener
	SealStoredByok(*billing.StoredByokGrant, string) (string, error)
}

// ProbeStoredByok checks a secret that Control has not saved and seals it, so that Control saves only
// a secret that its provider accepts and cannot read it afterwards. It records nothing.
func (r *Runtime) ProbeStoredByok(ctx context.Context, grant *billing.StoredByokGrant, request StoredByokProbeRequest) (*StoredByokProbe, error) {
	if r == nil || r.billing == nil || r.byokChecks == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	return probeStoredByok(ctx, r.billing, r.byokChecks, grant, request)
}

func probeStoredByok(ctx context.Context, cipher storedByokCipher, checker *byokChecker, grant *billing.StoredByokGrant, request StoredByokProbeRequest) (*StoredByokProbe, error) {
	if grant == nil || grant.Scope != billing.StoredByokProbe {
		return nil, billing.ErrStoredByokGrant
	}
	cloud := grant.Provider == "azure" || grant.Provider == string(catalog.ProviderAWS) || grant.Provider == string(catalog.ProviderGoogleCloud)
	secret, sealed := request.Secret, request.EncryptedSecret
	if (secret == "") == (sealed == "") || cloud != (request.Target != nil) {
		return nil, billing.ErrStoredByokRequest
	}
	var err error
	if sealed == "" {
		sealed, err = cipher.SealStoredByok(grant, secret)
	} else {
		secret, err = cipher.OpenStoredByok(grant, sealed)
	}
	if err != nil {
		return nil, err
	}
	failure, err := checker.run(ctx, grant.OrganizationID, grant.Provider, secret, request.Target)
	if err != nil {
		return nil, err
	}
	failure, err = storedByokFailure(grant.Provider, failure)
	if err != nil {
		return nil, err
	}
	probe := &StoredByokProbe{Outcome: storedByokOutcome(failure), Message: optionalMessage(failure.message)}
	if probe.Outcome == storedByokAccepted {
		probe.EncryptedSecret = sealed
	}
	return probe, nil
}

// StoredByokCheck is when a check of a stored credential that Control asked for was recorded. Control
// reads the result from the credential.
type StoredByokCheck struct {
	CheckedAt time.Time `json:"checkedAt"`
}

// CheckStoredByok checks the stored credential that Control's grant names, when a member saves it or
// asks for a check, and records the result on the credential.
func (r *Runtime) CheckStoredByok(ctx context.Context, grant *billing.StoredByokGrant) (*StoredByokCheck, error) {
	if r == nil || r.billing == nil || r.byokChecks == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	return checkStoredByok(ctx, r.billing, r.byokChecks, grant)
}

type storedCheckStore interface {
	storedByokOpener
	StoredByokCheckTarget(context.Context, *billing.StoredByokGrant) (*billing.ByokCheckTarget, error)
	RecordByokCheck(context.Context, *billing.ByokCheckTarget, string) (time.Time, error)
	RecordByokCheckFailure(context.Context, *billing.ByokCheckTarget) (time.Time, error)
}

// checkStoredByok checks a stored credential as a member's check of an encrypted one does. A
// secret that this gateway cannot open, or that cannot serve the target stored beside it, is a
// failure of ours: the check reaches no provider, and the credential shows that it failed, which
// operators are alerted to.
func checkStoredByok(ctx context.Context, store storedCheckStore, checker *byokChecker, grant *billing.StoredByokGrant) (*StoredByokCheck, error) {
	target, err := store.StoredByokCheckTarget(ctx, grant)
	if err != nil {
		return nil, err
	}
	secret, err := store.OpenStoredByok(grant, target.EncryptedSecret)
	if err == nil {
		var failure byokFailure
		if failure, err = checker.run(ctx, grant.OrganizationID, target.Provider, secret, target.Target); err != nil {
			return nil, err
		}
		if failure, err = storedByokFailure(target.Provider, failure); err == nil {
			checkedAt, err := store.RecordByokCheck(ctx, target, failure.message)
			if err != nil {
				return nil, err
			}
			return &StoredByokCheck{CheckedAt: checkedAt}, nil
		}
	}
	reason := "target_mismatch"
	switch {
	case errors.Is(err, billing.ErrStoredByokSecret):
		reason = "secret_unreadable"
	case !errors.Is(err, billing.ErrStoredByokTarget):
		return nil, err
	}
	writeOperationalLog(operationalLogEvent{Event: "credential_check_failed", ReasonCode: reason, Severity: "error"})
	checkedAt, err := store.RecordByokCheckFailure(ctx, target)
	if err != nil {
		return nil, err
	}
	return &StoredByokCheck{CheckedAt: checkedAt}, nil
}

// storedByokFailure is a check's failure as a stored credential shows it.
func storedByokFailure(provider string, failure byokFailure) (byokFailure, error) {
	switch {
	case failure.invalid:
		// Control reads only the form of a new secret, so a gateway is the first to read it as its
		// provider's credential, and a secret that is not one, such as a Google key that is not RSA,
		// is the member's to replace, as one that the provider refuses is.
		failure.message = invalidStoredSecret(provider)
	case failure.target:
		return failure, billing.ErrStoredByokTarget
	}
	return failure, nil
}

func storedByokOutcome(failure byokFailure) string {
	switch {
	case failure.message == "" || failure.usable:
		return storedByokAccepted
	case failure.rejected:
		return storedByokRejected
	default:
		return storedByokUnavailable
	}
}

func optionalMessage(message string) *string {
	if message == "" {
		return nil
	}
	return &message
}
