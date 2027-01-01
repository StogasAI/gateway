package runtime

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/identity"
	"github.com/maximhq/bifrost/transports/stogas/confidential/provision"
	"github.com/maximhq/bifrost/transports/stogas/confidential/readiness"
)

// bootMaintenance has one I/O owner. Public admission reads only this small
// local state; neither a health probe nor a request performs evidence network I/O.
// A drain ends registration and renewal, while the gateway serves the connections that it has.
type bootMaintenance struct {
	evidence *currentEvidence
	archive  []byte // the boot's public file
	certs    *identity.CertificateStore
	client   provision.Client
	hostname string
	keys     *verifier.NodeKeys

	mu                   sync.RWMutex
	identity             verifier.BootIdentity
	evidenceExpires      time.Time // key manifest expiry of the evidence that verified identity
	evidenceReason       string
	catalogReady         bool
	catalogErr           error
	refusedCatalogs      []uint64
	terminal             bool
	lastAttempt          time.Time
	lastSuccess          time.Time
	renewalFailingSince  time.Time
	failures             uint32
	registrationComplete bool // owned by the maintenance loop
}

func (m *bootMaintenance) appraise(snapshot *verifier.EvidenceSnapshot, summary evidenceSummary) error {
	checked, err := snapshot.VerifyLoggedBootAt(m.archive, m.evidence.now())
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.evidenceReason = "required evidence is not valid"
		return err
	}
	if m.identity.NodeID != "" && (checked.NodeID != m.identity.NodeID || checked.BootSHA512 != m.identity.BootSHA512) {
		m.evidenceReason = "boot identity differs"
		return errors.New(m.evidenceReason)
	}
	m.identity, m.evidenceExpires = checked, summary.expires()
	m.evidenceReason = ""
	m.catalogReady = summary.activeCatalogApproved(checked.GatewayReleaseID)
	return nil
}

func (m *bootMaintenance) maintain(ctx context.Context) error {
	m.mu.Lock()
	m.lastAttempt = m.evidence.now()
	m.mu.Unlock()
	err := m.evidence.refresh(ctx, m.appraise)
	// Catalog delivery failure may keep an older still-approved catalog in use.
	// Never keep one that the current signed evidence no longer lists.
	if m.evidence.snapshot != nil {
		m.mu.RLock()
		gatewayID := m.identity.GatewayReleaseID
		m.mu.RUnlock()
		catalogErr := m.evidence.updateCatalog(ctx, gatewayID)
		m.mu.Lock()
		m.catalogReady = m.evidence.summary.activeCatalogApproved(gatewayID)
		m.catalogErr = catalogErr
		m.refusedCatalogs = m.evidence.refusedCatalogSequences()
		m.mu.Unlock()
		err = errors.Join(err, catalogErr)
	}
	m.mu.Lock()
	if err == nil {
		m.lastSuccess = m.evidence.now()
		m.failures = 0
	} else if m.failures < ^uint32(0) {
		m.failures++
	}
	m.mu.Unlock()
	return err
}

func (m *bootMaintenance) readiness() readiness.Result {
	m.mu.RLock()
	defer m.mu.RUnlock()
	reasons := make([]string, 0, 4)
	if m.evidenceReason != "" {
		reasons = append(reasons, m.evidenceReason)
	}
	if !m.evidence.synchronized() {
		reasons = append(reasons, "clock is not synchronized")
	}
	now := m.evidence.now()
	if reason := m.validityReason(now); reason != "" {
		reasons = append(reasons, reason)
	}
	if !m.catalogReady {
		reasons = append(reasons, catalogReason(m.catalogErr))
	}
	certificate := m.certs.State(identity.P384)
	if certificate.NotBefore.IsZero() || now.Before(certificate.NotBefore) || !now.Before(certificate.ExpiresAt) {
		reasons = append(reasons, "certificate is not valid")
	}
	return readiness.Result{Ready: len(reasons) == 0, Reasons: reasons}
}

// validityReason reports why the last appraisal no longer admits requests at now.
// The identity's validity already ends at the key manifest expiry; naming that
// case separately points operators at evidence delivery instead of AMD collateral.
// The caller holds m.mu.
func (m *bootMaintenance) validityReason(now time.Time) string {
	switch {
	case m.identity.NodeID == "":
		return "required collateral is not valid"
	case !now.Before(m.evidenceExpires):
		return "current evidence has expired"
	case now.UnixMilli() < m.identity.ValidFromUnixMS || now.UnixMilli() >= m.identity.ValidUntilUnixMS:
		return "required collateral is not valid"
	}
	return ""
}

func (m *bootMaintenance) drain() {
	m.mu.Lock()
	m.terminal = true
	m.mu.Unlock()
}

func (m *bootMaintenance) completeRegistration(ctx context.Context) error {
	if m.registrationComplete {
		return nil
	}
	m.mu.RLock()
	nodeID, terminal := m.identity.NodeID, m.terminal
	m.mu.RUnlock()
	if terminal {
		return nil
	}
	if err := m.client.CompleteBootRegistration(ctx, nodeID, m.keys); err != nil {
		return err
	}
	m.registrationComplete = true
	return nil
}

// renewCertificates asks Control for the certificate of each TLS key and installs it. Control alone
// decides when a new one is due, because the authority can ask for it at any time, such as before it
// revokes a certificate. Renewal is maintenance, never a serving lease: a pending or failed one keeps
// the installed certificate until its actual expiry, and runtime secrets do not change.
//
// The result is how long Control asks to wait, and zero after a failure or while the boot drains.
func (m *bootMaintenance) renewCertificates(ctx context.Context) time.Duration {
	m.mu.RLock()
	nodeID, terminal := m.identity.NodeID, m.terminal
	m.mu.RUnlock()
	if terminal {
		return 0
	}
	wait := time.Duration(math.MaxInt64)
	var failed error
	for _, kind := range identity.Kinds {
		next, err := m.renewCertificate(ctx, nodeID, kind)
		wait, failed = min(wait, next), errors.Join(failed, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if failed == nil {
		m.renewalFailingSince = time.Time{}
	} else if m.renewalFailingSince.IsZero() {
		m.renewalFailingSince = m.evidence.now()
	}
	return wait
}

func (m *bootMaintenance) renewCertificate(ctx context.Context, nodeID string, kind identity.Kind) (time.Duration, error) {
	csr, err := m.certs.CreateCSR(kind, m.hostname)
	if err != nil {
		return 0, err
	}
	response, err := m.client.RenewBootCertificate(ctx, nodeID, csr, m.keys)
	if err != nil {
		return 0, err
	}
	if response.Status == "ready" {
		if err := m.certs.InstallBootChain([]byte(response.CertificatePEM), m.hostname); err != nil {
			return 0, err
		}
	}
	return response.RetryAfter, nil
}

// certificateRenewalFailed reports a failure only once it has lasted longer than an outage usually does.
func (m *bootMaintenance) certificateRenewalFailed(now time.Time) bool {
	return !m.renewalFailingSince.IsZero() && now.Sub(m.renewalFailingSince) >= certificateRenewalPatience
}
