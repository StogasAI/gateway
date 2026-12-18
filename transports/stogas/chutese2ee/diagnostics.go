package chutese2ee

import (
	"context"
	"errors"
	"math/bits"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/maximhq/bifrost/transports/stogas/tee"
)

type OperationDiagnostic struct {
	At        time.Time `json:"at,omitzero"`
	Status    int       `json:"status,omitempty"`
	LatencyMS int64     `json:"latencyMs,omitempty"`
	Error     string    `json:"error,omitempty"`
	// Reason is the check that evidence or a discovery answer failed, which only a verdict and a
	// discovery keep. The gateway's own checks write it about a provider's instance, so it names no
	// request or credential.
	Reason string `json:"reason,omitempty"`
}

// A reason is a chain of the gateway's check messages, which stay far below this.
const maximumReasonBytes = 256

// Bucket 0 is below 1 ms; bucket i is [2^(i-1), 2^i) ms.
// The last bucket is >=65,536 ms, beyond the 55-second ticket-wait deadline.
const operationLatencyBucketCount = 18

// OperationTotals count upstream attempts (including retries), or callers that
// waited for a ticket. Durations include failures and caller cancellation.
// FailingSince is the first failure since the last success, while no success has
// followed it, so the monitor can tell failures that go on from one that passed.
// LastFailureStatus is the last failure's HTTP status, or 0 when no answer arrived.
type OperationTotals struct {
	LatencyMSBuckets  [operationLatencyBucketCount]uint64 `json:"latencyMsBuckets"`
	Calls             uint64                              `json:"calls"`
	Failures          uint64                              `json:"failures"`
	RateLimited       uint64                              `json:"rateLimited"`
	TotalLatencyMS    int64                               `json:"totalLatencyMs"`
	MaxLatencyMS      int64                               `json:"maxLatencyMs"`
	FailingSince      *time.Time                          `json:"failingSince,omitempty"`
	LastFailedAt      *time.Time                          `json:"lastFailedAt,omitempty"`
	LastFailureStatus int                                 `json:"lastFailureStatus,omitempty"`
}

type TicketTotals struct {
	Received  uint64 `json:"received"`
	Installed uint64 `json:"installed"`
	Reserved  uint64 `json:"reserved"`
	Expired   uint64 `json:"expired"`
	Discarded uint64 `json:"discarded"`
}

type operationTotals struct {
	latencyBuckets [operationLatencyBucketCount]atomic.Uint64
	calls          atomic.Uint64
	failures       atomic.Uint64
	rateLimited    atomic.Uint64
	totalLatency   atomic.Int64
	maxLatency     atomic.Int64
	// Unix nanoseconds, or 0.
	failingSince      atomic.Int64
	lastFailedAt      atomic.Int64
	lastFailureStatus atomic.Int64
}

func (s *operationTotals) record(status int, latency time.Duration, err error) {
	s.calls.Add(1)
	if err != nil || status >= http.StatusBadRequest {
		s.failures.Add(1)
		now := time.Now().UnixNano()
		s.failingSince.CompareAndSwap(0, now)
		s.lastFailedAt.Store(now)
		s.lastFailureStatus.Store(int64(status))
	} else {
		s.failingSince.Store(0)
	}
	if status == http.StatusTooManyRequests {
		s.rateLimited.Add(1)
	}
	s.totalLatency.Add(int64(latency))
	bucket := min(bits.Len64(uint64(max(0, latency.Milliseconds()))), operationLatencyBucketCount-1)
	s.latencyBuckets[bucket].Add(1)
	for previous := s.maxLatency.Load(); int64(latency) > previous; previous = s.maxLatency.Load() {
		if s.maxLatency.CompareAndSwap(previous, int64(latency)) {
			break
		}
	}
}

func (s *operationTotals) snapshot() OperationTotals {
	result := OperationTotals{
		Calls: s.calls.Load(), Failures: s.failures.Load(), RateLimited: s.rateLimited.Load(),
		TotalLatencyMS: time.Duration(s.totalLatency.Load()).Milliseconds(),
		MaxLatencyMS:   time.Duration(s.maxLatency.Load()).Milliseconds(),
	}
	for index := range result.LatencyMSBuckets {
		result.LatencyMSBuckets[index] = s.latencyBuckets[index].Load()
	}
	result.FailingSince = unixNanoTime(s.failingSince.Load())
	result.LastFailedAt = unixNanoTime(s.lastFailedAt.Load())
	result.LastFailureStatus = int(s.lastFailureStatus.Load())
	return result
}

func unixNanoTime(value int64) *time.Time {
	if value == 0 {
		return nil
	}
	at := time.Unix(0, value).UTC()
	return &at
}

type ChuteDiagnostic struct {
	ManagedDiscoveryCalls  uint64          `json:"managedDiscoveryCalls"`
	ManagedTicketsReserved uint64          `json:"managedTicketsReserved"`
	CountersSince          time.Time       `json:"countersSince"`
	Discovery              OperationTotals `json:"discovery"`
	// DiscoveryCredentialRefusals counts the discoveries that Chutes refused for a customer's
	// credential. Discovery leaves them out, since the customer fixes them.
	DiscoveryCredentialRefusals    uint64          `json:"discoveryCredentialRefusals"`
	Evidence                       OperationTotals `json:"evidence"`
	TicketWait                     OperationTotals `json:"ticketWait"`
	Tickets                        TicketTotals    `json:"tickets"`
	PooledTickets                  int             `json:"pooledTickets"`
	ChuteID                        string          `json:"chuteId"`
	UpstreamModels                 []string        `json:"upstreamModels"`
	CredentialPools                int             `json:"credentialPools"`
	CredentialPoolsInRefillBackoff int             `json:"credentialPoolsInRefillBackoff"`
	VerifiedInstances              int             `json:"verifiedInstances"`
	KeyPossessionVerifiedInstances int             `json:"keyPossessionVerifiedInstances"`
	UsableTickets                  int             `json:"usableTickets"`
	CooldownInstances              int             `json:"cooldownInstances"`
	// ManagedUsableTickets counts the tickets of the gateway's own Chutes account, and
	// ManagedRefillBackoffSeconds is how long that account waits before it asks for tickets again.
	// A customer's account that Chutes limits or that ran out of balance changes neither.
	ManagedUsableTickets        int   `json:"managedUsableTickets"`
	ManagedRefillBackoffSeconds int64 `json:"managedRefillBackoffSeconds,omitempty"`
	NearestTicketExpirySeconds  int64 `json:"nearestTicketExpirySeconds,omitempty"`
	// VerificationExpirySeconds is how long the chute's first verification stays valid.
	VerificationExpirySeconds int64 `json:"verificationExpirySeconds,omitempty"`
	// ObservedInstances counts the instances that discovery returned in the last 15 minutes, which
	// the chute keeps verified, and WaitingInstances those that wait after their evidence failed.
	ObservedInstances   int                 `json:"observedInstances"`
	WaitingInstances    int                 `json:"waitingInstances"`
	MeasurementDigests  []string            `json:"measurementDigests"`
	MeasurementVersions []string            `json:"measurementVersions"`
	LastDiscovery       OperationDiagnostic `json:"lastDiscovery"`
	LastEvidence        OperationDiagnostic `json:"lastEvidence"`
	// LastAttestationFailure is the last evidence that failed a check, which is a verdict on an
	// instance, unlike a service that did not answer.
	LastAttestationFailure OperationDiagnostic `json:"lastAttestationFailure"`
	LastColdPath           OperationDiagnostic `json:"lastColdPath"`
	LastInvoke             OperationDiagnostic `json:"lastInvoke"`
	LastProtocolFailure    OperationDiagnostic `json:"lastProtocolFailure"`
	LastTicketStarvation   OperationDiagnostic `json:"lastTicketStarvation"`
	AttestationFailures    map[string]uint64   `json:"attestationFailures"`
	TicketStarvation       uint64              `json:"ticketStarvation"`
	ColdPaths              uint64              `json:"coldPaths"`
	InvokeRateLimited      uint64              `json:"invokeRateLimited"`
	InvokeUnavailable      uint64              `json:"invokeUnavailable"`
	InvokeNotFound         uint64              `json:"invokeNotFound"`
	InvokeTransportErrors  uint64              `json:"invokeTransportErrors"`
	ProtocolFailures       uint64              `json:"protocolFailures"`
}

// Failing reports a chute with a state that the fleet monitor alerts on. The gateway keeps these
// rows first when its diagnostics do not hold every chute.
func (c ChuteDiagnostic) Failing() bool {
	return c.KeyPossessionVerifiedInstances < c.VerifiedInstances || !c.LastAttestationFailure.At.IsZero() ||
		!c.LastProtocolFailure.At.IsZero() || c.Evidence.FailingSince != nil ||
		(c.ManagedUsableTickets == 0 && c.ManagedRefillBackoffSeconds > 0)
}

type DiagnosticsSnapshot struct {
	CredentialCapacity int    `json:"credentialCapacity"`
	CredentialHits     uint64 `json:"credentialHits"`
	CredentialMisses   uint64 `json:"credentialMisses"`
	CredentialExpired  uint64 `json:"credentialExpired"`
	CredentialEvicted  uint64 `json:"credentialEvicted"`
	CredentialRejected uint64 `json:"credentialRejected"`
	PoolTargets        int64  `json:"poolTargets"`
	PoolTargetCapacity int    `json:"poolTargetCapacity"`
	TargetRejections   uint64 `json:"targetRejections"`
	EvidenceInFlight   int64  `json:"evidenceInFlight"`
	EvidenceCapacity   int    `json:"evidenceCapacity"`
	EvidenceRejected   uint64 `json:"evidenceRejected"`
	// VerificationsEvicted counts the verifications that the gateway dropped before they ended,
	// because it holds VerificationCapacity of them at most.
	VerificationsEvicted  uint64 `json:"verificationsEvicted"`
	VerificationCapacity  int    `json:"verificationCapacity"`
	CredentialPools       int    `json:"credentialPools"`
	ActiveCredentialPools int    `json:"activeCredentialPools"`
	BYOKCredentialPools   int    `json:"byokCredentialPools"`
	// Measurements counts the records of the last measurement list that the gateway can use, and
	// SkippedMeasurements those it cannot.
	Measurements        int `json:"measurements"`
	SkippedMeasurements int `json:"skippedMeasurements"`
	// LastCapacityRefusedAt is when the gateway last met one of its own Chutes limits: the
	// credential pools, the chutes that customers' credentials use, the evidence reads that run at
	// once, or the verifications that it holds.
	LastCapacityRefusedAt *time.Time `json:"lastCapacityRefusedAt,omitempty"`
	// NVIDIAServiceKeyRefused is true for an hour after NVIDIA refused the attestation service key.
	// IntelCollateralStale is true while a cached copy of Intel's collateral serves because the
	// last read of it failed, and NVIDIAKeysStale while the last read of NVIDIA's signing keys
	// failed and left none that is current.
	IntelCollateralStale    bool `json:"intelCollateralStale"`
	NVIDIAKeysStale         bool `json:"nvidiaKeysStale"`
	NVIDIAServiceKeyRefused bool `json:"nvidiaServiceKeyRefused"`
	// NVIDIA counts the calls to NVIDIA's attestation service, one for each instance that a run
	// verifies and one more for its NVSwitches, NVIDIAKeys the reads of its signing keys,
	// IntelCollateral the reads of Intel's collateral, MeasurementList the reads of Chutes'
	// measurement list, and ImageDigestList the reads of Chutes' image digest list, since the
	// gateway started. MeasurementListAgeSeconds is how long ago the last list was read.
	NVIDIA                    OperationTotals   `json:"nvidia"`
	NVIDIAKeys                OperationTotals   `json:"nvidiaKeys"`
	IntelCollateral           OperationTotals   `json:"intelCollateral"`
	MeasurementList           OperationTotals   `json:"measurementList"`
	MeasurementListAgeSeconds int64             `json:"measurementListAgeSeconds,omitempty"`
	ImageDigestList           OperationTotals   `json:"imageDigestList"`
	Chutes                    []ChuteDiagnostic `json:"chutes"`
}

type operationState struct {
	value atomic.Pointer[OperationDiagnostic]
}

func (s *operationState) set(status int, latency time.Duration, err error) {
	s.value.Store(operationDiagnostic(status, latency, err))
}

func operationDiagnostic(status int, latency time.Duration, err error) *OperationDiagnostic {
	return &OperationDiagnostic{
		At:        time.Now().UTC(),
		Status:    status,
		LatencyMS: latency.Milliseconds(),
		Error:     diagnosticErrorClass(err),
	}
}

func diagnosticReason(err error) string {
	reason := err.Error()
	if len(reason) > maximumReasonBytes {
		reason = strings.ToValidUTF8(reason[:maximumReasonBytes], "")
	}
	return reason
}

func (s *operationState) get() OperationDiagnostic {
	if value := s.value.Load(); value != nil {
		return *value
	}
	return OperationDiagnostic{}
}

type chuteMetrics struct {
	managedDiscoveryCalls  atomic.Uint64
	managedTicketsReserved atomic.Uint64
	countersSince          time.Time
	discoveryTotals        operationTotals
	evidenceTotals         operationTotals
	ticketWait             operationTotals
	// discoveryCredentialRefusals counts the discoveries that Chutes refused for a customer's
	// credential, which the discovery totals leave out.
	discoveryCredentialRefusals atomic.Uint64
	ticketsReceived             atomic.Uint64
	ticketsInstalled            atomic.Uint64
	ticketsReserved             atomic.Uint64
	ticketsExpired              atomic.Uint64
	ticketsDiscarded            atomic.Uint64
	lastUsed                    atomic.Int64
	modelsMu                    sync.RWMutex
	models                      map[string]struct{}
	discovery                   operationState
	evidence                    operationState
	coldPath                    operationState
	invoke                      operationState
	verdict                     operationState
	protocolFailure             operationState
	starvation                  operationState
	failures                    sync.Map
	ticketStarvation            atomic.Uint64
	coldPaths                   atomic.Uint64
	invokeRateLimited           atomic.Uint64
	invokeUnavailable           atomic.Uint64
	invokeNotFound              atomic.Uint64
	invokeTransportErrors       atomic.Uint64
	protocolFailures            atomic.Uint64
}

type diagnostics struct {
	credentialHits     atomic.Uint64
	credentialMisses   atomic.Uint64
	credentialExpired  atomic.Uint64
	credentialEvicted  atomic.Uint64
	credentialRejected atomic.Uint64
	capacityRefusedAt  atomic.Int64
	registryMu         sync.Mutex
	registrySize       int
	chutes             sync.Map
	poolTargets        atomic.Int64
	targetRejections   atomic.Uint64
	evidenceInFlight   atomic.Int64
	evidenceRejected   atomic.Uint64
	// verificationsEvicted counts the valid verifications that the full cache dropped.
	verificationsEvicted atomic.Uint64
	nvidia               operationTotals
	nvidiaKeys           operationTotals
	intelCollateral      operationTotals
	measurementList      operationTotals
	imageDigestList      operationTotals
}

// refuse counts a request or a verification that met one of the gateway's own Chutes limits.
func (d *diagnostics) refuse(counter *atomic.Uint64) {
	counter.Add(1)
	d.capacityRefusedAt.Store(time.Now().UnixNano())
}

// poolHealth is a chute's state across the credential pools. The verification fields come from
// the attestor, whose verifications every pool shares and which outlive a pool that went idle.
type poolHealth struct {
	PooledTickets                  int
	CredentialPools                int
	CredentialPoolsInRefillBackoff int
	VerifiedInstances              int
	KeyPossessionVerifiedInstances int
	UsableTickets                  int
	CooldownInstances              int
	ManagedUsableTickets           int
	ManagedRefillBackoffSeconds    int64
	NearestTicketExpirySeconds     int64
	VerificationExpirySeconds      int64
	ObservedInstances              int
	WaitingInstances               int
	MeasurementDigests             []string
	MeasurementVersions            []string
	cooldownInstanceIDs            map[string]struct{}
}

func (d *diagnostics) chute(chuteID string) *chuteMetrics {
	// Every request records into its chute, so a chute that has metrics takes no lock.
	if value, ok := d.chutes.Load(chuteID); ok {
		value.(*chuteMetrics).lastUsed.Store(time.Now().UnixNano())
		return value.(*chuteMetrics)
	}
	d.registryMu.Lock()
	defer d.registryMu.Unlock()
	if value, ok := d.chutes.Load(chuteID); ok {
		value.(*chuteMetrics).lastUsed.Store(time.Now().UnixNano())
		return value.(*chuteMetrics)
	}
	if d.registrySize >= maximumDiagnosticChutes {
		var oldestKey any
		var oldest int64
		d.chutes.Range(func(key, value any) bool {
			lastUsed := value.(*chuteMetrics).lastUsed.Load()
			if oldestKey == nil || lastUsed < oldest {
				oldestKey, oldest = key, lastUsed
			}
			return true
		})
		if oldestKey != nil {
			d.chutes.Delete(oldestKey)
			d.registrySize--
		}
	}
	created := &chuteMetrics{models: make(map[string]struct{}), countersSince: time.Now().UTC()}
	created.lastUsed.Store(time.Now().UnixNano())
	value, _ := d.chutes.LoadOrStore(chuteID, created)
	d.registrySize++
	return value.(*chuteMetrics)
}

func (d *diagnostics) registerModel(chuteID, model string) {
	metrics := d.chute(chuteID)
	metrics.modelsMu.Lock()
	if len(metrics.models) < maximumDiagnosticModels {
		metrics.models[model] = struct{}{}
	}
	metrics.modelsMu.Unlock()
}

const maximumDiagnosticChutes = 512
const maximumDiagnosticModels = 64

// recordDiscovery keeps why the gateway could not use an answer or an instance in it, which the
// class and the status do not say.
func (d *diagnostics) recordDiscovery(chuteID string, status int, latency time.Duration, err error) {
	metrics := d.chute(chuteID)
	last := operationDiagnostic(status, latency, err)
	if errors.Is(err, ErrInvalidE2EEResponse) {
		last.Reason = diagnosticReason(err)
	}
	metrics.discovery.value.Store(last)
	metrics.discoveryTotals.record(status, latency, err)
}

func (d *diagnostics) recordEvidence(chuteID string, status int, latency time.Duration, err error) {
	metrics := d.chute(chuteID)
	metrics.evidence.set(status, latency, err)
	metrics.evidenceTotals.record(status, latency, err)
}

func (d *diagnostics) recordColdPath(chuteID string, latency time.Duration, err error) {
	metrics := d.chute(chuteID)
	metrics.coldPaths.Add(1)
	metrics.coldPath.set(0, latency, err)
}

// recordVerdict keeps the last evidence of the chute that failed a check, and why it failed.
func (d *diagnostics) recordVerdict(chuteID string, err error) {
	last := operationDiagnostic(0, 0, err)
	last.Reason = diagnosticReason(err)
	d.chute(chuteID).verdict.value.Store(last)
}

func (d *diagnostics) recordAttestationFailure(chuteID, category string) {
	metrics := d.chute(chuteID)
	value, _ := metrics.failures.LoadOrStore(category, &atomic.Uint64{})
	value.(*atomic.Uint64).Add(1)
}

func (d *diagnostics) recordTicketStarvation(chuteID string) {
	metrics := d.chute(chuteID)
	metrics.ticketStarvation.Add(1)
	metrics.starvation.set(0, 0, ErrNoUsableTicket)
}

func (d *diagnostics) recordTicketAvailable(chuteID string) {
	d.chute(chuteID).starvation.set(0, 0, nil)
}

func (d *diagnostics) recordInvoke(chuteID string, status int, err error) {
	metrics := d.chute(chuteID)
	metrics.invoke.set(status, 0, err)
	if err != nil {
		metrics.invokeTransportErrors.Add(1)
		return
	}
	switch status {
	case 404, 410:
		metrics.invokeNotFound.Add(1)
	case 429:
		metrics.invokeRateLimited.Add(1)
	case 500, 502, 503, 504:
		metrics.invokeUnavailable.Add(1)
	}
}

func (d *diagnostics) recordProtocolFailure(chuteID string) {
	metrics := d.chute(chuteID)
	metrics.protocolFailures.Add(1)
	metrics.protocolFailure.set(0, 0, ErrInvalidE2EEResponse)
}

func (d *diagnostics) snapshot(health map[string]poolHealth) DiagnosticsSnapshot {
	result := DiagnosticsSnapshot{Chutes: []ChuteDiagnostic{}}
	result.VerificationsEvicted, result.VerificationCapacity = d.verificationsEvicted.Load(), maximumAttestationCacheEntries
	if at := d.capacityRefusedAt.Load(); at != 0 {
		refusedAt := time.Unix(0, at).UTC()
		result.LastCapacityRefusedAt = &refusedAt
	}
	d.chutes.Range(func(key, value any) bool {
		chuteID := key.(string)
		metrics := value.(*chuteMetrics)
		metrics.modelsMu.RLock()
		models := make([]string, 0, len(metrics.models))
		for model := range metrics.models {
			models = append(models, model)
		}
		metrics.modelsMu.RUnlock()
		sort.Strings(models)
		failures := make(map[string]uint64)
		metrics.failures.Range(func(key, value any) bool {
			failures[key.(string)] = value.(*atomic.Uint64).Load()
			return true
		})
		state := health[chuteID]
		result.Chutes = append(result.Chutes, ChuteDiagnostic{
			ManagedDiscoveryCalls:       metrics.managedDiscoveryCalls.Load(),
			ManagedTicketsReserved:      metrics.managedTicketsReserved.Load(),
			CountersSince:               metrics.countersSince,
			Discovery:                   metrics.discoveryTotals.snapshot(),
			DiscoveryCredentialRefusals: metrics.discoveryCredentialRefusals.Load(),
			Evidence:                    metrics.evidenceTotals.snapshot(),
			TicketWait:                  metrics.ticketWait.snapshot(),
			Tickets: TicketTotals{
				Received: metrics.ticketsReceived.Load(), Installed: metrics.ticketsInstalled.Load(),
				Reserved: metrics.ticketsReserved.Load(), Expired: metrics.ticketsExpired.Load(),
				Discarded: metrics.ticketsDiscarded.Load(),
			},
			PooledTickets:                  state.PooledTickets,
			ChuteID:                        chuteID,
			UpstreamModels:                 models,
			CredentialPools:                state.CredentialPools,
			CredentialPoolsInRefillBackoff: state.CredentialPoolsInRefillBackoff,
			VerifiedInstances:              state.VerifiedInstances,
			KeyPossessionVerifiedInstances: state.KeyPossessionVerifiedInstances,
			UsableTickets:                  state.UsableTickets,
			CooldownInstances:              state.CooldownInstances,
			ManagedUsableTickets:           state.ManagedUsableTickets,
			ManagedRefillBackoffSeconds:    state.ManagedRefillBackoffSeconds,
			NearestTicketExpirySeconds:     state.NearestTicketExpirySeconds,
			VerificationExpirySeconds:      state.VerificationExpirySeconds,
			ObservedInstances:              state.ObservedInstances,
			WaitingInstances:               state.WaitingInstances,
			MeasurementDigests:             state.MeasurementDigests,
			MeasurementVersions:            state.MeasurementVersions,
			LastDiscovery:                  metrics.discovery.get(),
			LastEvidence:                   metrics.evidence.get(),
			LastAttestationFailure:         metrics.verdict.get(),
			LastColdPath:                   metrics.coldPath.get(),
			LastInvoke:                     metrics.invoke.get(),
			LastProtocolFailure:            metrics.protocolFailure.get(),
			LastTicketStarvation:           metrics.starvation.get(),
			AttestationFailures:            failures,
			TicketStarvation:               metrics.ticketStarvation.Load(),
			ColdPaths:                      metrics.coldPaths.Load(),
			InvokeRateLimited:              metrics.invokeRateLimited.Load(),
			InvokeUnavailable:              metrics.invokeUnavailable.Load(),
			InvokeNotFound:                 metrics.invokeNotFound.Load(),
			InvokeTransportErrors:          metrics.invokeTransportErrors.Load(),
			ProtocolFailures:               metrics.protocolFailures.Load(),
		})
		return true
	})
	sort.Slice(result.Chutes, func(left, right int) bool {
		return result.Chutes[left].ChuteID < result.Chutes[right].ChuteID
	})
	return result
}

// diagnosticErrorClass names what failed without any value from the failure. A service that did
// not answer comes before a verdict, because it says nothing about the instance.
func diagnosticErrorClass(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, tee.ErrNVIDIAUnavailable):
		return "nvidia_unavailable"
	case errors.Is(err, tee.ErrCollateral):
		return "intel_collateral"
	case errors.Is(err, errVerificationBusy):
		return "busy"
	case errors.Is(err, errEvidenceMissing):
		return "evidence_missing"
	}
	var statusError *retry.StatusError
	if errors.As(err, &statusError) {
		if statusError.StatusCode == 429 {
			return "rate_limited"
		}
		if statusError.StatusCode >= 500 {
			return "upstream_unavailable"
		}
		return "upstream_rejected"
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, new(*url.Error)):
		return "transport"
	case errors.Is(err, ErrMeasurementPolicy):
		return "measurement_policy"
	case errors.Is(err, ErrGPUAttestationFailed):
		return "gpu_attestation"
	case errors.Is(err, ErrAttestationFailed):
		return "tdx_attestation"
	case errors.Is(err, ErrInvalidE2EERequest), errors.Is(err, ErrInvalidE2EEResponse):
		return "protocol"
	case errors.Is(err, ErrNoUsableTicket):
		return "capacity"
	case errors.Is(err, ErrVerifierUnavailable):
		return "verifier_unavailable"
	}
	return "transport"
}
