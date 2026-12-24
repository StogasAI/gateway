package chutese2ee

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

const (
	invocationPath           = "/e2e/invoke"
	discoveryPathPrefix      = "/e2e/instances/"
	evidencePathPrefix       = "/chutes/"
	measurementsPath         = "/servers/tdx/measurements"
	imageDigestsPath         = "/chutes/image_digests"
	ticketExpiryMargin       = 5 * time.Second
	instanceCooldown         = 5 * time.Second
	warmExpiryThreshold      = 15 * time.Second
	ticketWarmCheckInterval  = time.Second
	ticketDemandWindow       = 30 * time.Second
	ticketRefillRunway       = 5 * time.Second
	ticketRefillRetryMinimum = time.Second
	ticketRefillRetryMaximum = 30 * time.Second
	attestationRefreshTick   = 5 * time.Second
	// A chute keeps renewing its verifications for 15 minutes after its last discovery, so a
	// chute in use every few minutes never waits for a verification.
	attestationObservationTTL = 15 * time.Minute
	// A chute whose evidence call failed tries again after 15 seconds, doubling up to 2 minutes,
	// at a random point within each wait. A chute renews its verifications at a random point
	// between half and three quarters of their lifetime, so a failing renewal keeps retrying for at
	// least a quarter of it before any instance stops serving.
	attestationRetryMinimum = 15 * time.Second
	attestationRetryMaximum = 2 * time.Minute
	transportTimeout        = 30 * time.Second
	attestationTimeout      = 65 * time.Second
	// Chutes collects evidence from every instance of a chute before it answers, which took 26 to
	// 34 seconds on November 9, 2026. The GPU and TDX checks that follow get the rest.
	evidenceTimeout = 45 * time.Second
	// An instance whose evidence fails a check is not checked again for 15 to 30 minutes, or until
	// the measurement list changes. One without evidence waits 30 seconds, doubling up to 10
	// minutes, as Chutes collects evidence for an instance that just started.
	failedInstanceWait         = 30 * time.Minute
	missingEvidenceWaitMinimum = 30 * time.Second
	missingEvidenceWaitMaximum = 10 * time.Minute
	// Chutes keeps an account's tickets for a chute for 75 seconds after its last discovery, so
	// the gateway holds none for longer, whatever lifetime an answer states.
	maximumTicketSeconds = 75
	// A ticket had 32 characters until December 2026 and has 41 since.
	maximumTicketLength  = 128
	maxDiscoveryBody     = 2 << 20
	maxEvidenceBody      = 64 << 20
	maxMeasurementBody   = 4 << 20
	maxImageDigestBody   = 4 << 20
	maxDecryptedResponse = 64 << 20
	maxEncryptedSSELine  = 8 << 20
	// Discovery returns up to 5 instances of a chute at random. A chute runs up to 48.
	maximumInstancesPerChute = 128
)

var (
	ErrNoUsableTicket       = errors.New("no verified Chutes E2EE ticket is available")
	ErrAttestationFailed    = errors.New("failed Chutes TEE attestation")
	ErrInvalidE2EERequest   = errors.New("invalid Chutes E2EE request")
	ErrInvalidE2EEResponse  = outcome.New(outcome.InvalidResponse).Saying("upstream_protocol_error", "The provider sent an invalid response over its confidential connection.")
	ErrMeasurementPolicy    = errors.New("invalid Chutes TEE measurement policy")
	ErrGPUAttestationFailed = errors.New("NVIDIA GPU attestation failed")
	// ErrVerifierUnavailable is a verification that could not run because a service that it reads
	// failed or the gateway is busy verifying other chutes. It says nothing about an instance.
	ErrVerifierUnavailable = errors.New("Chutes TEE verification is unavailable")
)

type ModelTarget struct {
	ChuteID  string
	GPUCount int
}

func modelTargetKey(target ModelTarget) string {
	return target.ChuteID + "\x00" + strconv.Itoa(target.GPUCount)
}

// discoveredInstance is an instance that discovery lists: its key, its tickets, and the launch
// config and version of the chute that it started with, which a guest from release 1.6.0 attests.
type discoveredInstance struct {
	ID        string   `json:"instance_id"`
	PublicKey string   `json:"e2e_pubkey"`
	Tickets   []string `json:"nonces"`
	ConfigID  string   `json:"config_id"`
	Version   string   `json:"version"`
}

type discoveryResponse struct {
	Instances []discoveredInstance `json:"instances"`
	ExpiresIn int                  `json:"nonce_expires_in"`
}

type reservedTicket struct {
	ChuteID            string
	InstanceID         string
	PublicKey          string
	Value              string
	MeasurementName    string
	MeasurementVersion string
	MeasurementSHA512  string
}

type verifiedInstance struct {
	InstanceID         string
	PublicKey          string
	GPUCount           int
	MeasurementDigest  string
	MeasurementName    string
	MeasurementVersion string
	MeasurementSHA512  string
	// MeasurementRecord names the measurement record that accepted the quote. A measurement list
	// that no longer holds it revokes the verification.
	MeasurementRecord     string
	KeyPossessionVerified bool
	VerifiedAt            time.Time
	// ValidUntil is when NVIDIA's result for the instance's GPUs expires, and RenewAt is when the
	// gateway verifies the instance again if it is still in use.
	ValidUntil time.Time
	RenewAt    time.Time
}

type instanceTickets struct {
	PublicKey string
	Values    []pooledTicket
}

type pooledTicket struct {
	Value     string
	ExpiresAt time.Time
}

type ticketPool struct {
	Instances map[string]*instanceTickets
	Order     []string
	Cursor    int
}

type ticketActivity struct {
	Target       ModelTarget
	LastDemandAt time.Time
	LastRefillAt time.Time
	Takes        []time.Time
}

type ticketRefillState struct {
	Failures  int
	LastError error
	NotBefore time.Time
}

type ticketRefillBackoffError struct {
	Cause      error
	RetryAfter time.Duration
}

func (e *ticketRefillBackoffError) Error() string {
	return "Chutes ticket discovery is temporarily backed off"
}

func (e *ticketRefillBackoffError) Unwrap() error {
	return e.Cause
}

// attestationResult is one verification run of a chute. Instances holds the current
// verifications of the instances it covered, and FirstFailure the first instance whose evidence
// failed a check.
type attestationResult struct {
	Instances     map[string]verifiedInstance
	Covered       map[string]struct{}
	FailureCounts map[string]int
	FirstFailure  error
	PolicyDigest  string
}

type instanceEvidence struct {
	TEEType      string           `json:"tee_type"`
	Quote        string           `json:"quote"`
	GPUEvidence  []map[string]any `json:"gpu_evidence"`
	InstanceID   string           `json:"instance_id"`
	Certificate  string           `json:"certificate"`
	Signature    string           `json:"signature"`
	AttestedBody string           `json:"attested_body"`
}

type evidenceResponse struct {
	Evidence          []instanceEvidence `json:"evidence"`
	FailedInstanceIDs []string           `json:"failed_instance_ids"`
}

// measurementPolicy is one record of Chutes' published TDX measurements. RTMR3 is
// the runtime value; a record also lists the host classes it covers, which a quote
// cannot prove, so that field is not decoded.
type measurementPolicy struct {
	Version      string   `json:"version"`
	Name         string   `json:"name"`
	MRTD         string   `json:"mrtd"`
	RTMR0        string   `json:"rtmr0"`
	RTMR1        string   `json:"rtmr1"`
	RTMR2        string   `json:"rtmr2"`
	RTMR3        string   `json:"rtmr3"`
	ExpectedGPUs []string `json:"expected_gpus"`
	GPUCount     int      `json:"gpu_count"`
	// NVSwitchCount is the number of NVSwitches that the host class passes through, which only a
	// guest that binds its workload attests.
	NVSwitchCount *int `json:"nvswitch_count"`
	// BindsWorkload is whether the guest release, 1.6.0 or later, binds into each quote the
	// pod's workload and the GPU and NVSwitch evidence that it returns with the quote.
	BindsWorkload bool `json:"-"`
}

// registers lists MRTD and RTMR0-3 in quote order.
func (m measurementPolicy) registers() [5]string {
	return [5]string{m.MRTD, m.RTMR0, m.RTMR1, m.RTMR2, m.RTMR3}
}

// record identifies what a record accepts: the measured software, the GPUs and NVSwitches it must
// run with, and whether its quotes bind the workload. Names are only labels, and a version says
// no more than whether the release binds the workload.
func (m measurementPolicy) record() string {
	switches := "-"
	if m.NVSwitchCount != nil {
		switches = strconv.Itoa(*m.NVSwitchCount)
	}
	return m.registersSHA512() + "/" + strconv.Itoa(m.GPUCount) + "/" + strings.Join(m.ExpectedGPUs, ",") + "/" +
		strconv.FormatBool(m.BindsWorkload) + "/" + switches
}

// registersSHA512 is the SHA-512 of the five registers' 240 bytes in quote order, which names
// the measured software whatever Chutes calls it.
func (m measurementPolicy) registersSHA512() string {
	hash := sha512.New()
	for _, register := range m.registers() {
		decoded, _ := decodeMeasurementHex(register)
		hash.Write(decoded)
	}
	return hex.EncodeToString(hash.Sum(nil))
}
