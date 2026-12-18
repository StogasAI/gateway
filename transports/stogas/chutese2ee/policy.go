package chutese2ee

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/maximhq/bifrost/transports/stogas/tee"
	"golang.org/x/sync/singleflight"
)

// While the gateway holds verifications it reads Chutes' measurement list every 2.5 to 5 minutes,
// so a measurement that Chutes withdraws stops serving within 5 minutes. A read that fails keeps
// the last list for 30 minutes more, so an outage of the list alone stops no chute, and tries
// again after 15 seconds, doubling up to 2 minutes. A list without a measurement that the gateway
// can use is an answer, not a failure: it ends every verification at once.
const (
	measurementPolicyRefresh  = 5 * time.Minute
	measurementPolicyStaleFor = 30 * time.Minute
)

type policySnapshot struct {
	Measurements []measurementPolicy
	// records holds the record of every measurement, so a verification can be checked against
	// the current list without verifying the instance again.
	records map[string]struct{}
	Digest  string
	// Skipped counts published records the gateway cannot use.
	Skipped   int
	FetchedAt time.Time
	RefreshAt time.Time
	ExpiresAt time.Time
}

type policyCache struct {
	api *apiClient
	// ctx ends with the attestor. A read runs under it, so a caller that gives up fails no other
	// caller that waits for the same read.
	ctx      context.Context
	observe  func(status int, latency time.Duration, err error)
	mu       sync.RWMutex
	value    *policySnapshot
	failures int
	retryAt  time.Time
	lastErr  error
	flight   singleflight.Group
}

// current returns the measurement list, read again when it is due. After a read failed, callers
// get the last list while it lasts, and otherwise the failure, until the next read is due.
func (c *policyCache) current(ctx context.Context) (*policySnapshot, error) {
	now := time.Now()
	c.mu.RLock()
	value, retryAt, lastErr := c.value, c.retryAt, c.lastErr
	c.mu.RUnlock()
	if value != nil && now.Before(value.RefreshAt) {
		return value.usable()
	}
	if now.Before(retryAt) {
		if value != nil && now.Before(value.ExpiresAt) {
			return value.usable()
		}
		return nil, lastErr
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case outcome := <-c.flight.DoChan("measurements", func() (any, error) { return c.read() }):
		if outcome.Err != nil {
			c.mu.RLock()
			value := c.value
			c.mu.RUnlock()
			if value != nil && time.Now().Before(value.ExpiresAt) && !errors.Is(outcome.Err, ErrMeasurementPolicy) {
				return value.usable()
			}
			return nil, outcome.Err
		}
		return outcome.Val.(*policySnapshot), nil
	}
}

func (c *policyCache) read() (*policySnapshot, error) {
	ctx, cancel := context.WithTimeout(c.ctx, attestationTimeout)
	defer cancel()
	var records []json.RawMessage
	err := retry.Read(ctx, false, 5*time.Second, func() error {
		records = nil
		status, latency, requestErr := c.api.requestJSON(
			ctx,
			transportTimeout,
			http.MethodGet,
			measurementsPath,
			nil,
			maxMeasurementBody,
			&records,
		)
		if c.observe != nil {
			c.observe(status, latency, requestErr)
		}
		return requestErr
	})
	now := time.Now()
	if err != nil {
		err = fmt.Errorf("%w: read the measurement list: %w", ErrVerifierUnavailable, err)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.failures++
		delay := attestationRetryMinimum
		for attempt := 1; attempt < c.failures && delay < attestationRetryMaximum; attempt++ {
			delay *= 2
		}
		delay = retry.Jitter(min(delay, attestationRetryMaximum))
		var statusErr *retry.StatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusTooManyRequests && statusErr.RetryAfter > delay {
			delay = statusErr.RetryAfter
		}
		c.retryAt = now.Add(delay)
		c.lastErr = err
		return nil, err
	}
	snapshot := supportedMeasurements(records)
	snapshot.FetchedAt = now
	snapshot.RefreshAt = now.Add(retry.Jitter(measurementPolicyRefresh))
	snapshot.ExpiresAt = snapshot.RefreshAt.Add(measurementPolicyStaleFor)
	c.mu.Lock()
	c.value = &snapshot
	c.failures = 0
	c.retryAt = time.Time{}
	c.lastErr = nil
	c.mu.Unlock()
	return snapshot.usable()
}

// lists reports whether the last list holds a measurement record while that list lasts, without
// reading the list.
func (c *policyCache) lists(record string) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.value != nil && time.Now().Before(c.value.ExpiresAt) && c.value.lists(record)
}

// due reports whether the list is due to be read again.
func (c *policyCache) due(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return (c.value == nil || !now.Before(c.value.RefreshAt)) && !now.Before(c.retryAt)
}

// digest is the digest of the last list, or empty before the first.
func (c *policyCache) digest() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.value == nil {
		return ""
	}
	return c.value.Digest
}

// age is how long ago the last list was read, or 0 before the first.
func (c *policyCache) age(now time.Time) time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.value == nil {
		return 0
	}
	return now.Sub(c.value.FetchedAt)
}

// counts reports how many records of the last list the gateway can use and how many it cannot,
// without reading the list.
func (c *policyCache) counts() (usable, skipped int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.value == nil {
		return 0, 0
	}
	return len(c.value.Measurements), c.value.Skipped
}

// supportedMeasurements returns the records a quote can match, in a stable order, their digest,
// and how many records it skipped. The list is an allowlist, so dropping a record can only narrow
// it: a record that does not decode, is malformed, names GPUs that NRAS verification rejects, or
// cannot say whether its quotes bind the workload or how many NVSwitches they attest is skipped
// instead of disabling every chute. Node diagnostics report the skipped count.
func supportedMeasurements(records []json.RawMessage) policySnapshot {
	unique := make(map[string]measurementPolicy, len(records))
	skipped := 0
	for _, record := range records {
		measurement, ok := parseMeasurement(record)
		if !ok {
			skipped++
			continue
		}
		identity, err := json.Marshal(measurement)
		if err != nil {
			skipped++
			continue
		}
		unique[string(identity)] = measurement
	}
	identities := slices.Sorted(maps.Keys(unique))
	measurements := make([]measurementPolicy, 0, len(identities))
	for _, identity := range identities {
		measurements = append(measurements, unique[identity])
	}
	// Each measurement encoded once already, so the list encodes too.
	encoded, _ := json.Marshal(measurements)
	digest := sha256.Sum256(encoded)
	listed := make(map[string]struct{}, len(measurements))
	for _, measurement := range measurements {
		listed[measurement.record()] = struct{}{}
	}
	return policySnapshot{Measurements: measurements, records: listed, Digest: hex.EncodeToString(digest[:]), Skipped: skipped}
}

// usable returns the list, or a failure when it holds no measurement that the gateway can use.
func (p *policySnapshot) usable() (*policySnapshot, error) {
	if len(p.Measurements) == 0 {
		return nil, fmt.Errorf("%w: no supported measurement", ErrMeasurementPolicy)
	}
	return p, nil
}

func (p *policySnapshot) lists(record string) bool {
	if p == nil {
		return false
	}
	_, listed := p.records[record]
	return listed
}

func parseMeasurement(record json.RawMessage) (measurementPolicy, bool) {
	var measurement measurementPolicy
	if err := json.Unmarshal(record, &measurement); err != nil {
		return measurement, false
	}
	measurement.Version = strings.TrimSpace(measurement.Version)
	measurement.Name = strings.TrimSpace(measurement.Name)
	if measurement.Version == "" || measurement.Name == "" || measurement.GPUCount < 1 || measurement.GPUCount > 16 ||
		len(measurement.ExpectedGPUs) == 0 || len(measurement.ExpectedGPUs) > 4 {
		return measurement, false
	}
	release, ok := guestRelease(measurement.Version)
	if !ok {
		return measurement, false
	}
	// From guest release 1.6.0 every quote binds the workload and the GPU and NVSwitch evidence, and
	// the record states how many NVSwitches the host class passes through. Older releases attest
	// no NVSwitch, so a count that Chutes adds to their records means nothing.
	measurement.BindsWorkload = slices.Compare(release[:], []int{1, 6, 0}) >= 0
	if !measurement.BindsWorkload {
		measurement.NVSwitchCount = nil
	} else if measurement.NVSwitchCount == nil || *measurement.NVSwitchCount < 0 || *measurement.NVSwitchCount > 16 {
		return measurement, false
	}
	registers := []*string{&measurement.MRTD, &measurement.RTMR0, &measurement.RTMR1, &measurement.RTMR2, &measurement.RTMR3}
	for _, register := range registers {
		decoded, err := decodeMeasurementHex(*register)
		if err != nil {
			return measurement, false
		}
		*register = hex.EncodeToString(decoded)
	}
	families := make([]string, 0, len(measurement.ExpectedGPUs))
	for _, family := range measurement.ExpectedGPUs {
		family = strings.ToLower(strings.TrimSpace(family))
		if !tee.AcceptedGPUFamily(family) || slices.Contains(families, family) {
			return measurement, false
		}
		families = append(families, family)
	}
	slices.Sort(families)
	measurement.ExpectedGPUs = families
	return measurement, true
}

// guestRelease reads the major, minor and patch numbers of a guest release such as 1.6.0, and
// ignores a suffix after a hyphen.
func guestRelease(version string) ([3]int, bool) {
	var release [3]int
	core, _, _ := strings.Cut(version, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 3 {
		return release, false
	}
	for index := range release {
		number, err := strconv.Atoi(parts[index])
		if err != nil || number < 0 || number > 1<<20 {
			return release, false
		}
		release[index] = number
	}
	return release, true
}

func decodeMeasurementHex(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if len(value) != 96 {
		return nil, errors.New("measurement must contain 48 bytes")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 48 {
		return nil, errors.New("measurement is not canonical hexadecimal")
	}
	return decoded, nil
}

func matchMeasurement(registers [5][]byte, snapshot *policySnapshot) (*measurementPolicy, error) {
	if snapshot == nil {
		return nil, ErrMeasurementPolicy
	}
	matches := make([]measurementPolicy, 0, 1)
	for _, measurement := range snapshot.Measurements {
		matched := true
		for index, register := range registers {
			expected, _ := decodeMeasurementHex(measurement.registers()[index])
			if !slices.Equal(register, expected) {
				matched = false
				break
			}
		}
		if matched {
			matches = append(matches, measurement)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("%w: quote measurements are not accepted", ErrAttestationFailed)
	}
	selected := matches[0]
	for _, candidate := range matches[1:] {
		if candidate.GPUCount != selected.GPUCount || !slices.Equal(candidate.ExpectedGPUs, selected.ExpectedGPUs) ||
			candidate.BindsWorkload != selected.BindsWorkload ||
			(candidate.NVSwitchCount == nil) != (selected.NVSwitchCount == nil) ||
			candidate.NVSwitchCount != nil && *candidate.NVSwitchCount != *selected.NVSwitchCount {
			return nil, fmt.Errorf("%w: ambiguous measurement policy", ErrMeasurementPolicy)
		}
	}
	return &selected, nil
}
