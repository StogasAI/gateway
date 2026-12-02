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
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/maximhq/bifrost/transports/stogas/tee"
	"golang.org/x/sync/singleflight"
)

// While the gateway holds verifications it reads Chutes' measurement list every 5 minutes, so a
// measurement that Chutes withdraws stops serving within 5 minutes although a verification lasts
// as long as NVIDIA's result.
const measurementPolicyTTL = 5 * time.Minute

type policySnapshot struct {
	Measurements []measurementPolicy
	// records holds the record of every measurement, so a verification can be checked against
	// the current list without verifying the instance again.
	records map[string]struct{}
	Digest  string
	// Skipped counts published records the gateway cannot use.
	Skipped   int
	FetchedAt time.Time
	ExpiresAt time.Time
}

type policyCache struct {
	api    *apiClient
	mu     sync.RWMutex
	value  *policySnapshot
	flight singleflight.Group
}

func (c *policyCache) current(ctx context.Context) (*policySnapshot, error) {
	now := time.Now()
	c.mu.RLock()
	value := c.value
	c.mu.RUnlock()
	if value != nil && now.Before(value.ExpiresAt) {
		return value, nil
	}
	result, err, _ := c.flight.Do("measurements", func() (any, error) {
		now := time.Now()
		c.mu.RLock()
		cached := c.value
		c.mu.RUnlock()
		if cached != nil && now.Before(cached.ExpiresAt) {
			return cached, nil
		}
		var records []json.RawMessage
		fetchErr := retry.Read(ctx, false, 5*time.Second, func() error {
			records = nil
			_, _, requestErr := c.api.requestJSON(
				ctx,
				transportTimeout,
				http.MethodGet,
				measurementsPath,
				nil,
				maxMeasurementBody,
				&records,
			)
			return requestErr
		})
		if fetchErr != nil {
			return nil, fmt.Errorf("fetch measurement policy: %w", fetchErr)
		}
		snapshot, err := supportedMeasurements(records)
		if err != nil {
			return nil, err
		}
		snapshot.FetchedAt = now
		snapshot.ExpiresAt = now.Add(measurementPolicyTTL)
		c.mu.Lock()
		c.value = &snapshot
		c.mu.Unlock()
		return &snapshot, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*policySnapshot), nil
}

// lists reports whether the last accepted list holds a measurement record, without fetching the
// list.
func (c *policyCache) lists(record string) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.value.lists(record)
}

// stale reports whether the list is due to be read again.
func (c *policyCache) stale(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.value == nil || !now.Before(c.value.ExpiresAt)
}

// skipped reports how many records of the last accepted list the gateway cannot
// use, without fetching the list.
func (c *policyCache) skipped() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.value == nil {
		return 0
	}
	return c.value.Skipped
}

// supportedMeasurements returns the records a quote can match, in a stable order,
// their digest, and how many records it skipped. The list is an allowlist, so
// dropping a record can only narrow it: a record that does not decode, is
// malformed, or names GPUs that NRAS verification rejects is skipped instead of
// disabling every chute. Node diagnostics report the skipped count.
func supportedMeasurements(records []json.RawMessage) (policySnapshot, error) {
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
			return policySnapshot{}, fmt.Errorf("%w: encode measurement", ErrMeasurementPolicy)
		}
		unique[string(identity)] = measurement
	}
	if len(unique) == 0 {
		return policySnapshot{}, fmt.Errorf("%w: no supported measurement", ErrMeasurementPolicy)
	}
	identities := slices.Sorted(maps.Keys(unique))
	measurements := make([]measurementPolicy, 0, len(identities))
	for _, identity := range identities {
		measurements = append(measurements, unique[identity])
	}
	encoded, err := json.Marshal(measurements)
	if err != nil {
		return policySnapshot{}, fmt.Errorf("%w: encode policy", ErrMeasurementPolicy)
	}
	digest := sha256.Sum256(encoded)
	listed := make(map[string]struct{}, len(measurements))
	for _, measurement := range measurements {
		listed[measurement.record()] = struct{}{}
	}
	return policySnapshot{Measurements: measurements, records: listed, Digest: hex.EncodeToString(digest[:]), Skipped: skipped}, nil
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
		if candidate.GPUCount != selected.GPUCount || !slices.Equal(candidate.ExpectedGPUs, selected.ExpectedGPUs) {
			return nil, fmt.Errorf("%w: ambiguous measurement policy", ErrMeasurementPolicy)
		}
	}
	return &selected, nil
}
