package chutese2ee

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crypto/mlkem"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/maximhq/bifrost/transports/stogas/tee"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

// attestor verifies Chutes instances and shares the verifications across every credential. One
// call to a chute's evidence returns every instance of the chute, so a chute has at most one
// verification run at a time, which covers every instance that the gateway saw and needs it.
type attestor struct {
	api          *apiClient
	diagnostics  *diagnostics
	policies     *policyCache
	images       *imageDigests
	tdx          *tee.TDX
	gpus         *tee.NVIDIA
	cacheMu      sync.Mutex
	cache        map[string]verifiedInstance
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	lifecycleMu  sync.Mutex
	closing      bool
	refreshMu    sync.Mutex
	observed     map[string]map[string]observedAttestationInstance
	refresh      map[string]*attestationRefreshState
	failures     map[string]instanceFailure
	flights      singleflight.Group
	refreshSlots chan struct{}
}

type observedAttestationInstance struct {
	Instance discoveredInstance
	LastSeen time.Time
}

// attestationRefreshState holds a chute's verification runs. NextAttempt delays the next run after
// a run that failed, and LastError is that failure, which a caller that arrives meanwhile gets.
// RenewAfter is the share of a verification's lifetime after which the chute renews, chosen once
// for the chute between a half and three quarters, so gateways renew a chute at different times.
type attestationRefreshState struct {
	Target      ModelTarget
	Failures    int
	NextAttempt time.Time
	LastError   error
	Refreshing  bool
	RenewAfter  float64
}

// instanceFailure delays checking an instance key again after its evidence failed. A verdict on
// the evidence holds while the measurement list keeps the digest it was made under.
type instanceFailure struct {
	Until        time.Time
	PolicyDigest string
	Missing      int
	Err          error
}

const (
	maximumAttestationCacheEntries     = 2048
	maximumConcurrentEvidenceRefreshes = 3
)

var (
	errAttestorClosed   = fmt.Errorf("%w: the gateway is stopping", ErrVerifierUnavailable)
	errVerificationBusy = fmt.Errorf("%w: the gateway is verifying other chutes", ErrVerifierUnavailable)
	// errEvidenceMissing is an instance that Chutes returned no evidence for, as for an instance
	// that just started.
	errEvidenceMissing = errors.New("Chutes has no evidence for the instance")
)

func newAttestor(api *apiClient, diagnostics *diagnostics, nvidiaServiceKey string) (*attestor, error) {
	if api == nil || diagnostics == nil {
		return nil, ErrAttestationFailed
	}
	tdx, err := tee.NewTDX(diagnostics.intelCollateral.record)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := &attestor{
		api:          api,
		diagnostics:  diagnostics,
		policies:     &policyCache{api: api, ctx: ctx, observe: diagnostics.measurementList.record},
		images:       &imageDigests{api: api, ctx: ctx, observe: diagnostics.imageDigestList.record},
		tdx:          tdx,
		gpus:         tee.NewNVIDIA(nvidiaServiceKey, diagnostics.nvidia.record, diagnostics.nvidiaKeys.record),
		cache:        make(map[string]verifiedInstance),
		ctx:          ctx,
		cancel:       cancel,
		observed:     make(map[string]map[string]observedAttestationInstance),
		refresh:      make(map[string]*attestationRefreshState),
		failures:     make(map[string]instanceFailure),
		refreshSlots: make(chan struct{}, maximumConcurrentEvidenceRefreshes),
	}
	result.wg.Add(1)
	go result.refreshLoop()
	return result, nil
}

func (a *attestor) close() {
	if a == nil {
		return
	}
	a.lifecycleMu.Lock()
	if a.closing {
		a.lifecycleMu.Unlock()
		return
	}
	a.closing = true
	a.lifecycleMu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	a.wg.Wait()
	a.tdx.Close()
	a.gpus.Close()
	a.refreshMu.Lock()
	a.observed = nil
	a.refresh = nil
	a.failures = nil
	a.refreshMu.Unlock()
	a.cacheMu.Lock()
	a.cache = nil
	a.cacheMu.Unlock()
}

// enter registers work that close waits for, unless the attestor is closing.
func (a *attestor) enter() bool {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.closing {
		return false
	}
	a.wg.Add(1)
	return true
}

// start runs the chute's verification, or joins the run in progress. The run has its own
// deadline, so a caller that gives up does not fail the callers that wait with it.
func (a *attestor) start(target ModelTarget, discovered []discoveredInstance, renewing bool) <-chan singleflight.Result {
	return a.flights.DoChan(modelTargetKey(target), func() (any, error) {
		if !a.enter() {
			return nil, errAttestorClosed
		}
		defer a.wg.Done()
		ctx, cancel := context.WithTimeout(a.ctx, attestationTimeout)
		defer cancel()
		result, err := a.verifyOnce(ctx, target, discovered, renewing)
		a.recordRefreshResult(target, err, time.Now())
		return result, err
	})
}

// verify runs the chute's verification and waits for it.
func (a *attestor) verify(
	ctx context.Context,
	target ModelTarget,
	discovered []discoveredInstance,
	renewing bool,
) (*attestationResult, error) {
	if a == nil || a.api == nil || a.diagnostics == nil {
		return nil, ErrAttestationFailed
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case outcome := <-a.start(target, discovered, renewing):
		result, _ := outcome.Val.(*attestationResult)
		return result, outcome.Err
	}
}

// verifyFirst returns the first discovered instance with a verification, as soon as the chute's
// run verifies one. Instances that discovery returned after a run began get a run of their own.
func (a *attestor) verifyFirst(
	ctx context.Context,
	target ModelTarget,
	discovered []discoveredInstance,
) (verifiedInstance, error) {
	firstCached := func() (verifiedInstance, bool) {
		now := time.Now()
		for _, instance := range discovered {
			if verification, ok := a.cachedInstance(target, instance, now); ok {
				return verification, true
			}
		}
		return verifiedInstance{}, false
	}
	if verification, ok := firstCached(); ok {
		return verification, nil
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for round := 0; ; round++ {
		if err := a.waiting(target, discovered, time.Now()); err != nil {
			return verifiedInstance{}, err
		}
		results := a.start(target, discovered, false)
	waiting:
		for {
			select {
			case <-ctx.Done():
				return verifiedInstance{}, ctx.Err()
			case outcome := <-results:
				if verification, ok := firstCached(); ok {
					return verification, nil
				}
				result, _ := outcome.Val.(*attestationResult)
				if outcome.Err == nil && round == 0 && !result.coversAny(discovered) {
					break waiting
				}
				if outcome.Err != nil {
					return verifiedInstance{}, outcome.Err
				}
				if result != nil && result.FirstFailure != nil {
					return verifiedInstance{}, result.FirstFailure
				}
				return verifiedInstance{}, ErrAttestationFailed
			case <-ticker.C:
				if verification, ok := firstCached(); ok {
					return verification, nil
				}
			}
		}
	}
}

func (r *attestationResult) coversAny(discovered []discoveredInstance) bool {
	if r == nil {
		return false
	}
	for _, instance := range discovered {
		if _, covered := r.Covered[instance.ID]; covered {
			return true
		}
	}
	return false
}

// waiting returns why a caller gets no verification run now: the chute's last run failed and its
// wait has not passed, or every discovered instance waits after its evidence failed.
func (a *attestor) waiting(target ModelTarget, discovered []discoveredInstance, now time.Time) error {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	if state := a.refresh[target.ChuteID]; state != nil && state.LastError != nil && now.Before(state.NextAttempt) {
		return state.LastError
	}
	var first error
	for _, instance := range discovered {
		failure, waiting := a.failureLocked(target, instance, a.policies.digest(), now)
		if !waiting {
			return nil
		}
		if first == nil {
			first = failure.Err
		}
	}
	return first
}

// failureLocked returns an instance key's failure while it still delays the next check.
func (a *attestor) failureLocked(target ModelTarget, instance discoveredInstance, policyDigest string, now time.Time) (instanceFailure, bool) {
	failure, ok := a.failures[attestationCacheKey(target, instance.ID, instance.PublicKey)]
	if !ok || !now.Before(failure.Until) || (failure.PolicyDigest != "" && failure.PolicyDigest != policyDigest) {
		return instanceFailure{}, false
	}
	return failure, true
}

// verifyOnce fetches the chute's evidence once and checks the instances that need it: every
// instance that the gateway saw recently, when renewing, and otherwise those without a current
// verification. Instances whose evidence failed recently wait. An error is a failure of the run
// itself, such as evidence that could not be fetched. A failure of one instance's evidence is
// counted in the result.
func (a *attestor) verifyOnce(
	ctx context.Context,
	target ModelTarget,
	discovered []discoveredInstance,
	renewing bool,
) (*attestationResult, error) {
	if !validModelTarget(target) || len(discovered) > maximumInstancesPerChute {
		return nil, ErrAttestationFailed
	}
	for _, instance := range discovered {
		if !canonicalUUID(instance.ID) || len(instance.PublicKey) == 0 {
			return nil, fmt.Errorf("%w: invalid discovered instance", ErrAttestationFailed)
		}
		keyBytes, err := base64.StdEncoding.Strict().DecodeString(instance.PublicKey)
		if err != nil || len(keyBytes) != mlkem.EncapsulationKeySize768 {
			return nil, fmt.Errorf("%w: invalid discovered instance key", ErrAttestationFailed)
		}
	}
	chuteID := target.ChuteID
	policy, err := a.policies.current(ctx)
	if err != nil {
		a.diagnostics.recordAttestationFailure(chuteID, diagnosticErrorClass(err))
		return nil, err
	}
	now := time.Now()
	candidates := a.candidates(target, discovered)
	cached := a.cachedInstances(target, candidates, policy, now)
	result := &attestationResult{
		Instances:     cached,
		Covered:       make(map[string]struct{}),
		FailureCounts: make(map[string]int),
		PolicyDigest:  policy.Digest,
	}
	// The caller's instances come first, so the caller waits for as few checks as possible.
	var pending []discoveredInstance
	a.refreshMu.Lock()
	for _, instance := range candidates {
		if _, current := cached[instance.ID]; current && !renewing {
			continue
		}
		if _, waiting := a.failureLocked(target, instance, policy.Digest, now); waiting {
			continue
		}
		pending = append(pending, instance)
		result.Covered[instance.ID] = struct{}{}
	}
	renewAfter := a.renewAfterLocked(target)
	a.refreshMu.Unlock()
	if len(pending) == 0 {
		return result, nil
	}
	select {
	case a.refreshSlots <- struct{}{}:
		a.diagnostics.evidenceInFlight.Add(1)
		defer func() { a.diagnostics.evidenceInFlight.Add(-1); <-a.refreshSlots }()
	default:
		a.diagnostics.refuse(&a.diagnostics.evidenceRejected)
		return result, errVerificationBusy
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("generate attestation nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	path := evidencePathPrefix + url.PathEscape(chuteID) + "/evidence?nonce=" + nonce
	var response evidenceResponse
	err = retry.Read(ctx, false, 5*time.Second, func() error {
		response = evidenceResponse{}
		status, latency, requestErr := a.api.requestJSON(
			ctx,
			evidenceTimeout,
			http.MethodGet,
			path,
			nil,
			maxEvidenceBody,
			&response,
		)
		a.diagnostics.recordEvidence(chuteID, status, latency, requestErr)
		return requestErr
	})
	if err != nil {
		return result, fmt.Errorf("%w: fetch Chutes evidence: %w", ErrVerifierUnavailable, err)
	}
	if len(response.Evidence) > maximumInstancesPerChute || len(response.FailedInstanceIDs) > maximumInstancesPerChute {
		return nil, fmt.Errorf("%w: evidence response is too large", ErrAttestationFailed)
	}
	evidenceByID := make(map[string]instanceEvidence, len(response.Evidence))
	for _, item := range response.Evidence {
		if !canonicalUUID(item.InstanceID) {
			return nil, fmt.Errorf("%w: invalid evidence instance", ErrAttestationFailed)
		}
		if _, duplicate := evidenceByID[item.InstanceID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate evidence instance", ErrAttestationFailed)
		}
		evidenceByID[item.InstanceID] = item
	}
	failed := make(map[string]struct{}, len(response.FailedInstanceIDs))
	for _, instanceID := range response.FailedInstanceIDs {
		if !canonicalUUID(instanceID) {
			return nil, fmt.Errorf("%w: invalid failed evidence instance", ErrAttestationFailed)
		}
		if _, duplicate := failed[instanceID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate failed evidence instance", ErrAttestationFailed)
		}
		if _, hasEvidence := evidenceByID[instanceID]; hasEvidence {
			return nil, fmt.Errorf("%w: contradictory evidence response", ErrAttestationFailed)
		}
		failed[instanceID] = struct{}{}
	}

	var resultMu sync.Mutex
	var unavailable error
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(3)
	for _, instance := range pending {
		item, ok := evidenceByID[instance.ID]
		if !ok {
			category := "evidence_missing"
			if _, explicitlyFailed := failed[instance.ID]; explicitlyFailed {
				category = "evidence_unavailable"
			}
			resultMu.Lock()
			result.FailureCounts[category]++
			result.FirstFailure = cmpError(result.FirstFailure, errEvidenceMissing)
			resultMu.Unlock()
			a.recordInstanceFailure(target, instance, "", errEvidenceMissing, time.Now())
			continue
		}
		group.Go(func() error {
			checked, verifyErr := verifyTDXEvidence(groupContext, item, chuteID, instance, nonce, policy, a.tdx, time.Now())
			measurement := checked.measurement
			if verifyErr == nil && target.GPUCount > measurement.GPUCount {
				verifyErr = fmt.Errorf("%w: assigned GPU count exceeds the TEE host policy", ErrGPUAttestationFailed)
			}
			if verifyErr == nil && checked.workload != nil {
				verifyErr = a.images.check(groupContext, chuteID, instance.Version, checked.workload.ImageDigest)
			}
			var checkedAt, validUntil time.Time
			if verifyErr == nil {
				checkedAt, validUntil, verifyErr = a.verifyDevices(groupContext, item, checked, nonce+instance.PublicKey, target.GPUCount)
			}
			if verifyErr != nil {
				category := diagnosticErrorClass(verifyErr)
				resultMu.Lock()
				result.FailureCounts[category]++
				if errors.Is(verifyErr, ErrVerifierUnavailable) || errors.Is(verifyErr, context.DeadlineExceeded) ||
					errors.Is(verifyErr, context.Canceled) {
					// A service that did not answer says nothing about the instance, so the chute
					// tries again after its own wait.
					unavailable = cmpError(unavailable, verifyErr)
				} else if result.FirstFailure == nil || errors.Is(result.FirstFailure, errEvidenceMissing) {
					// A verdict on an instance says more than an instance without evidence.
					result.FirstFailure = verifyErr
				}
				resultMu.Unlock()
				if !errors.Is(verifyErr, ErrVerifierUnavailable) && groupContext.Err() == nil {
					// The instance failed a check, so an earlier verification stops serving it now.
					resultMu.Lock()
					delete(result.Instances, instance.ID)
					resultMu.Unlock()
					a.revoke(target, instance)
					a.diagnostics.recordVerdict(chuteID, verifyErr)
					a.recordInstanceFailure(target, instance, policy.Digest, verifyErr, time.Now())
				}
				return nil
			}
			verification := verifiedInstance{
				InstanceID:            instance.ID,
				PublicKey:             instance.PublicKey,
				GPUCount:              target.GPUCount,
				MeasurementDigest:     policy.Digest,
				MeasurementName:       measurement.Name,
				MeasurementVersion:    measurement.Version,
				MeasurementSHA512:     measurement.registersSHA512(),
				MeasurementRecord:     measurement.record(),
				KeyPossessionVerified: checked.keyPossessionVerified,
				VerifiedAt:            checkedAt,
				ValidUntil:            validUntil,
				RenewAt:               renewalTime(checkedAt, validUntil, renewAfter),
			}
			resultMu.Lock()
			result.Instances[instance.ID] = verification
			resultMu.Unlock()
			a.storeCachedInstances(target, map[string]verifiedInstance{instance.ID: verification})
			a.clearInstanceFailure(target, instance)
			return nil
		})
	}
	_ = group.Wait()
	for category, count := range result.FailureCounts {
		for range count {
			a.diagnostics.recordAttestationFailure(chuteID, category)
		}
	}
	if unavailable != nil {
		return result, unavailable
	}
	return result, nil
}

// verifyDevices has NVIDIA check the instance's GPUs and, on a host that passes them through, its
// NVSwitches. Both carry the hash of the nonce and the instance's key, and the result serves until
// the first of NVIDIA's results expires.
func (a *attestor) verifyDevices(
	ctx context.Context,
	evidence instanceEvidence,
	checked checkedEvidence,
	binding string,
	gpuCount int,
) (checkedAt, validUntil time.Time, err error) {
	hash := sha256.Sum256([]byte(binding))
	nonce := hex.EncodeToString(hash[:])
	checkedAt, validUntil, err = a.gpus.Verify(ctx, evidence.GPUEvidence, nonce, gpuCount, checked.measurement.ExpectedGPUs)
	if err == nil && len(checked.switches) > 0 {
		var switchesUntil time.Time
		checkedAt, switchesUntil, err = a.gpus.VerifySwitches(ctx, checked.switches, nonce, len(checked.switches))
		if switchesUntil.Before(validUntil) {
			validUntil = switchesUntil
		}
	}
	switch {
	case errors.Is(err, tee.ErrNVIDIAUnavailable):
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %w", ErrVerifierUnavailable, err)
	case err != nil:
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %w", ErrGPUAttestationFailed, err)
	}
	return checkedAt, validUntil, nil
}

func cmpError(first, next error) error {
	if first != nil {
		return first
	}
	return next
}

// candidates are the instances that a run of the chute covers: those the caller discovered,
// then the others that the gateway saw recently.
func (a *attestor) candidates(target ModelTarget, discovered []discoveredInstance) []discoveredInstance {
	result := slices.Clone(discovered)
	seen := make(map[string]struct{}, len(discovered))
	for _, instance := range discovered {
		seen[instance.ID] = struct{}{}
	}
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	observed := slices.Collect(maps.Values(a.observed[target.ChuteID]))
	sort.Slice(observed, func(left, right int) bool { return observed[left].Instance.ID < observed[right].Instance.ID })
	for _, instance := range observed {
		if _, duplicate := seen[instance.Instance.ID]; duplicate || len(result) >= maximumInstancesPerChute {
			continue
		}
		seen[instance.Instance.ID] = struct{}{}
		result = append(result, instance.Instance)
	}
	return result
}

// recordInstanceFailure delays the next check of an instance key whose evidence failed: a verdict
// waits 15 to 30 minutes unless the measurement list changes, and missing evidence waits 30
// seconds, doubling up to 10 minutes.
func (a *attestor) recordInstanceFailure(target ModelTarget, instance discoveredInstance, policyDigest string, err error, now time.Time) {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	if a.failures == nil {
		return
	}
	key := attestationCacheKey(target, instance.ID, instance.PublicKey)
	failure := instanceFailure{Err: err, PolicyDigest: policyDigest}
	if policyDigest == "" {
		failure.Missing = a.failures[key].Missing + 1
		wait := missingEvidenceWaitMinimum
		for range min(failure.Missing-1, 8) {
			wait *= 2
		}
		failure.Until = now.Add(retry.Jitter(min(wait, missingEvidenceWaitMaximum)))
	} else {
		failure.Until = now.Add(retry.Jitter(failedInstanceWait))
	}
	if _, exists := a.failures[key]; !exists && len(a.failures) >= maximumAttestationCacheEntries {
		oldestKey := ""
		for candidateKey, candidate := range a.failures {
			if oldestKey == "" || candidate.Until.Before(a.failures[oldestKey].Until) {
				oldestKey = candidateKey
			}
		}
		delete(a.failures, oldestKey)
	}
	a.failures[key] = failure
}

func (a *attestor) clearInstanceFailure(target ModelTarget, instance discoveredInstance) {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	delete(a.failures, attestationCacheKey(target, instance.ID, instance.PublicKey))
}

func (a *attestor) observe(target ModelTarget, discovered []discoveredInstance) {
	if a == nil || !validModelTarget(target) || len(discovered) == 0 {
		return
	}
	chuteID := target.ChuteID
	now := time.Now()
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	if a.observed == nil || a.refresh == nil {
		return
	}
	instances := a.observed[chuteID]
	if instances == nil {
		if len(a.observed) >= maximumDiagnosticChutes {
			return
		}
		instances = make(map[string]observedAttestationInstance)
		a.observed[chuteID] = instances
	}
	state := a.refreshStateLocked(target)
	if state == nil {
		return
	}
	state.Target = target
	for _, instance := range discovered {
		instances[instance.ID] = observedAttestationInstance{
			Instance: discoveredInstance{ID: instance.ID, PublicKey: instance.PublicKey},
			LastSeen: now,
		}
	}
	for len(instances) > maximumInstancesPerChute {
		oldestID := ""
		var oldest time.Time
		for instanceID, instance := range instances {
			if oldestID == "" || instance.LastSeen.Before(oldest) {
				oldestID = instanceID
				oldest = instance.LastSeen
			}
		}
		delete(instances, oldestID)
	}
}

// refreshStateLocked returns the chute's state, made on first use with its own renewal point.
func (a *attestor) refreshStateLocked(target ModelTarget) *attestationRefreshState {
	state := a.refresh[target.ChuteID]
	if state != nil {
		return state
	}
	if a.refresh == nil || len(a.refresh) >= maximumDiagnosticChutes {
		return nil
	}
	offset, err := rand.Int(rand.Reader, big.NewInt(1000))
	share := 0.625
	if err == nil {
		share = 0.5 + 0.25*float64(offset.Int64())/1000
	}
	state = &attestationRefreshState{Target: target, RenewAfter: share}
	a.refresh[target.ChuteID] = state
	return state
}

func (a *attestor) renewAfterLocked(target ModelTarget) float64 {
	if state := a.refreshStateLocked(target); state != nil {
		return state.RenewAfter
	}
	return 0.5
}

func (a *attestor) refreshLoop() {
	defer a.wg.Done()
	ticker := time.NewTicker(attestationRefreshTick)
	defer ticker.Stop()
	var refreshes sync.WaitGroup
	defer refreshes.Wait()
	var readingPolicy sync.Mutex
	for {
		select {
		case <-a.ctx.Done():
			return
		case now := <-ticker.C:
			if a.holdsVerifications() && a.policies.due(now) && readingPolicy.TryLock() {
				refreshes.Add(1)
				go func() {
					defer refreshes.Done()
					defer readingPolicy.Unlock()
					_, _ = a.policies.current(a.ctx)
				}()
			}
			for _, batch := range a.dueRefreshes(now) {
				refreshes.Add(1)
				go func() {
					defer refreshes.Done()
					a.refreshObserved(batch.Target, batch.Instances, batch.Renewing)
				}()
			}
		}
	}
}

type attestationRefreshBatch struct {
	Target    ModelTarget
	Instances []discoveredInstance
	Renewing  bool
}

// dueRefreshes returns the chutes in use that need a verification run: one whose first
// verification passed its renewal point renews every instance, and one with an instance that has
// no verification and no recent failure checks those instances. A run that failed delays the next.
func (a *attestor) dueRefreshes(now time.Time) map[string]attestationRefreshBatch {
	result := make(map[string]attestationRefreshBatch)
	policyDigest := a.policies.digest()
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	for key, failure := range a.failures {
		if !now.Before(failure.Until) {
			delete(a.failures, key)
		}
	}
	for chuteID := range a.refresh {
		if len(a.observed[chuteID]) == 0 {
			delete(a.refresh, chuteID)
		}
	}
	for chuteID, instances := range a.observed {
		for instanceID, instance := range instances {
			if now.Sub(instance.LastSeen) >= attestationObservationTTL {
				delete(instances, instanceID)
			}
		}
		if len(instances) == 0 {
			delete(a.observed, chuteID)
			delete(a.refresh, chuteID)
			continue
		}
		state := a.refresh[chuteID]
		if state == nil || !validModelTarget(state.Target) || state.Refreshing || now.Before(state.NextAttempt) {
			continue
		}
		batch := attestationRefreshBatch{Target: state.Target}
		missing := false
		for _, observed := range instances {
			batch.Instances = append(batch.Instances, observed.Instance)
			if _, waiting := a.failureLocked(state.Target, observed.Instance, policyDigest, now); waiting {
				continue
			}
			verification, ok := a.cachedInstance(state.Target, observed.Instance, now)
			switch {
			case ok && !now.Before(verification.RenewAt):
				batch.Renewing = true
			case !ok:
				missing = true
			}
		}
		if !batch.Renewing && !missing {
			continue
		}
		state.Refreshing = true
		sort.Slice(batch.Instances, func(left, right int) bool {
			return batch.Instances[left].ID < batch.Instances[right].ID
		})
		result[chuteID] = batch
	}
	return result
}

func (a *attestor) refreshObserved(target ModelTarget, discovered []discoveredInstance, renewing bool) {
	chuteID := target.ChuteID
	defer func() {
		a.refreshMu.Lock()
		if state := a.refresh[chuteID]; state != nil {
			state.Refreshing = false
		}
		a.refreshMu.Unlock()
	}()
	_, _ = a.verify(a.ctx, target, discovered, renewing)
}

// recordRefreshResult delays the chute's next run after one that failed: 15 seconds, doubling up
// to 2 minutes, at a random point within each wait, or longer when Chutes asks.
func (a *attestor) recordRefreshResult(target ModelTarget, err error, now time.Time) {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	// A run that the gateway did not start asked Chutes nothing, so it delays nothing.
	if a.refresh == nil || errors.Is(err, errAttestorClosed) || errors.Is(err, errVerificationBusy) {
		return
	}
	state := a.refreshStateLocked(target)
	if state == nil {
		return
	}
	if err == nil {
		state.Failures = 0
		state.NextAttempt = time.Time{}
		state.LastError = nil
		return
	}
	state.Failures++
	delay := attestationRetryMinimum
	for attempt := 1; attempt < state.Failures && delay < attestationRetryMaximum; attempt++ {
		delay *= 2
	}
	delay = retry.Jitter(min(delay, attestationRetryMaximum))
	var statusErr *retry.StatusError
	if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusTooManyRequests && statusErr.RetryAfter > delay {
		delay = statusErr.RetryAfter
	}
	state.NextAttempt = now.Add(delay)
	state.LastError = err
}

// renewalTime is when a verification renews: at the chute's share of its lifetime. A failed
// renewal then keeps a quarter to a half of the lifetime to try again before it expires.
func renewalTime(verifiedAt, validUntil time.Time, share float64) time.Time {
	lifetime := validUntil.Sub(verifiedAt)
	if lifetime <= 0 {
		return verifiedAt
	}
	return verifiedAt.Add(time.Duration(float64(lifetime) * share))
}

// holdsVerifications reports whether the cache holds a verification, which the measurement list
// can revoke.
func (a *attestor) holdsVerifications() bool {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	return len(a.cache) > 0
}

// addVerificationHealth adds each chute's valid verifications to its health: how many instance
// keys they verify, how many of those proved that the instance holds its key, when the first one
// expires and which measurements they matched.
func (a *attestor) addVerificationHealth(health map[string]poolHealth, now time.Time) {
	if a == nil {
		return
	}
	keyPossession := make(map[string]map[string]bool)
	digests := make(map[string]map[string]struct{})
	versions := make(map[string]map[string]struct{})
	a.cacheMu.Lock()
	for key, verification := range a.cache {
		if !now.Before(verification.ValidUntil) || !a.policies.lists(verification.MeasurementRecord) {
			continue
		}
		chuteID, _, _ := strings.Cut(key, "\x00")
		if keyPossession[chuteID] == nil {
			keyPossession[chuteID] = make(map[string]bool)
			digests[chuteID] = make(map[string]struct{})
			versions[chuteID] = make(map[string]struct{})
		}
		binding := verification.InstanceID + "\x00" + verification.PublicKey
		keyPossession[chuteID][binding] = keyPossession[chuteID][binding] || verification.KeyPossessionVerified
		digests[chuteID][verification.MeasurementDigest] = struct{}{}
		versions[chuteID][verification.MeasurementName+"@"+verification.MeasurementVersion] = struct{}{}
		state := health[chuteID]
		if left := max(1, int64(verification.ValidUntil.Sub(now).Seconds())); state.VerificationExpirySeconds == 0 ||
			left < state.VerificationExpirySeconds {
			state.VerificationExpirySeconds = left
		}
		health[chuteID] = state
	}
	a.cacheMu.Unlock()
	for chuteID, bindings := range keyPossession {
		state := health[chuteID]
		state.VerifiedInstances = len(bindings)
		for _, proved := range bindings {
			if proved {
				state.KeyPossessionVerifiedInstances++
			}
		}
		state.MeasurementDigests = slices.Sorted(maps.Keys(digests[chuteID]))
		state.MeasurementVersions = slices.Sorted(maps.Keys(versions[chuteID]))
		health[chuteID] = state
	}
	a.refreshMu.Lock()
	for chuteID, instances := range a.observed {
		state := health[chuteID]
		state.ObservedInstances = len(instances)
		health[chuteID] = state
	}
	policyDigest := a.policies.digest()
	now = time.Now()
	for key, failure := range a.failures {
		if now.Before(failure.Until) && (failure.PolicyDigest == "" || failure.PolicyDigest == policyDigest) {
			chuteID, _, _ := strings.Cut(key, "\x00")
			state := health[chuteID]
			state.WaitingInstances++
			health[chuteID] = state
		}
	}
	a.refreshMu.Unlock()
}

func (a *attestor) cachedInstance(
	target ModelTarget,
	instance discoveredInstance,
	now time.Time,
) (verifiedInstance, bool) {
	if a == nil {
		return verifiedInstance{}, false
	}
	key := attestationCacheKey(target, instance.ID, instance.PublicKey)
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	verification, ok := a.cache[key]
	if !ok {
		return verifiedInstance{}, false
	}
	if !now.Before(verification.ValidUntil) || verification.InstanceID != instance.ID ||
		verification.PublicKey != instance.PublicKey || verification.GPUCount != target.GPUCount ||
		!a.policies.lists(verification.MeasurementRecord) {
		delete(a.cache, key)
		return verifiedInstance{}, false
	}
	return verification, true
}

// revoke removes an instance's verification. Every pool reads verifications here, so the instance
// gets no further request from any credential.
func (a *attestor) revoke(target ModelTarget, instance discoveredInstance) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	delete(a.cache, attestationCacheKey(target, instance.ID, instance.PublicKey))
}

func (a *attestor) cachedInstances(
	target ModelTarget,
	discovered []discoveredInstance,
	policy *policySnapshot,
	now time.Time,
) map[string]verifiedInstance {
	result := make(map[string]verifiedInstance)
	if a == nil {
		return result
	}
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	for key, verification := range a.cache {
		if !now.Before(verification.ValidUntil) || !policy.lists(verification.MeasurementRecord) {
			delete(a.cache, key)
		}
	}
	for _, instance := range discovered {
		verification, ok := a.cache[attestationCacheKey(target, instance.ID, instance.PublicKey)]
		if ok && verification.InstanceID == instance.ID && verification.PublicKey == instance.PublicKey && verification.GPUCount == target.GPUCount {
			result[instance.ID] = verification
		}
	}
	return result
}

func (a *attestor) storeCachedInstances(target ModelTarget, instances map[string]verifiedInstance) {
	if a == nil || len(instances) == 0 {
		return
	}
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	if a.cache == nil {
		return
	}
	for _, verification := range instances {
		if verification.GPUCount != target.GPUCount || target.GPUCount < 1 || target.GPUCount > 8 {
			continue
		}
		key := attestationCacheKey(target, verification.InstanceID, verification.PublicKey)
		if _, exists := a.cache[key]; !exists {
			for len(a.cache) >= maximumAttestationCacheEntries {
				oldestKey := ""
				var oldestExpiry time.Time
				for candidateKey, candidate := range a.cache {
					if oldestKey == "" || candidate.ValidUntil.Before(oldestExpiry) ||
						(candidate.ValidUntil.Equal(oldestExpiry) && candidateKey < oldestKey) {
						oldestKey = candidateKey
						oldestExpiry = candidate.ValidUntil
					}
				}
				delete(a.cache, oldestKey)
				// The instance stops serving before its verification ends, and the next run
				// verifies it again in place of another.
				if a.diagnostics != nil && time.Now().Before(oldestExpiry) {
					a.diagnostics.refuse(&a.diagnostics.verificationsEvicted)
				}
			}
		}
		a.cache[key] = verification
	}
}

func attestationCacheKey(target ModelTarget, instanceID, publicKey string) string {
	digest := sha512.Sum512([]byte(publicKey))
	return target.ChuteID + "\x00" + fmt.Sprintf("%d", target.GPUCount) + "\x00" + instanceID + "\x00" + string(digest[:])
}

func validModelTarget(target ModelTarget) bool {
	return canonicalUUID(target.ChuteID) && target.GPUCount >= 1 && target.GPUCount <= 8
}

func canonicalUUID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed.String() == value
}
