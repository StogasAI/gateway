package billing

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

type sharedRedactionPlan struct {
	owner *keyConfigCache
	// section is the plugin section that holds the redaction alone.
	section *policy.Processing
	// matcher builds the matcher once. The requests that need it meanwhile wait
	// for that build, which takes about 80 ms for the largest dictionary and
	// 5 ms for a thousand names. Each request builds in its CPU place, which
	// bounds how many dictionaries build at once.
	matcher func() (*redaction.Policy, error)
	built   bool
	bytes   int64
	refs    int
}

// planLocked references the plan of the redaction, whose matcher is not built yet when the plan is new.
func (c *keyConfigCache) planLocked(selected *redactionconfig.Config) *sharedRedactionPlan {
	plan := c.plans[selected.Digest()]
	if plan == nil {
		raw, _ := json.Marshal(selected)
		plan = &sharedRedactionPlan{owner: c, section: &policy.Processing{Redaction: selected}, bytes: int64(len(raw))*4 + 256}
		plan.matcher = sync.OnceValues(plan.build)
		if c.plans == nil {
			c.plans = map[[64]byte]*sharedRedactionPlan{}
		}
		c.plans[selected.Digest()] = plan
		c.bytes += plan.bytes
	}
	plan.refs++
	return plan
}

func (plan *sharedRedactionPlan) get() (*redaction.Policy, error) {
	c := plan.owner
	c.mu.Lock()
	if plan.built {
		c.planStats.Hits++
	} else {
		c.planStats.Misses++
	}
	c.mu.Unlock()
	return plan.matcher()
}

func (plan *sharedRedactionPlan) build() (*redaction.Policy, error) {
	c := plan.owner
	started := time.Now()
	compiled, err := plan.section.Redaction.Compile()
	micros := uint64(time.Since(started).Microseconds())
	c.mu.Lock()
	defer c.mu.Unlock()
	plan.built = true
	c.planStats.Builds++
	c.planStats.BuildTotalMicros += micros
	c.planStats.BuildMaxMicros = max(c.planStats.BuildMaxMicros, micros)
	if err != nil {
		c.planStats.BuildFailures++
		return nil, err
	}
	weight := compiled.MemoryBytes()
	plan.bytes += weight
	c.planStats.LargestEntryBytes = max(c.planStats.LargestEntryBytes, plan.bytes)
	// A build may outlive the last cached key reference. Its active request
	// still owns the result, but must not repopulate the cache after eviction.
	if plan.refs > 0 {
		c.bytes += weight
		c.trimLocked()
	}
	return compiled, nil
}

type PolicyCacheDiagnostics struct {
	Entries           int    `json:"entries"`
	SharedPolicies    int    `json:"sharedPolicies"`
	EstimatedBytes    int64  `json:"estimatedBytes"`
	BudgetBytes       int64  `json:"budgetBytes"`
	Hits              uint64 `json:"hits"`
	Misses            uint64 `json:"misses"`
	Evictions         uint64 `json:"evictions"`
	Expired           uint64 `json:"expired"`
	Builds            uint64 `json:"builds"`
	BuildFailures     uint64 `json:"buildFailures"`
	BuildTotalMicros  uint64 `json:"buildTotalMicros"`
	BuildMaxMicros    uint64 `json:"buildMaxMicros"`
	EvictedBytes      uint64 `json:"evictedBytes"`
	LargestEntryBytes int64  `json:"largestEntryBytes"`
}

// RedactionPolicy is lazy: cheap access/catalog checks and outer admission must
// precede a cold build. Identical redaction content shares the same matcher,
// even when other fields of the effective policies differ.
func (snapshot *PolicySnapshot) RedactionPolicy() (*redaction.Policy, error) {
	if snapshot == nil {
		return nil, ErrGatewayUnavailable
	}
	if len(snapshot.matchers) == 0 {
		return policy.CompileRedaction(snapshot.Config)
	}
	parts := make([]*redaction.Policy, 0, len(snapshot.matchers))
	for _, plan := range snapshot.matchers {
		compiled, err := plan.get()
		if err != nil {
			return nil, err
		}
		parts = append(parts, compiled)
	}
	if snapshot.shared == nil {
		return redaction.CombinePolicies(parts)
	}
	shared := snapshot.shared
	shared.redactionOnce.Do(func() { shared.redaction, shared.redactionErr = redaction.CombinePolicies(parts) })
	return shared.redaction, shared.redactionErr
}

// ActivePlugins opens only the settings selected by this request.
// Matchers remain interned with their source, and every encrypted open checks
// its matching root even when an earlier caller warmed the compiled source.
func (snapshot *KeyConfigSnapshot) ActiveProcessing(config *policy.Config, keys customerkey.Keys) (*policy.ActiveProcessing, error) {
	if snapshot == nil || snapshot.owner == nil || snapshot.Claims == nil || config == nil {
		return nil, ErrGatewayUnavailable
	}
	if err := keys.Validate(snapshot.EncryptionKeys); err != nil {
		return nil, err
	}
	c := snapshot.owner
	var opened []*sharedPolicySource
	defer func() { c.releaseSources(opened) }()
	processing := make([]*policy.Processing, 0, len(config.ActiveEncryptedSections))
	for _, encrypted := range config.ActiveEncryptedSections {
		for _, id := range encrypted.EncryptionKeyIDs() {
			if !customerkey.Registered(snapshot.EncryptionKeys, id) {
				return nil, customerkey.ErrKey
			}
		}
		source, err := c.acquireEncryptedSections(encrypted, snapshot.Claims.OrganizationID, keys)
		if err != nil {
			return nil, err
		}
		opened = append(opened, source)
		c.mu.Lock()
		if snapshot.retained && snapshot.conditionalSources[source.cacheKey] == nil {
			if snapshot.conditionalSources == nil {
				snapshot.conditionalSources = map[string]*sharedPolicySource{}
			}
			snapshot.conditionalSources[source.cacheKey], snapshot.memory = source, 0
			source.refs++
			c.bytes += conditionalReferenceBytes(source)
			c.trimLocked()
		}
		c.mu.Unlock()
		processing = append(processing, source.value.Config.Processing)
	}
	active, err := config.WithOpened(processing)
	if err != nil {
		return nil, err
	}
	exports, err := active.ExportConfig()
	if err != nil {
		return nil, err
	}
	screenings, err := active.ScreeningConfig()
	if err != nil {
		return nil, err
	}
	sections := active.ProcessingSources
	parts := make([]*redaction.Policy, 0, len(sections))
	for _, processing := range sections {
		// Only redaction compiles to a matcher.
		if processing == nil || processing.Redaction == nil {
			continue
		}
		c.mu.Lock()
		plan := c.plans[processing.Redaction.Digest()]
		if plan != nil {
			plan.refs++
		}
		c.mu.Unlock()
		if plan == nil {
			// Request-supplied plaintext is deliberately not retained in the
			// shared cache. Saved rules retain plans through their source.
			compiled, err := processing.Redaction.Compile()
			if err != nil {
				return nil, err
			}
			parts = append(parts, compiled)
			continue
		}
		compiled, err := plan.get()
		c.mu.Lock()
		c.releasePlanLocked(plan)
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		parts = append(parts, compiled)
	}
	combined, err := redaction.CombinePolicies(parts)
	if err != nil {
		return nil, err
	}
	return &policy.ActiveProcessing{Config: active, Redaction: combined, Export: exports, Screening: screenings}, nil
}

func conditionalReferenceBytes(source *sharedPolicySource) int64 {
	return int64(128 + len(source.cacheKey))
}
