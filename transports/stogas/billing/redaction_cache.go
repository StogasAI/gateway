package billing

import (
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type sharedRedactionPlan struct {
	owner  *keyConfigCache
	digest [32]byte
	config *policy.Config
	// matcher builds the matcher once. The requests that need it meanwhile wait
	// for that build, which takes about 80 ms for the largest dictionary and
	// 5 ms for a thousand names. Each request builds in its CPU place, which
	// bounds how many dictionaries build at once.
	matcher func() (*redaction.Policy, error)
	built   bool
	bytes   int64
	refs    int
}

// redactionPlanDigest identifies a matcher by the redaction settings alone.
func redactionPlanDigest(config *policy.Config) [32]byte {
	var plugins *policy.Plugins
	if config != nil {
		plugins = config.Plugins
	}
	return plugins.RedactionDigest()
}

func redactionSourcesDigest(config *policy.Config) [32]byte {
	if config == nil {
		return sha256.Sum256(nil)
	}
	sections := config.PluginSources
	if len(sections) == 0 && config.Plugins != nil {
		sections = []*policy.Plugins{config.Plugins}
	}
	parts := make([]string, 0, len(sections))
	for _, plugins := range sections {
		if plugins == nil || plugins.Redaction == nil {
			continue
		}
		digest := redactionPlanDigest(&policy.Config{Plugins: plugins})
		parts = append(parts, string(digest[:]))
	}
	slices.Sort(parts)
	parts = slices.Compact(parts)
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(part))
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func (snapshot *PolicySnapshot) RedactionIdentity() [32]byte {
	if snapshot.shared != nil {
		return snapshot.shared.redactionID
	}
	return redactionSourcesDigest(snapshot.Config)
}

// addPlanLocked caches a plan without a reference or a matcher yet.
func (c *keyConfigCache) addPlanLocked(digest [32]byte, config *policy.Config, bytes int64) *sharedRedactionPlan {
	plan := &sharedRedactionPlan{owner: c, digest: digest, config: config, bytes: bytes}
	plan.matcher = sync.OnceValues(plan.build)
	c.plans[digest] = plan
	c.bytes += bytes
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
	compiled, err := policy.CompileRedaction(plan.config)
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
func (snapshot *KeyConfigSnapshot) ActivePlugins(config *policy.Config, keys customerkey.Keys) (*policy.ActivePlugins, error) {
	if snapshot == nil || snapshot.owner == nil || snapshot.Claims == nil || config == nil {
		return nil, ErrGatewayUnavailable
	}
	if err := keys.Validate(snapshot.EncryptionKeys); err != nil {
		return nil, err
	}
	c := snapshot.owner
	var opened []*sharedPolicySource
	defer func() { c.releaseSources(opened) }()
	plugins := make([]*policy.Plugins, 0, len(config.ActiveEncryptedPlugins))
	for _, encrypted := range config.ActiveEncryptedPlugins {
		for _, id := range encrypted.EncryptionKeyIDs() {
			if !customerkey.Registered(snapshot.EncryptionKeys, id) {
				return nil, customerkey.ErrKey
			}
		}
		source, err := c.acquireEncryptedPlugins(encrypted, snapshot.Claims.OrganizationID, keys)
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
		plugins = append(plugins, source.value.Config.Plugins)
	}
	active, err := config.WithOpened(plugins)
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
	sections := active.PluginSources
	parts := make([]*redaction.Policy, 0, len(sections))
	for _, plugins := range sections {
		// Only redaction compiles to a matcher.
		if plugins == nil || plugins.Redaction == nil {
			continue
		}
		c.mu.Lock()
		plan := c.plans[redactionPlanDigest(&policy.Config{Plugins: plugins})]
		if plan != nil {
			plan.refs++
		}
		c.mu.Unlock()
		if plan == nil {
			// Request-supplied plaintext is deliberately not retained in the
			// shared cache. Saved rules retain plans through their source.
			compiled, err := policy.CompileRedaction(&policy.Config{Plugins: plugins})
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
	return &policy.ActivePlugins{Redaction: combined, TextExtraction: active.TextExtraction(), Export: exports, Screening: screenings}, nil
}

func conditionalReferenceBytes(source *sharedPolicySource) int64 {
	return int64(128 + len(source.cacheKey))
}
