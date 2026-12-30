package billing

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
)

type sharedPolicySource struct {
	cacheKey string
	raw      json.RawMessage
	value    *policy.Source
	// plan is of the policy's own redaction, and otherPlans are of those that only some requests need: the
	// redactions of its rules and of its export destinations.
	plan       *sharedRedactionPlan
	otherPlans []*sharedRedactionPlan
	bytes      int64
	refs       int
	owners     map[policySourceOwner]struct{}
}

type policySourceOwner struct {
	organization, identity string
}
type ownedPolicySource struct {
	source   *sharedPolicySource
	revision int
}
type policySourcePins struct {
	sources []*sharedPolicySource
	known   map[string]int
	byID    map[string]*sharedPolicySource
}

// Owner indexes only identify reusable content. Every reference must be
// confirmed by PostgreSQL before it becomes part of a request snapshot.
func (c *keyConfigCache) indexSourcesLocked(claims *APIKeyClaims, snapshot *PolicySnapshot) {
	if claims == nil || snapshot.Versions == nil || len(snapshot.sourceRefs) != len(*snapshot.Versions) {
		return
	}
	for i, version := range *snapshot.Versions {
		source := snapshot.sourceRefs[i]
		if source == nil || version.ID == "" || version.Revision < 1 {
			continue
		}
		owner := policySourceOwner{claims.OrganizationID, version.identity()}
		previous, exists := c.sourceOwners[owner]
		if exists && previous.revision > version.Revision {
			continue
		}
		if exists && previous.source != source {
			delete(previous.source.owners, owner)
			previous.source.bytes -= sourceOwnerBytes(owner)
			c.bytes -= sourceOwnerBytes(owner)
		}
		if c.sourceOwners == nil {
			c.sourceOwners = map[policySourceOwner]ownedPolicySource{}
		}
		c.sourceOwners[owner] = ownedPolicySource{source, version.Revision}
		if _, exists := source.owners[owner]; !exists {
			if source.owners == nil {
				source.owners = map[policySourceOwner]struct{}{}
			}
			source.owners[owner] = struct{}{}
			source.bytes += sourceOwnerBytes(owner)
			c.bytes += sourceOwnerBytes(owner)
		}
	}
}

func sourceOwnerBytes(owner policySourceOwner) int64 {
	return int64(192 + len(owner.organization) + len(owner.identity))
}

func (c *keyConfigCache) pinSourcesForClaims(claims *APIKeyClaims, previous *KeyConfigSnapshot) policySourcePins {
	result := policySourcePins{known: map[string]int{}, byID: map[string]*sharedPolicySource{}}
	if claims == nil {
		return result
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return result
	}
	identities := []string{"organization:" + claims.OrganizationID, "key:" + claims.KeyID}
	if claims.MemberFolderID != nil {
		identities = append(identities, "folder:"+*claims.MemberFolderID)
	}
	if previous != nil && previous.Versions != nil {
		for _, selections := range previous.Credentials {
			for _, selection := range selections {
				if selection.ID != "" {
					identities = append(identities, "credential:"+selection.ID)
				}
			}
		}
		for _, version := range *previous.Versions {
			identities = append(identities, version.identity())
		}
	}
	for _, identity := range identities {
		if result.byID[identity] != nil {
			continue
		}
		entry, exists := c.sourceOwners[policySourceOwner{claims.OrganizationID, identity}]
		if !exists {
			continue
		}
		entry.source.refs++
		result.sources = append(result.sources, entry.source)
		result.byID[identity] = entry.source
		result.known[identity] = entry.revision
	}
	return result
}

func (c *keyConfigCache) acquireSourceDelta(records []policySourceRecord, organizationID string, pins policySourcePins, key customerkey.Keys) ([]*sharedPolicySource, error) {
	if len(records) < 1 || len(records) > policy.MaxSources || organizationID == "" {
		return nil, ErrGatewayUnavailable
	}
	result := make([]*sharedPolicySource, 0, len(records))
	// When the chain itself is invalid, the caller keeps the sources acquired so far, in order;
	// any other failure releases them.
	fail := func(err error) ([]*sharedPolicySource, error) {
		if errors.Is(err, policy.ErrInvalidConfig) {
			return result, err
		}
		c.releaseSources(result)
		return nil, err
	}
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		identity := record.identity()
		if !record.Scope.Valid() || record.ID == "" || record.Revision < 1 || seen[identity] {
			c.releaseSources(result)
			return nil, ErrGatewayUnavailable
		}
		seen[identity] = true
		document := record.Source
		if len(document) == 0 {
			source := pins.byID[identity]
			if pins.known[identity] != record.Revision || source == nil {
				c.releaseSources(result)
				return nil, ErrGatewayUnavailable
			}
			if !matchesEvery(key, source.value.RequiredEncryptionKeyIDs) {
				c.releaseSources(result)
				return nil, customerkey.ErrKey
			}
			c.mu.Lock()
			source.refs++
			c.mu.Unlock()
			result = append(result, source)
			continue
		}
		if bytes.Equal(bytes.TrimSpace(document), []byte("null")) {
			document = json.RawMessage(`{}`)
		}
		parsed, err := policy.ParseSourceDocument(document)
		if err != nil {
			return fail(err)
		}
		source, err := c.acquireSourceDocument(parsed, document, organizationID, key, true)
		if err != nil {
			return fail(err)
		}
		result = append(result, source)
	}
	return result, nil
}

func (c *keyConfigCache) acquireSource(raw []byte, organizationID string, key customerkey.Keys) (*sharedPolicySource, error) {
	document, err := policy.ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	return c.acquireSourceDocument(document, raw, organizationID, key, false)
}

func (c *keyConfigCache) acquireSourceDocument(document *policy.SourceDocument, raw []byte, organizationID string, key customerkey.Keys, routing bool) (*sharedPolicySource, error) {
	cacheKey := document.Digest()
	if document.Encrypted() {
		if !routing && !matchesEvery(key, document.EncryptionKeyIDs()) {
			return nil, customerkey.ErrKey
		}
		cacheKey = organizationID + ":" + cacheKey
		if routing {
			cacheKey = "routing:" + cacheKey
		}
	}
	return c.acquireCompiled(cacheKey, document, raw, key, func() (*policy.Source, error) {
		if routing {
			return document.RoutingSource()
		}
		return document.Open(organizationID, key)
	})
}

// acquireEncryptedSections opens the encrypted sections of one policy or rule
// that a request applies, and only those.
func (c *keyConfigCache) acquireEncryptedSections(encrypted policy.EncryptedSections, organizationID string, key customerkey.Keys) (*sharedPolicySource, error) {
	if !matchesEvery(key, encrypted.EncryptionKeyIDs()) {
		return nil, customerkey.ErrKey
	}
	cacheKey := "sections:" + strconv.FormatUint(uint64(encrypted.Units), 10) + ":" + organizationID + ":" + encrypted.Document.Digest()
	return c.acquireCompiled(cacheKey, encrypted.Document, nil, key, func() (*policy.Source, error) {
		return encrypted.Document.OpenSections(organizationID, key, encrypted.Units)
	})
}

// matchesEvery reports whether the request sent each root.
func matchesEvery(key customerkey.Keys, ids []string) bool {
	for _, id := range ids {
		if !key.Matches(id) {
			return false
		}
	}
	return true
}

func (c *keyConfigCache) acquireCompiled(cacheKey string, document *policy.SourceDocument, raw []byte, key customerkey.Keys, build func() (*policy.Source, error)) (*sharedPolicySource, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrGatewayUnavailable
	}
	if source := c.sources[cacheKey]; source != nil {
		if !matchesEvery(key, source.value.RequiredEncryptionKeyIDs) {
			c.mu.Unlock()
			return nil, customerkey.ErrKey
		}
		source.refs++
		c.mu.Unlock()
		return source, nil
	}
	c.mu.Unlock()
	value, err, _ := c.sourceFlights.Do(cacheKey, func() (any, error) {
		c.mu.Lock()
		if source := c.sources[cacheKey]; source != nil {
			c.mu.Unlock()
			if !matchesEvery(key, source.value.RequiredEncryptionKeyIDs) {
				return nil, customerkey.ErrKey
			}
			return source.value, nil
		}
		c.mu.Unlock()
		return build()
	})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrGatewayUnavailable
	}
	source := c.sources[cacheKey]
	if source == nil {
		// A coalesced build may outlive an evicted entry. Intern into a private
		// wrapper so a later acquisition cannot mutate its in-flight snapshot.
		compiled := *value.(*policy.Source)
		config := *compiled.Config
		compiled.Config = &config
		if raw == nil {
			raw = document.CanonicalJSON()
		}
		source = &sharedPolicySource{cacheKey: cacheKey, raw: bytes.Clone(raw), value: &compiled}
		// Intern processing sections before publishing the immutable source. A
		// limits-only revision must not keep a second identical PII dictionary.
		source.plan = c.internProcessingLocked(source, compiled.Config)
		compiled.Rules = append([]policy.Rule{}, compiled.Rules...)
		for i := range compiled.Rules {
			rule := &compiled.Rules[i]
			value := *rule.Value
			config := *value.Config
			value.Config, rule.Value = &config, &value
			if plan := c.internProcessingLocked(source, &config); plan != nil {
				source.otherPlans = append(source.otherPlans, plan)
			}
		}

		exclusive := *compiled.Config
		exclusive.Processing = nil
		encoded, _ := json.Marshal(exclusive)
		source.bytes = int64(len(encoded))*4 + int64(len(raw))*4 + compiled.ExpressionBytes() + 512
		if c.sources == nil {
			c.sources = map[string]*sharedPolicySource{}
		}
		c.sources[cacheKey] = source
		c.bytes += source.bytes
	}
	source.refs++
	c.trimLocked()
	if c.bytes > keyConfigCacheBytes {
		c.releaseSourceLocked(source)
		return nil, ErrGatewayUnavailable
	}
	return source, nil
}

// buildMatchers builds the matcher of every redaction that the source holds.
func (source *sharedPolicySource) buildMatchers() error {
	if source.plan != nil {
		if _, err := source.plan.get(); err != nil {
			return err
		}
	}
	for _, plan := range source.otherPlans {
		if _, err := plan.get(); err != nil {
			return err
		}
	}
	return nil
}

func (c *keyConfigCache) releaseSources(sources []*sharedPolicySource) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, source := range sources {
		c.releaseSourceLocked(source)
	}
}
func (c *keyConfigCache) releaseSourceLocked(source *sharedPolicySource) {
	if source == nil {
		return
	}
	source.refs--
	if source.refs == 0 {
		for owner := range source.owners {
			delete(c.sourceOwners, owner)
		}
		if len(c.sourceOwners) == 0 {
			c.sourceOwners = nil
		}
		delete(c.sources, source.cacheKey)
		c.bytes -= source.bytes
		c.releasePlanLocked(source.plan)
		for _, plan := range source.otherPlans {
			c.releasePlanLocked(plan)
		}
	}
}

func (c *keyConfigCache) composeSources(sources []policy.ScopedSource, digest string) (*policy.Config, error) {
	c.mu.Lock()
	shared := c.policies[digest]
	c.mu.Unlock()
	if shared != nil {
		return shared.config, nil
	}
	return policy.ComposeSources(sources)
}

// internProcessingLocked shares one matcher among the redactions that are equal,
// whatever else their policies set, and returns the plan of the policy's own.
func (c *keyConfigCache) internProcessingLocked(source *sharedPolicySource, config *policy.Config) *sharedRedactionPlan {
	if config.Processing == nil {
		return nil
	}
	c.internDestinationsLocked(source, config)
	if config.Processing.Redaction == nil {
		return nil
	}
	plan := c.planLocked(config.Processing.Redaction)
	// Keep one copy of a dictionary: a limits-only revision drops its own. A
	// redaction without other sections is the plan's section, so that composition
	// also counts equal redactions of different policies once. The comparison
	// covers every section, so a policy that sets another one keeps it.
	shared := plan.section
	if reflect.DeepEqual(*config.Processing, policy.Processing{Redaction: config.Processing.Redaction}) {
		config.Processing = shared
	} else if config.Processing.Redaction != shared.Redaction {
		processing := *config.Processing
		processing.Redaction = shared.Redaction
		config.Processing = &processing
	}
	return plan
}

// internDestinationsLocked gives the redaction of each export destination the shared matcher.
func (c *keyConfigCache) internDestinationsLocked(source *sharedPolicySource, config *policy.Config) {
	exports := config.Processing.Export
	if exports == nil || !slices.ContainsFunc(exports.Destinations, func(d exportconfig.Destination) bool { return d.Redaction != nil }) {
		return
	}
	destinations := slices.Clone(exports.Destinations)
	for i := range destinations {
		if destinations[i].Redaction == nil {
			continue
		}
		// The source compiled, so this redaction does too.
		selected, _ := destinations[i].Redaction.ForRecords()
		plan := c.planLocked(selected)
		source.otherPlans = append(source.otherPlans, plan)
		destinations[i].Redaction = destinations[i].Redaction.Sharing(plan.get)
	}
	processing := *config.Processing
	processing.Export = &exportconfig.Config{Destinations: destinations}
	config.Processing = &processing
}
