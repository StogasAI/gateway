package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"unsafe"
)

// fallbackOrderSource is the position among sources of the fallback order that applies, or -1.
// The broadest policy that requires one decides, because the orders have no strictest one to
// prefer and a parent's choice must hold under every child, else the nearest default. A matched
// rule replaces its own policy's value: activation appends rules after every policy, so a rule
// counts at its policy's position.
func (c *Config) fallbackOrderSource(sources []ScopedSource) int {
	found, policy := -1, 0
	for index, entry := range sources {
		if c.allowedSettings(entry.Value)&entry.Value.settings&permissionFallbackOrder == 0 {
			continue
		}
		if position := entryOrigin(entry, index).Source; found < 0 || position < policy || position == policy && entry.rule != "" {
			found, policy = index, position
		}
	}
	return found
}

// RequiredSorts counts the required criteria that lead the composed sort. A
// request's provider order comes after them, before the defaults.
func (c *Config) RequiredSorts() int { return c.requiredSorts }

// ComposeSources shares immutable expression trees, access windows and processing
// sections. It never concatenates large inherited PII dictionaries into a key.
// Policies that each compile always compose: every bound is one policy's own,
// so no policy's edit can make another's requests fail to combine.
func ComposeSources(chain []ScopedSource) (*Config, error) {
	sources, err := applyTargets(chain)
	if err != nil {
		return nil, err
	}
	out, err := composeApplied(sources)
	if err != nil {
		return nil, err
	}
	out.RequestPermission = requestPermission(chain)
	for i, entry := range sources {
		if entry.Value != chain[i].Value {
			out.copiedBytes += int64(unsafe.Sizeof(*entry.Value)) + int64(cap(entry.Value.Rules))*int64(unsafe.Sizeof(Rule{})) +
				int64(cap(entry.Value.Limits))*int64(unsafe.Sizeof(Limit{}))
		}
	}
	return out, nil
}

// composeApplied composes a chain whose skipped rules and limits are already left out.
func composeApplied(sources []ScopedSource) (*Config, error) {
	out, err := composeSettings(sources)
	if err != nil {
		return nil, err
	}
	out.sources = append([]ScopedSource{}, sources...)
	for i, entry := range sources {
		out.sources[i].ID = ""
		out.conditional = out.conditional || len(entry.Value.Rules)+len(entry.Value.Limits) > 0 || entry.Value.encryptedSections != nil
	}
	return out, nil
}

// requestPermission is what a chain lets a request's own policy set: the sections that every policy
// with delegation.requests lists and that one of them may set itself. A section that a parent
// withholds from a key's policy then stays withheld from the key's requests.
func requestPermission(chain []ScopedSource) RequestPermission {
	listed, granted := requestPermissions, Permission(0)
	for i, entry := range chain {
		own, set := entry.Value.Delegation.requests()
		if !set {
			continue
		}
		listed &= own
		if entry.Scope != OrganizationScope {
			for _, parent := range chain[:i] {
				own &= parent.Value.Delegation.Permission(parent.Scope, entry.Scope, entry.ID)
			}
		}
		granted |= own
	}
	return RequestPermission(listed & granted)
}

// composer joins the settings of a chain's policies, broadest first, and then those of the matched
// rules into one configuration.
type composer struct {
	out *Config
	// Required orderings apply from the broadest scope to the request, then defaults from the
	// request to the broadest scope.
	required, defaults []placedOrdering
	// The broadest policy that requires an affinity decides it, else the closest default.
	requiredAffinity, defaultAffinity *placedAffinity
	filters                           []*CELExpression
	// The smallest value among the policies that set one applies.
	retries, fallbacks, fallbackAfterSeconds, totalSeconds, outputIdleSeconds *int
	// processing gives the position in out.ProcessingSources of what several policies share.
	processing map[*Processing]int
	schedule   Schedule
	periods    map[string]bool
	networks   []*Networks

	countries, transports, keyExchanges, authentication, issuers, drops []*Lists
}

func composeSettings(sources []ScopedSource) (*Config, error) {
	if len(sources) == 0 || sources[0].Scope != OrganizationScope || sources[0].Value == nil {
		return nil, errors.New("a policy chain starts without the organization")
	}
	c := composer{
		out:        &Config{Routing: Routing{Fallbacks: DefaultFallbacks}},
		processing: map[*Processing]int{},
		periods:    map[string]bool{},
	}
	for _, entry := range sources {
		if entry.Value != nil && !entry.Value.defaultSettings {
			c.out.requiredSettings |= entry.Value.settings
		}
	}
	for index, entry := range sources {
		if err := entry.Fits(); err != nil {
			return nil, err
		}
		c.add(entry, index)
	}
	return c.config(sources), nil
}

// Fits reports a setting that a policy of the scope cannot have.
func (s ScopedSource) Fits() error {
	scope, source, inLine := s.Scope, s.Value, lineScopes[s.Scope]
	if !scope.Valid() && scope != RequestScope || source == nil {
		return errors.New("a policy chain holds an entry without a known scope or a policy")
	}
	if err := cmp.Or(source.Delegation.validateScope(scope), source.validateTargets(scope)); err != nil {
		return err
	}
	if scope == CredentialScope && source.requestWide() {
		return configError("The policy of a credential cannot set routing.sort, routing.affinity, routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds, metadata, padding or pacing")
	}
	if !inLine && source.setsFallbackOrder() {
		return configError("The policy of a %s cannot set routing.fallbackOrder", scope)
	}
	for _, each := range source.each {
		if !slices.Contains(scopeEach[scope], each) {
			return configError("The policy of a %s cannot set a limit for each %s", scope, each)
		}
	}
	if !inLine && source.setsAffinity() {
		return configError("The policy of a %s cannot set routing.affinity", scope)
	}
	if !inLine && source.orders() {
		return configError("The policy of a %s cannot set routing.sort", scope)
	}
	// Of a key that several policies set, one value is recorded, so it needs the line as well.
	if !inLine && source.setsMetadata() {
		return configError("The policy of a %s cannot set metadata", scope)
	}
	if !inLine && source.asksModel() {
		return configError("The policy of a %s cannot use a model in its classification", scope)
	}
	// The nearest default of a setting applies, which needs one line of policies. Someone can
	// hold several roles, and none of them is nearer than another.
	if !inLine && source.holdsDefault() {
		return configError(`The policy of a %s cannot hold a rule with "mode": "default", so set the default in the policy of the organization, a folder or a key`, scope)
	}
	return nil
}

// add joins the settings of the policy, or the matched rule, at index of the chain.
func (c *composer) add(entry ScopedSource, index int) {
	source := entry.Value
	for _, id := range source.RequiredEncryptionKeyIDs {
		if !slices.Contains(c.out.RequiredEncryptionKeys, id) {
			c.out.RequiredEncryptionKeys = append(c.out.RequiredEncryptionKeys, id)
		}
	}
	config, allowed := source.Config, c.out.allowedSettings(source)
	c.out.Input = c.out.Input.combine(config.Input, allowed)
	c.out.Output = c.out.Output.combine(config.Output, allowed)
	if timeouts := config.Timeouts; timeouts != nil {
		c.totalSeconds = least(c.totalSeconds, timeouts.TotalSeconds, allowed&permissionTotalTimeout)
		c.outputIdleSeconds = least(c.outputIdleSeconds, timeouts.OutputIdleSeconds, allowed&permissionOutputIdleTimeout)
	}
	c.addAccess(config.Access, allowed)
	c.addRouting(source, allowed)
	c.addOrder(source, index)
	c.out.metadata.add(source, index)
	c.addProcessing(entry, index, allowed)
}

// least is the smaller of the value so far and a policy's own, where the policy may set it.
func least(value, own *int, allowed Permission) *int {
	if allowed == 0 || own == nil || value != nil && *value <= *own {
		return value
	}
	return own
}

func (c *composer) addAccess(access *Access, allowed Permission) {
	if access == nil {
		return
	}
	if allowed&permissionSchedule != 0 {
		c.addSchedule(access.Schedule)
	}
	// A client must be in an allowed network of every policy that lists them, and in no denied
	// network of any policy.
	if allowed&permissionNetworks != 0 && access.Networks != nil {
		c.networks = append(c.networks, access.Networks)
	}
	// Of every other list, a request must have a value that every policy allows and that no policy
	// denies.
	c.countries = withList(c.countries, access.Countries, allowed&permissionCountries)
	c.transports = withList(c.transports, access.Transports, allowed&permissionTransports)
	c.keyExchanges = withList(c.keyExchanges, access.KeyExchanges, allowed&permissionKeyExchanges)
	c.authentication = withList(c.authentication, access.Authentication, allowed&permissionAuthentication)
	c.issuers = withList(c.issuers, access.WorkloadIssuers, allowed&permissionWorkloadIssuers)
}

// withList adds a policy's list to those of the policies before it, where the policy may set it.
func withList(lists []*Lists, list *Lists, allowed Permission) []*Lists {
	if allowed == 0 || list == nil {
		return lists
	}
	return append(lists, list)
}

// addSchedule adds a policy's periods. A request must fall in a period of every allow list and in no
// denied period of any policy.
func (c *composer) addSchedule(schedule *Schedule) {
	if schedule == nil {
		return
	}
	for _, window := range schedule.Deny {
		if c.firstPeriod("deny", window) {
			c.schedule.Deny = append(c.schedule.Deny, window)
		}
	}
	for _, allow := range schedule.allows {
		if c.firstPeriod("allow", allow) {
			c.schedule.allows = append(c.schedule.allows, allow)
		}
	}
}

// firstPeriod reports whether no policy before has the same period, or list of periods.
func (c *composer) firstPeriod(list string, period any) bool {
	raw, _ := json.Marshal(period)
	key := list + string(raw)
	seen := c.periods[key]
	c.periods[key] = true
	return !seen
}

// addRouting adds what a policy says about the candidates, except their order.
func (c *composer) addRouting(source *Source, allowed Permission) {
	routing, set := &source.Config.Routing, allowed&source.settings
	// A candidate must be in every allow list and in no deny list. The lists stay those of
	// their policies, because they have no common form: two policies can name one record by
	// different names, and one can allow a group and another a group inside it.
	if allowed&permissionNodes != 0 {
		c.out.Routing.Nodes = append(c.out.Routing.Nodes, routing.Nodes...)
	}
	if routing.Query != nil && allowed&permissionFilter != 0 {
		c.filters = append(c.filters, routing.Query.Filters...)
	}
	c.retries = least(c.retries, &routing.Retries, set&permissionRetries)
	c.fallbacks = least(c.fallbacks, &routing.Fallbacks, set&permissionFallbacks)
	c.fallbackAfterSeconds = least(c.fallbackAfterSeconds, routing.FallbackAfterSeconds, allowed&permissionFallbackAfter)
	// A pair fails a request without its keys when any policy that sets the choice says so.
	if set&permissionMissingEncryptionKeys != 0 && c.out.Routing.MissingEncryptionKeys != MissingEncryptionKeysBlock {
		c.out.Routing.MissingEncryptionKeys = routing.MissingEncryptionKeys
	}
	// A deployment may leave out a parameter that every policy lets it leave out.
	c.drops = withList(c.drops, (*Lists)(routing.DropParameters), allowed&permissionDropParameters)
}

// addOrder adds what the policy at index says about the order of the candidates. A matched rule says
// nothing here, because compilation moved the order of a default rule to its policy.
func (c *composer) addOrder(source *Source, index int) {
	routing := &source.Config.Routing
	if source.settings&permissionAffinity != 0 && c.requiredAffinity == nil {
		c.requiredAffinity = &placedAffinity{routing.Affinity, Origin{Source: index}}
	}
	if rule := source.defaultAffinity; rule != nil {
		c.defaultAffinity = &placedAffinity{rule.value, Origin{Source: index, Rule: rule.rule}}
	}
	if source.settings&permissionSort != 0 && routing.Query != nil {
		c.required = append(c.required, placedOrdering{routing.Query.OrderBy, Origin{Source: index}})
	}
	if rule := source.defaultOrdering; rule != nil {
		c.defaults = append(c.defaults, placedOrdering{rule.sorts, Origin{Source: index, Rule: rule.rule}})
	}
}

// addProcessing adds the settings that process content. A default yields only those that a
// requirement sets.
func (c *composer) addProcessing(entry ScopedSource, index int, allowed Permission) {
	processing := entry.Value.Config.Processing.only(allowed & processingUnits)
	if processing == nil {
		return
	}
	origin := entryOrigin(entry, index)
	if at, seen := c.processing[processing]; !seen {
		c.processing[processing] = len(c.out.ProcessingSources)
		c.out.ProcessingSources = append(c.out.ProcessingSources, processing)
		c.out.processingOrigins = append(c.out.processingOrigins, origin)
	} else if origin.before(c.out.processingOrigins[at]) {
		c.out.processingOrigins[at] = origin
	}
}

// config finishes the configuration once every policy is added.
func (c *composer) config(sources []ScopedSource) *Config {
	out := c.out
	access := Access{
		Networks:        combineNetworks(c.networks),
		Countries:       combineLists(c.countries),
		Transports:      combineLists(c.transports),
		KeyExchanges:    combineLists(c.keyExchanges),
		Authentication:  combineLists(c.authentication),
		WorkloadIssuers: combineLists(c.issuers),
	}
	if c.schedule.Deny != nil || c.schedule.allows != nil {
		access.Schedule = new(c.schedule)
	}
	if access != (Access{}) {
		out.Access = new(access)
	}
	if c.totalSeconds != nil || c.outputIdleSeconds != nil {
		out.Timeouts = &Timeouts{TotalSeconds: c.totalSeconds, OutputIdleSeconds: c.outputIdleSeconds}
	}
	if c.retries != nil {
		out.Routing.Retries = *c.retries
	}
	if c.fallbacks != nil {
		out.Routing.Fallbacks = *c.fallbacks
	}
	out.Routing.FallbackAfterSeconds = c.fallbackAfterSeconds
	if index := out.fallbackOrderSource(sources); index >= 0 {
		out.Routing.FallbackOrder = sources[index].Value.Config.Routing.FallbackOrder
	}
	out.Routing.DropParameters = (*DropParameters)(combineLists(c.drops))
	if placed := cmp.Or(c.requiredAffinity, c.defaultAffinity); placed != nil {
		out.Routing.Affinity, out.affinityOrigin = placed.value, &placed.origin
	}
	if sorts := c.sorts(); len(c.filters)+len(sorts) > 0 {
		out.Routing.Query = &Query{OrderBy: sorts, Filters: c.filters}
	}
	return out
}

// sorts joins the required orderings, broadest first, and then the defaults, closest first, so a
// narrower policy breaks the ties that a broader requirement leaves, and its defaults outrank
// broader defaults. A criterion equal to an earlier one cannot break its ties, so it is left out.
func (c *composer) sorts() []Sort {
	sorts, seen := []Sort{}, map[string]bool{}
	add := func(placed placedOrdering) {
		for _, criterion := range placed.sorts {
			if key := criterion.key(); !seen[key] {
				seen[key] = true
				sorts = append(sorts, criterion)
				c.out.sortOrigins = append(c.out.sortOrigins, placed.origin)
			}
		}
	}
	for _, placed := range c.required {
		add(placed)
	}
	c.out.requiredSorts = len(sorts)
	for _, placed := range slices.Backward(c.defaults) {
		add(placed)
	}
	return sorts
}

// holdsDefault reports whether a rule of the policy gives defaults, or the source is such a rule.
func (s *Source) holdsDefault() bool {
	return s.defaultSettings || slices.ContainsFunc(s.Rules, func(rule Rule) bool { return rule.Default })
}

func (s *Source) orders() bool {
	return s.settings&permissionSort != 0 || s.defaultOrdering != nil
}

func (s *Source) setsAffinity() bool {
	return s.settings&permissionAffinity != 0 || s.defaultAffinity != nil
}

// setsFallbackOrder reports whether the policy sets routing.fallbackOrder in its own settings
// or in a rule. A rule's settings join a request only when it matches, so saving checks them here.
func (s *Source) setsFallbackOrder() bool {
	set := s.settings&permissionFallbackOrder != 0
	for _, rule := range s.Rules {
		set = set || rule.Value.settings&permissionFallbackOrder != 0
	}
	return set
}

// placedAffinity is one policy's routing.affinity with its origin.
type placedAffinity struct {
	value  string
	origin Origin
}

// placedOrdering is one policy's ordering with its origin.
type placedOrdering struct {
	sorts  []Sort
	origin Origin
}

// A credential policy applies only to that credential's candidates, so its
// order, fallback count or total wait would differ from those of other
// credentials.
func (s *Source) requestWide() bool {
	set := s.orders() || s.setsAffinity() || s.settings&requestWidePermissions != 0
	for _, rule := range s.Rules {
		set = set || rule.Value.settings&requestWidePermissions != 0
	}
	return set
}
