package policy

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"
)

// Origin locates a composed setting by the position of its policy among the
// composed sources and, for a setting from a rule, the rule's name, or a limit
// by its name. Positions identify policies because equal content may belong to
// several resources.
type Origin struct {
	Source int
	Rule   string
	Limit  string
}

// compare orders origins as the chain does. A policy's own settings stand before its rules, and
// rules stand by name.
func (o Origin) compare(other Origin) int {
	return cmp.Or(cmp.Compare(o.Source, other.Source), strings.Compare(o.Rule, other.Rule))
}

func (o Origin) before(other Origin) bool { return o.compare(other) < 0 }

// OriginScope is the scope of the policy at origin.
func (c *Config) OriginScope(origin Origin) Scope {
	return c.sources[origin.Source].Scope
}

func (c *Config) origin(index int) Origin { return entryOrigin(c.sources[index], index) }

// entryOrigin locates the composed entry at index: the policy itself, or the policy of a rule's
// settings with the rule.
func entryOrigin(entry ScopedSource, index int) Origin {
	if entry.rule != "" {
		return Origin{Source: entry.policy, Rule: entry.rule}
	}
	return Origin{Source: index}
}

// WorkLimitOrigin locates the policy whose expressions used up their
// allowance, and its scope.
func (c *Config) WorkLimitOrigin(err error) (Origin, Scope, bool) {
	var limit *WorkLimitError
	if c == nil || !errors.As(err, &limit) {
		return Origin{}, "", false
	}
	for i, entry := range c.sources {
		if entry.rule == "" && entry.Value != nil && entry.Value.work == limit.work {
			return Origin{Source: i}, entry.Scope, true
		}
	}
	return Origin{}, "", false
}

// allowedSettings returns the units a source may set. A default yields each
// unit that a required setting or a nearer default holds.
func (c *Config) allowedSettings(source *Source) Permission {
	if source.defaultSettings {
		return requestPermissions &^ c.requiredSettings &^ source.yielded
	}
	return requestPermissions
}

// first locates the first policy or rule in the chain's order that may set one of units and that
// matches, which gets those of units that it may set.
func (c *Config) first(units Permission, matches func(source *Source, units Permission) bool) (Origin, bool) {
	var first Origin
	found := false
	for i, entry := range c.sources {
		origin, allowed := c.origin(i), c.allowedSettings(entry.Value)&units
		if allowed != 0 && (!found || origin.before(first)) && matches(entry.Value, allowed) {
			first, found = origin, true
		}
	}
	return first, found
}

// FilterOrigin locates the composed routing filter at index.
func (c *Config) FilterOrigin(index int) (Origin, bool) {
	for i, entry := range c.sources {
		query := entry.Value.Config.Routing.Query
		if query == nil || c.allowedSettings(entry.Value)&permissionFilter == 0 {
			continue
		}
		if index < len(query.Filters) {
			return c.origin(i), true
		}
		index -= len(query.Filters)
	}
	return Origin{}, false
}

// NodeOrigins counts the policies and rules whose node lists or filters can leave a deployment out.
func (c *Config) NodeOrigins() int {
	count := 0
	for _, entry := range c.sources {
		if c.allowedSettings(entry.Value)&entry.Value.settings&(permissionNodes|permissionFilter) != 0 {
			count++
		}
	}
	return count
}

// DenyOrigin locates the first policy whose schedule refuses a request at
// now.
func (c *Config) DenyOrigin(now time.Time) (Origin, bool) {
	return c.first(permissionSchedule, func(source *Source, _ Permission) bool { return source.Config.Access.schedule().refuses(now) })
}

// NodesOrigin locates the first policy whose node lists leave a path out, reading each name as names
// reads it.
func (c *Config) NodesOrigin(names *Names, path *Path) (Origin, bool) {
	return c.first(permissionNodes, func(source *Source, _ Permission) bool { return !source.Config.Routing.Admits(names, path) })
}

// FallbacksOrigin locates the policy that sets the composed fallback count.
func (c *Config) FallbacksOrigin() (Origin, bool) {
	return c.first(permissionFallbacks, func(source *Source, units Permission) bool {
		return source.settings&units != 0 && source.Config.Routing.Fallbacks == c.Routing.Fallbacks
	})
}

// MissingEncryptionKeysOrigin locates the broadest policy that refuses a request for a missing
// key of this pair.
func (c *Config) MissingEncryptionKeysOrigin() (Origin, bool) {
	return c.first(permissionMissingEncryptionKeys, func(source *Source, _ Permission) bool { return source.Config.Routing.RefusesMissingKeys() })
}

// MediaTypesOrigin locates the first policy whose input.mediaTypes refuses a media type.
func (c *Config) MediaTypesOrigin(class, value string) (Origin, bool) {
	return c.first(permissionMediaTypes, func(source *Source, _ Permission) bool {
		return source.Config.Input != nil && source.Config.Input.MediaTypes.Refuses(class, value)
	})
}

// ASCIIOrigin locates the first policy that sets input.asciiOnly.
func (c *Config) ASCIIOrigin() (Origin, bool) {
	return c.first(permissionASCIIOnly, func(source *Source, _ Permission) bool {
		return source.Config.Input != nil && source.Config.Input.ASCIIOnly
	})
}

// FallbackOrderOrigin locates the policy, or the matched rule, that sets the composed fallback
// order.
func (c *Config) FallbackOrderOrigin() (Origin, bool) {
	if index := c.fallbackOrderSource(c.sources); index >= 0 {
		return c.origin(index), true
	}
	return Origin{}, false
}

// ReplacedDefault is a setting of a matched default rule that a requirement of
// the same kind, or a nearer policy's default, replaces on one activated request
// and deployment.
type ReplacedDefault struct {
	// Setting names the setting as policies write it, such as routing.retries.
	Setting string
	// Default locates the default rule.
	Default Origin
	// By locates the first requirement in the chain that sets the same kind:
	// a policy's own settings, or a required rule that matched. Without a
	// requirement, it locates the nearest default. Others counts the rest.
	By     Origin
	Others int
}

type replaceableSetting struct {
	name string
	kind Permission
}

// replaceableSettings names each kind of setting that a requirement or a nearer default replaces,
// in name order. Orderings are never replaced: a default ordering orders the
// ties that the others leave. A default affinity is moved to its policy, so no
// activated rule holds one.
var replaceableSettings = func() []replaceableSetting {
	var settings []replaceableSetting
	kinds := requestPermissions &^ permissionSort &^ permissionAffinity &^ permissionEncrypted
	for name, kind := range permissionSections {
		if !sectionGroups[name] && kind&(kind-1) == 0 && kind&kinds == kind {
			settings = append(settings, replaceableSetting{name, kind})
		}
	}
	slices.SortFunc(settings, func(a, b replaceableSetting) int { return strings.Compare(a.name, b.name) })
	return settings
}()

// ReplacedDefaults lists, on an activated request, each setting of a matched
// default rule that a requirement or a nearer default replaces, by rule in the chain's order. It
// says for one request and deployment what the policy page can say only of
// every request.
func (c *Config) ReplacedDefaults() []ReplacedDefault {
	if c == nil {
		return nil
	}
	var out []ReplacedDefault
	for i, entry := range c.sources {
		replaced := entry.Value.settings &^ c.allowedSettings(entry.Value)
		if !entry.Value.defaultSettings || replaced == 0 {
			continue
		}
		for _, setting := range replaceableSettings {
			if replaced&setting.kind == 0 {
				continue
			}
			required := c.requiredSettings&setting.kind != 0
			found := ReplacedDefault{Setting: setting.name, Default: c.origin(i), Others: -1}
			for j, by := range c.sources {
				if by.Value.settings&setting.kind == 0 || by.Value.defaultSettings == required ||
					!required && by.Value.yielded&setting.kind != 0 {
					continue
				}
				if origin := c.origin(j); found.Others < 0 || origin.before(found.By) {
					found.By = origin
				}
				found.Others++
			}
			out = append(out, found)
		}
	}
	return out
}

// SortOrigins locates the policy, and for a default ordering its rule, that
// sets each composed routing.sort criterion. The first RequiredSorts are
// required; the rest are defaults.
func (c *Config) SortOrigins() []Origin { return c.sortOrigins }

// RequestOrigin locates the first policy whose delegation.requests leaves out a section that the
// request sets. None does when the policies above withhold it from the only policy that lists it.
func (c *Config) RequestOrigin(request *Request) (Origin, bool) {
	if c == nil {
		return Origin{}, false
	}
	for i, entry := range c.sources {
		if own, set := entry.Value.Delegation.requests(); set && request.sections&^own != 0 {
			return c.origin(i), true
		}
	}
	return Origin{}, false
}
