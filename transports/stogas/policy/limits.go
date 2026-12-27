package policy

import (
	"cmp"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"
)

// Limit is a limit that counts only some requests: those of the resources that it lists, and those
// that match its condition. The hold counts it for the requests that the gateway names it for, and
// counts every other limit for each request of its policy's resource by itself. Control checks and
// keeps the amounts.
type Limit struct {
	Name string
	When *CELExpression
	Targets
}

// LimitMatch names a conditional limit that counts a request, by the position of its policy.
type LimitMatch struct {
	Source int
	Name   string
}

// scopeEach lists what the limits of each scope can count each of: a resource smaller than the
// scope's own. A role spans no folders, and a member's keys are the only resource below a member.
// Control owns limits, and its database holds the same rule.
var scopeEach = map[Scope][]Scope{
	OrganizationScope: {FolderScope, MemberScope, KeyScope}, FolderScope: {FolderScope, MemberScope, KeyScope},
	CredentialScope: {FolderScope, MemberScope, KeyScope}, RoleScope: {MemberScope, KeyScope}, MemberScope: {KeyScope},
}

// compileLimits returns a policy's conditional limits in the order of their names, and what its
// limits count each of. Control checks the rest of each limit.
func compileLimits(raw json.RawMessage, compiler *celCompiler) ([]Limit, []Scope, error) {
	if raw == nil {
		return nil, nil, nil
	}
	var entries map[string]map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return nil, nil, configError("limits require a nonempty object of limits")
	}
	var limits []Limit
	var counted []Scope
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		fields := entries[name]
		if !validPolicyName(name) {
			return nil, nil, configError("limit names require lowercase letters, digits, underscores or hyphens, starting with a letter, and cannot be constructor")
		}
		if raw, ok := fields["each"]; ok {
			var each Scope
			if json.Unmarshal(raw, &each) != nil || !slices.Contains(scopeEach[OrganizationScope], each) {
				return nil, nil, configError("limit %q each must be folder, member or key", name)
			}
			if !slices.Contains(counted, each) {
				counted = append(counted, each)
			}
		}
		limit := Limit{Name: name}
		var err error
		if limit.When, err = compileWhen("limit", name, fields["when"], compiler); err != nil {
			return nil, nil, err
		}
		if limit.Targets, err = parseTargets("limit", name, fields); err != nil {
			return nil, nil, err
		}
		if limit.When != nil || limit.listed() {
			limits = append(limits, limit)
		}
	}
	return limits, counted, nil
}

// eachCounted returns the ID of the folder, member or key that a limit for each of them counts a
// chain's requests for, which is empty while the chain does not say, and whether the limit counts
// them at all. Only a chain that names its key says that it has no such unit: a service key has no
// member, and a key can lie in no folder below the policy.
func eachCounted(each Scope, chain []ScopedSource, position int) (string, bool) {
	start := 0
	// A folder's limit counts each folder inside it, and every other policy's each top-level one.
	if chain[position].Scope == FolderScope {
		start = position + 1
	}
	named := func(scope Scope) func(ScopedSource) bool {
		return func(entry ScopedSource) bool { return entry.Scope == scope && entry.ID != "" }
	}
	if index := slices.IndexFunc(chain[start:], named(each)); index >= 0 {
		return chain[start+index].ID, true
	}
	return "", !slices.ContainsFunc(chain, named(KeyScope))
}

// inspectedLimits lists the limits of the policy at position by name, as they count the chain: with
// the amount that an exception gives the chain's folder, member or key, and without the resources
// that they list. A limit that excludes a resource of the chain names it, and a limit that can
// never count the chain is left out.
func inspectedLimits(raw json.RawMessage, chain []ScopedSource, position int) []map[string]any {
	if raw == nil {
		return nil
	}
	var entries map[string]map[string]json.RawMessage
	// The policy compiled, so its limits decode.
	_ = json.Unmarshal(raw, &entries)
	conditional := chain[position].Value.Limits
	var limits []map[string]any
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		config := entries[name]
		item := map[string]any{"name": name, "config": config}
		if index := slices.IndexFunc(conditional, func(limit Limit) bool { return limit.Name == name }); index >= 0 {
			by, skipped := conditional[index].skippedBy(chain, position)
			if skipped && by == (Resource{}) {
				continue
			}
			if skipped {
				item["skipped"] = by.String()
			}
		}
		var each Scope
		if json.Unmarshal(config["each"], &each) == nil {
			subject, counts := eachCounted(each, chain, position)
			if !counts {
				continue
			}
			var exceptions map[string]json.RawMessage
			if json.Unmarshal(config["exceptions"], &exceptions) == nil {
				if amount := exceptions[Resource{each, subject}.String()]; amount != nil {
					config[limitMeasure(config)] = amount
				}
			}
		}
		for _, list := range []string{"include", "exclude", "exceptions"} {
			delete(config, list)
		}
		limits = append(limits, item)
	}
	return limits
}

// limitMeasure is the field that holds a limit's amount, which is the only one that does not say
// how the limit counts.
func limitMeasure(limit map[string]json.RawMessage) string {
	for name := range limit {
		if !slices.Contains([]string{"when", "include", "exclude", "each", "exceptions", "per"}, name) {
			return name
		}
	}
	return ""
}

// ConditionDigest tells the counts of a limit before and after an edit of its condition apart, and
// is the same for equal conditions in another spelling. It is empty for a limit without one.
func (l Limit) ConditionDigest() string {
	if l.When == nil {
		return ""
	}
	digest := sha512.Sum512([]byte(cmp.Or(l.When.normalized, l.When.Source)))
	return hex.EncodeToString(digest[:])
}
