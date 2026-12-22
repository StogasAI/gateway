package policy

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
)

// Targets say whose requests a rule or a limit covers.
type Targets struct {
	// Include lists the resources whose keys alone it covers, and Exclude the resources whose
	// keys it leaves out.
	Include, Exclude map[Resource]struct{}
}

func (t Targets) listed() bool { return t.Include != nil || t.Exclude != nil }

// targetKinds are the resources that include and exclude list, under the names that delegation
// gives them. A credential is chosen for each attempt, so neither lists it. Only include lists
// roles: a rule for a role covers a member while they hold it, as the role's own policy does, but
// an excluded role would let whoever gives roles take a member out of a rule that they cannot
// edit.
var targetKinds = map[string]Scope{"folders": FolderScope, "roles": RoleScope, "members": MemberScope, "keys": KeyScope}

// The entries of a list of keys that name every key of a kind instead of one key: the members' own
// keys, or the service keys. A key keeps its kind.
const (
	everyMemberKey  = "member"
	everyServiceKey = "service"
)

// parseTargets reads the include and exclude of the named rule or limit.
func parseTargets(what, name string, fields map[string]json.RawMessage) (Targets, error) {
	var targets Targets
	for _, target := range []struct {
		field, kinds string
		list         *map[Resource]struct{}
	}{
		{"include", "folders, roles, members or keys", &targets.Include},
		{"exclude", "folders, members or keys", &targets.Exclude},
	} {
		raw, ok := fields[target.field]
		if !ok {
			continue
		}
		var lists map[string][]string
		if jsonv2.Unmarshal(raw, &lists) != nil || len(lists) == 0 {
			return Targets{}, configError("%s %q %s requires lists of %s", what, name, target.field, target.kinds)
		}
		listed := map[Resource]struct{}{}
		for kind, ids := range lists {
			scope, ok := targetKinds[kind]
			if !ok || len(ids) == 0 || scope == RoleScope && target.field != "include" {
				return Targets{}, configError("%s %q %s requires lists of %s", what, name, target.field, target.kinds)
			}
			for _, id := range ids {
				resource := Resource{scope, id}
				_, twice := listed[resource]
				if twice || !policyEntityID.MatchString(id) && (scope != KeyScope || id != everyMemberKey && id != everyServiceKey) {
					return Targets{}, configError(`%s %q %s requires distinct lowercase UUIDv7 IDs, or "member" or "service" for every key of that kind`, what, name, target.field)
				}
				listed[resource] = struct{}{}
			}
		}
		*target.list = listed
	}
	for resource := range targets.Include {
		if _, both := targets.Exclude[resource]; both {
			return Targets{}, configError("%s %q cannot list %s %s in both include and exclude", what, name, resource.Scope, resource.ID)
		}
	}
	return targets, nil
}

// skippedBy reports whether a chain skips a rule or limit of its policy at position: a resource of
// the chain that it excludes, which it returns, or, with include, none of the chain's folders,
// roles, members and keys below the policy among the listed ones. A chain that holds none below it,
// such as the policy's own preview, decides nothing by include.
func (t Targets) skippedBy(chain []ScopedSource, position int) (Resource, bool) {
	if !t.listed() {
		return Resource{}, false
	}
	// A member key's chain holds its member, and a service key has none.
	kind := everyServiceKey
	if slices.ContainsFunc(chain, func(entry ScopedSource) bool { return entry.Scope == MemberScope }) {
		kind = everyMemberKey
	}
	below, included := false, t.Include == nil
	for _, entry := range chain[position+1:] {
		if entry.ID == "" {
			continue
		}
		names := []Resource{{entry.Scope, entry.ID}}
		switch entry.Scope {
		case FolderScope, RoleScope:
		// A chain can hold a member without a key, and every key of that chain is the member's.
		case MemberScope, KeyScope:
			names = append(names, Resource{KeyScope, kind})
		default:
			continue
		}
		below = true
		for _, name := range names {
			if _, listed := t.Exclude[name]; listed {
				return name, true
			}
			_, listed := t.Include[name]
			included = included || listed
		}
	}
	return Resource{}, below && !included
}

// targetable reports whether a policy of scope can list resources. A policy lists
// only what lies under it, as it delegates: the organization and a folder hold folders and keys,
// and members, with their roles, use keys of every folder, so each policy above them can list one.
func targetable(scope Scope) bool {
	return scope == OrganizationScope || scope == FolderScope
}

func (s *Source) validateTargets(scope Scope) error {
	if s.targets && !targetable(scope) {
		return configError("%s policies cannot list folders, roles, members or keys in include or exclude", scope)
	}
	return nil
}

// applyTargets returns the chain without the rules and limits that it skips, so that a
// skipped rule requires, replaces and counts nothing. A source that loses
// some is copied; its expressions, plugins and work allowance stay shared.
func applyTargets(sources []ScopedSource) ([]ScopedSource, error) {
	applied := sources
	for i, entry := range sources {
		if entry.Value == nil || !entry.Value.targets {
			continue
		}
		if err := entry.Value.validateTargets(entry.Scope); err != nil {
			return nil, err
		}
		skipped := func(targets Targets) bool {
			_, skipped := targets.skippedBy(sources, i)
			return skipped
		}
		rules := slices.DeleteFunc(slices.Clone(entry.Value.Rules), func(rule Rule) bool { return skipped(rule.Targets) })
		limits := slices.DeleteFunc(slices.Clone(entry.Value.Limits), func(limit Limit) bool { return skipped(limit.Targets) })
		if len(rules) == len(entry.Value.Rules) && len(limits) == len(entry.Value.Limits) {
			continue
		}
		if len(applied) > 0 && &applied[0] == &sources[0] {
			applied = slices.Clone(sources)
		}
		source := *entry.Value
		source.Rules, source.Limits = rules, limits
		applied[i].Value = &source
	}
	return applied, nil
}

// compileWhen compiles the condition of the named rule or limit, or returns nil without one.
func compileWhen(what, name string, raw json.RawMessage, compiler *celCompiler) (*CELExpression, error) {
	if raw == nil {
		return nil, nil
	}
	var condition string
	if json.Unmarshal(raw, &condition) != nil || condition == "" {
		return nil, configError("%s %q when requires a CEL condition", what, name)
	}
	return compiler.compile(condition, true)
}
