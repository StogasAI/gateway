package policy

import (
	"strings"
	"sync/atomic"
)

// ModelAccess is what a credential's owner states of the models that the provider account can
// call: only the authors, groups, models and deployments that it names, or every one except them.
// These are the records that sort models, from an author's models to one provider's offer of one.
// It is a fact of the account, as its Region and its account options are, so routing reads it
// before any policy and the list of what a key serves reads it too. A nil ModelAccess serves every
// model.
//
// The names read as a policy's lists read theirs: as an ID or an alias of the catalog that a
// request uses, and a name that the catalog does not list matches nothing. A group holds the
// models of its subgroups too, as each model's groups list their ancestors.
type ModelAccess struct {
	// Mode is "only" or "except".
	Mode        string   `json:"mode"`
	Authors     []string `json:"authors"`
	Groups      []string `json:"groups"`
	Models      []string `json:"models"`
	Deployments []string `json:"deployments"`
	current     atomic.Pointer[resolvedAccess]
}

type resolvedAccess struct {
	names                                *Names
	authors, groups, models, deployments map[string]struct{}
}

// Valid reports whether the access has a mode that Serves knows and names at least one record.
func (a *ModelAccess) Valid() bool {
	return a == nil || (a.Mode == "only" || a.Mode == "except") && len(a.Authors)+len(a.Groups)+len(a.Models)+len(a.Deployments) > 0
}

// Key identifies what the access states, so that credentials with one key serve the same models.
func (a *ModelAccess) Key() string {
	if a == nil {
		return ""
	}
	return strings.Join([]string{a.Mode, strings.Join(a.Authors, " "), strings.Join(a.Groups, " "), strings.Join(a.Models, " "), strings.Join(a.Deployments, " ")}, "\n")
}

// Serves reports whether the account can call a deployment of a model by an author, where groupIDs
// are the model's groups with their ancestors.
func (a *ModelAccess) Serves(names *Names, authorID string, groupIDs []string, modelID, deploymentID string) bool {
	if a == nil {
		return true
	}
	resolved := a.resolved(names)
	_, named := resolved.deployments[deploymentID]
	if !named {
		_, named = resolved.models[modelID]
	}
	for _, groupID := range groupIDs {
		if named {
			break
		}
		_, named = resolved.groups[groupID]
	}
	if !named {
		_, named = resolved.authors[authorID]
	}
	return named == (a.Mode == "only")
}

// resolved returns the access with each name read as the ID that it stands for. A catalog changes
// rarely, so an access resolves about once for each catalog.
func (a *ModelAccess) resolved(names *Names) *resolvedAccess {
	if current := a.current.Load(); current != nil && current.names == names {
		return current
	}
	ids := func(kind string, list []string) map[string]struct{} {
		out := make(map[string]struct{}, len(list))
		for _, name := range list {
			out[names.ID(kind, name)] = struct{}{}
		}
		return out
	}
	resolved := &resolvedAccess{names, ids("author", a.Authors), ids("group", a.Groups), ids("model", a.Models), ids("deployment", a.Deployments)}
	a.current.Store(resolved)
	return resolved
}
