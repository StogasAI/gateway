package policy

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"slices"
)

const (
	// MaxFolderSources is how deep folders nest, and MaxRoleSources is how many
	// roles one member holds. Control enforces both when it saves.
	MaxFolderSources = 4
	MaxRoleSources   = 30
	// MaxSources is the most saved policies that one request can have: the
	// organization's, each holding folder's, each role's, the member's, the
	// credential's and the key's.
	MaxSources = 1 + MaxFolderSources + MaxRoleSources + 3
)

// lineScopes form one line from the organization to the request: the organization, each
// folder from the top level inward, the key and the request. A policy's place in the line ranks
// it. Role and member policies apply beside the line in no order, and a credential policy applies
// to only some candidates, so none of them can hold a default, set an ordering or metadata, or choose
// between orders.
var lineScopes = map[Scope]bool{OrganizationScope: true, FolderScope: true, KeyScope: true, RequestScope: true}

type Scope string

const (
	OrganizationScope Scope = "organization"
	FolderScope       Scope = "folder"
	RoleScope         Scope = "role"
	MemberScope       Scope = "member"
	CredentialScope   Scope = "credential"
	KeyScope          Scope = "key"
	RequestScope      Scope = "request"
)

func (s Scope) Valid() bool {
	switch s {
	case OrganizationScope, FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope:
		return true
	}
	return false
}

// Resource names a resource whose policy applies to a key.
type Resource struct {
	Scope Scope
	ID    string
}

// ScopedSource separates applicability from shared immutable policy content.
// Identical policies may belong to different resources and organizations.
type ScopedSource struct {
	Scope Scope
	// ID names the resource, which decides the rules of the policies above it
	// that list resources; a chain that names no resources skips none. A composed
	// source has none, because keys with equal policies share composed settings.
	ID    string
	Value *Source
	// Activation adds a matched rule's settings with the rule's name and the
	// position of its policy.
	rule   string
	policy int
}

// ChainDigest names the settings that a chain composes: each policy's scope
// and content and, after them, the rules and limits that the chain skips.
// Keys with equal policies share composed settings unless a rule or limit lists a
// resource of only some of them, or a parent's delegation names a resource and so
// decides what its policy may let requests set, which the resource's ID then names.
func ChainDigest(sources []ScopedSource) string {
	values := make([][]string, len(sources))
	for i, source := range sources {
		values[i] = []string{string(source.Scope), source.Value.Digest}
		if _, set := source.Value.Delegation.requests(); set && slices.ContainsFunc(sources[:i], func(parent ScopedSource) bool {
			return parent.Value.Delegation.names(source.Scope, source.ID)
		}) {
			values[i] = append(values[i], source.ID)
		}
		if !source.Value.targets {
			continue
		}
		for _, rule := range source.Value.Rules {
			if _, skipped := rule.skippedBy(sources, i); skipped {
				values[i] = append(values[i], "rules."+rule.Name)
			}
		}
		for _, limit := range source.Value.Limits {
			if _, skipped := limit.skippedBy(sources, i); skipped {
				values[i] = append(values[i], "limits."+limit.Name)
			}
		}
	}
	raw, _ := json.Marshal(values)
	sum := sha512.Sum512(raw)
	return hex.EncodeToString(sum[:])
}
