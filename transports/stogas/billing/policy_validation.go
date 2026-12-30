package billing

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// PolicyValidation reports a policy check that creates no hold and changes no state.
type PolicyValidation struct {
	Status            string                   `json:"status"`
	UncheckedSections []UncheckedPolicySection `json:"uncheckedSections"`
}

// UncheckedPolicySection names an encrypted section whose root the check did not
// receive, in the policy itself or in one of its rules.
type UncheckedPolicySection struct {
	PolicyValidationReference
	Rule    string `json:"rule,omitempty"`
	Section string `json:"section"`
}

func (s *Service) AuthorizePolicyValidation(ctx context.Context, rawKey string, token *TokenCredential) (*APIKeyClaims, error) {
	if s == nil || s.db == nil {
		return nil, ErrGatewayUnavailable
	}
	// The database finds the key by the ID in its MAC, or the one a token credential names.
	var hash, keyID *string
	var expected *APIKeyClaims
	actorID, sessionID, workloadIdentityID := token.authority()
	if token != nil {
		keyID = &token.KeyID
	} else {
		signed, keyHash, _, err := s.parseVerifiedAPIKey(rawKey)
		if err != nil {
			return nil, err
		}
		hash, keyID, expected = &keyHash, &signed.KeyID, signed
	}
	ctx, cancel := context.WithTimeout(ctx, keyConfigFetchTimeout)
	defer cancel()
	var result string
	var claims *APIKeyClaims
	query := "select result, key_claims from (" + strings.TrimSuffix(s.keyConfigQuery, ";") + ") as policy_authorization"
	if err := s.queryForTool(ctx, query, []any{hash, keyID, actorID, sessionID, nil, "use", workloadIdentityID}, &result, &claims); err != nil {
		return nil, err
	}
	if err := authorizationResultError(result, nil, RefusedBy{}); err != nil {
		return nil, err
	}
	if result != "ok" || claims == nil {
		return nil, ErrGatewayUnavailable
	}
	if expected != nil && (claims.KeyID != expected.KeyID || claims.OrganizationID != expected.OrganizationID || claims.ResponsibleID != expected.ResponsibleID || derefString(claims.MemberFolderID) != derefString(expected.MemberFolderID)) {
		return nil, ErrInvalidAPIKey
	}
	return claims, nil
}

// maxPolicyResourceID bounds the ID of a resource, which is a UUID in a saved policy.
const maxPolicyResourceID = 64

type PolicyValidationReference struct {
	Scope policy.Scope `json:"scope"`
	ID    string       `json:"id,omitempty"`
}

type PolicyValidationSource struct {
	PolicyValidationReference
	Config json.RawMessage `json:"config"`
}

// ValidatePolicySources checks the policies that would apply to one request. An issue names the policy that has it by its
// place in raw, as in 1.config.routing.filter. It says what is wrong with a readable setting. Of an encrypted one it names
// no more than the section, because an application that sends its key may write the error to a log.
func (s *Service) ValidatePolicySources(raw []PolicyValidationSource, organizationID string, key customerkey.Keys) (*PolicyValidation, error) {
	order, err := chainOrder(raw)
	if err != nil {
		return nil, err
	}
	result := &PolicyValidation{Status: "valid", UncheckedSections: []UncheckedPolicySection{}}
	var held []*sharedPolicySource
	defer func() { s.keyConfigs.releaseSources(held) }()
	chain := make([]policy.ScopedSource, 0, len(order))
	for _, index := range order {
		entry := raw[index]
		source, unchecked, err := s.checkPolicySource(entry.Config, organizationID, key, &held)
		scoped := policy.ScopedSource{Scope: entry.Scope, ID: entry.ID, Value: source}
		if err == nil {
			err = scoped.Fits()
		}
		if err != nil {
			return nil, setting.Within(strconv.Itoa(index)+".config", err)
		}
		chain = append(chain, scoped)
		for _, section := range unchecked {
			section.PolicyValidationReference = entry.PolicyValidationReference
			result.Status = "partial"
			result.UncheckedSections = append(result.UncheckedSections, section)
		}
	}
	if _, err := policy.ComposeSources(chain); err != nil {
		return nil, err
	}
	return result, nil
}

// policyScopes are the scopes of a saved policy, in the order of a chain.
var policyScopes = []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.RoleScope, policy.MemberScope, policy.CredentialScope, policy.KeyScope}

// chainOrder returns the places of the policies in the order of a chain, or what no chain holds. It has one policy of a
// scope, except for a folder with the folders that hold it and for a member's roles.
func chainOrder(raw []PolicyValidationSource) ([]int, error) {
	order, count := make([]int, 0, len(raw)), map[policy.Scope]int{}
	seen := make(map[PolicyValidationReference]bool, len(raw))
	for index, entry := range raw {
		most := max(map[policy.Scope]int{policy.FolderScope: policy.MaxFolderSources, policy.RoleScope: policy.MaxRoleSources}[entry.Scope], 1)
		count[entry.Scope]++
		at := func(name, format string, arguments ...any) error {
			return setting.Within(strconv.Itoa(index), setting.At(name, format, arguments...))
		}
		switch {
		case !entry.Scope.Valid():
			return nil, at("scope", "Use %s", setting.Values(policyScopes))
		case len(entry.ID) > maxPolicyResourceID:
			return nil, at("id", "Use at most %d bytes", maxPolicyResourceID)
		case len(entry.Config) == 0:
			return nil, at("config", "Add the policy, or null for an empty one")
		case count[entry.Scope] > most && most > 1:
			return nil, at("scope", "A request has at most %d policies with the scope %q", most, entry.Scope)
		case count[entry.Scope] > most:
			return nil, at("scope", "A request has one policy with the scope %q", entry.Scope)
		case seen[entry.PolicyValidationReference]:
			return nil, at("id", "Give each policy of this scope its own ID")
		}
		seen[entry.PolicyValidationReference] = true
		order = append(order, index)
	}
	for _, scope := range []policy.Scope{policy.OrganizationScope, policy.KeyScope} {
		if count[scope] == 0 {
			return nil, setting.At("", "Add the policy with the scope %q, whose config is null when it is empty", scope)
		}
	}
	// Folders keep the order they came in, the outermost first, because a folder's policy governs
	// the folders inside it.
	slices.SortStableFunc(order, func(i, j int) int {
		a, b := raw[i], raw[j]
		if a.Scope == policy.FolderScope && b.Scope == policy.FolderScope {
			return 0
		}
		return cmp.Or(cmp.Compare(slices.Index(policyScopes, a.Scope), slices.Index(policyScopes, b.Scope)), cmp.Compare(a.ID, b.ID))
	})
	return order, nil
}

// checkPolicySource checks one policy alone and names each encrypted section whose root is missing. The caller releases
// the sources that it adds to held.
func (s *Service) checkPolicySource(source json.RawMessage, organizationID string, key customerkey.Keys, held *[]*sharedPolicySource) (*policy.Source, []UncheckedPolicySection, error) {
	if bytes.Equal(bytes.TrimSpace(source), []byte("null")) {
		source = json.RawMessage(`{}`)
	}
	document, err := policy.ParseSourceDocument(source)
	if err != nil {
		return nil, nil, err
	}
	// Without the key, so that no mistake of a readable setting can repeat an encrypted one.
	readable, err := s.keyConfigs.acquireSourceDocument(document, source, organizationID, nil, true)
	if err != nil {
		return nil, nil, err
	}
	*held = append(*held, readable)
	if err := readable.buildMatchers(); err != nil {
		return nil, nil, err
	}
	// Every bound is the policy's own, and one request can match each of its rules, so what they
	// hold together keeps to the bounds of one policy.
	sections := []*policy.Processing{readable.value.Config.Processing}
	var unchecked []UncheckedPolicySection
	open := func(document *policy.SourceDocument, rule string) error {
		for _, section := range document.EncryptedSections() {
			if !matchesEvery(key, section.KeyIDs) {
				unchecked = append(unchecked, UncheckedPolicySection{Rule: rule, Section: section.Name})
				continue
			}
			opened, err := s.keyConfigs.acquireEncryptedSections(policy.EncryptedSections{Document: document, Units: section.Unit}, organizationID, key)
			if errors.Is(err, customerkey.ErrEnvelope) {
				return setting.At(section.Name, "An encrypted value was encrypted for another setting or organization, or changed since")
			}
			if err != nil {
				return err
			}
			*held = append(*held, opened)
			if opened.buildMatchers() != nil {
				return policy.HiddenMistake(section.Name)
			}
			sections = append(sections, opened.value.Config.Processing)
		}
		return nil
	}
	if err := open(document, ""); err != nil {
		return nil, nil, err
	}
	for _, rule := range readable.value.Rules {
		sections = append(sections, rule.Value.Config.Processing)
		if rule.Encrypted == nil {
			continue
		}
		if err := open(rule.Encrypted, rule.Name); err != nil {
			return nil, nil, setting.Within("rules."+rule.Name, err)
		}
	}
	return readable.value, unchecked, policy.CheckSections(sections)
}
