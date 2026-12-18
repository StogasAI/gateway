package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// PolicyValidation reports a policy check that creates no hold and changes no state.
type PolicyValidation struct {
	Status           string                  `json:"status"`
	UncheckedPlugins []UncheckedPolicyPlugin `json:"uncheckedPlugins"`
}

// UncheckedPolicyPlugin names an encrypted plugin whose root the check did not
// receive, in the policy itself or in one of its rules.
type UncheckedPolicyPlugin struct {
	PolicyValidationReference
	Rule   string `json:"rule,omitempty"`
	Plugin string `json:"plugin"`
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
	if err := authorizationResultError(result, nil, RefusedLimit{}); err != nil {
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

type PolicyValidationReference struct {
	Scope policy.Scope `json:"scope"`
	ID    string       `json:"id,omitempty"`
}

type PolicyValidationSource struct {
	PolicyValidationReference
	Config json.RawMessage `json:"config"`
}

func (s *Service) ValidatePolicySources(raw []PolicyValidationSource, organizationID string, key customerkey.Keys) (*PolicyValidation, error) {
	if len(raw) < 2 || len(raw) > policy.MaxSources {
		return nil, policy.ErrInvalidConfig
	}
	order := map[policy.Scope]int{policy.OrganizationScope: 0, policy.FolderScope: 1, policy.RoleScope: 2, policy.MemberScope: 3, policy.CredentialScope: 4, policy.KeyScope: 5}
	prepared := append([]PolicyValidationSource(nil), raw...)
	seen := map[PolicyValidationReference]bool{}
	counts := map[policy.Scope]int{}
	for _, entry := range prepared {
		if !entry.Scope.Valid() || len(entry.ID) > 64 || len(entry.Config) == 0 || seen[entry.PolicyValidationReference] {
			return nil, policy.ErrInvalidConfig
		}
		seen[entry.PolicyValidationReference] = true
		counts[entry.Scope]++
		// A chain holds one policy of a scope, except a folder with the folders that hold it, and
		// a member's roles.
		if limit := map[policy.Scope]int{policy.FolderScope: policy.MaxFolderSources, policy.RoleScope: policy.MaxRoleSources}[entry.Scope]; counts[entry.Scope] > max(limit, 1) {
			return nil, policy.ErrInvalidConfig
		}
	}
	if counts[policy.OrganizationScope] != 1 || counts[policy.KeyScope] != 1 {
		return nil, policy.ErrInvalidConfig
	}
	// Folders keep the order they came in, the outermost first, because a folder's policy governs
	// the folders inside it.
	sort.SliceStable(prepared, func(i, j int) bool {
		if prepared[i].Scope == prepared[j].Scope {
			return prepared[i].Scope != policy.FolderScope && prepared[i].ID < prepared[j].ID
		}
		return order[prepared[i].Scope] < order[prepared[j].Scope]
	})
	result := &PolicyValidation{Status: "valid", UncheckedPlugins: []UncheckedPolicyPlugin{}}
	var sources []*sharedPolicySource
	defer func() { s.keyConfigs.releaseSources(sources) }()
	values := make([]policy.ScopedSource, 0, len(prepared))
	for _, entry := range prepared {
		checked, err := s.checkPolicySource(entry.Config, organizationID, key, &sources)
		if err != nil {
			return nil, err
		}
		values = append(values, policy.ScopedSource{Scope: entry.Scope, ID: entry.ID, Value: checked.value})
		for _, plugin := range checked.unchecked {
			plugin.PolicyValidationReference = entry.PolicyValidationReference
			result.Status = "partial"
			result.UncheckedPlugins = append(result.UncheckedPlugins, plugin)
		}
	}
	if _, err := policy.ComposeSources(values); err != nil {
		return nil, err
	}
	return result, nil
}

// checkedPolicy is one policy that was checked alone: its compiled settings,
// the plugin settings of the policy and of each rule, and the encrypted
// plugins that stayed closed because the check did not receive their roots.
type checkedPolicy struct {
	value     *policy.Source
	sections  []policySection
	unchecked []UncheckedPolicyPlugin
}

// policySection is the plugin settings of a policy, or of the rule it names.
// A rule whose encrypted plugins were opened has a second section for them.
type policySection struct {
	rule    string
	plugins *policy.Plugins
}

// checkPolicySource compiles one policy and checks it alone, without each
// encrypted plugin whose root is missing. The caller releases the sources it
// adds to held.
func (s *Service) checkPolicySource(source json.RawMessage, organizationID string, key customerkey.Keys, held *[]*sharedPolicySource) (*checkedPolicy, error) {
	if bytes.Equal(bytes.TrimSpace(source), []byte("null")) {
		source = json.RawMessage(`{}`)
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(source, &doc) != nil {
		return nil, policy.ErrInvalidConfig
	}
	document, err := policy.ParseSourceDocument(source)
	if err != nil {
		return nil, err
	}
	checked := &checkedPolicy{}
	// Check the rest of the policy without each plugin whose root is missing.
	var plugins map[string]json.RawMessage
	for _, plugin := range document.EncryptedPlugins() {
		if matchesEvery(key, plugin.KeyIDs) {
			continue
		}
		if plugins == nil && json.Unmarshal(doc["plugins"], &plugins) != nil {
			return nil, policy.ErrInvalidConfig
		}
		delete(plugins, plugin.Name)
		checked.unchecked = append(checked.unchecked, UncheckedPolicyPlugin{Plugin: plugin.Name})
	}
	var compiled *sharedPolicySource
	if plugins == nil {
		compiled, err = s.keyConfigs.acquireSourceDocument(document, source, organizationID, key, false)
	} else {
		doc["plugins"], _ = json.Marshal(plugins)
		if len(plugins) == 0 {
			delete(doc, "plugins")
		}
		source, _ = json.Marshal(doc)
		compiled, err = s.keyConfigs.acquireSource(source, organizationID, key)
	}
	if err != nil {
		return nil, err
	}
	*held = append(*held, compiled)
	checked.value = compiled.value
	// Every bound is the policy's own, so each policy is checked alone:
	// its matchers build, and its sections, which one request can match
	// together, keep to the bounds of one policy.
	if compiled.plan != nil {
		if _, err := compiled.plan.get(); err != nil {
			return nil, err
		}
	}
	checked.sections = []policySection{{plugins: compiled.value.Config.Plugins}}
	for _, shared := range compiled.rulePlans {
		if _, err := shared.get(); err != nil {
			return nil, err
		}
	}
	for _, rule := range compiled.value.Rules {
		checked.sections = append(checked.sections, policySection{rule: rule.Name, plugins: rule.Value.Config.Plugins})
		if rule.Encrypted == nil {
			continue
		}
		var units policy.Permission
		for _, plugin := range rule.Encrypted.EncryptedPlugins() {
			if matchesEvery(key, plugin.KeyIDs) {
				units |= plugin.Unit
				continue
			}
			checked.unchecked = append(checked.unchecked, UncheckedPolicyPlugin{Rule: rule.Name, Plugin: plugin.Name})
		}
		if units == 0 {
			continue
		}
		// The rule's readable plugins are already in its compiled settings.
		opened, err := s.keyConfigs.acquireEncryptedPlugins(policy.EncryptedPlugins{Document: rule.Encrypted, Units: units}, organizationID, key)
		if err != nil {
			return nil, err
		}
		*held = append(*held, opened)
		if opened.plan != nil {
			if _, err := opened.plan.get(); err != nil {
				return nil, err
			}
		}
		checked.sections = append(checked.sections, policySection{rule: rule.Name, plugins: opened.value.Config.Plugins})
	}
	sections := make([]*policy.Plugins, len(checked.sections))
	for i, section := range checked.sections {
		sections[i] = section.plugins
	}
	if err := policy.CheckSections(sections); err != nil {
		return nil, err
	}
	return checked, nil
}

// The plugins that name receivers: services outside the gateway that it calls.
const (
	PluginExport    = "export"
	PluginScreening = "screening"
)

// PolicyReceiver is a receiver that a policy names, at Index of its plugin's list in the rule, or
// in the policy itself when Rule is empty: an export destination or a screening service.
type PolicyReceiver struct {
	Plugin, Rule string
	Index        int
	Destination  exportconfig.Destination
	Service      screeningconfig.Service
}

// PolicyReceivers checks one policy alone and lists the receivers that it and its rules name, and
// those of their plugins that stayed closed because the request sent no key for them.
func (s *Service) PolicyReceivers(source json.RawMessage, organizationID string, key customerkey.Keys) (receivers []PolicyReceiver, closed []UncheckedPolicyPlugin, err error) {
	var sources []*sharedPolicySource
	defer func() { s.keyConfigs.releaseSources(sources) }()
	checked, err := s.checkPolicySource(source, organizationID, key, &sources)
	if err != nil {
		return nil, nil, err
	}
	for _, section := range checked.sections {
		if section.plugins == nil {
			continue
		}
		if export := section.plugins.Export; export != nil {
			for index, destination := range export.Destinations {
				receivers = append(receivers, PolicyReceiver{Plugin: PluginExport, Rule: section.rule, Index: index, Destination: destination})
			}
		}
		if screening := section.plugins.Screening; screening != nil {
			for index, service := range screening.Services {
				receivers = append(receivers, PolicyReceiver{Plugin: PluginScreening, Rule: section.rule, Index: index, Service: service})
			}
		}
	}
	for _, plugin := range checked.unchecked {
		if plugin.Plugin == PluginExport || plugin.Plugin == PluginScreening {
			closed = append(closed, plugin)
		}
	}
	return receivers, closed, nil
}
