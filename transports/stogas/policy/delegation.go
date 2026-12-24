package policy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Permission is a set of policy sections. Groups and their children resolve to
// the same bits, so composition is an intersection with no ordering priority.
type Permission uint64

const (
	permissionSchedule Permission = 1 << iota
	permissionASCIIOnly
	permissionMediaTypes
	permissionLimits
	permissionRedaction
	permissionEncryptedPlugins
	permissionFilter
	permissionSort
	permissionAuthors
	permissionGroups
	permissionModels
	permissionDeployments
	permissionRoutes
	permissionProviders
	permissionRetries
	permissionFallbacks
	permissionDelegation
	permissionTextExtraction
	permissionOfficeExtraction
	permissionPDFExtraction
	permissionExport
	permissionTotalTimeout
	permissionOutputIdleTimeout
	permissionNetworks
	permissionTransports
	permissionCountries
	permissionPromptCaching
	permissionClassification
	permissionKeyExchanges
	permissionPadding
	permissionAuthentication
	permissionWorkloadIssuers
	permissionAffinity
	permissionFallbackOrder
	permissionMissingEncryptionKeys
	permissionScreening
	allPermissions     = permissionScreening | (permissionScreening - 1)
	requestPermissions = allPermissions &^ (permissionLimits | permissionDelegation)
)

// routingListUnits are the lists of each kind of catalog ID.
const routingListUnits = permissionAuthors | permissionGroups | permissionModels | permissionDeployments | permissionRoutes | permissionProviders

// accessUnits are the settings of access, which decide whether a request may
// use the key at all.
const accessUnits = permissionSchedule | permissionNetworks | permissionCountries | permissionTransports | permissionKeyExchanges | permissionAuthentication | permissionWorkloadIssuers

var permissionSections = map[string]Permission{
	"access":                        accessUnits,
	"access.schedule":               permissionSchedule,
	"access.networks":               permissionNetworks,
	"access.countries":              permissionCountries,
	"access.transports":             permissionTransports,
	"access.keyExchanges":           permissionKeyExchanges,
	"access.authentication":         permissionAuthentication,
	"access.workloadIssuers":        permissionWorkloadIssuers,
	"input":                         permissionASCIIOnly | permissionMediaTypes,
	"input.asciiOnly":               permissionASCIIOnly,
	"input.mediaTypes":              permissionMediaTypes,
	"limits":                        permissionLimits,
	"timeouts":                      permissionTotalTimeout | permissionOutputIdleTimeout,
	"timeouts.totalSeconds":         permissionTotalTimeout,
	"timeouts.outputIdleSeconds":    permissionOutputIdleTimeout,
	"plugins":                       permissionRedaction | permissionEncryptedPlugins | textExtractionUnits | permissionExport | permissionPromptCaching | permissionClassification | permissionPadding | permissionScreening,
	"plugins.classification":        permissionClassification,
	"plugins.padding":               permissionPadding,
	"plugins.export":                permissionExport,
	"plugins.promptCaching":         permissionPromptCaching,
	"plugins.textExtraction":        textExtractionUnits,
	"plugins.textExtraction.text":   permissionTextExtraction,
	"plugins.textExtraction.office": permissionOfficeExtraction,
	"plugins.textExtraction.pdf":    permissionPDFExtraction,
	"plugins.redaction":             permissionRedaction,
	"plugins.screening":             permissionScreening,
	"plugins.encrypted":             permissionEncryptedPlugins,
	"routing":                       permissionFilter | permissionSort | permissionAffinity | routingListUnits | permissionRetries | permissionFallbacks | permissionFallbackOrder | permissionMissingEncryptionKeys,
	"routing.filter":                permissionFilter,
	"routing.sort":                  permissionSort,
	"routing.affinity":              permissionAffinity,
	"routing.authors":               permissionAuthors,
	"routing.groups":                permissionGroups,
	"routing.models":                permissionModels,
	"routing.deployments":           permissionDeployments,
	"routing.routes":                permissionRoutes,
	"routing.providers":             permissionProviders,
	"routing.retries":               permissionRetries,
	"routing.fallbacks":             permissionFallbacks,
	"routing.fallbackOrder":         permissionFallbackOrder,
	"routing.missingEncryptionKeys": permissionMissingEncryptionKeys,
	"delegation":                    permissionDelegation,
}

// settingSection names the section that a setting belongs to. A media type of text extraction
// is part of its family's setting, which combines, is replaced and is delegated as one.
func settingSection(setting string) string {
	if key, ok := strings.CutPrefix(setting, "plugins.textExtraction."); ok {
		if family := textExtractionFamily(key); family != "" {
			return "plugins.textExtraction." + string(family)
		}
	}
	return setting
}

// sectionPermission returns the permission that a setting needs.
func sectionPermission(setting string) Permission {
	return permissionSections[settingSection(setting)]
}

// sectionGroups name several settings. Text extraction is a group of its
// families, because each family combines on its own.
var sectionGroups = map[string]bool{
	"access": true, "input": true, "routing": true, "plugins": true, "timeouts": true, "plugins.textExtraction": true,
}

// eachSetting visits the settings of one top-level field with their values.
func eachSetting(name string, raw json.RawMessage, visit func(name string, value json.RawMessage)) {
	if !sectionGroups[name] {
		visit(name, raw)
		return
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) == nil {
		for option, value := range settings {
			eachSetting(name+"."+option, value, visit)
		}
	}
}

var policyEntityID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (p *Permission) UnmarshalJSON(raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("true")) {
		*p = allPermissions
		return nil
	}
	if bytes.Equal(raw, []byte("false")) {
		*p = 0
		return nil
	}
	// {"deny": [...]} is every section but the listed ones, so it includes sections that later
	// releases add, which a list of the allowed ones would leave out.
	denied := len(raw) != 0 && raw[0] == '{'
	if denied {
		var object struct {
			Deny json.RawMessage `json:"deny"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&object) != nil || len(object.Deny) == 0 {
			return configError("policy permissions must be a boolean, a list of sections or a deny list")
		}
		raw = bytes.TrimSpace(object.Deny)
	}
	var sections []string
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &sections) != nil || denied && len(sections) == 0 {
		return configError("policy permissions must be a boolean, a list of sections or a deny list")
	}
	var result Permission
	seen := make(map[string]bool, len(sections))
	for _, section := range sections {
		value, ok := permissionSections[section]
		if !ok || seen[section] {
			return configError("invalid or repeated policy section %q", section)
		}
		seen[section] = true
		result |= value
	}
	if denied {
		result = allPermissions &^ result
	}
	*p = result
	return nil
}

func (p Permission) MarshalJSON() ([]byte, error) {
	return p.shortest(allPermissions)
}

// shortest writes a permission out of all that it could hold as true, as false, or as the list of
// the sections that it holds or the deny list of those that it leaves out, whichever names fewer.
func (p Permission) shortest(all Permission) ([]byte, error) {
	if p == 0 {
		return []byte("false"), nil
	}
	if p == all {
		return []byte("true"), nil
	}
	held, denied := p.sectionNames(), (all &^ p).sectionNames()
	if len(denied) < len(held) {
		return json.Marshal(map[string][]string{"deny": denied})
	}
	return json.Marshal(held)
}

func (p Permission) sectionNames() []string {
	sections := make([]string, 0, len(permissionSections))
	for section, mask := range permissionSections {
		if !sectionGroups[section] && p&mask == mask {
			sections = append(sections, section)
		}
	}
	sort.Strings(sections)
	return sections
}

type DelegationRule struct {
	Default    Permission            `json:"default"`
	Exceptions map[string]Permission `json:"exceptions"`
	// Deny names the key of a permission written as a deny list for the source's field check.
	// The decoder reads such a rule into Default and never sets this field.
	Deny []string `json:"deny,omitempty"`
}

func (r *DelegationRule) UnmarshalJSON(raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return configError("invalid policy delegation")
	}
	var deny struct {
		Deny json.RawMessage `json:"deny"`
	}
	if raw[0] != '{' || json.Unmarshal(raw, &deny) == nil && deny.Deny != nil {
		return json.Unmarshal(raw, &r.Default)
	}
	var rule struct {
		Default    *Permission           `json:"default"`
		Exceptions map[string]Permission `json:"exceptions"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&rule) != nil || len(rule.Exceptions) == 0 {
		return configError("delegation rules require named ID exceptions")
	}
	for id := range rule.Exceptions {
		if !policyEntityID.MatchString(id) {
			return configError("delegation exceptions require lowercase UUIDv7 IDs")
		}
	}
	// Without a default, the kind's other resources get what delegation.resources allows.
	r.Default, r.Exceptions = allPermissions, rule.Exceptions
	if rule.Default != nil {
		r.Default = *rule.Default
	}
	return nil
}

type RequestPermission Permission

func (p *RequestPermission) UnmarshalJSON(raw []byte) error {
	var value Permission
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	// true and a deny list name every section that a request may set.
	if trimmed := bytes.TrimSpace(raw); bytes.Equal(trimmed, []byte("true")) || trimmed[0] == '{' {
		value &= requestPermissions
	}
	if value&^requestPermissions != 0 {
		return configError("request permissions cannot allow limits or delegation")
	}
	*p = RequestPermission(value)
	return nil
}

func (p RequestPermission) MarshalJSON() ([]byte, error) {
	return Permission(p).shortest(requestPermissions)
}

// Saved-policy delegation follows resource ownership. Membership and credential
// assignments determine which restrictions apply, but never transfer ownership
// of policies belonging to resources elsewhere in the organization.
type Delegation struct {
	// Resources applies to every resource below the policy, beside the rule for its kind.
	Resources   *Permission        `json:"resources"`
	Folders     *DelegationRule    `json:"folders"`
	Roles       *DelegationRule    `json:"roles"`
	Members     *DelegationRule    `json:"members"`
	Credentials *DelegationRule    `json:"credentials"`
	Keys        *DelegationRule    `json:"keys"`
	Requests    *RequestPermission `json:"requests"`
}

// delegatedScopes are the kinds of resource whose policies a parent's delegation governs.
var delegatedScopes = []Scope{FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope}

func (d *Delegation) rule(scope Scope) *DelegationRule {
	switch scope {
	case FolderScope:
		return d.Folders
	case RoleScope:
		return d.Roles
	case MemberScope:
		return d.Members
	case CredentialScope:
		return d.Credentials
	case KeyScope:
		return d.Keys
	}
	return nil
}

// holds reports whether the resource of a policy at owner holds resources of the target kind.
// The organization holds every kind, and a folder the folders and keys inside it. How many
// levels of folders exist is the database's rule: a folder that holds none governs none.
func holds(owner Scope, target Scope) bool {
	return owner == OrganizationScope || owner == FolderScope && (target == KeyScope || target == FolderScope)
}

// Permission returns the sections that the delegation of a policy at owner lets the policy of
// one resource of the target kind save: the exception that the rule for the kind names, or else
// what both delegation.resources and that rule's default allow. Every section is allowed for a
// resource that owner does not hold. An empty ID asks for the resources that no exception names.
func (d *Delegation) Permission(owner Scope, target Scope, id string) Permission {
	if d == nil || !holds(owner, target) {
		return allPermissions
	}
	rule := d.rule(target)
	if value, ok := rule.exception(id); ok {
		return value
	}
	permission := allPermissions
	if d.Resources != nil {
		permission = *d.Resources
	}
	if rule != nil {
		permission &= rule.Default
	}
	return permission
}

// excepts reports whether the delegation makes an exception for one resource.
func (d *Delegation) excepts(scope Scope, id string) bool {
	if d == nil {
		return false
	}
	_, found := d.rule(scope).exception(id)
	return found
}

func (r *DelegationRule) exception(id string) (Permission, bool) {
	if r == nil || id == "" {
		return 0, false
	}
	value, ok := r.Exceptions[id]
	return value, ok
}

// validateScope refuses a delegation of resources that the policy's resource does not hold.
func (d *Delegation) validateScope(scope Scope) error {
	if d == nil || scope == OrganizationScope {
		return nil
	}
	if d.Resources != nil && scope != FolderScope {
		return configError("%s policies cannot delegate policy edits of resources", scope)
	}
	for _, target := range delegatedScopes {
		if d.rule(target) != nil && !holds(scope, target) {
			return configError("%s policies cannot delegate %s policy edits", scope, target)
		}
	}
	return nil
}

func (d *SourceDocument) sections() Permission {
	sections := d.ownSections()
	for _, rule := range d.rules {
		sections |= rule.source.usedSections
	}
	return sections
}

func (d *SourceDocument) ownSections() Permission {
	var sections Permission
	d.eachSection(func(_ string, _ json.RawMessage, section Permission) { sections |= section })
	return sections
}

// eachSection visits the document's own sections with their canonical values.
func (d *SourceDocument) eachSection(visit func(name string, value json.RawMessage, section Permission)) {
	for name, raw := range d.fields {
		eachSetting(name, raw, func(setting string, value json.RawMessage) {
			section := sectionPermission(setting)
			// Ciphertext also needs permission to hide a plugin's settings.
			if name == "plugins" && d.EncryptedUnits()&section != 0 {
				section |= permissionEncryptedPlugins
			}
			visit(setting, value, section)
		})
	}
}

// changedSections returns the sections a proposal adds or changes. A rule's
// name, condition, mode and lists of resources belong to each of its settings,
// because they decide where the settings apply. Canonical JSON never contains a raw
// NUL byte.
func changedSections(proposal, previous *SourceDocument) Permission {
	values := func(document *SourceDocument, visit func(key string, section Permission)) {
		if document == nil {
			return
		}
		place := func(prefix string) func(string, json.RawMessage, Permission) {
			return func(name string, value json.RawMessage, section Permission) {
				if section != 0 {
					visit(prefix+"\x00"+name+"\x00"+string(value), section)
				}
			}
		}
		document.eachSection(place(""))
		for name, rule := range document.rules {
			rule.source.eachSection(place(name + "\x00" + string(rule.fields["when"]) + "\x00" + string(rule.fields["mode"]) + "\x00" + string(rule.fields["include"]) + "\x00" + string(rule.fields["exclude"])))
		}
	}
	kept := map[string]bool{}
	values(previous, func(key string, _ Permission) { kept[key] = true })
	var changed Permission
	values(proposal, func(key string, section Permission) {
		if !kept[key] {
			changed |= section
		}
	})
	return changed
}
