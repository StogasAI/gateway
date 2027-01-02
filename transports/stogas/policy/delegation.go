package policy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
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
	permissionEncrypted
	permissionFilter
	permissionSort
	permissionNodes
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
	permissionPacing
	permissionAuthentication
	permissionWorkloadIssuers
	permissionAffinity
	permissionFallbackOrder
	permissionMissingEncryptionKeys
	permissionDropParameters
	permissionScreening
	permissionMaxTokens
	permissionMaxReasoningEffort
	permissionInstructions
	permissionOnExceed
	permissionFallbackAfter
	permissionMetadata
	permissionPadding
	allPermissions     = permissionPadding | (permissionPadding - 1)
	requestPermissions = allPermissions &^ (permissionLimits | permissionDelegation)
)

// accessUnits are the settings of access, which decide whether a request may
// use the key at all.
const accessUnits = permissionSchedule | permissionNetworks | permissionCountries | permissionTransports | permissionKeyExchanges | permissionAuthentication | permissionWorkloadIssuers

// outputUnits are the settings of output.
const outputUnits = permissionMaxTokens | permissionMaxReasoningEffort | permissionOnExceed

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
	"output":                        outputUnits,
	"output.maxTokens":              permissionMaxTokens,
	"output.maxReasoningEffort":     permissionMaxReasoningEffort,
	"output.onExceed":               permissionOnExceed,
	"limits":                        permissionLimits,
	"metadata":                      permissionMetadata,
	"timeouts":                      permissionTotalTimeout | permissionOutputIdleTimeout,
	"timeouts.totalSeconds":         permissionTotalTimeout,
	"timeouts.outputIdleSeconds":    permissionOutputIdleTimeout,
	"routing":                       permissionNodes | permissionFilter | permissionSort | permissionAffinity | permissionRetries | permissionFallbacks | permissionFallbackAfter | permissionFallbackOrder | permissionMissingEncryptionKeys | permissionDropParameters,
	"routing.filter":                permissionFilter,
	"routing.sort":                  permissionSort,
	"routing.affinity":              permissionAffinity,
	"routing.nodes":                 permissionNodes,
	"routing.retries":               permissionRetries,
	"routing.fallbacks":             permissionFallbacks,
	"routing.fallbackAfterSeconds":  permissionFallbackAfter,
	"routing.fallbackOrder":         permissionFallbackOrder,
	"routing.missingEncryptionKeys": permissionMissingEncryptionKeys,
	"routing.dropParameters":        permissionDropParameters,
	"textExtraction":                textExtractionUnits,
	"textExtraction.text":           permissionTextExtraction,
	"textExtraction.office":         permissionOfficeExtraction,
	"textExtraction.pdf":            permissionPDFExtraction,
	"redaction":                     permissionRedaction,
	"classification":                permissionClassification,
	"screening":                     permissionScreening,
	"instructions":                  permissionInstructions,
	"promptCaching":                 permissionPromptCaching,
	"padding":                       permissionPadding,
	"pacing":                        permissionPacing,
	"export":                        permissionExport,
	// Encrypted values in any section. They hide a setting from the parent that lets it be set.
	"encrypted":  permissionEncrypted,
	"delegation": permissionDelegation,
}

// settingSection names the section that a setting belongs to. A media type of text extraction
// is part of its family's setting, which combines, is replaced and is delegated as one.
func settingSection(setting string) string {
	if key, ok := strings.CutPrefix(setting, "textExtraction."); ok {
		if family := textExtractionFamily(key); family != "" {
			return "textExtraction." + string(family)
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
	"access": true, "input": true, "output": true, "routing": true, "timeouts": true, "textExtraction": true,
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

// resourceKinds are the kinds of resource below the organization that hold a policy.
var resourceKinds = []Scope{FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope}

// resourceNamed reads the name of one resource, its kind and its ID as in folder:<ID>, which is how a
// selector names a catalog record too.
func resourceNamed(name string) (Resource, bool) {
	kind, id, _ := strings.Cut(name, ":")
	return Resource{Scope(kind), id}, slices.Contains(resourceKinds, Scope(kind)) && policyEntityID.MatchString(id)
}

// String names the resource as policies do.
func (r Resource) String() string { return string(r.Scope) + ":" + r.ID }

// readPermission reads true for all, false for none, or allow and deny lists of sections, which hold as
// every other pair of lists does. Without allow, a permission holds all but the denied sections, so it
// includes sections that later releases add, which a list of the allowed ones would leave out.
func readPermission(raw []byte, all Permission) (Permission, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return all, nil
	case "false":
		return 0, nil
	}
	if jsontext.Value(raw).Kind() != '{' {
		return 0, configError(`Use true | false, or an object with "allow", "deny" or both, each a list of sections`)
	}
	var lists struct {
		Allow *[]string `json:"allow"`
		Deny  *[]string `json:"deny"`
	}
	if err := setting.Decode(raw, &lists); err != nil {
		return 0, err
	}
	if lists.Allow == nil && lists.Deny == nil {
		return 0, configError(noLists)
	}
	held, denied := all, Permission(0)
	if lists.Allow != nil {
		allowed, err := sectionsNamed(*lists.Allow)
		switch {
		case err != nil:
			return 0, setting.Within("allow", err)
		case allowed == 0:
			return 0, setting.At("allow", noneAllowed)
		case allowed&^all != 0:
			index := slices.IndexFunc(*lists.Allow, func(name string) bool { return permissionSections[name]&^all != 0 })
			return 0, setting.At("allow."+strconv.Itoa(index), "Requests can never set limits or delegation")
		}
		held = allowed
	}
	if lists.Deny != nil {
		var err error
		if denied, err = sectionsNamed(*lists.Deny); err != nil {
			return 0, setting.Within("deny", err)
		}
	}
	if held &^= denied; held == 0 {
		return 0, setting.At("deny", noneAllowed)
	}
	return held, nil
}

// noneAllowed is what lists that admit nothing get where false says so.
const noneAllowed = "Use false to allow nothing"

func sectionsNamed(names []string) (sections Permission, err error) {
	err = setting.Matching(func(name string) bool {
		section, ok := permissionSections[name]
		sections |= section
		return ok
	}, `Use a section, such as "routing" or "access.networks"`).Check(names)
	return sections, err
}

func (p *Permission) UnmarshalJSON(raw []byte) (err error) {
	*p, err = readPermission(raw, allPermissions)
	return err
}

func (p Permission) MarshalJSON() ([]byte, error) {
	return p.shortest(allPermissions)
}

// shortest writes a permission out of all that it could hold as true, as false, or as the list of
// the sections that it allows or of those that it denies, whichever names fewer.
func (p Permission) shortest(all Permission) ([]byte, error) {
	if p == 0 {
		return []byte("false"), nil
	}
	if p == all {
		return []byte("true"), nil
	}
	held, denied := p.sectionNames(), (all &^ p).sectionNames()
	if len(denied) < len(held) {
		return json.Marshal(&Lists{Deny: denied})
	}
	return json.Marshal(&Lists{Allow: held})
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

// RequestPermission is the sections that the policy of a request may set.
type RequestPermission Permission

func (p RequestPermission) MarshalJSON() ([]byte, error) {
	return Permission(p).shortest(requestPermissions)
}

// Delegation says which sections the policies below a policy may set. Its names are those that the
// policy writes: resources for every resource below, a kind such as folders for all of that kind,
// one resource such as folder:<ID>, and requests for the policies that requests bring.
//
// Saved-policy delegation follows resource ownership. Membership and credential
// assignments determine which restrictions apply, but never transfer ownership
// of policies belonging to resources elsewhere in the organization.
type Delegation map[string]Permission

const (
	everyResource   = "resources"
	requestPolicies = "requests"
)

// delegated returns the kind of resource that a name in delegation covers, all of it or one resource.
func delegated(name string) (Scope, bool) {
	if resource, ok := resourceNamed(name); ok {
		return resource.Scope, true
	}
	kind, plural := strings.CutSuffix(name, "s")
	return Scope(kind), plural && slices.Contains(resourceKinds, Scope(kind))
}

func (d *Delegation) UnmarshalJSON(raw []byte) error {
	var entries map[string]json.RawMessage
	if err := setting.Decode(raw, &entries); err != nil {
		return err
	}
	if len(entries) == 0 {
		return configError("Add at least one of %s", delegationNames)
	}
	*d = make(Delegation, len(entries))
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		all := allPermissions
		if name == requestPolicies {
			all = requestPermissions
		} else if _, ok := delegated(name); !ok && name != everyResource {
			return setting.At(name, "Use %s", delegationNames)
		}
		permission, err := readPermission(entries[name], all)
		if err != nil {
			return setting.Within(name, err)
		}
		(*d)[name] = permission
	}
	return nil
}

const delegationNames = `"resources" | "folders" | "roles" | "members" | "credentials" | "keys" | "requests", or one resource such as "key:<ID>"`

// requests returns what the policy lets requests set, and whether it says so.
func (d Delegation) requests() (Permission, bool) {
	permission, set := d[requestPolicies]
	return permission, set
}

// holds reports whether the resource of a policy at owner holds resources of the target kind.
// The organization holds every kind, and a folder the folders and keys inside it. How many
// levels of folders exist is the database's rule: a folder that holds none governs none.
func holds(owner Scope, target Scope) bool {
	return owner == OrganizationScope || owner == FolderScope && (target == KeyScope || target == FolderScope)
}

// Permission returns the sections that the delegation of a policy at owner lets the policy of
// one resource of the target kind save: those of the entry that names the resource, or else those
// that both resources and the entry for its kind allow. Every section is allowed for a resource
// that owner does not hold. An empty ID asks for the resources that no entry names.
func (d Delegation) Permission(owner Scope, target Scope, id string) Permission {
	if len(d) == 0 || !holds(owner, target) {
		return allPermissions
	}
	if permission, named := d[Resource{target, id}.String()]; named {
		return permission
	}
	permission := allPermissions
	for _, name := range [2]string{everyResource, delegatedKind(target)} {
		if own, set := d[name]; set {
			permission &= own
		}
	}
	return permission
}

// delegatedKind names all resources of a kind.
func delegatedKind(kind Scope) string { return string(kind) + "s" }

// names reports whether an entry of its own decides for one resource.
func (d Delegation) names(scope Scope, id string) bool {
	_, named := d[Resource{scope, id}.String()]
	return named
}

// validateScope refuses a delegation of resources that the policy's resource does not hold.
func (d Delegation) validateScope(scope Scope) error {
	if scope == OrganizationScope {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(d)) {
		if target, ok := delegated(name); ok && !holds(scope, target) || name == everyResource && scope != FolderScope {
			return setting.At("delegation."+name, "The policy of a %s governs none of these", scope)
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
	encrypted := d.EncryptedUnits()
	for name, raw := range d.fields {
		eachSetting(name, raw, func(setting string, value json.RawMessage) {
			section := sectionPermission(setting)
			// Ciphertext also needs permission to hide a section's settings.
			if encrypted&section != 0 {
				section |= permissionEncrypted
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
