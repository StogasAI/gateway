package policy

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
)

func TestDelegationChecksSectionsAndExactResourceIDs(t *testing.T) {
	const id = "019a0100-0000-7000-8000-000000000001"
	const other = "019a0100-0000-7000-8000-000000000002"
	for _, scope := range []Scope{FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope} {
		t.Run(string(scope), func(t *testing.T) {
			parent, _ := json.Marshal(map[string]any{"delegation": map[string]any{delegatedKind(scope): false, Resource{scope, id}.String(): map[string]any{"allow": []string{"routing.filter"}}}})
			entries := []InspectionSource{{Scope: OrganizationScope, Config: parent}}
			// A second role must not cause the first role's own entry to be ignored.
			entries = append(entries, InspectionSource{Scope: scope, ID: id, Config: json.RawMessage(`{"routing":{"filter":"provider.id == 'openai'"}}`)})
			if scope == RoleScope {
				entries = append(entries, InspectionSource{Scope: RoleScope, ID: other, Config: json.RawMessage(`{}`)})
			}
			if scope != KeyScope {
				entries = append(entries, InspectionSource{Scope: KeyScope, Config: json.RawMessage(`{}`)})
			}
			edit := &InspectionEdit{Scope: scope, ID: id, Previous: json.RawMessage(`{}`)}
			if _, err := InspectSources(entries, edit); err != nil {
				t.Fatalf("allowed filter: %v", err)
			}
			entries[1].Config = json.RawMessage(`{"routing":{"filter":"provider.id == 'openai'"},"input":{"asciiOnly":true}}`)
			if _, err := InspectSources(entries, edit); !errors.Is(err, ErrPolicyEditForbidden) {
				t.Fatalf("disallowed input setting: %v", err)
			}
			entries[1].Config = json.RawMessage(`{}`)
			if _, err := InspectSources(entries, edit); err != nil {
				t.Fatalf("clear under restriction: %v", err)
			}
			entries[1].ID = other
			edit.ID = other
			entries[1].Config = json.RawMessage(`{"routing":{"filter":"provider.id == 'openai'"}}`)
			if _, err := InspectSources(entries, edit); !errors.Is(err, ErrPolicyEditForbidden) {
				t.Fatalf("one resource's entry leaked to another ID: %v", err)
			}
		})
	}
}

// A folder's delegation.folders governs the folders inside it, never the folder
// itself, and a folder inside another has no folders to govern.
func TestAFolderGovernsTheFoldersInsideIt(t *testing.T) {
	const outer = "019a0100-0000-7000-8000-000000000001"
	const inner = "019a0100-0000-7000-8000-000000000002"
	const filter, ascii = `{"routing":{"filter":"provider.id == 'openai'"}}`, `{"input":{"asciiOnly":true}}`
	chain := func(outerPolicy, innerPolicy string) []InspectionSource {
		return []InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(`{}`)},
			{Scope: FolderScope, ID: outer, Config: json.RawMessage(outerPolicy)},
			{Scope: FolderScope, ID: inner, Config: json.RawMessage(innerPolicy)},
			{Scope: KeyScope, Config: json.RawMessage(`{}`)},
		}
	}
	const rule = `"delegation":{"folders":false,"folder:` + inner + `":{"allow":["routing.filter"]}}`
	edit := &InspectionEdit{Scope: FolderScope, ID: inner, Previous: json.RawMessage(`{}`)}
	result, err := InspectSources(chain(`{`+rule+`}`, filter), edit)
	if err != nil {
		t.Fatalf("permitted section: %v", err)
	}
	// The summary names what the inner folder may set, not what the entry for every folder allows.
	if got, _ := json.Marshal(result.Effective["delegation"].(map[string]any)["folders"]); string(got) != `{"allow":["routing.filter"]}` {
		t.Fatalf("folders = %s", got)
	}
	if _, err := InspectSources(chain(`{`+rule+`}`, ascii), edit); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("withheld section: %v", err)
	}
	// The entry applies to no part of the outer folder's own policy.
	own := &InspectionEdit{Scope: FolderScope, ID: outer, Previous: json.RawMessage(`{}`)}
	if _, err := InspectSources(chain(`{"input":{"asciiOnly":true},`+rule+`}`, `{}`), own); err != nil {
		t.Fatalf("the outer folder's own edit: %v", err)
	}
	// A folder inside another holds folders too, so it delegates them as the outer one does.
	if _, err := InspectSources(chain(`{}`, `{"delegation":{"folders":false}}`), nil); err != nil {
		t.Fatalf("an inner folder's delegation of folders: %v", err)
	}
	// The outer folder limits what the inner folder's policy gives requests.
	compile := func(raw string) *Source {
		source, err := CompileSource([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: compile(`{}`)},
		{Scope: FolderScope, ID: outer, Value: compile(`{` + rule + `}`)},
		{Scope: FolderScope, ID: inner, Value: compile(`{"delegation":{"requests":{"allow":["routing.filter","input.asciiOnly"]}}}`)},
		{Scope: KeyScope, Value: compile(`{}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if Permission(config.RequestPermission) != permissionFilter {
		t.Fatalf("request permission = %v", Permission(config.RequestPermission).sectionNames())
	}
}

func TestDelegationPermitsTextExtractionByFamily(t *testing.T) {
	edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
	inspect := func(sections, key string) error {
		_, err := InspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(`{"delegation":{"keys":` + sections + `}}`)},
			{Scope: KeyScope, Config: json.RawMessage(key)},
		}, edit)
		return err
	}
	const office, both = `{"plugins":{"textExtraction":{"office":"auto"}}}`, `{"plugins":{"textExtraction":{"office":"auto","text":"auto"}}}`
	if err := inspect(`{"allow":["plugins.textExtraction.office"]}`, office); err != nil {
		t.Fatalf("permitted family: %v", err)
	}
	if err := inspect(`{"allow":["plugins.textExtraction.office"]}`, both); !errors.Is(err, ErrPolicyEditForbidden) || !strings.Contains(err.Error(), "plugins.textExtraction.text") {
		t.Fatalf("other family: %v", err)
	}
	if err := inspect(`{"allow":["plugins.textExtraction"]}`, both); err != nil {
		t.Fatalf("every family: %v", err)
	}
	// A media type is a setting of its family, so the family's permission covers it.
	const sheet, csv = `{"plugins":{"textExtraction":{"application/vnd.oasis.opendocument.spreadsheet":"always"}}}`, `{"plugins":{"textExtraction":{"text/csv":"always"}}}`
	if err := inspect(`{"allow":["plugins.textExtraction.office"]}`, sheet); err != nil {
		t.Fatalf("media type of the permitted family: %v", err)
	}
	if err := inspect(`{"allow":["plugins.textExtraction.office"]}`, csv); !errors.Is(err, ErrPolicyEditForbidden) || !strings.HasSuffix(err.Error(), "set plugins.textExtraction.text") {
		t.Fatalf("media type of the other family: %v", err)
	}
	if err := inspect(`{"allow":["plugins.textExtraction.text/csv"]}`, csv); err == nil {
		t.Fatal("a delegation named a media type")
	}
	var sections Permission
	if err := json.Unmarshal([]byte(`{"allow":["plugins.textExtraction"]}`), &sections); err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(sections); string(raw) != `{"allow":["plugins.textExtraction.office","plugins.textExtraction.pdf","plugins.textExtraction.text"]}` {
		t.Fatalf("sections %s", raw)
	}
}

// A permission's lists hold as every other pair of lists does: only what allow names, without what
// deny names. Without allow, a permission is every section but the denied ones.
func TestAPermissionTakesAllowAndDenyLists(t *testing.T) {
	edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
	inspect := func(key string) error {
		_, err := InspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(`{"delegation":{"keys":{"deny":["plugins.export"]}}}`)},
			{Scope: KeyScope, Config: json.RawMessage(key)},
		}, edit)
		return err
	}
	if err := inspect(`{"routing":{"filter":"provider.id == 'openai'"},"delegation":{"requests":true}}`); err != nil {
		t.Fatalf("section that the list leaves: %v", err)
	}
	if err := inspect(`{"plugins":{"export":{"destinations":[{"url":"https://example.com/logs"}]}}}`); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("denied section: %v", err)
	}
	input := permissionSections["input"]
	for permission, want := range map[string]Permission{
		`true`:                          allPermissions,
		`false`:                         0,
		`{"allow":["input"]}`:           input,
		`{"deny":["plugins.export"]}`:   allPermissions &^ permissionExport,
		`{"deny":[]}`:                   allPermissions,
		`{"allow":["input"],"deny":[]}`: input,
		`{"allow":["plugins"],"deny":["plugins.export","input"]}`: permissionSections["plugins"] &^ permissionExport,
	} {
		for name, held := range map[string]Permission{"keys": want, "requests": want & requestPermissions} {
			source, err := CompileSource([]byte(`{"delegation":{"` + name + `":` + permission + `}}`))
			if err != nil || source.Delegation[name] != held {
				t.Errorf("%s of %s: %v, %v", permission, name, source, err)
			}
		}
	}
	const form = "must be true, false, or an object with allow or deny lists of sections"
	for permission, message := range map[string]string{
		`null`: form, `"input"`: form, `["input"]`: form, `{}`: form, `{"deny":true}`: form, `{"allow":"input"}`: form,
		`{"allow":["input"],"except":[]}`:      form,
		`{"allow":[]}`:                         "allow requires at least one section; use false to allow none",
		`{"allow":[],"deny":["input"]}`:        "allow requires at least one section; use false to allow none",
		`{"allow":["input"],"deny":["input"]}`: "deny holds every section that it allows; use false to allow none",
		`{"deny":["nothing"]}`:                 `invalid or repeated policy section "nothing"`,
		`{"allow":["input","input"]}`:          `invalid or repeated policy section "input"`,
		`{"allow":["routing.models"]}`:         `invalid or repeated policy section "routing.models"`,
	} {
		if _, err := CompileSource([]byte(`{"delegation":{"keys":` + permission + `}}`)); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", permission, err, message)
		}
	}
	for _, permission := range []string{`{"allow":["limits"]}`, `{"allow":["delegation","input"]}`} {
		if _, err := CompileSource([]byte(`{"delegation":{"requests":` + permission + `}}`)); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "request permissions cannot allow limits or delegation") {
			t.Errorf("requests %s: %v", permission, err)
		}
	}
}

// A scope cannot give requests a section that its parents withhold from it.
func TestRequestPermissionStaysWithinTheScopesOwnPermission(t *testing.T) {
	const keyID, otherKey = "01900000-0000-7000-8000-000000000001", "01900000-0000-7000-8000-000000000002"
	export := []byte(`{"plugins":{"export":{"destinations":[{"url":"https://collector.example/v1/traces"}]}}}`)
	filter := []byte(`{"routing":{"filter":"provider.id == 'openai'"}}`)
	compose := func(organization, folder string, id string) *Config {
		t.Helper()
		chain := []ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, organization)}}
		if folder != "" {
			chain = append(chain, ScopedSource{Scope: FolderScope, Value: ruleSource(t, folder)})
		}
		config, err := ComposeSources(append(chain, ScopedSource{Scope: KeyScope, ID: id, Value: ruleSource(t, `{"delegation":{"requests":true}}`)}))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	apply := func(config *Config, raw []byte) error {
		t.Helper()
		_, err := applyRequestJSON(config, raw)
		return err
	}
	withheld := compose(`{"delegation":{"keys":{"deny":["plugins.export"]}}}`, "", keyID)
	if err := apply(withheld, export); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("a key gave its requests the export that it may not set: %v", err)
	}
	if err := apply(withheld, filter); err != nil {
		t.Fatalf("a section that the key may set: %v", err)
	}
	// A folder's entry for keys counts as the organization's does, and an entry can name one key.
	if err := apply(compose(`{}`, `{"delegation":{"keys":{"allow":["routing.filter"]}}}`, keyID), export); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("folder rule: %v", err)
	}
	named := `{"delegation":{"keys":{"deny":["plugins.export"]},"key:` + keyID + `":true}}`
	if err := apply(compose(named, "", keyID), export); err != nil {
		t.Fatalf("the named key: %v", err)
	}
	if err := apply(compose(named, "", otherKey), export); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("another key: %v", err)
	}
	// The organization's own permission for requests has no parent.
	if err := apply(requestParent(t, `{"delegation":{"keys":false,"requests":true}}`), export); err != nil {
		t.Fatalf("organization: %v", err)
	}
}

func TestDelegationFollowsResourceOwnershipAndRequestPermissionsIntersect(t *testing.T) {
	// The last owner is a folder that three folders hold. A folder delegates the same at every
	// level, so a move never makes a saved delegation invalid.
	const deepFolder Scope = "folder at level 4"
	for _, owner := range []Scope{OrganizationScope, FolderScope, deepFolder, RoleScope, MemberScope, CredentialScope, KeyScope} {
		// An empty target is delegation.resources, which every scope that holds resources may set.
		for _, target := range []Scope{FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope, ""} {
			name := "resources"
			if target != "" {
				name = delegatedKind(target)
			}
			raw, _ := json.Marshal(map[string]any{"delegation": map[string]any{name: false, "requests": map[string]any{"allow": []string{"routing.filter"}}}})
			source, err := CompileSource(raw)
			if err != nil {
				t.Fatal(err)
			}
			empty, err := CompileSource([]byte(`{"delegation":{"requests":true}}`))
			if err != nil {
				t.Fatal(err)
			}
			chain := []ScopedSource{{Scope: OrganizationScope, Value: empty}}
			if owner == OrganizationScope {
				chain[0].Value = source
			} else if owner == deepFolder {
				chain = append(chain, ScopedSource{Scope: FolderScope, Value: empty}, ScopedSource{Scope: FolderScope, Value: empty}, ScopedSource{Scope: FolderScope, Value: empty}, ScopedSource{Scope: FolderScope, Value: source})
			} else if owner != KeyScope {
				chain = append(chain, ScopedSource{Scope: owner, Value: source})
			}
			key := empty
			if owner == KeyScope {
				key = source
			}
			chain = append(chain, ScopedSource{Scope: KeyScope, Value: key})
			config, err := ComposeSources(chain)
			allowed := owner == OrganizationScope || (owner == FolderScope || owner == deepFolder) && (target == FolderScope || target == KeyScope || target == "")
			if (err == nil) != allowed {
				t.Fatalf("%s -> %s: %v", owner, target, err)
			}
			if allowed && Permission(config.RequestPermission) != permissionFilter {
				t.Fatalf("%s request permission did not intersect", owner)
			}
		}
	}
	const id = "019a0100-0000-7000-8000-000000000001"
	for delegation, message := range map[string]string{
		`{}`:                      "delegation requires an object with at least one permission",
		`[]`:                      "delegation requires an object with at least one permission",
		`{"keys":null}`:           "a policy permission must be true, false, or an object with allow or deny lists of sections",
		`{"resources":null}`:      "a policy permission must be true, false, or an object with allow or deny lists of sections",
		`{"key":true}`:            `unknown delegation entry "key"; use resources, requests, folders, roles, members, credentials, keys, or one resource such as key:<ID>`,
		`{"Keys":true}`:           `unknown delegation entry "Keys"`,
		`{"key:not-an-id":false}`: `unknown delegation entry "key:not-an-id"`,
		`{"key:` + strings.ToUpper(id) + `":false}`: "unknown delegation entry",
		`{"keys:` + id + `":false}`:                 "unknown delegation entry",
		`{"organization:` + id + `":false}`:         "unknown delegation entry",
		`{"request:` + id + `":false}`:              "unknown delegation entry",
		`{"key:service":false}`:                     "unknown delegation entry",
		`{"` + id + `":false}`:                      "unknown delegation entry",
		`{"keys":true,"keys":false}`:                "invalid source configuration JSON",
	} {
		if _, err := CompileSource([]byte(`{"delegation":` + delegation + `}`)); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", delegation, err, message)
		}
	}
	// One resource needs a policy that holds it, as its kind does, and the message is the same each time.
	empty := ruleSource(t, `{}`)
	for range 20 {
		member := ruleSource(t, `{"delegation":{"role:`+id+`":false,"key:`+id+`":false,"folder:`+id+`":false}}`)
		_, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: empty}, {Scope: MemberScope, Value: member}, {Scope: KeyScope, Value: empty}})
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "member policies cannot delegate folder policy edits") {
			t.Fatalf("a member policy delegated single resources: %v", err)
		}
	}
}

// delegation.resources applies to every resource that the policy's resource holds, beside the
// entry for each kind, and an entry for one resource decides alone for it.
func TestDelegationResourcesCoverEveryResourceBelow(t *testing.T) {
	const keyID, otherKey = "019a0100-0000-7000-8000-000000000001", "019a0100-0000-7000-8000-000000000002"
	const role, folder = "019a0100-0000-7000-8000-000000000003", "019a0100-0000-7000-8000-000000000004"
	const export = `{"plugins":{"export":{"destinations":[{"url":"https://collector.example/v1/traces"}]}}}`
	const filter = `{"routing":{"filter":"provider.id == 'openai'"}}`
	inspect := func(organization, folderPolicy string, edited Scope, id, config string) error {
		entries := []InspectionSource{{Scope: OrganizationScope, Config: json.RawMessage(organization)}}
		entries = append(entries, InspectionSource{Scope: FolderScope, ID: folder, Config: json.RawMessage(folderPolicy)})
		if edited == FolderScope {
			entries[1].Config = json.RawMessage(config)
		} else {
			entries = append(entries, InspectionSource{Scope: RoleScope, ID: role, Config: json.RawMessage(`{}`)}, InspectionSource{Scope: KeyScope, ID: keyID, Config: json.RawMessage(`{}`)})
			entry := &entries[len(entries)-1]
			if edited == RoleScope {
				entry = &entries[len(entries)-2]
			}
			entry.ID, entry.Config = id, json.RawMessage(config)
		}
		_, err := InspectSources(entries, &InspectionEdit{Scope: edited, ID: id, Previous: json.RawMessage(`{}`)})
		return err
	}
	const withheld = `{"delegation":{"resources":{"deny":["plugins.export"]}}}`
	for _, edited := range []struct {
		scope Scope
		id    string
	}{{FolderScope, folder}, {RoleScope, role}, {KeyScope, keyID}} {
		if err := inspect(withheld, `{}`, edited.scope, edited.id, export); !errors.Is(err, ErrPolicyEditForbidden) {
			t.Fatalf("%s saved the export that resources withholds: %v", edited.scope, err)
		}
		if err := inspect(withheld, `{}`, edited.scope, edited.id, filter); err != nil {
			t.Fatalf("%s: %v", edited.scope, err)
		}
	}
	// A kind's entry narrows what resources allows, and never widens it.
	if err := inspect(`{"delegation":{"resources":{"deny":["plugins.export"]},"keys":true}}`, `{}`, KeyScope, keyID, export); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("a kind's entry widened resources: %v", err)
	}
	if err := inspect(`{"delegation":{"resources":{"deny":["plugins.export"]},"keys":{"allow":["plugins"]}}}`, `{}`, KeyScope, keyID, filter); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("a kind's entry did not narrow resources: %v", err)
	}
	// An entry for one key decides alone for it, and leaves the other keys to resources.
	named := `{"delegation":{"resources":{"deny":["plugins.export"]},"key:` + keyID + `":true}}`
	if err := inspect(named, `{}`, KeyScope, keyID, export); err != nil {
		t.Fatalf("the named key: %v", err)
	}
	if err := inspect(named, `{}`, KeyScope, otherKey, export); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("another key: %v", err)
	}
	// A folder's resources reach the keys inside it but no role, which the organization holds.
	if err := inspect(`{}`, withheld, KeyScope, keyID, export); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("a folder's resources missed its key: %v", err)
	}
	if err := inspect(`{}`, withheld, RoleScope, role, export); err != nil {
		t.Fatalf("a folder's resources reached a role: %v", err)
	}
	// The combined delegation says once what holds for every kind, and names a kind only to narrow it.
	combined := func(organization, folderPolicy string) string {
		inspection, err := InspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(organization)},
			{Scope: FolderScope, ID: folder, Config: json.RawMessage(folderPolicy)},
			{Scope: KeyScope, ID: keyID, Config: json.RawMessage(`{}`)},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := json.Marshal(inspection.Effective["delegation"])
		return string(text)
	}
	for _, test := range [][3]string{
		{withheld, `{}`, `{"requests":false,"resources":{"deny":["plugins.export"]}}`},
		{`{"delegation":{"resources":false}}`, `{}`, `{"requests":false,"resources":false}`},
		{`{"delegation":{"resources":{"allow":["input"]},"keys":{"allow":["input.asciiOnly"]},"key:` + otherKey + `":false}}`, `{}`,
			`{"keys":{"allow":["input.asciiOnly"]},"requests":false,"resources":{"allow":["input.asciiOnly","input.mediaTypes"]}}`},
		{withheld, `{"delegation":{"resources":{"allow":["plugins.export","limits"]}}}`,
			`{"folders":{"allow":["limits"]},"keys":{"allow":["limits"]},"requests":false,"resources":{"deny":["plugins.export"]}}`},
		// What a folder withholds, and what only one kind lacks, holds for no other kind.
		{`{}`, withheld, `{"folders":{"deny":["plugins.export"]},"keys":{"deny":["plugins.export"]},"requests":false}`},
		{`{"delegation":{"keys":false}}`, `{}`, `{"keys":false,"requests":false}`},
		// An entry can give one key more than the other kinds have.
		{`{"delegation":{"resources":false,"key:` + keyID + `":true}}`, `{}`,
			`{"credentials":false,"folders":false,"members":false,"requests":false,"roles":false}`},
	} {
		if got := combined(test[0], test[1]); got != test[2] {
			t.Errorf("%s with %s: combined delegation %s, want %s", test[0], test[1], got, test[2])
		}
	}
	// Requests of a key get only what resources lets the key's policy save.
	compose := func(organization string) *Config {
		config, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: ruleSource(t, organization)},
			{Scope: KeyScope, ID: keyID, Value: ruleSource(t, `{"delegation":{"requests":true}}`)},
		})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	if _, err := applyRequestJSON(compose(withheld), []byte(export)); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("a key gave its requests the export that resources withholds: %v", err)
	}
	if _, err := applyRequestJSON(compose(named), []byte(export)); err != nil {
		t.Fatalf("the named key's requests: %v", err)
	}
}

// An encrypted plugin needs permission for that plugin and for encrypted
// plugins, which hides its settings from the parent. Its purpose keeps the ciphertext
// to that plugin, so no other plugin's permission is needed.
func TestAnEncryptedSectionNeedsItsPermissionAndEncrypted(t *testing.T) {
	fixture, key := loadWebcryptoFixture(t)
	processing := map[string]any{"redaction": map[string]any{"encrypted": fixture.Envelope}}
	for permission, allowed := range map[string]bool{
		"plugins": true, "plugins.redaction plugins.encrypted": true,
		"plugins.redaction": false, "plugins.export plugins.encrypted": false, "plugins.encrypted": false,
	} {
		permission := strings.Fields(permission)
		parent, _ := json.Marshal(map[string]any{
			"delegation": map[string]any{"keys": map[string]any{"allow": permission}, "requests": map[string]any{"allow": permission}},
		})
		for _, child := range []map[string]any{{"plugins": processing}, {"rules": map[string]any{"private": map[string]any{"plugins": processing}}}} {
			config, _ := json.Marshal(child)
			entries := []InspectionSource{{Scope: OrganizationScope, Config: parent}, {Scope: KeyScope, Config: config}}
			_, err := InspectSources(entries, &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)})
			if allowed && err != nil || !allowed && !errors.Is(err, ErrPolicyEditForbidden) {
				t.Fatalf("saved %s with %v: %v", config, permission, err)
			}
		}
		base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, string(parent))}})
		if err != nil {
			t.Fatal(err)
		}
		config, _ := json.Marshal(map[string]any{"plugins": processing})
		request, err := CompileRequest(config, fixture.OrganizationID, customerkey.Keys{"test": key})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ApplyRequest(base, request)
		if allowed && err != nil || !allowed && !errors.Is(err, ErrRequestPolicyDenied) {
			t.Fatalf("request with %v: %v", permission, err)
		}
	}
}

// A policy keeps sections that its parents no longer permit until someone
// removes them, but nobody can add or change those sections.
func TestPoliciesKeepSectionsTheirParentsNoLongerPermit(t *testing.T) {
	org := json.RawMessage(`{"delegation":{"keys":{"allow":["routing.filter","input"]}}}`)
	folder := json.RawMessage(`{"delegation":{"keys":{"allow":["routing.filter","timeouts.totalSeconds"]}}}`)
	previous := `{"input":{"asciiOnly":true},"routing":{"filter":"provider.id != 'a'"},"rules":{"chat":{"when":"request.interface == 'chat_completions'","timeouts":{"totalSeconds":60}}}}`
	inspect := func(proposal string, previous json.RawMessage) (*Inspection, error) {
		return InspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: org},
			{Scope: FolderScope, ID: "folder", Config: folder},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(proposal)},
		}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: previous})
	}
	kept := []InspectionNote{
		{Kind: "kept", Scope: OrganizationScope, Sections: []string{"timeouts.totalSeconds"}},
		{Kind: "kept", Scope: FolderScope, ID: "folder", Sections: []string{"input.asciiOnly"}},
	}
	for _, proposal := range []string{
		previous,
		strings.Replace(previous, "provider.id != 'a'", "provider.id != 'b'", 1),
		strings.Replace(previous, `"rules"`, `"$schema":"https://stogas.ai/schemas/policy-v1.json","rules"`, 1),
	} {
		inspection, err := inspect(proposal, json.RawMessage(previous))
		if err != nil || !reflect.DeepEqual(inspection.Notes, kept) {
			t.Fatalf("%s: notes %+v, %v", proposal, inspection, err)
		}
	}
	inspection, err := inspect(`{"rules":{"chat":{"when":"request.interface == 'chat_completions'","timeouts":{"totalSeconds":60}}}}`, json.RawMessage(previous))
	if err != nil || !reflect.DeepEqual(inspection.Notes, kept[:1]) {
		t.Fatalf("removing a kept section: %+v, %v", inspection, err)
	}
	for proposal, message := range map[string]string{
		strings.Replace(previous, `"asciiOnly":true`, `"asciiOnly":false`, 1):           "The folder policy does not let key policies set input.asciiOnly",
		strings.Replace(previous, `"totalSeconds":60`, `"totalSeconds":30`, 1):          "The organization policy does not let key policies set timeouts.totalSeconds",
		strings.Replace(previous, `request.interface == 'chat_completions'`, `true`, 1): "The organization policy does not let key policies set timeouts.totalSeconds",
		strings.Replace(previous, `"chat"`, `"chats"`, 1):                               "The organization policy does not let key policies set timeouts.totalSeconds",
		strings.Replace(previous, `"when"`, `"mode":"default","when"`, 1):               "The organization policy does not let key policies set timeouts.totalSeconds",
	} {
		if _, err := inspect(proposal, json.RawMessage(previous)); !errors.Is(err, ErrPolicyEditForbidden) || err.Error() != message {
			t.Fatalf("%s: %v", proposal, err)
		}
	}
	// A move has no previous policy, so its new parents check every section.
	for _, before := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`{}`)} {
		_, err := inspect(previous, before)
		if !errors.Is(err, ErrPolicyEditForbidden) || err.Error() != "The organization policy does not let key policies set timeouts.totalSeconds" {
			t.Fatalf("previous %s: %v", before, err)
		}
	}
}

func TestEffectiveDelegationReadsEveryRoleInTheChain(t *testing.T) {
	const denied = "019a0100-0000-7000-8000-000000000001"
	const allowed = "019a0100-0000-7000-8000-000000000002"
	parent, _ := json.Marshal(map[string]any{"delegation": map[string]any{"roles": true, "role:" + denied: false}})
	for _, roles := range [][]string{{denied, allowed}, {allowed, denied}} {
		entries := []InspectionSource{{Scope: OrganizationScope, Config: parent}}
		for _, id := range roles {
			entries = append(entries, InspectionSource{Scope: RoleScope, ID: id, Config: json.RawMessage(`{}`)})
		}
		entries = append(entries, InspectionSource{Scope: KeyScope, Config: json.RawMessage(`{}`)})
		inspection, err := InspectSources(entries, nil)
		if err != nil {
			t.Fatal(err)
		}
		delegation, _ := inspection.Effective["delegation"].(map[string]any)
		if _, restricted := delegation["roles"]; !restricted {
			t.Errorf("roles %v: effective delegation %v leaves out the denied role", roles, delegation)
		}
	}
}

// The combined view names the few sections that a kind may not set instead of all the others.
func TestPermissionsAreWrittenAsTheShorterList(t *testing.T) {
	combined := func(organization, folder string) string {
		t.Helper()
		inspection, err := InspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(organization)},
			{Scope: FolderScope, Config: json.RawMessage(folder)},
			{Scope: KeyScope, Config: json.RawMessage(`{}`)},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		delegation := inspection.Effective["delegation"].(map[string]any)
		text, _ := json.Marshal([]any{delegation["keys"], delegation["requests"]})
		return string(text)
	}
	for _, test := range [][3]string{
		{`{"delegation":{"keys":{"deny":["plugins.export"]}}}`, `{"delegation":{"keys":{"deny":["plugins.screening"]}}}`, `[{"deny":["plugins.export","plugins.screening"]},false]`},
		{`{"delegation":{"keys":{"deny":["plugins.export"]}}}`, `{"delegation":{"keys":{"allow":["plugins.export","input"]}}}`, `[{"allow":["input.asciiOnly","input.mediaTypes"]},false]`},
		// A request never sets limits or delegation, so its list does not name them.
		{`{"delegation":{"requests":{"deny":["access"]}}}`, `{"delegation":{"requests":{"deny":["input"]}}}`, `[null,{"deny":["access.authentication","access.countries","access.keyExchanges","access.networks","access.schedule","access.transports","access.workloadIssuers","input.asciiOnly","input.mediaTypes"]}]`},
		{`{"delegation":{"requests":{"allow":["routing.filter"]}}}`, `{"delegation":{"requests":true}}`, `[null,{"allow":["routing.filter"]}]`},
	} {
		if got := combined(test[0], test[1]); got != test[2] {
			t.Errorf("%s with %s: %s, want %s", test[0], test[1], got, test[2])
		}
	}
	for section, permission := range permissionSections {
		for _, value := range []Permission{permission, allPermissions &^ permission} {
			raw, _ := json.Marshal(value)
			var read Permission
			if err := json.Unmarshal(raw, &read); err != nil || read != value {
				t.Errorf("%s: %s reads back as %b, want %b (%v)", section, raw, read, value, err)
			}
		}
	}
}
