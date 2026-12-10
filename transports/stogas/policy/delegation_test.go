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
			parent, _ := json.Marshal(map[string]any{"delegation": map[string]any{delegationTarget(scope): map[string]any{"default": false, "exceptions": map[string]any{id: []string{"routing.filter"}}}}})
			entries := []InspectionSource{{Scope: OrganizationScope, Config: parent}}
			// A second role must not cause the first role's exception to be ignored.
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
				t.Fatalf("exception leaked to another ID: %v", err)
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
	const rule = `"delegation":{"folders":{"default":false,"exceptions":{"` + inner + `":["routing.filter"]}}}`
	edit := &InspectionEdit{Scope: FolderScope, ID: inner, Previous: json.RawMessage(`{}`)}
	result, err := InspectSources(chain(`{`+rule+`}`, filter), edit)
	if err != nil {
		t.Fatalf("permitted section: %v", err)
	}
	// The summary names what the inner folder may set, not the rule's default.
	if got, _ := json.Marshal(result.Effective["delegation"].(map[string]any)["folders"]); string(got) != `["routing.filter"]` {
		t.Fatalf("folders = %s", got)
	}
	if _, err := InspectSources(chain(`{`+rule+`}`, ascii), edit); !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("withheld section: %v", err)
	}
	// The rule's default applies to no part of the outer folder's own policy.
	own := &InspectionEdit{Scope: FolderScope, ID: outer, Previous: json.RawMessage(`{}`)}
	if _, err := InspectSources(chain(`{"input":{"asciiOnly":true},`+rule+`}`, `{}`), own); err != nil {
		t.Fatalf("the outer folder's own edit: %v", err)
	}
	if _, err := InspectSources(chain(`{}`, `{"delegation":{"folders":false}}`), nil); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "nested folder policies cannot delegate folder") {
		t.Fatalf("an inner folder delegated folders: %v", err)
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
		{Scope: FolderScope, ID: inner, Value: compile(`{"delegation":{"requests":["routing.filter","input.asciiOnly"]}}`)},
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
	if err := inspect(`["plugins.textExtraction.office"]`, office); err != nil {
		t.Fatalf("permitted family: %v", err)
	}
	if err := inspect(`["plugins.textExtraction.office"]`, both); !errors.Is(err, ErrPolicyEditForbidden) || !strings.Contains(err.Error(), "plugins.textExtraction.text") {
		t.Fatalf("other family: %v", err)
	}
	if err := inspect(`["plugins.textExtraction"]`, both); err != nil {
		t.Fatalf("every family: %v", err)
	}
	// A media type is a setting of its family, so the family's permission covers it.
	const sheet, csv = `{"plugins":{"textExtraction":{"application/vnd.oasis.opendocument.spreadsheet":"always"}}}`, `{"plugins":{"textExtraction":{"text/csv":"always"}}}`
	if err := inspect(`["plugins.textExtraction.office"]`, sheet); err != nil {
		t.Fatalf("media type of the permitted family: %v", err)
	}
	if err := inspect(`["plugins.textExtraction.office"]`, csv); !errors.Is(err, ErrPolicyEditForbidden) || !strings.HasSuffix(err.Error(), "set plugins.textExtraction.text") {
		t.Fatalf("media type of the other family: %v", err)
	}
	if err := inspect(`["plugins.textExtraction.text/csv"]`, csv); err == nil {
		t.Fatal("a delegation named a media type")
	}
	var sections Permission
	if err := json.Unmarshal([]byte(`["plugins.textExtraction"]`), &sections); err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(sections); string(raw) != `["plugins.textExtraction.office","plugins.textExtraction.pdf","plugins.textExtraction.text"]` {
		t.Fatalf("sections %s", raw)
	}
}

// A deny list is every section but the listed ones, for saved policies and for requests.
func TestDelegationDenyListWithholdsOnlyItsSections(t *testing.T) {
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
	var request RequestPermission
	if err := json.Unmarshal([]byte(`{"deny":["plugins.export"]}`), &request); err != nil || Permission(request) != requestPermissions&^permissionExport {
		t.Fatalf("request permission %b err=%v", request, err)
	}
	for _, invalid := range []string{`{"deny":[]}`, `{"deny":true}`, `{"deny":["plugins.export"],"allow":[]}`, `{"deny":["nothing"]}`} {
		var permission Permission
		if err := json.Unmarshal([]byte(invalid), &permission); err == nil {
			t.Fatalf("%s was accepted", invalid)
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
	// A folder's rule for keys counts as the organization's does, and an exception names one key.
	if err := apply(compose(`{}`, `{"delegation":{"keys":["routing.filter"]}}`, keyID), export); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("folder rule: %v", err)
	}
	exception := `{"delegation":{"keys":{"default":{"deny":["plugins.export"]},"exceptions":{"` + keyID + `":true}}}}`
	if err := apply(compose(exception, "", keyID), export); err != nil {
		t.Fatalf("the excepted key: %v", err)
	}
	if err := apply(compose(exception, "", otherKey), export); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("another key: %v", err)
	}
	// The organization's own permission for requests has no parent.
	if err := apply(requestParent(t, `{"delegation":{"keys":false,"requests":true}}`), export); err != nil {
		t.Fatalf("organization: %v", err)
	}
}

func TestDelegationFollowsResourceOwnershipAndRequestPermissionsIntersect(t *testing.T) {
	// The last owner is a folder inside another folder.
	const nestedFolder Scope = "nested folder"
	for _, owner := range []Scope{OrganizationScope, FolderScope, nestedFolder, RoleScope, MemberScope, CredentialScope, KeyScope} {
		for _, target := range []Scope{FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope} {
			raw, _ := json.Marshal(map[string]any{"delegation": map[string]any{delegationTarget(target): false, "requests": []string{"routing.filter"}}})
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
			} else if owner == nestedFolder {
				chain = append(chain, ScopedSource{Scope: FolderScope, Value: empty}, ScopedSource{Scope: FolderScope, Value: source})
			} else if owner != KeyScope {
				chain = append(chain, ScopedSource{Scope: owner, Value: source})
			}
			key := empty
			if owner == KeyScope {
				key = source
			}
			chain = append(chain, ScopedSource{Scope: KeyScope, Value: key})
			config, err := ComposeSources(chain)
			allowed := owner == OrganizationScope || owner == FolderScope && (target == FolderScope || target == KeyScope) || owner == nestedFolder && target == KeyScope
			if (err == nil) != allowed {
				t.Fatalf("%s -> %s: %v", owner, target, err)
			}
			if allowed && Permission(config.RequestPermission) != permissionFilter {
				t.Fatalf("%s request permission did not intersect", owner)
			}
		}
	}
	for _, raw := range []string{
		`{"delegation":{"requests":["limits"]}}`,
		`{"delegation":{"requests":["delegation"]}}`,
		`{"delegation":{"keys":["unknown"]}}`,
		`{"delegation":{"keys":["input","input"]}}`,
		`{"delegation":{"keys":{"default":true,"exceptions":{}}}}`,
		`{"delegation":{"keys":{"default":true,"exceptions":{"not-an-id":false}}}}`,
		`{"delegation":{"keys":null}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid permission: %s", raw)
		}
	}
}

// An encrypted plugin needs permission for that plugin and for encrypted
// plugins, which hides its settings from the parent. Its purpose keeps the ciphertext
// to that plugin, so no other plugin's permission is needed.
func TestEncryptedPluginNeedsItsSectionAndEncryptedPlugins(t *testing.T) {
	fixture, key := loadWebcryptoFixture(t)
	plugins := map[string]any{"redaction": map[string]any{"encrypted": fixture.Envelope}}
	for permission, allowed := range map[string]bool{
		"plugins": true, "plugins.redaction plugins.encrypted": true,
		"plugins.redaction": false, "plugins.export plugins.encrypted": false, "plugins.encrypted": false,
	} {
		permission := strings.Fields(permission)
		parent, _ := json.Marshal(map[string]any{
			"delegation": map[string]any{"keys": permission, "requests": permission},
		})
		for _, child := range []map[string]any{{"plugins": plugins}, {"rules": map[string]any{"private": map[string]any{"plugins": plugins}}}} {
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
		config, _ := json.Marshal(map[string]any{"plugins": plugins})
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
	org := json.RawMessage(`{"delegation":{"keys":["routing.filter","input"]}}`)
	folder := json.RawMessage(`{"delegation":{"keys":["routing.filter","timeouts.totalSeconds"]}}`)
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
	parent, _ := json.Marshal(map[string]any{"delegation": map[string]any{"roles": map[string]any{"default": true, "exceptions": map[string]any{denied: false}}}})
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
