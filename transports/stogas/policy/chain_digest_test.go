package policy

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"
)

// Keys whose chains have one digest share one composed configuration, so the digest holds
// everything that the settings take from the resources: the folders, members and keys that rules
// and limits list, and those that a delegation names. The shared configuration
// names no resource, because it belongs to every key that shares it.
func TestChainsWithOneDigestComposeToTheSameSettings(t *testing.T) {
	const prefix = "018f6f3d-0000-7000-8000-00000000000"
	folders, children := []string{prefix + "1", prefix + "2"}, []string{prefix + "3", prefix + "4"}
	members, keys := []string{prefix + "5", prefix + "6"}, []string{prefix + "7", prefix + "8", prefix + "9"}
	rng := rand.New(rand.NewPCG(11, 23))
	pick := func(values []string) string { return values[rng.IntN(len(values))] }
	some := func(values ...string) []string {
		kept := slices.DeleteFunc(slices.Clone(values), func(string) bool { return rng.IntN(2) == 0 })
		if len(kept) == 0 {
			kept = values[:1]
		}
		return kept
	}
	sections := func() any {
		if rng.IntN(4) == 0 {
			return rng.IntN(2) == 0
		}
		return map[string]any{"allow": some("routing.retries", "input.asciiOnly", "routing.fallbacks")}
	}
	lists := func(document map[string]any, below map[Scope][]string) {
		for _, list := range []string{"include", "exclude"} {
			if rng.IntN(3) == 0 {
				listed := []string{}
				for kind, ids := range below {
					if list == "exclude" || kind != FolderScope {
						listed = append(listed, Resource{kind, pick(ids)}.String())
					}
				}
				document[list] = listed
			}
		}
		// One resource cannot stand in both lists.
		if document["include"] != nil {
			delete(document, "exclude")
		}
	}
	policyOf := func(below map[Scope][]string) map[string]any {
		document, delegation := map[string]any{}, map[string]any{}
		if rng.IntN(2) == 0 {
			delegation["requests"] = sections()
		}
		if len(below) > 0 {
			rule, limit := map[string]any{"input": map[string]any{"asciiOnly": true}}, map[string]any{"requests": 10}
			lists(rule, below)
			lists(limit, below)
			document["rules"], document["limits"] = map[string]any{"text": rule}, map[string]any{"daily": limit}
			for kind, ids := range below {
				if rng.IntN(2) == 0 {
					delegation[delegatedKind(kind)], delegation[Resource{kind, pick(ids)}.String()] = sections(), sections()
				}
			}
		}
		if len(delegation) > 0 {
			document["delegation"] = delegation
		}
		return document
	}
	compiled := func(count int, below map[Scope][]string) []*Source {
		sources := make([]*Source, count)
		for i := range sources {
			raw, _ := json.Marshal(policyOf(below))
			source, err := CompileSource(raw)
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			sources[i] = source
		}
		return sources
	}
	organization := compiled(24, map[Scope][]string{FolderScope: slices.Concat(folders, children), MemberScope: members, KeyScope: keys})
	folder, child := compiled(12, map[Scope][]string{FolderScope: children, KeyScope: keys}), compiled(6, map[Scope][]string{KeyScope: keys})
	key := compiled(4, nil)
	settings, shared := map[string]string{}, 0
	for range 40_000 {
		chain := []ScopedSource{
			{Scope: OrganizationScope, ID: prefix + "0", Value: organization[rng.IntN(len(organization))]},
			{Scope: FolderScope, ID: pick(folders), Value: folder[rng.IntN(len(folder))]},
			{Scope: FolderScope, ID: pick(children), Value: child[rng.IntN(2)]},
			{Scope: MemberScope, ID: pick(members), Value: key[0]},
			{Scope: KeyScope, ID: pick(keys), Value: key[rng.IntN(len(key))]},
		}
		if rng.IntN(2) == 0 {
			chain = slices.Delete(chain, 3, 4)
		}
		config, err := ComposeSources(chain)
		if err != nil {
			t.Fatal(err)
		}
		applied := [][]string{}
		for _, entry := range config.sources {
			if entry.ID != "" {
				t.Fatalf("composed settings name the resource %s", entry.ID)
			}
			names := []string{}
			for _, rule := range entry.Value.Rules {
				names = append(names, "rules."+rule.Name)
			}
			for _, limit := range entry.Value.Limits {
				names = append(names, "limits."+limit.Name)
			}
			applied = append(applied, names)
		}
		raw, err := json.Marshal([]any{config, applied})
		if err != nil {
			t.Fatal(err)
		}
		digest := ChainDigest(chain)
		if known, ok := settings[digest]; !ok {
			settings[digest] = string(raw)
		} else if shared++; known != string(raw) {
			t.Fatalf("two chains with one digest differ\n%s\n%s", known, raw)
		}
	}
	if shared < 1_000 || len(settings) < 1_000 {
		t.Fatalf("%d chains shared %d settings", shared, len(settings))
	}
}
