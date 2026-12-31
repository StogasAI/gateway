package policy

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The required settings of a chain combine without regard to which policy holds
// which, and a policy that joins a chain can only narrow it. The first is why a
// parent's later edit never depends on its children, and the second is why no
// folder or key can widen what a parent requires. Orderings and default
// rules follow scope on purpose and have tests of their own (rules_test.go and
// chain_model_test.go).
func TestRequiredSettingsCombineInAnyOrderAndOnlyNarrow(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 29))
	scopes := []Scope{OrganizationScope, RoleScope, FolderScope, KeyScope}
	for range 2_000 {
		documents := make([]map[string]any, 1+rng.IntN(4))
		for index := range documents {
			documents[index] = randomRequirements(rng)
		}
		combined, failed := combineRequirements(t, scopes, documents)

		// Any other placement of the same documents combines to the same policy.
		shuffled := slices.Clone(documents)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if other, otherFailed := combineRequirements(t, scopes, shuffled); otherFailed != failed || !reflect.DeepEqual(other, combined) {
			t.Fatalf("placement changed the combined policy\n%s\n got %s\nwant %s", encode(documents), encode(other), encode(combined))
		}
		// A document that the chain already holds changes nothing.
		if len(documents) < len(scopes) {
			again := append(slices.Clone(documents), documents[rng.IntN(len(documents))])
			if other, otherFailed := combineRequirements(t, scopes, again); otherFailed != failed || !reflect.DeepEqual(other, combined) {
				t.Fatalf("a repeated policy changed the combined policy\n%s\n got %s\nwant %s", encode(documents), encode(other), encode(combined))
			}
		}
		// The chain without its last policy is never narrower than the chain with it.
		if len(documents) > 1 {
			before, beforeFailed := combineRequirements(t, scopes, documents[:len(documents)-1])
			if beforeFailed && !failed {
				t.Fatalf("a policy repaired a chain that refuses every request\n%s", encode(documents))
			}
			if !beforeFailed && !failed {
				if reason := widened("", before, combined); reason != "" {
					t.Fatalf("a policy widened its chain: %s\n%s\nbefore %s\n after %s", reason, encode(documents), encode(before), encode(combined))
				}
			}
		}
	}
}

// Each required setting alone, over every chain of four policies that takes its values from
// the list below, a policy without the setting included: the combined policy depends only on
// which values the chain holds, and one more value never widens it. The longest chain that a
// request can have then gives the same for every set of values. Where the list holds every value
// that a setting takes, as for modes, switches and the retry and fallback counts, no case is
// left out, so this proves both laws for that setting. The test above covers settings together.
func TestEachRequiredSettingCombinesByItsValuesAlone(t *testing.T) {
	scopes := []Scope{OrganizationScope, RoleScope, FolderScope, KeyScope}
	longest := make([]Scope, MaxSources)
	for index := range longest {
		longest[index] = FolderScope
	}
	longest[0], longest[len(longest)-1] = OrganizationScope, KeyScope
	type result struct {
		combined map[string]any
		failed   bool
	}
	for _, choice := range requirementChoices {
		document := func(value int) map[string]any {
			if value == len(choice.values) {
				return map[string]any{}
			}
			at, keys := map[string]any{}, strings.Split(choice.path, ".")
			root := at
			for _, key := range keys[:len(keys)-1] {
				next := map[string]any{}
				at[key] = next
				at = next
			}
			at[keys[len(keys)-1]] = choice.values[value]
			return root
		}
		options := len(choice.values) + 1
		chains := 1
		for range scopes {
			chains *= options
		}
		bySet := map[int]result{}
		for chain := range chains {
			documents, set := make([]map[string]any, len(scopes)), 0
			for index, rest := 0, chain; index < len(scopes); index, rest = index+1, rest/options {
				value := rest % options
				documents[index] = document(value)
				if value < len(choice.values) {
					set |= 1 << value
				}
			}
			combined, failed := combineRequirements(t, scopes, documents)
			if known, ok := bySet[set]; !ok {
				bySet[set] = result{combined, failed}
			} else if known.failed != failed || !reflect.DeepEqual(known.combined, combined) {
				t.Fatalf("%s: two chains with the same values combine differently\n%s\n got %s\nwant %s", choice.path, encode(documents), encode(combined), encode(known.combined))
			}
		}
		for set, known := range bySet {
			// A chain of the longest length whose policies take the set's values in turn.
			documents, held := make([]map[string]any, len(longest)), []int{len(choice.values)}
			for value := range choice.values {
				if set&(1<<value) != 0 {
					held = append(held, value)
				}
			}
			for index := range documents {
				documents[index] = document(held[index%len(held)])
			}
			if combined, failed := combineRequirements(t, longest, documents); failed != known.failed || !reflect.DeepEqual(combined, known.combined) {
				t.Fatalf("%s: the longest chain combines values %v differently\n got %s\nwant %s", choice.path, held[1:], encode(combined), encode(known.combined))
			}
			for value := range choice.values {
				with, ok := bySet[set|1<<value]
				if !ok {
					t.Fatalf("%s: no chain holds values %b", choice.path, set|1<<value)
				}
				if known.failed && !with.failed {
					t.Fatalf("%s: value %v repaired a chain that refuses every request", choice.path, choice.values[value])
				}
				if !known.failed && !with.failed {
					if reason := widened("", known.combined, with.combined); reason != "" {
						t.Fatalf("%s: value %v widened its chain: %s\nbefore %s\n after %s", choice.path, choice.values[value], reason, encode(known.combined), encode(with.combined))
					}
				}
			}
		}
	}
}

var requirementChoices = []struct {
	path   string
	values []any
}{
	{"access.schedule.allow", []any{weekly("mon", "09:00", "17:00"), weekly("tue", "00:00", "24:00")}},
	{"access.schedule.deny", []any{weekly("mon", "12:00", "13:00"), weekly("sun", "00:00", "24:00")}},
	{"access.networks.allow", []any{[]string{"10.0.0.0/8"}, []string{"10.1.0.0/16"}, []string{"192.168.0.0/16", "10.0.0.0/8"}}},
	{"access.networks.deny", []any{[]string{"10.1.2.0/24"}, []string{"10.9.0.0/16"}}},
	{"access.countries.allow", []any{[]string{"US", "DE"}, []string{"US", "FR", "JP"}, []string{"DE"}}},
	{"access.countries.deny", []any{[]string{"FR"}, []string{"JP", "US"}}},
	{"access.transports.allow", []any{[]string{"https", "e2ee"}, []string{"e2ee", "attested_tls"}, []string{"https"}}},
	{"access.transports.deny", []any{[]string{"https"}, []string{"attested_tls"}}},
	{"access.keyExchanges.allow", []any{[]string{"x25519mlkem768", "mlkem1024-p384"}, []string{"mlkem1024-p384", "secp384r1mlkem1024"}, []string{"x25519mlkem768"}}},
	{"access.keyExchanges.deny", []any{[]string{"secp384r1"}, []string{"secp256r1mlkem768", "secp384r1"}}},
	{"access.authentication.allow", []any{[]string{"secret", "workload"}, []string{"workload"}, []string{"dashboard"}}},
	{"access.authentication.deny", []any{[]string{"dashboard"}, []string{"secret"}}},
	{"access.workloadIssuers.allow", []any{[]string{"https://a.example", "https://b.example"}, []string{"https://b.example"}}},
	{"access.workloadIssuers.deny", []any{[]string{"https://a.example"}, []string{"https://c.example"}}},
	{"input.asciiOnly", []any{true}},
	{"output.maxTokens", []any{1, 8192, 10_000_000}},
	{"output.maxReasoningEffort", []any{"minimal", "medium", "xhigh", "max"}},
	{"output.onExceed", []any{"lower", "refuse"}},
	{"padding", []any{"off", "on"}},
	{"pacing", []any{map[string]any{}, map[string]any{"intervalMilliseconds": 100}, map[string]any{"intervalMilliseconds": 250}}},
	{"input.mediaTypes.allow", []any{[]string{"image/*", "application/pdf"}, []string{"image/png"}, []string{"application/pdf", "text/plain"}}},
	{"input.mediaTypes.deny", []any{[]string{"image/png"}, []string{"application/pdf"}}},
	{"redaction", []any{map[string]any{"presets": []string{"email_address"}}, map[string]any{"presets": []string{"credit_card_number"}},
		map[string]any{"presets": []string{"phone_number"}, "parts": []string{"user", "response"}, "action": "refuse"}}},
	{"export.destinations", []any{[]any{}, []any{map[string]any{"url": "https://a.example/"}}, []any{map[string]any{"url": "https://b.example/", "content": false}}}},
	{"screening.services", []any{[]any{}, []any{map[string]any{"url": "https://a.example/"}}, []any{map[string]any{"url": "https://a.example/", "onFailure": "allow"}}}},
	{"textExtraction.pdf", []any{"off", "auto", "always"}},
	{"textExtraction.office", []any{"off", "auto", "always"}},
	{"textExtraction.text", []any{"off", "auto", "always"}},
	{"promptCaching", []any{"off", "5m", "1h", "12h"}},
	{"instructions", []any{map[string]any{}, map[string]any{"text": "Answer in German."}, map[string]any{"text": "Never give legal advice."}}},
	{"classification", []any{[]string{"language"}}},
	{"routing.filter", []any{"provider.id != 'x'", "model.id != 'y'", "deployment.id != 'z'"}},
	{"routing.nodes.allow", []any{[]string{"provider:openai", "provider:azure"}, []string{"provider:azure", "group:claude"}, []string{"provider:azure"},
		[]string{"gpt-5.5", "group:gpt provider:azure", "author:openai route:openai-responses", "deployment:azure-gpt-5.6-sol"}}},
	{"routing.nodes.deny", []any{[]string{"provider:aws"}, []string{"gpt-5.5", "group:claude-opus"}, []string{"author:xai", "gpt-5.5 provider:openai"},
		[]string{"route:openai-chat-completions", "deployment:azure-gpt-5.6-sol"}}},
	{"routing.missingEncryptionKeys", []any{"skip", "refuse"}},
	{"routing.dropParameters", []any{true, false, map[string]any{"deny": []string{"seed"}}, map[string]any{"allow": []string{"seed", "unknown_fields"}}}},
	{"routing.retries", []any{0, 1, 2, 3}},
	{"routing.fallbacks", []any{0, 1, 2}},
	{"routing.fallbackAfterSeconds", []any{5, 60, 3600}},
	{"timeouts.totalSeconds", []any{30, 600, 3600}},
	{"timeouts.outputIdleSeconds", []any{15, 300, 3600}},
}

func weekly(day, start, end string) []any {
	return []any{map[string]any{"days": []string{day}, "start": start, "end": end, "timeZone": "UTC"}}
}

func randomRequirements(rng *rand.Rand) map[string]any {
	document := map[string]any{}
	for _, choice := range requirementChoices {
		if rng.IntN(4) != 0 {
			continue
		}
		at, keys := document, strings.Split(choice.path, ".")
		for _, key := range keys[:len(keys)-1] {
			next, _ := at[key].(map[string]any)
			if next == nil {
				next = map[string]any{}
				at[key] = next
			}
			at = next
		}
		at[keys[len(keys)-1]] = choice.values[rng.IntN(len(choice.values))]
	}
	return document
}

// combineRequirements returns the combined policy of the documents, each at the next scope, as
// the editor shows it, without the parts that name the policies. A chain that no request can
// pass reports failed.
func combineRequirements(t *testing.T, scopes []Scope, documents []map[string]any) (map[string]any, bool) {
	t.Helper()
	entries := make([]InspectionSource, len(documents))
	for index, document := range documents {
		entries[index] = InspectionSource{Scope: scopes[index], ID: fmt.Sprint("policy-", index), Config: json.RawMessage(encode(document))}
	}
	inspection, err := InspectSources(entries, nil)
	if err != nil {
		return nil, true
	}
	var combined map[string]any
	if err := json.Unmarshal([]byte(encode(inspection.Effective)), &combined); err != nil {
		t.Fatal(err)
	}
	delete(combined, "setBy")
	delete(combined, "delegation")
	normalize(combined)
	return combined, false
}

// normalize sorts what the combined policy lists in chain order: the conjuncts of the filter, the
// texts of the instructions and lists of plain values.
func normalize(value any) {
	switch value := value.(type) {
	case map[string]any:
		for key, member := range value {
			if filter, ok := member.(string); ok && key == "filter" {
				parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(filter, "("), ")"), ") && (")
				sort.Strings(parts)
				value[key] = strings.Join(slices.Compact(parts), " && ")
				continue
			}
			if text, ok := member.(string); ok && key == "text" {
				parts := strings.Split(text, "\n\n")
				sort.Strings(parts)
				value[key] = strings.Join(parts, "\n\n")
				continue
			}
			normalize(member)
		}
	case []any:
		plain := true
		for _, member := range value {
			if _, ok := member.(string); !ok {
				plain = false
				normalize(member)
			}
		}
		if plain {
			sort.Slice(value, func(i, j int) bool { return value[i].(string) < value[j].(string) })
		} else {
			sort.Slice(value, func(i, j int) bool { return encode(value[i]) < encode(value[j]) })
		}
	}
}

var modeRanks = map[string]int{"off": 0, "on": 1, "auto": 1, "always": 2, "5m": 1, "1h": 2, "12h": 3, "skip": 0, "lower": 0, "refuse": 1}

// widened names the first setting that the later policy holds looser than the earlier one, or
// nothing when every setting is as narrow or narrower.
func widened(path string, before, after any) string {
	// true lets a deployment leave out every parameter and false none, and lists stand between them.
	if path == "routing.dropParameters" && (before == true && after != nil || after == false) {
		return ""
	}
	switch before := before.(type) {
	case map[string]any:
		later, _ := after.(map[string]any)
		for key, member := range before {
			if reason := widened(strings.TrimPrefix(path+"."+key, "."), member, later[key]); reason != "" {
				return reason
			}
		}
	case bool:
		if before && after != true {
			return path + " was turned off"
		}
	case float64:
		later, ok := after.(float64)
		// The longest interval hides the most, so a shorter one is the looser.
		if path == "pacing.intervalMilliseconds" {
			if !ok || later < before {
				return path + " shrank"
			}
		} else if !ok || later > before {
			return path + " grew"
		}
	case string:
		later, _ := after.(string)
		if path == "routing.filter" {
			for part := range strings.SplitSeq(before, " && ") {
				if !slices.Contains(strings.Split(later, " && "), part) {
					return path + " lost " + part
				}
			}
		} else if path == "output.maxReasoningEffort" {
			if at := slices.Index(ReasoningEfforts, later); at < 0 || at > slices.Index(ReasoningEfforts, before) {
				return path + " grew"
			}
		} else if path == "instructions.text" {
			for part := range strings.SplitSeq(before, "\n\n") {
				if !slices.Contains(strings.Split(later, "\n\n"), part) {
					return path + " lost " + part
				}
			}
		} else if modeRanks[later] < modeRanks[before] {
			return path + " weakened"
		}
	case []any:
		later, kept := after.([]any)
		switch {
		// An allow list that empties allows nothing, which is the narrowest it gets.
		case strings.HasSuffix(path, ".allow") && !kept:
			return path + " was removed"
		// Each allowed network list is a condition of its own, and a narrower list may replace two.
		case path == "access.networks.allow":
		// A candidate must pass each policy's list of catalog IDs, so every list stays, or a shorter
		// one that it holds whole.
		case path == "routing.nodes.allow":
			for _, member := range before {
				if !slices.ContainsFunc(later, func(kept any) bool {
					return !slices.ContainsFunc(kept.([]any), func(id any) bool { return !slices.Contains(member.([]any), id) })
				}) {
					return fmt.Sprintf("%s lost %v", path, member)
				}
			}
		// A request must fall in a period of each policy's list, so every list stays.
		case path == "access.schedule.allow":
			for _, member := range before {
				if !slices.ContainsFunc(later, func(kept any) bool { return reflect.DeepEqual(kept, member) }) {
					return fmt.Sprintf("%s lost %v", path, member)
				}
			}
		case strings.HasSuffix(path, ".allow"):
			for _, member := range later {
				// A media type narrows the family that allowed it, as image/png does image/*.
				family, _, _ := strings.Cut(fmt.Sprint(member), "/")
				if !slices.ContainsFunc(before, func(earlier any) bool {
					return reflect.DeepEqual(earlier, member) || path == "input.mediaTypes.allow" && earlier == family+"/*"
				}) {
					return fmt.Sprintf("%s gained %v", path, member)
				}
			}
		default:
			for _, member := range before {
				if !slices.ContainsFunc(later, func(kept any) bool { return reflect.DeepEqual(kept, member) }) &&
					!containsPresets(later, member) {
					return fmt.Sprintf("%s lost %v", path, member)
				}
			}
		}
	}
	return ""
}

// containsPresets reports whether the redactions hold every preset of one earlier redaction,
// which the combined policy may merge into another entry.
func containsPresets(later []any, member any) bool {
	earlier, ok := member.(map[string]any)
	if !ok {
		return false
	}
	presets, _ := earlier["presets"].([]any)
	for _, preset := range presets {
		if !slices.ContainsFunc(later, func(entry any) bool {
			redaction, _ := entry.(map[string]any)
			held, _ := redaction["presets"].([]any)
			return slices.Contains(held, preset)
		}) {
			return false
		}
	}
	return len(presets) > 0
}

func encode(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(data)
}
