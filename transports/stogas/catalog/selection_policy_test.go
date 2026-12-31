package catalog

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A request's model field, the policies of its chain and its own provider choice name records in one
// way, whatever each of them mixes and however it spells a name. Of the deployments that the field
// reaches without policies, a request keeps those that every list, filter, matched rule and provider
// choice admits by the deployments' own records, in the order of the policies' lists. The field and
// an allow list that holds it reach the same, and a simulation reaches what a request does and names
// what removed each other one.
func TestTheModelFieldAndPoliciesNameTheSameRecords(t *testing.T) {
	loadTestCatalog(t)
	snap, now := activeState(), time.Now().UTC()
	random := rand.New(rand.NewPCG(1, 99))
	chance := func(one int) bool { return random.IntN(one) == 0 }

	type pair struct{ deployment, route string }
	// A pair's records are the IDs that a term or a condition of each kind can name it by.
	type records map[string][]string
	recordsOf := func(of pair) records {
		modelID := snap.graph.Deployments[of.deployment].ModelID
		model := snap.graph.Models[modelID]
		return records{
			"author": {model.AuthorID}, "group": model.GroupIDs, "model": {modelID}, "deployment": {of.deployment},
			"route": {of.route}, "provider": {snap.graph.Routes[of.route].ProviderID},
		}
	}
	var pairs []pair
	for id, deployment := range snap.graph.Deployments {
		for route := range deployment.Routes {
			pairs = append(pairs, pair{id, route})
		}
	}
	byID := func(a, b pair) int {
		return cmp.Or(cmp.Compare(a.deployment, b.deployment), cmp.Compare(a.route, b.route))
	}
	slices.SortFunc(pairs, byID)

	// spelled returns a name of a record: its ID or an alias, with its words in any order, with any
	// separators and in any case.
	spelled := func(kind, id string) string {
		names := []string{id}
		switch kind {
		case "author":
			names = append(names, snap.graph.Authors[id].Aliases...)
		case "model":
			names = append(names, snap.graph.Models[id].Aliases...)
		case "provider":
			names = append(names, snap.graph.Providers[id].Aliases...)
		}
		// Each word goes to a place of its own, and the numbers stay in their order.
		var parts []string
		for part := range strings.FieldsFuncSeq(names[random.IntN(len(names))], func(r rune) bool { return strings.ContainsRune("._-", r) }) {
			at := len(parts)
			if !strings.ContainsAny(part, "0123456789") {
				at = random.IntN(len(parts) + 1)
			}
			parts = slices.Insert(parts, at, part)
		}
		name := parts[0]
		for _, part := range parts[1:] {
			name += string("._-"[random.IntN(3)]) + part
		}
		if chance(4) {
			name = strings.ToUpper(name)
		}
		return name
	}
	// some returns IDs of a kind. All but a few are of the pair near, so that what is drawn often
	// meets.
	some := func(kind string, near pair, most int) []string {
		var ids []string
		for i := range 1 + random.IntN(most) {
			from := near
			if i > 0 || chance(12) {
				from = pairs[random.IntN(len(pairs))]
			}
			if own := recordsOf(from)[kind]; len(own) > 0 {
				if id := own[random.IntN(len(own))]; !slices.Contains(ids, id) {
					ids = append(ids, id)
				}
			}
		}
		return ids
	}
	holdsAny := func(own, ids []string) bool {
		return slices.ContainsFunc(own, func(id string) bool { return slices.Contains(ids, id) })
	}

	// A selected names at most one record of each kind, as a model field and an entry of a list do.
	type selected map[string]string
	// draw names some of a pair's records, now and then with one of another pair.
	draw := func(near pair) selected {
		names := selected{}
		for _, kind := range []string{"author", "provider", "route"} {
			if chance(4) {
				names[kind] = some(kind, near, 1)[0]
			}
		}
		if named := []string{"model", "group", "deployment"}[random.IntN(3)]; !chance(3) {
			if ids := some(named, near, 1); len(ids) > 0 {
				names[named] = ids[0]
			}
		}
		return names
	}
	// written spells a selection out in any of the ways that a selector allows.
	written := func(names selected) string {
		var terms []string
		author, model := names["author"], names["model"]
		slashed := author != "" && model != "" && chance(2)
		for _, kind := range policy.SelectionKinds {
			id, ok := names[kind]
			if !ok || slashed && kind == "author" {
				continue
			}
			term := kind + ":" + spelled(kind, id)
			switch {
			case slashed && kind == "model":
				name := id
				if chance(2) {
					// The ID of a model whose name other authors use too ends with its author.
					name = strings.TrimSuffix(id, "-"+author)
				}
				term = spelled("author", author) + "/" + name
			case kind == "model" && chance(2):
				// A name without a kind is a model's.
				term = spelled(kind, id)
			}
			if chance(3) {
				term = strings.ToUpper(term)
			}
			terms = append(terms, term)
		}
		random.Shuffle(len(terms), func(i, j int) { terms[i], terms[j] = terms[j], terms[i] })
		return strings.Join(terms, " ")
	}
	holds := func(own records, names selected) bool {
		for kind, id := range names {
			if !slices.Contains(own[kind], id) {
				return false
			}
		}
		return true
	}
	// A list says at which entry it first holds a pair, or -1.
	list := func(near pair, most int) ([]string, func(own records) int) {
		var entries []string
		var named []selected
		for i := range 1 + random.IntN(most) {
			from := near
			if i > 0 && chance(2) {
				from = pairs[random.IntN(len(pairs))]
			}
			names := draw(from)
			if entry := written(names); entry != "" && !slices.Contains(entries, entry) {
				entries, named = append(entries, entry), append(named, names)
			}
		}
		return entries, func(own records) int {
			return slices.IndexFunc(named, func(names selected) bool { return holds(own, names) })
		}
	}

	// A check says whether a policy admits a pair for a request that names these terms.
	type check func(own records, terms []string) bool
	lists := func(near pair) (map[string]any, check) {
		section, checks := map[string]any{}, []check{}
		sides := map[string][]string{}
		if chance(3) {
			if entries, find := list(near, 4); len(entries) > 0 {
				sides["allow"], checks = entries, append(checks, func(own records, _ []string) bool { return find(own) >= 0 })
			}
		}
		if chance(6) {
			// A deny list that holds the whole allow list fails when the policy is saved.
			entries, find := list(pairs[random.IntN(len(pairs))], 3)
			if len(entries) > 0 && !slices.ContainsFunc(entries, func(entry string) bool { return slices.Contains(sides["allow"], entry) }) {
				sides["deny"], checks = entries, append(checks, func(own records, _ []string) bool { return find(own) < 0 })
			}
		}
		if len(sides) > 0 {
			section["nodes"] = sides
		}
		return section, func(own records, terms []string) bool {
			return !slices.ContainsFunc(checks, func(admits check) bool { return !admits(own, terms) })
		}
	}
	var condition func(near pair, depth int) (string, check)
	condition = func(near pair, depth int) (string, check) {
		if depth > 0 && chance(2) {
			left, holdsLeft := condition(near, depth-1)
			right, holdsRight := condition(near, depth-1)
			switch random.IntN(3) {
			case 0:
				return "(" + left + " && " + right + ")", func(own records, terms []string) bool { return holdsLeft(own, terms) && holdsRight(own, terms) }
			case 1:
				return "(" + left + " || " + right + ")", func(own records, terms []string) bool { return holdsLeft(own, terms) || holdsRight(own, terms) }
			default:
				return "!(" + left + ")", func(own records, terms []string) bool { return !holdsLeft(own, terms) }
			}
		}
		var ids []string
		kind := ""
		for len(ids) == 0 {
			kind = policy.SelectionKinds[random.IntN(len(policy.SelectionKinds))]
			ids = some(kind, near, 2)
		}
		names := make([]string, len(ids))
		for i, id := range ids {
			names[i] = spelled(kind, id)
		}
		if chance(3) {
			term := kind + ":" + names[0]
			if chance(3) {
				term = strings.ToUpper(term)
			}
			return strconv.Quote(term) + " in request.model", func(_ records, terms []string) bool { return slices.Contains(terms, kind+":"+ids[0]) }
		}
		if kind == "group" {
			return strconv.Quote(names[0]) + " in model.groupIds", func(own records, _ []string) bool { return slices.Contains(own["group"], ids[0]) }
		}
		if len(ids) == 1 {
			return kind + ".id == " + strconv.Quote(names[0]), func(own records, _ []string) bool { return own[kind][0] == ids[0] }
		}
		return fmt.Sprintf("%s.id in [%q, %q]", kind, names[0], names[1]), func(own records, _ []string) bool { return holdsAny(own[kind], ids) }
	}
	// A policy has lists, and at times a filter and a rule with lists of its own.
	settings := func(near pair) (map[string]any, check) {
		routing, admits := lists(near)
		value, checks := map[string]any{}, []check{admits}
		if chance(4) {
			filter, holds := condition(near, 2)
			routing["filter"], checks = filter, append(checks, holds)
		}
		if len(routing) > 0 {
			value["routing"] = routing
		}
		if chance(4) {
			when, matches := condition(near, 1)
			if ruled, admits := lists(near); len(ruled) > 0 {
				value["rules"] = map[string]any{"rule": map[string]any{"when": when, "routing": ruled}}
				checks = append(checks, func(own records, terms []string) bool { return !matches(own, terms) || admits(own, terms) })
			}
		}
		return value, func(own records, terms []string) bool {
			return !slices.ContainsFunc(checks, func(admits check) bool { return !admits(own, terms) })
		}
	}

	compose := func(values ...map[string]any) *policy.Config {
		t.Helper()
		scopes := []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.KeyScope}
		sources := make([]policy.ScopedSource, len(values))
		for i, value := range values {
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			source, err := policy.CompileSource(raw)
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			sources[i] = policy.ScopedSource{Scope: scopes[i], Value: source}
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	// An order that never ties, after any lists, and the permission for a request to send a policy.
	ordered := func(value map[string]any, lists ...[]string) map[string]any {
		value = maps.Clone(value)
		routing, _ := value["routing"].(map[string]any)
		routing = maps.Clone(routing)
		if routing == nil {
			routing = map[string]any{}
		}
		order := []any{}
		for _, entries := range lists {
			order = append(order, map[string]any{"order": entries})
		}
		routing["sort"] = append(order, map[string]any{"by": "deployment.id"})
		value["routing"], value["delegation"] = routing, map[string]any{"requests": true}
		return value
	}
	// reach returns the pairs that a request can call, in their order. A plan with a trace, as a
	// simulation makes it, lists every pair that is left, however few the request can call.
	reach := func(route Route, config *policy.Config, fields map[string]any, trace *routingTrace) ([]pair, error) {
		t.Helper()
		input := RequestInput{Policy: config, state: snap, now: now, policyBudget: policy.NewCELBudget(), trace: trace}
		if route == RouteMessages {
			input.messages, route = true, RouteResponses
		}
		raw := make(map[string]json.RawMessage, len(fields))
		for name, value := range fields {
			raw[name], _ = json.Marshal(value)
		}
		plan, err := planRoutes(input, route, raw)
		if err != nil {
			return nil, err
		}
		reached := make([]pair, len(plan.choices))
		for i, choice := range plan.choices {
			reached[i] = pair{choice.candidate.Deployment.ID, choice.candidate.Deployment.RouteID}
		}
		return reached, nil
	}

	open := compose(ordered(map[string]any{}))
	// Few deployments take the Messages interface or Flex.
	routes, tiers := []Route{RouteChat, RouteChat, RouteResponses, RouteResponses, RouteMessages}, []string{"", "", "", "", "", "flex", "priority"}
	narrowed, refused, invalid, reordered := 0, 0, 0, 0
	for range 1500 {
		near, route := pairs[random.IntN(len(pairs))], routes[random.IntN(len(routes))]
		names := draw(near)
		field := written(names)
		var terms []string
		for _, kind := range policy.SelectionKinds {
			if id, ok := names[kind]; ok {
				terms = append(terms, kind+":"+id)
			}
		}
		fields := map[string]any{}
		if field != "" {
			fields["model"] = field
		} else if chance(2) {
			fields["model"] = policy.AutoModel
		}
		if tier := tiers[random.IntN(len(tiers))]; tier != "" {
			fields["service_tier"] = tier
		}
		base, baseErr := reach(route, open, fields, &routingTrace{})

		// A list that holds the field leaves a request that names nothing the same pairs. A route and
		// a deployment are chosen before policies: a term for one also decides on which interface the
		// gateway calls it, and at which tier.
		if field != "" && names["route"] == "" && names["deployment"] == "" && baseErr == nil {
			without := maps.Clone(fields)
			delete(without, "model")
			allowed := map[string]any{"routing": map[string]any{"nodes": map[string]any{"allow": []string{field}}}}
			if listed, err := reach(route, compose(ordered(allowed)), without, &routingTrace{}); err != nil || !slices.Equal(listed, base) {
				t.Fatalf("%s %v: a list reaches %v (%v), and the model field %v", route, fields, listed, err, base)
			}
		}

		chain, checks := make([]map[string]any, 3), make([]check, 3)
		for i := range chain {
			chain[i], checks[i] = settings(near)
		}
		var orders [][]string
		var places []func(own records) int
		for range random.IntN(4) {
			ranked := near
			if len(base) > 0 {
				ranked = base[random.IntN(len(base))]
			}
			if entries, place := list(ranked, 4); len(entries) > 0 && !slices.ContainsFunc(orders, func(order []string) bool { return slices.Equal(order, entries) }) {
				orders, places = append(orders, entries), append(places, place)
			}
		}
		chain[0] = ordered(chain[0], orders...)
		// The request can narrow further by its own provider choice and policy.
		saved := !chance(2)
		if !saved && chance(2) {
			only := some("provider", near, 2)
			names := make([]string, len(only))
			for i, id := range only {
				names[i] = spelled("provider", id)
			}
			fields["provider"] = map[string]any{"only": names}
			checks = append(checks, func(own records, _ []string) bool { return holdsAny(own["provider"], only) })
		} else if !saved {
			own, admits := settings(near)
			fields["policy"], checks = own, append(checks, admits)
		}

		config, trace := compose(chain...), &routingTrace{}
		left, err := reach(route, config, fields, trace)
		called, callErr := reach(route, config, fields, nil)
		if PublicError(err).Message != PublicError(callErr).Message {
			t.Fatalf("%s %v with %v: a simulation says %v, and a request %v", route, fields, chain, err, callErr)
		}
		if baseErr != nil {
			// What the field itself does wrong stays the answer, whatever the policies say. That only
			// another tier, mode or interface serves is no longer the whole answer once the policies
			// leave nothing there either.
			if public := PublicError(baseErr); err == nil || public.Param == "model" && PublicError(err).Message != public.Message {
				t.Fatalf("%s %v with %v: %v, want %v", route, fields, chain, err, baseErr)
			}
			invalid++
			continue
		}
		var want []pair
		removed, named := map[string]bool{}, map[string]bool{}
		for _, candidate := range base {
			own := recordsOf(candidate)
			if slices.ContainsFunc(checks, func(admits check) bool { return !admits(own, terms) }) {
				removed[candidate.deployment] = true
			} else {
				want = append(want, candidate)
			}
		}
		slices.SortStableFunc(want, func(a, b pair) int {
			for _, place := range places {
				// What a list does not hold follows what it does.
				first, second := place(recordsOf(a)), place(recordsOf(b))
				if first != second && first >= 0 && second >= 0 {
					return cmp.Compare(first, second)
				} else if first != second {
					return cmp.Compare(second, first)
				}
			}
			return cmp.Compare(a.deployment, b.deployment)
		})
		if !slices.Equal(left, want) || !slices.Equal(called, want[:min(len(want), 1+policy.DefaultFallbacks)]) {
			t.Fatalf("%s %v with %v leaves %v and calls %v (%v), want %v of %v", route, fields, chain, left, called, err, want, base)
		}
		for _, entry := range trace.removed {
			if entry.Reason == RemovedLists || entry.Reason == RemovedFilter {
				named[entry.Deployment] = true
			}
		}
		if saved && !maps.Equal(named, removed) {
			t.Fatalf("%s %v with %v: a simulation names %v, want %v", route, fields, chain, named, removed)
		}
		if len(want) == 0 {
			// The policies can leave only what serves at another tier or in the other mode, which the
			// refusal then names.
			codes := []string{ErrModelUnavailable.Code, ErrProviderSelection.Code, ErrServiceTierUnavailable.Code, ErrReasoningModeUnavailable.Code}
			if !slices.Contains(codes, PublicError(err).Code) {
				t.Fatalf("%s %v with %v: %v", route, fields, chain, err)
			}
			refused++
		} else if len(want) < len(base) {
			narrowed++
		}
		if !slices.IsSortedFunc(want, byID) {
			reordered++
		}
	}
	// The draws have to cover every outcome.
	if narrowed < 150 || refused < 150 || invalid < 50 || reordered < 100 {
		t.Fatalf("%d requests narrowed, %d refused, %d invalid and %d reordered", narrowed, refused, invalid, reordered)
	}
}

// A refusal names each policy that leaves out a deployment which the policies before it admit, however
// soon the search for them can end.
func TestARefusalNamesEveryPolicyThatLeavesADeploymentOut(t *testing.T) {
	loadTestCatalog(t)
	snap, now := activeState(), time.Now().UTC()
	allow := func(entry string) string { return `{"routing":{"nodes":{"allow":["` + entry + `"]}}}` }
	for name, test := range map[string]struct {
		organization, key string
		want              []policy.Scope
	}{
		"no lists":                         {`{}`, `{"routing":{"retries":1}}`, nil},
		"the organization alone":           {allow("group:claude"), `{}`, []policy.Scope{policy.OrganizationScope}},
		"the key alone":                    {`{}`, allow("group:claude"), []policy.Scope{policy.KeyScope}},
		"lists without a common model":     {allow("group:claude"), allow("author:openai"), []policy.Scope{policy.OrganizationScope, policy.KeyScope}},
		"a key that leaves nothing out":    {allow("group:claude"), allow("author:anthropic"), []policy.Scope{policy.OrganizationScope}},
		"a deny list and a filter":         {`{"routing":{"nodes":{"deny":["provider:aws"]}}}`, `{"routing":{"filter":"model.id == 'gpt-5.5'"}}`, []policy.Scope{policy.OrganizationScope, policy.KeyScope}},
		"a rule that repeats its policy":   {`{"routing":{"nodes":{"allow":["group:claude"]}},"rules":{"again":{"routing":{"nodes":{"allow":["group:claude"]}}}}}`, `{}`, []policy.Scope{policy.OrganizationScope}},
		"a filter that leaves nothing out": {`{"routing":{"filter":"model.id != 'none'"}}`, allow("provider:azure"), []policy.Scope{policy.KeyScope}},
	} {
		t.Run(name, func(t *testing.T) {
			var sources []policy.ScopedSource
			for scope, document := range map[policy.Scope]string{policy.OrganizationScope: test.organization, policy.KeyScope: test.key} {
				source, err := policy.CompileSource([]byte(document))
				if err != nil {
					t.Fatal(err)
				}
				sources = append(sources, policy.ScopedSource{Scope: scope, Value: source})
			}
			slices.SortFunc(sources, func(a, b policy.ScopedSource) int { return cmp.Compare(b.Scope, a.Scope) })
			config, err := policy.ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			for field := range map[string]bool{"": true, "author:openai": true, "group:claude": true} {
				selection, err := snap.parseModelSelection(cmp.Or(field, policy.AutoModel))
				if err != nil {
					t.Fatal(err)
				}
				query := routingQuery{now: now, state: snap, route: RouteResponses, selection: selection, policy: config, budget: policy.NewCELBudget()}
				// The reference asks every deployment, one after the other.
				var want []billing.RefusedBy
				screened := query.screen()
				for path := range query.candidates(snap.index.models[""]) {
					if by := screened(path); by != admitted {
						want = appendRefusal(want, RequestPolicy{Config: config}.refusedBy(query.refusedBy(path, by)))
					}
				}
				got := query.routedOut()
				if len(got) != len(want) || slices.ContainsFunc(want, func(by billing.RefusedBy) bool { return !slices.Contains(got, by) }) {
					t.Errorf("%q names %+v, want %+v", field, got, want)
				}
				if field != "" {
					continue
				}
				var scopes []policy.Scope
				for _, by := range got {
					scopes = append(scopes, by.Policy.Scope)
				}
				slices.Sort(scopes)
				slices.Sort(test.want)
				if !slices.Equal(slices.Compact(scopes), test.want) {
					t.Errorf("the policies of %v, want %v", scopes, test.want)
				}
			}
		})
	}
}
