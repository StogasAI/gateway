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

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A request's model field, the policies of its chain and its own provider choice name records in one
// way, whatever each of them mixes and however it spells a name. Of the deployments that the field
// reaches without policies, a request keeps those that every list, filter, matched rule and provider
// choice admits by the deployments' own records. A term of the field narrows as an allow list of its
// kind does, and a simulation reaches the same deployments and names what removed each other one.
func TestTheModelFieldAndPoliciesNameTheSameRecords(t *testing.T) {
	loadTestCatalog(t)
	snap, now := activeState(), time.Now().UTC()
	random := rand.New(rand.NewPCG(1, 99))
	chance := func(one int) bool { return random.IntN(one) == 0 }

	type pair struct{ deployment, route string }
	// A pair's records are the IDs that a term, a list or a condition of each kind can name it by.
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

	// spelled returns a name of a record: its ID or an alias, with any separators.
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
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune("._-", r) {
				return rune("._-"[random.IntN(3)])
			}
			return r
		}, names[random.IntN(len(names))])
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

	// A check says whether a policy admits a pair for a request that names these terms.
	type check func(own records, terms []string) bool
	lists := func(near pair) (map[string]any, check) {
		section, checks := map[string]any{}, []check{}
		for _, kind := range policy.SelectionKinds {
			sides := map[string][]string{}
			if chance(5) {
				sides["allow"] = some(kind, near, 3)
			}
			if chance(8) {
				// A deny list that holds the whole allow list fails when the policy is saved.
				sides["deny"] = slices.DeleteFunc(some(kind, pairs[random.IntN(len(pairs))], 2), func(id string) bool { return slices.Contains(sides["allow"], id) })
			}
			written := map[string][]string{}
			for side, ids := range sides {
				if len(ids) == 0 {
					continue
				}
				checks = append(checks, func(own records, _ []string) bool { return holdsAny(own[kind], ids) == (side == "allow") })
				for _, id := range ids {
					written[side] = append(written[side], spelled(kind, id))
				}
			}
			if len(written) > 0 {
				section[kind+"s"] = written
			}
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
			return strconv.Quote(kind+":"+names[0]) + " in request.model", func(_ records, terms []string) bool { return slices.Contains(terms, kind+":"+ids[0]) }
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
	// An order that never ties, and the permission for a request to send a policy.
	ordered := func(value map[string]any) map[string]any {
		value = maps.Clone(value)
		routing, _ := value["routing"].(map[string]any)
		routing = maps.Clone(routing)
		if routing == nil {
			routing = map[string]any{}
		}
		routing["sort"] = []any{map[string]any{"by": "deployment.id"}}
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
	narrowed, refused, invalid := 0, 0, 0
	for range 1500 {
		near, route := pairs[random.IntN(len(pairs))], routes[random.IntN(len(routes))]
		// The model field names some of the pair's records, now and then with one of another pair.
		selected := map[string]string{}
		for _, kind := range []string{"author", "provider", "route"} {
			if chance(4) {
				selected[kind] = some(kind, near, 1)[0]
			}
		}
		if named := []string{"model", "group", "deployment"}[random.IntN(3)]; !chance(3) {
			if ids := some(named, near, 1); len(ids) > 0 {
				selected[named] = ids[0]
			}
		}
		var terms, field []string
		for _, kind := range policy.SelectionKinds {
			if id, ok := selected[kind]; ok {
				terms = append(terms, kind+":"+id)
				term := kind + ":" + spelled(kind, id)
				if (kind == "model" || kind == "deployment") && chance(2) {
					term = spelled(kind, id)
				}
				if chance(3) {
					term = strings.ToUpper(term)
				}
				field = append(field, term)
			}
		}
		random.Shuffle(len(field), func(i, j int) { field[i], field[j] = field[j], field[i] })
		fields := map[string]any{}
		if len(field) > 0 {
			fields["model"] = strings.Join(field, " ")
		}
		if tier := tiers[random.IntN(len(tiers))]; tier != "" {
			fields["service_tier"] = tier
		}
		base, baseErr := reach(route, open, fields, &routingTrace{})

		// Lists of the same records leave a request that names none the same pairs. A route and a
		// deployment are chosen before policies: a term for one also decides on which interface the
		// gateway calls it, and at which tier.
		if selected["route"] == "" && selected["deployment"] == "" && baseErr == nil {
			routing := map[string]any{}
			for kind, id := range selected {
				routing[kind+"s"] = map[string][]string{"allow": {spelled(kind, id)}}
			}
			without := maps.Clone(fields)
			delete(without, "model")
			if listed, err := reach(route, compose(ordered(map[string]any{"routing": routing})), without, &routingTrace{}); err != nil || !slices.Equal(listed, base) {
				t.Fatalf("%s %v: lists reach %v (%v), and the model field %v", route, fields, listed, err, base)
			}
		}

		chain, checks := make([]map[string]any, 3), make([]check, 3)
		for i := range chain {
			chain[i], checks[i] = settings(near)
		}
		chain[0] = ordered(chain[0])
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
	}
	// The draws have to cover every outcome.
	if narrowed < 150 || refused < 150 || invalid < 50 {
		t.Fatalf("%d requests narrowed, %d refused and %d invalid", narrowed, refused, invalid)
	}
}
