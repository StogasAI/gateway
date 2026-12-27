package catalog

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// drawnKey is a key whose credentials draw each thing that routing reads about one from a few
// values, so that many of them share a class.
type drawnKey struct {
	credentials map[string][]drawnCredential
	available   map[string][]int
	order       map[string][]int
	config      *policy.Config
}

type drawnCredential struct {
	class int
	kind  string
	// options are the account options that it holds, and missing the encryption key that it needs
	// and the request did not send.
	options []string
	missing string
	config  *policy.Config
	// own gives each credential of the class its own compiled form of their policies, which they
	// otherwise share.
	own bool
	err error
	// places gives the place where an Azure account keeps data at rest for each deployment that it
	// holds.
	places map[string]string
	// access is the models that its owner says the account can call, and serves says the same
	// without reading it, so that a test can tell what routing must find.
	access *policy.DeploymentLists
	serves func(author string, groups []string, model, deployment string) bool
}

// drawnAccesses are the model accesses that a class of credentials draws from. Most classes state
// none. The alias names a model as an earlier release named it. A model's groups include their
// ancestors, so "gpt-5" names the models of "gpt-5.5" and "gpt-5.6" too.
var drawnAccesses = []struct {
	access *policy.DeploymentLists
	serves func(author string, groups []string, model, deployment string) bool
}{
	{}, {}, {},
	{&policy.DeploymentLists{Allow: selectors("author:anthropic")}, func(author string, _ []string, _, _ string) bool { return author == "anthropic" }},
	{&policy.DeploymentLists{Deny: selectors("gpt-5.6-sol")}, func(_ string, _ []string, model, _ string) bool { return model != "gpt-5.6-sol" }},
	{&policy.DeploymentLists{Allow: selectors("gpt-5.6-sol", "deployment:anthropic-claude-opus-5-5", "deployment:azure-gpt-5.6-luna")}, func(_ string, _ []string, model, deployment string) bool {
		return model == "gpt-5.6-sol" || deployment == "anthropic-claude-opus-5-5" || deployment == "azure-gpt-5.6-luna"
	}},
	{&policy.DeploymentLists{Deny: selectors("author:openai", "deployment:anthropic-claude-opus-5-5")}, func(author string, _ []string, _, deployment string) bool {
		return author != "openai" && deployment != "anthropic-claude-opus-5-5"
	}},
	{&policy.DeploymentLists{Allow: selectors("group:claude-opus", "group:gpt-5")}, func(_ string, groups []string, _, _ string) bool {
		return slices.Contains(groups, "claude-opus") || slices.Contains(groups, "gpt-5")
	}},
	{&policy.DeploymentLists{Deny: selectors("group:claude", "gpt-5.6-sol")}, func(_ string, groups []string, model, _ string) bool {
		return !slices.Contains(groups, "claude") && model != "gpt-5.6-sol"
	}},
	{&policy.DeploymentLists{Allow: selectors("group:claude", "author:openai group:gpt-5.6"), Deny: selectors("provider:azure group:claude")}, func(author string, groups []string, _, deployment string) bool {
		return slices.Contains(groups, "claude") && !strings.HasPrefix(deployment, "azure-") || author == "openai" && slices.Contains(groups, "gpt-5.6")
	}},
}

// drawnPolicies are the credentials' own policies. Between them they admit a pair, remove it at each
// step that reads a policy, fail the request, and report only.
var drawnPolicies = []string{
	`{}`,
	`{"routing":{"filter":"provider.id == 'azure'"}}`,
	`{"routing":{"filter":"credential.kind != 'managed'"}}`,
	`{"routing":{"filter":"\"europe\" in deployment.dataHandling.storageWithin"}}`,
	`{"routing":{"filter":"'zero-data-retention' in credential.accountOptions"}}`,
	`{"routing":{"deployments":{"deny":["provider:openai"]}}}`,
	`{"input":{"asciiOnly":true}}`,
	`{"rules":{"typed":{"when":"deployment.upstream.deploymentType == 'global_standard'","input":{"asciiOnly":true}}}}`,
	`{"rules":{"closed":{"when":"provider.id == 'azure'","access":{"schedule":{"deny":` + everyDay + `}}}}}`,
	`{"rules":{"trial":{"mode":"report_only","access":{"schedule":{"deny":` + everyDay + `}}}}}`,
	`{"routing":{"missingEncryptionKeys":"refuse"}}`,
}

const everyDay = `[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]`

// draw makes a key. Most of its credentials belong to a few classes.
func (d *keyDrawer) draw(count int) *drawnKey {
	key := &drawnKey{credentials: make(map[string][]drawnCredential), available: make(map[string][]int)}
	organization := pick(d.random, []string{
		`{"routing":{"fallbacks":%d,"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}`,
		`{"routing":{"fallbacks":%d,"sort":[{"by":"credential.kind == 'managed'"},{"by":"deployment.id"}],"fallbackOrder":"deployments"}}`,
		`{"routing":{"fallbacks":%d,"sort":[{"by":"deployment.dataHandling.retentionDays","direction":"desc"},{"by":"deployment.id"}],"fallbackOrder":"credentials"}}`,
		`{"routing":{"fallbacks":%d,"missingEncryptionKeys":"refuse","sort":[{"by":"deployment.id"}]}}`,
	})
	organization = fmt.Sprintf(organization, d.random.IntN(policy.MaxFallbacks+1))
	key.config = d.compose(organization)
	classes := make([]drawnCredential, 1+d.random.IntN(5))
	for i := range classes {
		class := drawnCredential{class: i, kind: pick(d.random, []string{CredentialManaged, CredentialStored, CredentialStored, "encrypted"})}
		if class.kind != CredentialManaged {
			class.options = pick(d.random, [][]string{nil, nil, {"zero-data-retention"}, {"claude-mythos-access"}, {"claude-mythos-access", "zero-data-retention"}})
			class.config, class.own = d.compose(organization, pick(d.random, drawnPolicies)), d.random.IntN(2) == 0
			drawn := pick(d.random, drawnAccesses)
			class.access, class.serves = drawn.access, drawn.serves
			if d.random.IntN(8) == 0 {
				class.err = APIError{StatusCode: 401, Type: "authentication_error", Code: "credential_expired", Message: "The credential has expired."}
			}
		} else {
			class.config = key.config
		}
		if class.kind == "encrypted" {
			class.missing = pick(d.random, []string{"", "billing", "audit"})
		}
		classes[i] = class
	}
	balanced := d.random.IntN(2) == 0
	if balanced {
		key.order = make(map[string][]int)
	}
	for _, provider := range []string{"anthropic", "azure", "openai"} {
		for index := range d.random.IntN(count + 1) {
			credential := pick(d.random, classes)
			if credential.own {
				config := *credential.config
				credential.config = &config
			}
			if provider == "azure" {
				credential.places = make(map[string]string)
				for _, id := range d.azure {
					if d.random.IntN(3) > 0 {
						credential.places[id] = pick(d.random, azurePlaces)
					}
				}
			}
			key.credentials[provider] = append(key.credentials[provider], credential)
			if d.random.IntN(6) > 0 {
				key.available[provider] = append(key.available[provider], index)
			}
		}
		if balanced {
			order := slices.Clone(key.available[provider])
			d.random.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
			key.order[provider] = order
		}
	}
	return key
}

type keyDrawer struct {
	random *rand.Rand
	// azure lists the deployments that an Azure account can hold.
	azure   []string
	compose func(sources ...string) *policy.Config
}

var azurePlaces = []string{"US", "SE", "DE"}

func newKeyDrawer(t *testing.T) *keyDrawer {
	t.Helper()
	azure := slices.DeleteFunc(slices.Sorted(maps.Keys(loadTestCatalog(t).graph.Deployments)), func(id string) bool { return !strings.HasPrefix(id, "azure-") })
	compiled := make(map[string]*policy.Config)
	return &keyDrawer{random: rand.New(rand.NewPCG(11, 17)), azure: azure, compose: func(sources ...string) *policy.Config {
		name := strings.Join(sources, "\n")
		if config := compiled[name]; config != nil {
			return config
		}
		scoped := make([]policy.ScopedSource, len(sources))
		for i, raw := range sources {
			source, err := policy.CompileSource([]byte(raw))
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			scoped[i] = policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.CredentialScope}[i], ID: fmt.Sprint(i), Value: source}
		}
		config, err := policy.ComposeSources(scoped)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		compiled[name] = config
		return config
	}}
}

func pick[T any](random *rand.Rand, values []T) T { return values[random.IntN(len(values))] }

// input gives the key's credentials to a request. With classes, a plan reads only the credentials
// that it can use, and without them it reads each one. planned receives the pairs that the request
// may call.
func (k *drawnKey) input(classes bool, planned *[]string) RequestInput {
	of := func(provider schemas.ModelProvider, index int) drawnCredential {
		return k.credentials[string(provider)][index]
	}
	input := RequestInput{
		Policy: k.config, AvailableCredentials: k.available,
		CredentialKind: func(provider schemas.ModelProvider, index int) string { return of(provider, index).kind },
		CredentialOptions: func(provider schemas.ModelProvider, index int, _ Deployment) []string {
			return of(provider, index).options
		},
		CredentialPolicy: func(provider schemas.ModelProvider, index int) (RequestPolicy, error) {
			return RequestPolicy{Config: of(provider, index).config}, of(provider, index).err
		},
		CredentialTarget: func(provider schemas.ModelProvider, index int, deployment Deployment) (string, bool) {
			if provider != schemas.Azure {
				return "", true
			}
			place, holds := of(provider, index).places[deployment.ID]
			return place, holds
		},
		CredentialAccess: func(provider schemas.ModelProvider, index int) *policy.DeploymentLists {
			return of(provider, index).access
		},
		CheckRoots: func(pairs []PlannedPair, plan bool) error {
			var labels []string
			for _, pair := range pairs {
				if plan {
					*planned = append(*planned, fmt.Sprintf("%s#%d", pair.Provider, pair.Credential))
				}
				if label := of(pair.Provider, pair.Credential).missing; label != "" && !slices.Contains(labels, label) {
					labels = append(labels, label)
				}
			}
			if len(labels) == 0 {
				return nil
			}
			slices.Sort(labels)
			return &customerkey.MissingError{Labels: labels}
		},
	}
	if k.order != nil {
		input.OrderCredentials = func(provider schemas.ModelProvider, _ []int, _ func() uint64) []int { return k.order[string(provider)] }
	}
	if classes {
		input.CredentialClass = func(provider schemas.ModelProvider, index int) int { return of(provider, index).class }
		input.CredentialHolders = func(provider schemas.ModelProvider, deployment Deployment) ([]billing.CredentialHolder, bool) {
			if provider != schemas.Azure {
				return nil, false
			}
			var holders []billing.CredentialHolder
			for index, credential := range k.credentials["azure"] {
				if place, holds := credential.places[deployment.ID]; holds {
					holders = append(holders, billing.CredentialHolder{Index: index, Target: slices.Index(azurePlaces, place)})
				}
			}
			return holders, true
		}
	}
	return input
}

// describeChoice names a pair with everything that its credential gives it.
func describeChoice(choice pairChoice) string {
	candidate := choice.candidate
	return fmt.Sprintf("%s#%d %s %v %s", candidate.Deployment.ID, choice.index, candidate.credentialKind, candidate.accountOptions, candidate.Deployment.DataHandling.StorageLocation)
}

// A plan that reads only the first credentials of each class, and only those whose accounts hold the
// deployment, ends as one that reads every credential of the key: with the same pairs in the same
// order and the same reports, or with the same refusal.
func TestPlansReadOnlyTheCredentialsThatTheyCanUse(t *testing.T) {
	drawer := newKeyDrawer(t)
	requests := []struct{ path, body string }{
		{"/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","input":"hi"}`},
		{"/v1/responses", `{"model":"gpt-5.6-sol","input":"hi"}`},
		{"/v1/responses", `{"model":"gpt-5.6-sol","input":"hi","previous_response_id":"resp_1"}`},
		{"/v1/responses", `{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_file","file_id":"file_1"}]}]}`},
		{"/v1/chat/completions", `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hi"}]}`},
		{"/v1/chat/completions", `{"model":"claude-mythos-5","messages":[{"role":"user","content":"hi"}]}`},
		{"/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}]}`},
	}
	type outcome struct {
		pairs, planned []string
		slots          int
		order          string
		reports        []billing.ReportOnlyRefusal
		err            string
	}
	plan := func(key *drawnKey, classes bool, path, body string) (outcome, error) {
		var result outcome
		input := key.input(classes, &result.planned)
		input.Method, input.Path, input.Body = "POST", path, []byte(body)
		var first pairChoice
		input.CheckCandidate = func(provider schemas.ModelProvider, index int, deployment Deployment) error {
			first.index = index
			return nil
		}
		resolved, err := ResolveRequest(input)
		if err != nil {
			result.err = err.Error()
			return result, err
		}
		result.pairs = append(result.pairs, fmt.Sprintf("%s#%d %s", resolved.Deployment.ID, first.index, resolved.Deployment.DataHandling.StorageLocation))
		for _, choice := range resolved.plan.choices {
			result.pairs = append(result.pairs, describeChoice(choice))
		}
		result.slots, result.order, result.reports = resolved.plan.slots, resolved.plan.order, resolved.plan.reports
		return result, nil
	}
	seen := make(map[string]int)
	for round := range 3000 {
		key := drawer.draw(14)
		request := pick(drawer.random, requests)
		want, err := plan(key, false, request.path, request.body)
		got, _ := plan(key, true, request.path, request.body)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d, %s: the plan of %v is\n%+v\nwant\n%+v", round, request.body, key.available, got, want)
		}
		var missing *customerkey.MissingError
		switch {
		case err == nil:
			seen[fmt.Sprintf("%d pairs", len(got.pairs))]++
			if len(got.reports) > 0 {
				seen["reports"]++
			}
		case errors.As(err, &missing):
			seen["missing keys"]++
		case strings.Contains(err.Error(), "account options"):
			seen["missing options"]++
		default:
			seen[PublicError(err).Code]++
		}
	}
	// The draw reaches each way in which a plan can end.
	for _, want := range []string{"1 pairs", "2 pairs", "3 pairs", "reports", "missing keys", "model_unavailable", "credential_expired", "schedule_denied", "invalid_request", "missing options", "byok_target_unavailable"} {
		if seen[want] == 0 {
			t.Errorf("no key ended a plan with %q: %v", want, seen)
		}
	}
}

// A simulation lists what routing removes until its list is full, and then only counts it, also for
// the credentials that its plan no longer reads.
func TestSimulationsCountTheCredentialsThatTheyDoNotList(t *testing.T) {
	drawer := newKeyDrawer(t)
	for round := range 12 {
		key := drawer.draw(1500)
		var simulations [2]*RoutingSimulation
		for i := range simulations {
			var planned []string
			simulations[i] = SimulateRouting(key.input(i == 1, &planned), RouteResponses, "gpt-5.6-sol", "", "", nil, nil)
		}
		want, got := simulations[0], simulations[1]
		if fmt.Sprint(got.Err) != fmt.Sprint(want.Err) || !slices.Equal(describePairs(got.Pairs), describePairs(want.Pairs)) ||
			!slices.Equal(describeRemovals(got.Removed), describeRemovals(want.Removed)) || got.Truncated != want.Truncated {
			t.Fatalf("round %d: %d pairs, %d listed and %d counted (%v), want %d, %d and %d (%v)", round,
				len(got.Pairs), len(got.Removed), got.Truncated, got.Err, len(want.Pairs), len(want.Removed), want.Truncated, want.Err)
		}
	}
}

// The list of what a key serves names each deployment that some credential of its provider can
// serve by its kind, its account's deployments, its model access and its account options, whether
// it reads every credential or only the first of each class and those whose accounts hold the
// deployment.
func TestServedDeploymentsListWhatSomeCredentialServes(t *testing.T) {
	drawer := newKeyDrawer(t)
	state, now := loadTestCatalog(t), time.Now()
	// A group in model access names the models of its subgroups only because the catalog lists the
	// ancestors of each group that a model names.
	if groups := state.graph.Models["gpt-5.6-sol"].GroupIDs; !slices.Contains(groups, "gpt-5") || !slices.Contains(groups, "gpt") {
		t.Fatalf("gpt-5.6-sol is in %v, want its groups' ancestors too", groups)
	}
	partial, none, limited := 0, 0, 0
	for round := range 300 {
		key := drawer.draw(14)
		want := []string{}
		for id := range state.graph.Deployments {
			serves := false
			for routeID := range state.graph.Deployments[id].Routes {
				route := state.graph.Routes[routeID]
				deployment, ok := state.deploymentFromCompiledAt(id, route, now)
				if !ok {
					continue
				}
				for _, index := range key.available[route.ProviderID] {
					credential := key.credentials[route.ProviderID][index]
					_, holds := credential.places[id]
					missing, _ := deployment.missingOptions(deployment.AppliedOptions(credential.options))
					reaches := deployment.ServesWith(credential.kind != CredentialManaged) && (route.ProviderID != "azure" || holds) && len(missing) == 0
					model := state.graph.Models[deployment.ModelID]
					named := credential.serves == nil || credential.serves(model.AuthorID, model.GroupIDs, deployment.ModelID, id)
					if reaches && !named {
						limited++
					}
					serves = serves || reaches && named
				}
			}
			if serves {
				want = append(want, id)
			}
		}
		slices.Sort(want)
		for _, classes := range []bool{false, true} {
			input := key.input(classes, new([]string))
			got, ok := ServedDeployments(&input, now)
			if !ok || !slices.Equal(got, want) {
				t.Fatalf("round %d, classes %v: the key of %v serves\n%v\nwant\n%v", round, classes, key.available, got, want)
			}
		}
		switch {
		case len(want) == 0:
			none++
		case len(key.available) == 3 && slices.ContainsFunc(want, func(id string) bool { return strings.HasPrefix(id, "azure-") }) && len(want) < len(state.graph.Deployments):
			partial++
		}
	}
	if partial == 0 || none == 0 || limited == 0 {
		t.Fatalf("the draw reached %d keys that serve a part of Azure, %d that serve nothing and %d pairs that a model access removes", partial, none, limited)
	}
}
