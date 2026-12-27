package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// planPolicies are the chains that BenchmarkPlan measures: what a new organization has, a chain
// with an ordinary policy at each kind of place, and the longest chain of saved policies.
func planPolicies(tb testing.TB) map[string]*policy.Config {
	tb.Helper()
	// The default rules that new organizations get.
	const defaults = `"default_caching":{"mode":"default","plugins":{"promptCaching":"5m"}},
		"default_extraction":{"mode":"default","plugins":{"textExtraction":{"text":"auto","office":"auto","pdf":"auto"}}},
		"default_order":{"mode":"default","routing":{"sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}`
	compose := func(scopes []policy.Scope, documents ...string) *policy.Config {
		sources := make([]policy.ScopedSource, len(documents))
		for i, document := range documents {
			source, err := policy.CompileSource([]byte(document))
			if err != nil {
				tb.Fatal(err)
			}
			sources[i] = policy.ScopedSource{Scope: scopes[i], ID: fmt.Sprint(i), Value: source}
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			tb.Fatal(err)
		}
		return config
	}
	// Lists of every kind of record that leave each deployment, so that a request reaches as many as
	// without them.
	const allowed = `"allow":["author:anthropic","author:openai","provider:chutes","provider:azure","provider:aws","provider:google-cloud","group:claude provider:aws"]`
	organization := `{"routing":{"deployments":{` + allowed + `,"deny":["group:blocked"]},"filter":"deployment.dataHandling.trainingUse == false && deployment.dataHandling.retentionDays <= 30"},
		"rules":{` + defaults + `,"long":{"when":"request.estimatedTextTokens > 200000","mode":"default","timeouts":{"outputIdleSeconds":120}},
		"tools":{"when":"request.clientTools.exists(tool, tool.startsWith('deploy'))","routing":{"filter":"author.id == 'anthropic'"}}}}`
	folder := `{"routing":{"deployments":{"deny":["blocked","openai/blocked"]},"filter":"provider.id != 'chutes' || deployment.dataHandling.teeVerified == true"},"limits":{"claude":{"usd":"100","when":"author.id == 'anthropic'"}}}`
	role := func(i int) string {
		return fmt.Sprintf(`{"routing":{"deployments":{`+allowed+`,"deny":["blocked-%d"]},"filter":"model.id != 'blocked-%d' && deployment.contextWindowTokens >= %d"},"rules":{"own":{"when":"credential.kind == 'stored' && provider.id == 'openai'","timeouts":{"outputIdleSeconds":%d}}}}`, i, i, 1000+i, 60+i)
	}
	key := `{"routing":{"filter":"deployment.dataHandling.trainingUse == false"},"limits":{"daily":{"usd":"50","per":{"count":1,"unit":"day","timeZone":"UTC"}}}}`
	scopes, long := []policy.Scope{policy.OrganizationScope, policy.FolderScope}, []string{organization, folder}
	for i := range policy.MaxRoleSources {
		scopes, long = append(scopes, policy.RoleScope), append(long, role(i))
	}
	return map[string]*policy.Config{
		"default": compose([]policy.Scope{policy.OrganizationScope}, `{"rules":{`+defaults+`}}`),
		"chain":   compose([]policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.RoleScope, policy.MemberScope, policy.KeyScope}, organization, folder, role(0), role(1), key),
		"longest": compose(append(scopes, policy.MemberScope, policy.KeyScope), append(long, role(40), key)...),
	}
}

// BenchmarkPlan plans requests on the catalog that gateways serve: one that names a model, as most
// do, and ones that leave the choice among many to the policies.
func BenchmarkPlan(b *testing.B) {
	useFallback(b)
	policies := planPolicies(b)
	available := map[string][]int{"anthropic": {0}, "aws": {0}, "azure": {0}, "chutes": {0}, "google-cloud": {0}, "openai": {0}}
	for _, target := range []struct{ name, model string }{
		{"model", "claude-opus-5.6"}, {"group", "group:claude"}, {"provider", "provider:openai"}, {"anything", ""},
	} {
		for _, name := range slices.Sorted(maps.Keys(policies)) {
			b.Run(target.name+"/"+name, func(b *testing.B) {
				body := map[string]any{"messages": []map[string]string{{"role": "user", "content": "hello"}}, "max_completion_tokens": 100}
				if target.model != "" {
					body["model"] = target.model
				}
				raw, err := json.Marshal(body)
				if err != nil {
					b.Fatal(err)
				}
				input := RequestInput{Body: raw, Method: "POST", Path: "/v1/chat/completions", Policy: policies[name], AvailableCredentials: available,
					OrderSeed: func(bool) uint64 { return 1 }}
				b.ReportAllocs()
				for b.Loop() {
					if _, err := ResolveRequest(input); err != nil {
						var public APIError
						errors.As(err, &public)
						b.Fatalf("%v %v", public, err)
					}
				}
			})
		}
	}
}
