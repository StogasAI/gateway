package stogas

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// limitRoute is what the test reads of a route in the embedded catalog: the provider's API there
// and the client APIs that it takes.
type limitRoute struct {
	Interface          string   `json:"interface"`
	AcceptedInterfaces []string `json:"acceptedInterfaces"`
}

// limitDeployment is what the test reads of a deployment in the embedded catalog.
type limitDeployment struct {
	MaxOutputTokens int                   `json:"maxOutputTokens"`
	Routes          map[string]limitRoute `json:"routes"`
}

// embeddedDeployments reads every deployment of the catalog that the gateway embeds, with its
// routes.
func embeddedDeployments(t *testing.T) map[string]limitDeployment {
	t.Helper()
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	deployments := map[string]limitDeployment{}
	for id, record := range records["deployments"] {
		var deployment limitDeployment
		if err := json.Unmarshal(record, &deployment); err != nil {
			t.Fatal(err)
		}
		deployments[id] = deployment
	}
	routes := map[string]limitRoute{}
	for id, record := range records["routes"] {
		var route limitRoute
		if err := json.Unmarshal(record, &route); err != nil {
			t.Fatal(err)
		}
		routes[id] = route
	}
	for _, deployment := range deployments {
		for id := range deployment.Routes {
			deployment.Routes[id] = routes[id]
		}
	}
	return deployments
}

// sentOutputLimits are the values of every field in a provider body whose name holds both "max"
// and "token", at any depth: max_tokens, max_completion_tokens, max_output_tokens, Gemini's
// maxOutputTokens and Bedrock's maxTokens.
func sentOutputLimits(value any, limits *[]float64) {
	switch typed := value.(type) {
	case map[string]any:
		for name, field := range typed {
			lower := strings.ToLower(name)
			if number, ok := field.(float64); ok && strings.Contains(lower, "max") && strings.Contains(lower, "token") {
				*limits = append(*limits, number)
			}
			sentOutputLimits(field, limits)
		}
	case []any:
		for _, item := range typed {
			sentOutputLimits(item, limits)
		}
	}
}

// TestEveryDeploymentTakesEveryOutputLimit sends every deployment of the catalog that the gateway
// embeds, through every interface that its routes accept, output limits of every size: 0, 1, 15,
// its maximum, one above it, and ones above anything a provider takes: 2^31, which overflows an
// int32, and 2^53 + 1, which a float64 cannot hold. An output limit is the most that the client
// allows, so each is served and holds at most the deployment's maximum. A small one reaches the
// provider as given, which refuses one under its own least, and none goes out above the maximum,
// which a provider may refuse. Claude alone answers a limit of 0 with nothing, so only its request
// holds nothing for one. A value that no hold can count with is refused before funds are held, in
// the client's name for the field: a negative one, one that does not fit in an int64, and one that
// is not an integer.
func TestEveryDeploymentTakesEveryOutputLimit(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := embeddedDeployments(t)
	paths := map[string]struct{ path, body, field string }{
		"chat_completions": {"/v1/chat/completions", `{"model":"deployment:%s","messages":[{"role":"user","content":"Say OK."}],%q:%s}`, "max_completion_tokens"},
		"responses":        {"/v1/responses", `{"model":"deployment:%s","input":"Say OK.",%q:%s}`, "max_output_tokens"},
		"messages":         {"/v1/messages", `{"model":"deployment:%s","messages":[{"role":"user","content":"Say OK."}],%q:%s}`, "max_tokens"},
	}
	served := map[string]int{}
	for _, id := range slices.Sorted(maps.Keys(deployments)) {
		deployment := deployments[id]
		var accepted []string
		for _, route := range deployment.Routes {
			for _, name := range route.AcceptedInterfaces {
				if !slices.Contains(accepted, name) {
					accepted = append(accepted, name)
				}
			}
		}
		slices.Sort(accepted)
		for _, name := range accepted {
			request, known := paths[name]
			if !known {
				t.Fatalf("%s accepts the interface %q, which the test does not send", id, name)
			}
			maximum := deployment.MaxOutputTokens
			body := func(limit string) string { return fmt.Sprintf(request.body, id, request.field, limit) }
			// The deployment is reachable when a request at its maximum resolves: a request that
			// the catalog cannot route for other reasons, such as an account option that every
			// request must name, is not this test's subject.
			atMaximum, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: request.path, Body: []byte(body(fmt.Sprint(maximum)))})
			if err != nil {
				continue
			}
			if atMaximum.Deployment.ID != id {
				t.Fatalf("%s %s resolved to %s", id, name, atMaximum.Deployment.ID)
			}
			small := []string{"0", "1", "15"}
			limits := append(slices.Clone(small), fmt.Sprint(maximum), fmt.Sprint(maximum+1), fmt.Sprint(int64(math.MaxInt32)+1), "9007199254740993")
			// A null limit is no limit, which Anthropic's Messages API refuses.
			if name != "messages" {
				limits = append(limits, "null")
			}
			t.Run(id+"/"+name, func(t *testing.T) {
				for _, limit := range limits {
					if err := requestCheckError(t, request.path, body(limit)); err != nil {
						t.Errorf("limit %s: %v", limit, err)
						continue
					}
					sent, _, state := providerBody(t, request.path, body(limit))
					nothing := limit == "0" && state.Resolution.UsesClaudeWire()
					if held := state.Resolution.HeldOutputTokens(); held > maximum || held < 0 || nothing != (held == 0) {
						t.Errorf("limit %s holds %d output tokens, want at most the maximum %d", limit, held, maximum)
					}
					fields := map[string]any{}
					for field, raw := range sent {
						var value any
						if err := json.Unmarshal(raw, &value); err != nil {
							t.Fatal(err)
						}
						fields[field] = value
					}
					var limits []float64
					sentOutputLimits(fields, &limits)
					for _, value := range limits {
						if value > float64(maximum) {
							t.Errorf("limit %s went out as %v, want at most the maximum %d", limit, value, maximum)
						}
					}
					if slices.Contains(small, limit) && (len(limits) == 0 || slices.ContainsFunc(limits, func(value float64) bool { return fmt.Sprint(value) != limit })) {
						t.Errorf("limit %s went out as %v, want it as given", limit, limits)
					}
				}
				refusals := map[string]string{
					"-1":                     request.field + " cannot be negative",
					"9223372036854775808":    request.field + " must be at most 9223372036854775807",
					"100000000000000000000":  request.field + " must be at most 9223372036854775807",
					"-100000000000000000000": request.field + " cannot be negative",
				}
				for limit, kind := range map[string]string{"1.5": "a decimal number", "64.0": "a decimal number", "1e3": "a decimal number", `"64"`: "a string", "true": "a boolean"} {
					refusals[limit] = "Invalid type for '" + request.field + "': expected an integer, but got " + kind + " instead."
				}
				// The Messages route checks the shape of a body as Anthropic's API does, in its words.
				if name == "messages" {
					refusals["null"] = "max_tokens: Field required"
					refusals["9223372036854775808"] = "max_tokens: Input should be less than or equal to 9223372036854775807"
					refusals["100000000000000000000"] = refusals["9223372036854775808"]
					refusals["-100000000000000000000"] = "max_tokens: Input should be greater than or equal to -9223372036854775808"
					for _, limit := range []string{"1.5", "64.0", "1e3", `"64"`, "true"} {
						refusals[limit] = "max_tokens: Input should be a valid integer"
					}
				}
				for limit, want := range refusals {
					if err := requestCheckError(t, request.path, body(limit)); err == nil || err.Error() != want {
						t.Errorf("limit %s: got %v, want %q", limit, err, want)
					}
				}
			})
			served[strings.SplitN(id, "-", 2)[0]]++
		}
	}
	// Every provider of the catalog is covered, so a provider whose requests stop resolving fails
	// the test instead of leaving it.
	for _, provider := range []string{"anthropic", "aws", "azure", "chutes", "google", "openai"} {
		// The prefix of Google Cloud's deployment IDs is not its provider ID.
		if id := map[string]string{"google": "google-cloud"}[provider]; !catalogtest.FallbackServes(t, cmp.Or(id, provider)) {
			continue
		}
		if served[provider] == 0 {
			t.Errorf("no %s deployment took a request at its maximum", provider)
		}
	}
}
