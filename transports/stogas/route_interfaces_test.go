package stogas

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A route's acceptedInterfaces is a promise to clients, policies and the website. Each route of
// the catalog takes a plain request on every interface that it lists, for a model that it serves,
// and the provider gets a body of the route's own API.
func TestEveryRouteServesEachInterfaceItAccepts(t *testing.T) {
	var routes map[string]struct {
		Interface          string   `json:"interface"`
		AcceptedInterfaces []string `json:"acceptedInterfaces"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatal(err)
	}
	var deployments map[string]struct {
		Routes map[string]json.RawMessage `json:"routes"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatal(err)
	}
	requests := map[string]struct{ path, body string }{
		"chat_completions": {"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		"responses":        {"/v1/responses", `"input":"hi"`},
		"messages":         {"/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`},
	}
	// The field that only a body of the provider's API holds.
	wireField := map[string]string{
		"chat_completions": "messages",
		"responses":        "input",
		"messages":         "max_tokens",
		"generate_content": "contents",
	}
	for _, routeID := range slices.Sorted(mapKeys(routes)) {
		route := routes[routeID]
		for _, accepted := range route.AcceptedInterfaces {
			t.Run(routeID+"/"+accepted, func(t *testing.T) {
				served := 0
				var refusal error
				for _, deploymentID := range slices.Sorted(mapKeys(deployments)) {
					deployment := deployments[deploymentID]
					if _, ok := deployment.Routes[routeID]; !ok {
						continue
					}
					request := requests[accepted]
					body := fmt.Sprintf(`{"model":"route:%s %s",%s}`, routeID, deploymentID, request.body)
					resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: request.path, Body: []byte(body)})
					if err != nil {
						refusal = err
						continue
					}
					served++
					if resolution.Deployment.RouteID != routeID {
						t.Fatalf("%s resolved route %s", deploymentID, resolution.Deployment.RouteID)
					}
					state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
					if err := state.Adapter.ValidateRequest(state); err != nil {
						t.Fatalf("%s: %v", deploymentID, err)
					}
					if err := state.Adapter.SanitizeRequest(state); err != nil {
						t.Fatalf("%s: %v", deploymentID, err)
					}
					ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
					call, err := resolution.ToBifrost(ctx)
					if err != nil {
						t.Fatalf("%s: %v", deploymentID, err)
					}
					if err := PrepareProviderRequest(ctx, state, call); err != nil {
						t.Fatalf("%s: %v", deploymentID, err)
					}
					var getter providerutils.RequestBodyGetter = call.ChatRequest
					if call.ResponsesRequest != nil {
						getter = call.ResponsesRequest
					}
					var wire map[string]json.RawMessage
					if err := json.Unmarshal(preparedProviderBody(t, ctx, getter), &wire); err != nil {
						t.Fatal(err)
					}
					if _, ok := wire[wireField[route.Interface]]; !ok {
						t.Fatalf("%s: the provider's body has no %s: %s", deploymentID, wireField[route.Interface], slices.Sorted(mapKeys(wire)))
					}
					break
				}
				if served == 0 {
					t.Fatalf("no deployment of route %s takes a plain request on %s: %v", routeID, accepted, refusal)
				}
			})
		}
	}
}

func mapKeys[V any](values map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for key := range values {
			if !yield(key) {
				return
			}
		}
	}
}
