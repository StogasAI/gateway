package stogashttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// simulationTaken reports whether the gateway takes a simulation's body. Without a runtime, a valid
// simulation stops when it needs the key's configuration.
func simulationTaken(t *testing.T, body string) bool {
	t.Helper()
	server := &Server{memory: newRequestMemoryAdmission()}
	ctx := newTestRequest(t)
	ctx.memory.release()
	ctx.request.Method = http.MethodPost
	testRequestURI(ctx, policySimulationPath)
	testRequestBody(ctx, body)
	ctx.memory, _ = server.memory.acquire(cap(ctx.body))
	t.Cleanup(ctx.memory.release)
	ctx.credential = &apiCredential{Token: &billing.TokenCredential{}}
	server.simulatePolicy(ctx)
	return testResponse(ctx).Code != http.StatusBadRequest
}

func TestPolicySimulationTakesAModelAndADraft(t *testing.T) {
	for _, test := range []struct {
		name, body string
		valid      bool
	}{
		{"nothing", `{}`, true},
		{"a model", `{"model":"gpt-5.6-sol"}`, true},
		{"a draft", `{"policy":{"scope":"key","id":"key-1","config":{"routing":{"retries":1}}}}`, true},
		{"a draft that empties its policy", `{"policy":{"scope":"organization","id":"org-1","config":null}}`, true},
		{"a model and a draft", `{"model":"group:claude","policy":{"scope":"credential","id":"byok-1","config":{}}}`, true},
		{"a model that is no text", `{"model":5}`, false},
		{"a draft that is no object", `{"policy":"key"}`, false},
		{"a draft of an unknown scope", `{"policy":{"scope":"team","id":"team-1","config":{}}}`, false},
		{"a draft without an ID", `{"policy":{"scope":"key","config":{}}}`, false},
		{"a draft whose ID is too long", `{"policy":{"scope":"key","id":"` + strings.Repeat("k", 65) + `","config":{}}}`, false},
		{"a draft without its config", `{"policy":{"scope":"key","id":"key-1"}}`, false},
		{"a field that a draft lacks", `{"policy":{"scope":"key","id":"key-1","config":{},"name":"Checkout"}}`, false},
		{"a whole request", `{"request":{"model":"gpt-5.6-sol"}}`, false},
		{"a request's settings", `{"model":"gpt-5.6-sol","temperature":0.2}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := simulationTaken(t, test.body); valid != test.valid {
				t.Fatalf("valid = %v", valid)
			}
		})
	}
}
