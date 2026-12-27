package stogashttp

import (
	"net/http"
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

func TestPolicySimulationTakesARequestWithoutItsPrompt(t *testing.T) {
	for _, test := range []struct {
		name, body string
		valid      bool
	}{
		{"no request", `{"interface":"responses"}`, true},
		{"a null request", `{"interface":"messages","request":null}`, true},
		{"settings and tools", `{"interface":"responses","request":{"model":"gpt-5.6-sol","temperature":0.2,"tools":[{"type":"web_search"}]}}`, true},
		{"input", `{"interface":"responses","request":{"input":"hi"}}`, false},
		{"instructions", `{"interface":"responses","request":{"instructions":"Be brief."}}`, false},
		{"messages of Chat Completions", `{"interface":"chat_completions","request":{"messages":[]}}`, false},
		{"messages of Messages", `{"interface":"messages","request":{"messages":[]}}`, false},
		{"a system prompt", `{"interface":"messages","request":{"system":"Be brief."}}`, false},
		{"encryption keys", `{"interface":"responses","request":{"encryption_keys":{}}}`, false},
		{"a request that is no object", `{"interface":"responses","request":"hi"}`, false},
		{"a setting beside the request", `{"interface":"responses","model":"gpt-5.6-sol"}`, false},
		{"another interface", `{"interface":"embeddings","request":{}}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := simulationTaken(t, test.body); valid != test.valid {
				t.Fatalf("valid = %v", valid)
			}
		})
	}
}
