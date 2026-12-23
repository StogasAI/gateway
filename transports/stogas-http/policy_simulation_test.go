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

func TestPolicySimulationTakesToolTypesAlone(t *testing.T) {
	for _, test := range []struct {
		name, body string
		valid      bool
	}{
		{"types and an allowed_tools choice", `{"interface":"responses","tools":["function","web_search_20250305"],"toolChoice":{"type":"allowed_tools","tools":[{"type":"function"}]}}`, true},
		{"allowed_tools with its mode", `{"interface":"responses","tools":["function"],"toolChoice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function"}]}}`, true},
		{"a mode", `{"interface":"responses","tools":["mcp"],"toolChoice":"none"}`, true},
		{"Chat Completions", `{"interface":"chat_completions","tools":["web_search"]}`, false},
		{"an empty type", `{"interface":"responses","tools":[""]}`, false},
		{"a tool definition", `{"interface":"responses","tools":[{"type":"web_search"}]}`, false},
		{"a function name", `{"interface":"responses","toolChoice":{"type":"function","name":"lookup"}}`, false},
		{"tools outside allowed_tools", `{"interface":"responses","toolChoice":{"type":"auto","tools":[]}}`, false},
		{"a mode outside allowed_tools", `{"interface":"responses","toolChoice":{"type":"function","mode":"required"}}`, false},
		{"a mode that is no text", `{"interface":"responses","toolChoice":{"type":"allowed_tools","mode":["auto"],"tools":[{"type":"function"}]}}`, false},
		{"null", `{"interface":"responses","toolChoice":null}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := simulationTaken(t, test.body); valid != test.valid {
				t.Fatalf("valid = %v", valid)
			}
		})
	}
}
