package stogashttp

import (
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// A key's deployments answer a member's dashboard session and take no input. Without a runtime, a
// valid request stops when it needs the key's configuration.
func TestKeyDeploymentsTakeADashboardSessionAndNoInput(t *testing.T) {
	for _, test := range []struct {
		name, body string
		credential apiCredential
		status     int
	}{
		{"a dashboard session", `{}`, apiCredential{Token: &billing.TokenCredential{}}, http.StatusServiceUnavailable},
		{"a field", `{"model":"gpt-5.6-sol"}`, apiCredential{Token: &billing.TokenCredential{}}, http.StatusBadRequest},
		{"an API key", `{}`, apiCredential{}, http.StatusForbidden},
		{"a workload", `{}`, apiCredential{Token: &billing.TokenCredential{WorkloadIdentityID: "workload"}}, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{memory: newRequestMemoryAdmission()}
			ctx := newTestRequest(t)
			ctx.memory.release()
			ctx.request.Method = http.MethodPost
			testRequestURI(ctx, keyDeploymentsPath)
			testRequestBody(ctx, test.body)
			ctx.memory, _ = server.memory.acquire(cap(ctx.body))
			t.Cleanup(ctx.memory.release)
			ctx.credential = &test.credential
			server.keyDeployments(ctx)
			if status := testResponse(ctx).Code; status != test.status {
				t.Fatalf("status = %d, want %d", status, test.status)
			}
		})
	}
}
