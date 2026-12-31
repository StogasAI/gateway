package stogashttp

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// The answer to a check names the field of its request that is wrong, as every other error does.
func TestPolicyCheckNamesTheFieldOfItsRequest(t *testing.T) {
	for _, test := range []struct{ body, param, instead string }{
		{`{}`, "policySources", "List the policies of the organization and of a key, and each other one that applies"},
		{`{"policies":[]}`, "policies", `Unknown setting "policies". Use "policySources" | "encryption_keys"`},
		{`{"policySources":[],"model":"gpt-5"}`, "model", `Unknown setting "model". Use "policySources" | "encryption_keys"`},
		{`{"policySources":{}}`, "policySources", "Use a list"},
		{`{"policySources":[]}`, "policySources", `Add the policy with the scope "organization", whose config is null when it is empty`},
		{`{"policySources":[{"scope":"organization","config":null},{"scope":"key","source":{}}]}`, "policySources[1].source", `Unknown setting "source". Use "scope" | "id" | "config"`},
		{`{"policySources":[{"scope":1,"config":null}]}`, "policySources[0].scope", "Use a string"},
		{`{"policySources":[{"scope":"organization","config":{"redaction":{"presets":["email_address","email_adress"]}}},{"scope":"key","config":null}]}`, "policySources[0].config.redaction.presets[1]",
			`Use "email_address" | "phone_number" | "social_security_number" | "credit_card_number" | "ip_address" | "api_keys_and_secrets" | "bank_identifiers" | "national_identifiers" | "health_identifiers" | "hidden_characters"`},
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(test.body), &fields); err != nil {
			t.Fatal(err)
		}
		sources, err := policiesToCheck(fields)
		if err == nil {
			_, err = (&billing.Service{}).ValidatePolicySources(sources, "organization", nil)
			err = setting.Within(policySources, err)
		}
		ctx := newTestRequest(t)
		(&Server{}).writePolicyCheckError(ctx, err)
		response := testResponse(ctx)
		var answer struct {
			Error struct{ Code, Type, Message, Param string }
		}
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		want := struct{ Code, Type, Message, Param string }{"invalid_policy", "invalid_request_error", "Invalid '" + test.param + "': " + test.instead + ".", test.param}
		if response.Code != http.StatusBadRequest || answer.Error != want {
			t.Errorf("%s: %d %+v, want %+v", test.body, response.Code, answer.Error, want)
		}
	}
}
