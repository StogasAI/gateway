package billing

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

func entries(t *testing.T, raw string) (sources []PolicyValidationSource) {
	t.Helper()
	if err := setting.Decode([]byte(raw), &sources); err != nil {
		t.Fatalf("%.200s: %v", raw, err)
	}
	return sources
}

// repeated writes the entries of a scope with IDs of their own.
func repeated(scope string, count int) string {
	var all strings.Builder
	for i := range count {
		fmt.Fprintf(&all, `{"scope":%q,"id":"%d","config":null},`, scope, i)
	}
	return all.String()
}

// A check says which policy is wrong and where, by its place in the list that the caller sent. It says what is wrong with
// a readable setting whether or not the caller sends keys, and of an encrypted section only that it is wrong.
func TestPolicyCheckNamesThePolicyAndItsSetting(t *testing.T) {
	const org = "test-organization"
	root := make([]byte, 32)
	rand.Read(root)
	keys, err := customerkey.ParseKeys(map[string]string{"default": base64.RawURLEncoding.EncodeToString(root)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Clear)
	sealed := func(organization, purpose, plaintext string) string {
		return `{"encrypted":` + sealTestEnvelope(t, root, keys["default"].ID(), organization, purpose, plaintext) + `}`
	}
	const (
		key       = `,{"scope":"key","config":null}]`
		private   = "PRIVATE_NAME"
		moved     = "An encrypted value was encrypted for another setting or organization, or changed since"
		hidden    = "An encrypted value does not hold what its setting takes"
		scopes    = `Use "organization" | "folder" | "role" | "member" | "credential" | "key"`
		organized = `[{"scope":"organization","config":null},`
	)
	policyOf := func(config string) string { return `[{"scope":"organization","config":` + config + `}` + key }
	for _, test := range []struct{ name, sources, want string }{
		{"an unknown scope", `[{"scope":"grant","config":null}]`, "0.scope: " + scopes},
		{"the scope of a request", `[{"scope":"request","config":null}]`, "0.scope: " + scopes},
		{"no scope", `[{"config":null}]`, "0.scope: " + scopes},
		{"no policy", `[{"scope":"organization"}` + key, "0.config: Add the policy, or null for an empty one"},
		{"a long ID", organized + `{"scope":"folder","id":"` + strings.Repeat("a", 65) + `","config":null}` + key, "1.id: Use at most 64 bytes"},
		{"two organizations", organized + `{"scope":"organization","id":"b","config":null}` + key, `1.scope: A request has one policy with the scope "organization"`},
		{"five folders", organized + repeated("folder", 5) + key[1:], `5.scope: A request has at most 4 policies with the scope "folder"`},
		{"31 roles", organized + repeated("role", 31) + key[1:], `31.scope: A request has at most 30 policies with the scope "role"`},
		{"one role twice", organized + `{"scope":"role","id":"a","config":null},{"scope":"role","id":"a","config":null}` + key, "2.id: Give each policy of this scope its own ID"},
		{"no organization", `[` + key[1:], `Add the policy with the scope "organization", whose config is null when it is empty`},
		{"no key", `[{"scope":"organization","config":{}}]`, `Add the policy with the scope "key", whose config is null when it is empty`},
		{"nothing", `[]`, `Add the policy with the scope "organization", whose config is null when it is empty`},
		{"no object", policyOf(`"{}"`), "0.config: Use an object"},
		{"a policy out of the order of its chain", `[{"scope":"key","config":{"timeouts":{"totalSeconds":0}}},{"scope":"organization","config":{}}]`, "0.config.timeouts.totalSeconds: Use a whole number from 1 to 3,600"},
		{"a rule", organized + `{"scope":"key","config":{"rules":{"strict":{"when":"provider.id = 'openai'","output":{"maxTokens":1}}}}}]`, "1.config.rules.strict.when, character 13: Use == to compare"},
		{"a pattern", policyOf(`{"redaction":{"customPattern":"("}}`), "0.config.redaction.customPattern: This regular expression does not work in RE2: missing closing )"},
		{"a pattern of a destination", policyOf(`{"export":{"destinations":[{"url":"https://collector.example/","redaction":{"customPattern":"x*"}}]}}`), "0.config.export.destinations.0.redaction.customPattern: This also matches empty text. Make it match at least one character"},
		{"a setting of another scope", organized + `{"scope":"credential","config":{"pacing":{"intervalMilliseconds":50}}}` + key, "1.config: The policy of a credential cannot set routing.sort, routing.affinity, routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds, padding or pacing"},
		{"resources of a member", organized + `{"scope":"member","config":{"rules":{"strict":{"include":["key:01a2c7b0-61f5-73ce-aad4-63ecbf9762e6"],"output":{"maxTokens":1}}}}}` + key, "1.config: The policy of a member cannot use include or exclude, because it covers no other resources"},
		{"a readable setting beside an encrypted section", policyOf(`{"timeouts":{"totalSeconds":0},"redaction":` + sealed(org, "policy/redaction", `{"presets":["email_address"]}`) + `}`), "0.config.timeouts.totalSeconds: Use a whole number from 1 to 3,600"},
		{"a section of another organization", policyOf(`{"redaction":` + sealed("other", "policy/redaction", `{"presets":["email_address"]}`) + `}`), "0.config.redaction: " + moved},
		{"another section's value", policyOf(`{"export":` + sealed(org, "policy/redaction", `{"destinations":[]}`) + `}`), "0.config.export: " + moved},
		{"an encrypted name that no setting has", policyOf(`{"redaction":` + sealed(org, "policy/redaction", `{"presets":["email_address"],"`+private+`":1}`) + `}`), "0.config.redaction: " + hidden},
		{"an encrypted text without a value", policyOf(`{"redaction":{"literals":` + sealed(org, "policy/redaction/literals", `[{"values":[""]}]`) + `}}`), "0.config.redaction: " + hidden},
		{"an encrypted pattern", policyOf(`{"redaction":{"presets":["email_address"],"customPattern":` + sealed(org, "policy/redaction/customPattern", `"`+private+`("`) + `}}`), "0.config.redaction: " + hidden},
		{"a readable pattern beside an encrypted value", policyOf(`{"redaction":{"customPattern":"(","literals":` + sealed(org, "policy/redaction/literals", `[{"values":["a"]}]`) + `}}`), "0.config.redaction.customPattern: This regular expression does not work in RE2: missing closing )"},
		{"a readable service beside an encrypted one", policyOf(`{"screening":{"services":[` + sealed(org, "policy/screening/services", `{"url":"https://check.example/"}`) + `,{"url":"https://b.example/","timeoutSeconds":31}]}}`), "0.config.screening.services.1.timeoutSeconds: Use a whole number from 1 to 30"},
		{"an encrypted section of a rule", organized + `{"scope":"key","config":{"rules":{"night":{"when":"provider.id == 'openai'","screening":` + sealed(org, "policy/screening", `{"services":[{"url":"`+private+`"}]}`) + `}}}}]`, "1.config.rules.night.screening: " + hidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &Service{}
			result, err := s.ValidatePolicySources(entries(t, test.sources), org, keys)
			if _, ok := errors.AsType[*setting.Issue](err); !ok || err.Error() != test.want {
				t.Fatalf("got %+v %v\nwant %s", result, err, test.want)
			}
			if strings.Contains(err.Error(), private) {
				t.Fatal("the answer repeats an encrypted value")
			}
			if s.keyConfigs.bytes != 0 || len(s.keyConfigs.sources) != 0 {
				t.Fatal("the check kept a policy")
			}
		})
	}
}

// The longest chain that a request can have is checked whole, in any order.
func TestPolicyCheckTakesTheLongestChain(t *testing.T) {
	sources := entries(t, `[{"scope":"key","config":{"routing":{"filter":"model.id == 'a'"}}},{"scope":"credential","config":null},{"scope":"member","config":null},`+
		repeated("role", policy.MaxRoleSources)+repeated("folder", policy.MaxFolderSources)+`{"scope":"organization","config":{}}]`)
	if len(sources) != policy.MaxSources {
		t.Fatalf("the longest chain has %d policies, want %d", len(sources), policy.MaxSources)
	}
	result, err := (&Service{}).ValidatePolicySources(sources, "test-organization", nil)
	if err != nil || result.Status != "valid" || result.UncheckedSections == nil || len(result.UncheckedSections) != 0 {
		t.Fatalf("%+v %v", result, err)
	}
	if raw, _ := json.Marshal(result); string(raw) != `{"status":"valid","uncheckedSections":[]}` {
		t.Fatalf("the answer is %s", raw)
	}
}
