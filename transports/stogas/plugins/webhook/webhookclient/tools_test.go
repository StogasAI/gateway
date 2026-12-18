package webhookclient

import (
	"encoding/json"
	"strings"
	"testing"
)

// A container's domain secrets reach the provider but never a receiver, and neither do the
// credentials of tools that the gateway cannot read.
func TestToolCredentialsAreOmitted(t *testing.T) {
	omit := func(tools string) string {
		request := map[string]json.RawMessage{"tools": json.RawMessage(tools), "input": json.RawMessage(`"hi"`)}
		OmitToolCredentials(request)
		if string(request["input"]) != `"hi"` {
			t.Fatalf("input changed: %s", request["input"])
		}
		return string(request["tools"])
	}
	got := omit(`[{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"],"domain_secrets":[{"domain":"example.com","name":"TOKEN","value":"code-secret"},null]}}},` +
		`{"type":"shell","environment":{"type":"container_auto","network_policy":{"type":"allowlist","allowed_domains":["example.com"],"domain_secrets":[{"domain":"example.com","name":"TOKEN","value":"shell-secret"}]}}},` +
		`{"type":"code_interpreter","container":"cntr_1"},{"type":"shell","environment":{"type":"local"}}]`)
	if strings.Contains(got, "-secret") || strings.Count(got, `"value":"[omitted]"`) != 2 || !strings.Contains(got, `"container":"cntr_1"`) {
		t.Fatalf("container tools = %s", got)
	}
	if plain := `[{"type":"function","name":"lookup"}]`; omit(plain) != plain {
		t.Fatalf("tools without credentials changed: %s", omit(plain))
	}
	if got := omit(`{"type":"mcp","authorization":"token-secret"}`); got != "" {
		t.Fatalf("unreadable tools were kept: %s", got)
	}
	request := map[string]json.RawMessage{"input": json.RawMessage(`"hi"`)}
	OmitToolCredentials(request)
	if len(request) != 1 {
		t.Fatalf("a request without tools got %v", request)
	}
}
