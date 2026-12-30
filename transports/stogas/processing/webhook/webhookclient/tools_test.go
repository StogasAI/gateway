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
	// What nobody knows of a tool can be a credential too, wherever the tool stands.
	got = omit(`[{"type":"as_written","name":"oracle","as_written":{"type":"oracle_1","name":"oracle","key":"new-secret"}},` +
		`{"type":"web_search","as_written":{"proxy_password":"field-secret"}},{"type":"as_written","as_written":{"type":"clock","token":"nameless-secret"}},` +
		`{"type":"namespace","name":"crm","tools":[{"type":"function","name":"look","as_written":{"token":"member-secret"}},{"type":"as_written","as_written":{"type":"clock","key":"nested-secret"}}]}]`)
	if want := `[{"name":"oracle","type":"oracle_1"},{"type":"web_search"},{"type":"clock"},{"name":"crm","tools":[{"name":"look","type":"function"},{"type":"clock"}],"type":"namespace"}]`; got != want {
		t.Fatalf("tools with unknown fields = %s, want %s", got, want)
	}
	for _, unreadable := range []string{`[{"type":"as_written","as_written":"secret"}]`, `[{"type":"namespace","tools":{"token":"secret"}}]`} {
		if got := omit(unreadable); got != "" {
			t.Fatalf("unreadable tools were kept: %s", got)
		}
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
