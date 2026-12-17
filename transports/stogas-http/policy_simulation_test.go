package stogashttp

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/policy"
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
		{"a mode", `{"interface":"responses","tools":["mcp"],"toolChoice":"none"}`, true},
		{"Chat Completions", `{"interface":"chat_completions","tools":["web_search"]}`, false},
		{"an empty type", `{"interface":"responses","tools":[""]}`, false},
		{"a tool definition", `{"interface":"responses","tools":[{"type":"web_search"}]}`, false},
		{"a function name", `{"interface":"responses","toolChoice":{"type":"function","name":"lookup"}}`, false},
		{"tools outside allowed_tools", `{"interface":"responses","toolChoice":{"type":"auto","tools":[]}}`, false},
		{"null", `{"interface":"responses","toolChoice":null}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := simulationTaken(t, test.body); valid != test.valid {
				t.Fatalf("valid = %v", valid)
			}
		})
	}
}

// A simulation states only facts that one request can have, by the names that records use.
func TestPolicySimulationTakesOnlyPossibleArrivals(t *testing.T) {
	for _, test := range []struct {
		name, arrival string
		valid         bool
	}{
		{"nothing", `{}`, true},
		{"a country", `{"clientCountry":"DE"}`, true},
		{"no known country", `{"clientCountry":"unknown"}`, true},
		{"a connection mode alone", `{"transport":"attested_tls"}`, true},
		{"every fact", `{"authentication":"workload","clientCountry":"JP","keyExchange":"mlkem1024-p384-frodokem-1344-x448","transport":"e2ee"}`, true},
		{"a region", `{"clientCountry":"eu"}`, false},
		{"another letter case", `{"clientCountry":"de"}`, false},
		{"a mode and a key exchange that no request has together", `{"keyExchange":"mlkem1024-p384","transport":"https"}`, false},
		{"an unknown fact", `{"network":"203.0.113.0/24"}`, false},
		{"another field of requests", `{"interface":"responses"}`, false},
		{"a number", `{"clientCountry":49}`, false},
		{"null, as every absent field", `null`, true},
		{"a list", `["DE"]`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := simulationTaken(t, `{"interface":"responses","arrival":`+test.arrival+`}`); valid != test.valid {
				t.Fatalf("valid = %v", valid)
			}
		})
	}
}

// The gateway's listeners and its policies agree on the key exchanges that each connection mode
// can have, so a simulation can state every request that arrives.
func TestASimulationCanStateEveryConnection(t *testing.T) {
	states := func(transport, keyExchange string) {
		t.Helper()
		if _, _, possible := (policy.Arrival{}).Stating(map[string]string{"transport": transport, "keyExchange": keyExchange}); !possible {
			t.Errorf("no simulation states %q over %s", keyExchange, transport)
		}
	}
	for _, curve := range (&Server{}).ordinaryTLSConfig().CurvePreferences {
		states(policy.TransportHTTPS, tlsKeyExchanges[curve])
	}
	states(policy.TransportAttestedTLS, tlsKeyExchanges[tls.SecP384r1MLKEM1024])
	for _, setup := range []byte{channel.KeyExchangeMLKEM1024P384, channel.KeyExchangeMLKEM1024P384FrodoKEM1344X448} {
		states(policy.TransportE2EE, (&requestContext{encrypted: true, sessionKeyExchange: setup}).keyExchange())
	}
}
