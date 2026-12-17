package catalog

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A rule's condition reads how the request arrived, as its record states it, and chooses any
// setting.
func TestConditionsReadHowTheRequestArrived(t *testing.T) {
	loadTestCatalog(t)
	germany := policy.Arrival{Client: policy.Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "DE"},
		Transport: policy.TransportE2EE, KeyExchange: policy.KeyExchangeMLKEM1024P384, Authentication: policy.AuthenticationSecret}
	noCountry := policy.Arrival{Client: policy.Client{Onion: true}, Transport: policy.TransportHTTPS, KeyExchange: policy.KeyExchangeSecP384r1,
		Authentication: policy.AuthenticationDashboard}
	for _, test := range []struct {
		when                   string
		inGermany, inNoCountry bool
	}{
		{"request.clientCountry == 'DE'", true, false},
		{"request.clientCountry == 'unknown'", false, true},
		{"'DE' in request.clientWithin", true, false},
		{"'eu' in request.clientWithin", true, false},
		{"!('eu' in request.clientWithin)", false, true},
		{"'asia' in request.clientWithin", false, false},
		{"'world' in request.clientWithin", true, false},
		{"request.transport == 'e2ee'", true, false},
		{"request.transport != 'e2ee'", false, true},
		{"request.keyExchange == 'mlkem1024-p384'", true, false},
		{"request.keyExchange != 'mlkem1024-p384'", false, true},
		{"request.authentication == 'secret'", true, false},
		{"request.authentication in ['workload', 'dashboard']", false, true},
		// Facts of the arrival, of the body and of the candidate combine.
		{"'eu' in request.clientWithin && request.interface == 'chat_completions' && provider.id == 'openai'", true, false},
		{"'eu' in request.clientWithin && provider.id == 'azure'", false, false},
	} {
		deny := composedPolicy(t, `{"rules":{"arrived":{"when":"`+test.when+`","routing":{"providers":{"deny":["openai"]}}}}}`)
		redact := composedPolicy(t, `{"rules":{"arrived":{"when":"`+test.when+`","plugins":{"redaction":{"literals":[{"values":["PROJECT_ATLAS"]}]}}}}}`)
		for name, sent := range map[string]struct {
			arrival policy.Arrival
			matches bool
		}{"from Germany": {germany, test.inGermany}, "from no country": {noCountry, test.inNoCountry}} {
			send := func(config *policy.Config) (*ResolvedRequest, error) {
				return ResolveRequest(RequestInput{
					Body:   []byte(`{"model":"openai-gpt-5.6-sol","messages":[{"role":"user","content":"status of PROJECT_ATLAS"}]}`),
					Method: "POST", Path: "/v1/chat/completions", Arrival: sent.arrival, Policy: config,
				})
			}
			if _, err := send(deny); sent.matches && PublicError(err).Code != "model_unavailable" || !sent.matches && err != nil {
				t.Errorf("%s %s: %v, want a match: %v", test.when, name, err, sent.matches)
			}
			resolved, err := send(redact)
			if err != nil {
				t.Fatalf("%s %s: %v", test.when, name, err)
			}
			if redacted := resolved.StructuredPIIRedactionSummary() != nil; redacted != sent.matches {
				t.Errorf("%s %s: redacted %v, want %v", test.when, name, redacted, sent.matches)
			}
		}
	}
}

// Only a local gateway takes a connection without TLS, which has no key exchange. A condition on it
// has no answer there, so the request fails as one that no condition may weaken.
func TestAConditionOnAKeyExchangeThatARequestLacksFails(t *testing.T) {
	loadTestCatalog(t)
	for _, when := range []string{"request.keyExchange == 'secp384r1'", "request.keyExchange != 'secp384r1'"} {
		_, err := ResolveRequest(RequestInput{Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions",
			Arrival: policy.Arrival{Transport: policy.TransportHTTPS, Authentication: policy.AuthenticationSecret},
			Policy:  composedPolicy(t, `{"rules":{"classical":{"when":"`+when+`","input":{"asciiOnly":true}}}}`)})
		if PublicError(err).Code != "invalid_request" {
			t.Errorf("%s: %v", when, err)
		}
	}
}

// A rule's access list checks every fact of a real request, and only what a simulation states. A
// simulation names the list and the policy behind each removal, and the facts that its
// expressions read.
func TestASimulationStatesHowItsRequestArrives(t *testing.T) {
	loadTestCatalog(t)
	compose := func(documents ...string) *policy.Config {
		t.Helper()
		sources := make([]policy.ScopedSource, len(documents))
		for index, document := range documents {
			source, err := policy.CompileSource([]byte(document))
			if err != nil {
				t.Fatal(err)
			}
			sources[index] = policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.KeyScope}[index], Value: source}
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	own := policy.Arrival{Client: policy.Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "US"},
		Transport: policy.TransportE2EE, KeyExchange: policy.KeyExchangeMLKEM1024P384, Authentication: policy.AuthenticationSecret}
	home := compose(`{}`, `{"rules":{"home":{"when":"provider.id == 'openai'","access":{"countries":{"allow":["eu"]},"transports":{"allow":["e2ee"]},"authentication":{"deny":["workload"]}}}}}`)
	hybrid := compose(`{"rules":{"hybrid":{"when":"provider.id == 'openai'","access":{"keyExchanges":{"deny":["secp384r1"]}}}}}`)
	// The organization refuses the connection mode and the key refuses the country, so the country's
	// list, which the gateway checks first, names the key's rule.
	both := compose(`{"rules":{"sealed":{"when":"provider.id == 'openai'","access":{"transports":{"allow":["e2ee"]}}}}}`,
		`{"rules":{"home":{"when":"provider.id == 'openai'","access":{"countries":{"allow":["eu"]}}}}}`)
	// Only lists check these facts, and no condition reads them.
	listed := map[string]bool{"authentication": false, "clientCountry": false, "transport": false}
	for _, test := range []struct {
		name    string
		config  *policy.Config
		facts   map[string]string
		removed []string
		// matter holds the facts that can change the result: true for one that an expression reads.
		matter map[string]bool
		code   string
	}{
		{name: "nothing stated passes every list", config: home, matter: listed},
		{name: "a stated country that the list admits", config: home, matter: listed, facts: map[string]string{"clientCountry": "FR"}},
		{name: "a stated country that the list refuses", config: home, matter: listed, facts: map[string]string{"clientCountry": "US"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @1home country_denied"}, code: "country_denied"},
		{name: "no known country", config: home, matter: listed, facts: map[string]string{"clientCountry": "unknown"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @1home country_denied"}, code: "country_denied"},
		{name: "a stated connection mode", config: home, matter: listed, facts: map[string]string{"transport": "https"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @1home transport_denied"}, code: "transport_denied"},
		{name: "a stated key exchange", config: hybrid, matter: map[string]bool{"keyExchange": false}, facts: map[string]string{"keyExchange": "secp384r1"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @0hybrid key_exchange_denied"}, code: "key_exchange_denied"},
		{name: "a stated method", config: home, matter: listed, facts: map[string]string{"authentication": "workload"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @1home authentication_denied"}, code: "authentication_denied"},
		{name: "two lists of two policies", config: both, matter: map[string]bool{"clientCountry": false, "transport": false}, facts: map[string]string{"clientCountry": "US", "transport": "https"},
			removed: []string{"access openai/openai-gpt-5.6-sol#0 @1home country_denied"}, code: "country_denied"},
		{name: "a condition that reads the country", config: compose(`{"rules":{"outside":{"when":"!('eu' in request.clientWithin)","routing":{"filter":"provider.id == 'azure'"}}}}`),
			facts: map[string]string{"clientCountry": "DE"}, matter: map[string]bool{"clientCountry": true}},
		// Without a stated country, conditions read the country of the request that simulates.
		{name: "a condition that reads the simulation's own country", config: compose(`{"rules":{"outside":{"when":"!('eu' in request.clientWithin)","routing":{"filter":"provider.id == 'azure'"}}}}`),
			matter: map[string]bool{"clientCountry": true}, removed: []string{"filter openai/openai-gpt-5.6-sol#0 @0outside provider.id == 'azure'"}, code: "model_unavailable"},
		{name: "conditions that read every fact", matter: map[string]bool{"authentication": true, "clientCountry": true, "keyExchange": true, "transport": true},
			config: compose(`{"rules":{"a":{"when":"request.transport == 'https'","input":{"asciiOnly":true}},"b":{"when":"request.keyExchange == 'secp384r1'","input":{"asciiOnly":true}},
				"c":{"when":"request.authentication == 'workload'","input":{"asciiOnly":true}},"d":{"when":"request.clientCountry == 'US' || 'eu' in request.clientWithin","input":{"asciiOnly":true}}}}`)},
		// A filter reads facts too, and one that no expression reads is not listed.
		{name: "a filter that reads the connection mode", matter: map[string]bool{"transport": true}, config: compose(`{"routing":{"filter":"request.transport == 'e2ee' && request.interface == 'chat_completions'"}}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			arrival, stated, possible := own.Stating(test.facts)
			if !possible {
				t.Fatal("the facts state no request")
			}
			input := RequestInput{Policy: test.config, Arrival: arrival, Stated: stated, AvailableCredentials: map[string][]int{"openai": {0}}}
			simulation := SimulateRouting(input, RouteChat, "openai-gpt-5.6-sol", "", "", nil, nil)
			if got := describeRemovals(simulation.Removed); !slices.Equal(got, test.removed) {
				t.Errorf("removed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.removed, "\n"))
			}
			if !maps.Equal(simulation.Arrival, test.matter) {
				t.Errorf("facts that matter %v, want %v", simulation.Arrival, test.matter)
			}
			if code := PublicError(simulation.Err).Code; simulation.Err != nil && code != test.code || simulation.Err == nil && test.code != "" {
				t.Fatalf("error %v, want %q", simulation.Err, test.code)
			}
			// A request that arrives as stated gets the simulated answer. One that states nothing is a
			// request that every list admits, so only a stated one is sent.
			if len(test.facts) > 0 {
				checkRequestPaths(t, simulation, RequestInput{Policy: test.config, Arrival: admitted(arrival, stated), AvailableCredentials: input.AvailableCredentials},
					RouteChat, "openai-gpt-5.6-sol", "", "", test.code)
			}
		})
	}
}

// admitted gives an arrival that states some facts the rest of a request that the lists of these
// tests admit.
func admitted(arrival policy.Arrival, stated policy.Permission) policy.Arrival {
	if stated&policy.AccessCountries == 0 {
		arrival.Client = policy.Client{Country: "FR"}
	}
	return arrival
}

// A rule's condition reads the kind of key that sends the request, so one policy can treat member
// keys and service keys apart. A request of no known kind fails a condition on it, as one that no
// condition may weaken.
func TestConditionsReadTheKindOfKey(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct {
		when            string
		member, service bool
	}{
		{"request.keyKind == 'service'", false, true},
		{"request.keyKind == 'member'", true, false},
		{"request.keyKind != 'service'", true, false},
		{"request.keyKind == 'service' && provider.id == 'openai'", false, true},
	} {
		deny := composedPolicy(t, `{"rules":{"kind":{"when":"`+test.when+`","routing":{"providers":{"deny":["openai"]}}}}}`)
		for kind, matches := range map[string]bool{policy.KeyKindMember: test.member, policy.KeyKindService: test.service} {
			_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`),
				Method: "POST", Path: "/v1/chat/completions", KeyKind: kind, Policy: deny})
			if matches && PublicError(err).Code != "model_unavailable" || !matches && err != nil {
				t.Errorf("%s with a %s key: %v, want a match: %v", test.when, kind, err, matches)
			}
		}
	}
	withoutKind := composedPolicy(t, `{"rules":{"kind":{"when":"request.keyKind != 'service'","input":{"asciiOnly":true}}}}`)
	if _, err := ResolveRequest(RequestInput{Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions", Policy: withoutKind}); PublicError(err).Code != "invalid_request" {
		t.Errorf("a request without a kind: %v", err)
	}
	if _, err := policy.CompileSource([]byte(`{"rules":{"kind":{"when":"request.keyKind == 'workload'","input":{"asciiOnly":true}}}}`)); err == nil {
		t.Error("a condition compares request.keyKind with a kind that no key has")
	}
}
