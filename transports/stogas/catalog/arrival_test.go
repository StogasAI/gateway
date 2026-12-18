package catalog

import (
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

// A simulation runs from a dashboard and not from the client that sends the request: every access
// list admits it, and its conditions read how the simulating request arrived.
func TestASimulationPassesAccessListsAndReadsItsOwnArrival(t *testing.T) {
	loadTestCatalog(t)
	compose := func(document string) *policy.Config {
		t.Helper()
		source, err := policy.CompileSource([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	own := policy.Arrival{Client: policy.Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "US"},
		Transport: policy.TransportE2EE, KeyExchange: policy.KeyExchangeMLKEM1024P384, Authentication: policy.AuthenticationSecret}
	for _, test := range []struct {
		name, document string
		removed        []string
		code           string
		// refused is the error of a request that arrives as the simulation did, where the two differ.
		refused string
	}{
		{name: "lists that refuse the arrival", refused: "country_denied",
			document: `{"rules":{"home":{"when":"provider.id == 'openai'","access":{"countries":{"allow":["eu"]},"transports":{"deny":["e2ee"]},"authentication":{"deny":["secret"]},"keyExchanges":{"allow":["secp384r1"]}}}}}`},
		{name: "a condition that reads the country", code: "model_unavailable",
			document: `{"rules":{"outside":{"when":"!('eu' in request.clientWithin)","routing":{"filter":"provider.id == 'azure'"}}}}`,
			removed:  []string{"filter openai/openai-gpt-5.6-sol#0 @0outside provider.id == 'azure'"}},
		{name: "a filter that reads the connection",
			document: `{"routing":{"filter":"request.transport == 'e2ee' && request.authentication == 'secret'"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RequestInput{Policy: compose(test.document), Arrival: own, AvailableCredentials: map[string][]int{"openai": {0}}}
			simulation := SimulateRouting(input, RouteChat, "openai-gpt-5.6-sol", "", "", nil, nil)
			if got := describeRemovals(simulation.Removed); !slices.Equal(got, test.removed) {
				t.Errorf("removed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.removed, "\n"))
			}
			if code := PublicError(simulation.Err).Code; simulation.Err != nil && code != test.code || simulation.Err == nil && test.code != "" {
				t.Fatalf("error %v, want %q", simulation.Err, test.code)
			}
			if test.refused == "" {
				checkRequestPaths(t, simulation, input, RouteChat, "openai-gpt-5.6-sol", "", "", test.code)
				return
			}
			input.Method, input.Path = "POST", "/v1/chat/completions"
			input.Body = []byte(`{"model":"openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`)
			if _, err := ResolveRequest(input); PublicError(err).Code != test.refused {
				t.Errorf("request error %v, want %q", err, test.refused)
			}
		})
	}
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
