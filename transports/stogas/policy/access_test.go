package policy

import (
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/location"
)

// The tests of each access list ask about that list alone.

func (c *Config) ClientRefusal(client Client) Refusal {
	_, refusal := c.Refuses(Arrival{Client: client}, permissionNetworks|permissionCountries)
	return refusal
}

func (c *Config) TransportDenied(transport string) bool {
	return c.refusesOne(Arrival{Transport: transport}, permissionTransports)
}

func (c *Config) KeyExchangeDenied(keyExchange string) bool {
	return c.refusesOne(Arrival{KeyExchange: keyExchange}, permissionKeyExchanges)
}

func (c *Config) AuthenticationDenied(authentication string) bool {
	return c.refusesOne(Arrival{Authentication: authentication}, permissionAuthentication)
}

func (c *Config) WorkloadIssuerDenied(issuer string) bool {
	return c.refusesOne(Arrival{Authentication: AuthenticationWorkload, WorkloadIssuer: issuer}, permissionWorkloadIssuers)
}

func (c *Config) refusesOne(arrival Arrival, list Permission) bool {
	refused, _ := c.Refuses(arrival, list)
	return refused == list
}

// A condition on how a request arrives takes the names that access lists and records use, so a
// misspelled one never makes a rule that always or never applies. No record holds the client's
// address or the workload's issuer, so no expression reads them.
func TestConditionsNameArrivalsAsAccessListsDo(t *testing.T) {
	for source, message := range map[string]string{
		`request.clientCountry == 'DE'`:                                    "",
		`request.clientCountry != 'unknown'`:                               "",
		`request.clientCountry in ['AQ', 'XK']`:                            "",
		`'DE' in request.clientWithin`:                                     "",
		`!('eu' in request.clientWithin)`:                                  "",
		`request.clientWithin.exists(place, place == 'unknown')`:           "",
		`request.transport == 'attested_tls'`:                              "",
		`request.keyExchange in ['secp384r1', 'mlkem1024-p384']`:           "",
		`request.authentication == 'dashboard'`:                            "",
		`request.clientCountry == 'de'`:                                    "request.clientCountry cannot be 'de'; use 'DE'",
		`request.clientCountry == 'eu'`:                                    "request.clientCountry cannot be 'eu'; use an uppercase ISO country code",
		`request.clientCountry == 'US-CA'`:                                 "request.clientCountry cannot be 'US-CA'",
		`'EU' in request.clientWithin`:                                     "request.clientWithin cannot be 'EU'; use 'eu'",
		`'de' in request.clientWithin`:                                     "request.clientWithin cannot be 'de'; use 'DE'",
		`'emea' in request.clientWithin`:                                   "request.clientWithin cannot be 'emea'; use a country or a region of the catalog",
		`request.transport == 'tls'`:                                       "request.transport cannot be 'tls'",
		`request.keyExchange == 'x25519'`:                                  "request.keyExchange cannot be 'x25519'",
		`request.authentication == 'api_key'`:                              "request.authentication cannot be 'api_key'",
		`request.clientAddress == '203.0.113.5'`:                           "clientAddress",
		`request.networks.exists(network, network == '203.0.113.0')`:       "networks",
		`request.workloadIssuer == 'https://gitlab.example.com'`:           "workloadIssuer",
		`request.clientWithin == 'eu'`:                                     "no matching overload",
		`request.metadata['plan'] == 'free' && request.store`:              "metadata",
		`request.headers['x-plan'] == 'free' || request.storedInput`:       "headers",
		`request.keyExchange.startsWith('secp') && request.systemMessages`: "",
	} {
		_, err := CompileCEL(source)
		if message == "" && err != nil || message != "" && (err == nil || !strings.Contains(err.Error(), message)) {
			t.Errorf("%s: %v, want %q", source, err, message)
		}
	}
}

// A condition on a region and an access list of that region agree on every client, so moving a
// requirement between a rule's condition and its list never changes whom it covers.
func TestAClientIsWithinExactlyTheRegionsWhoseListsAdmitIt(t *testing.T) {
	countries := append(slices.Sorted(maps.Keys(catalogCountries)), "")
	for region := range regionCountries {
		config := ruleSource(t, `{"access":{"countries":{"allow":["`+region+`"]}}}`).Config
		for _, country := range countries {
			client := Client{Country: country}
			if within, admitted := slices.Contains(client.Within(), region), config.ClientRefusal(client) == Admitted; within != admitted {
				t.Errorf("%q within %s: %v, admitted: %v", country, region, within, admitted)
			}
		}
	}
	for _, country := range countries {
		client := Client{Address: netip.MustParseAddr("203.0.113.5"), Country: country}
		within := client.Within()
		if !slices.Contains(within, client.RecordedCountry()) || !slices.IsSorted(within) || len(slices.Compact(slices.Clone(within))) != len(within) {
			t.Errorf("%q is within %q", country, within)
		}
		for _, place := range within {
			if !ValidFieldValue("request.clientWithin", place) {
				t.Errorf("%q is within %s, which no condition can name", country, place)
			}
		}
	}
	for name, client := range map[string]Client{"onion": {Onion: true}, "an address in no country": {Address: netip.MustParseAddr("10.0.0.1")}, "a country that the catalog lacks": {Country: "ZZ"}} {
		if within := client.Within(); client.RecordedCountry() != location.Unknown || !slices.Equal(within, []string{location.Unknown}) {
			t.Errorf("%s: recorded %s, within %q", name, client.RecordedCountry(), within)
		}
	}
}

func TestAnArrivalStatesOnlyWhatOneRequestCanHave(t *testing.T) {
	own := Arrival{Client: Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "US"}, Transport: TransportE2EE, KeyExchange: KeyExchangeMLKEM1024P384, Authentication: AuthenticationSecret}
	for _, test := range []struct {
		name  string
		facts map[string]string
		want  Arrival
		lists Permission
		bad   bool
	}{
		{name: "nothing", want: own},
		{name: "a country replaces the client", facts: map[string]string{"clientCountry": "DE"},
			want: Arrival{Client: Client{Country: "DE"}, Transport: own.Transport, KeyExchange: own.KeyExchange, Authentication: own.Authentication}, lists: AccessCountries},
		{name: "no known country", facts: map[string]string{"clientCountry": "unknown"},
			want: Arrival{Transport: own.Transport, KeyExchange: own.KeyExchange, Authentication: own.Authentication}, lists: AccessCountries},
		{name: "a method", facts: map[string]string{"authentication": "workload"},
			want: Arrival{Client: own.Client, Transport: own.Transport, KeyExchange: own.KeyExchange, Authentication: AuthenticationWorkload}, lists: AccessAuthentication},
		{name: "the mode that the request has", facts: map[string]string{"transport": "e2ee"}, want: own, lists: AccessTransports},
		{name: "a mode brings a key exchange of its own", facts: map[string]string{"transport": "https"},
			want: Arrival{Client: own.Client, Transport: TransportHTTPS, KeyExchange: KeyExchangeX25519MLKEM768, Authentication: own.Authentication}, lists: AccessTransports},
		{name: "a key exchange brings a mode", facts: map[string]string{"keyExchange": "secp384r1"},
			want: Arrival{Client: own.Client, Transport: TransportHTTPS, KeyExchange: KeyExchangeSecP384r1, Authentication: own.Authentication}, lists: AccessKeyExchanges},
		{name: "another key exchange of the same mode", facts: map[string]string{"keyExchange": KeyExchangeMLKEM1024P384FrodoKEM1344X448},
			want: Arrival{Client: own.Client, Transport: TransportE2EE, KeyExchange: KeyExchangeMLKEM1024P384FrodoKEM1344X448, Authentication: own.Authentication}, lists: AccessKeyExchanges},
		{name: "everything", facts: map[string]string{"authentication": "dashboard", "clientCountry": "JP", "keyExchange": "secp384r1mlkem1024", "transport": "attested_tls"},
			want:  Arrival{Client: Client{Country: "JP"}, Transport: TransportAttestedTLS, KeyExchange: KeyExchangeSecP384r1MLKEM1024, Authentication: AuthenticationDashboard},
			lists: AccessAuthentication | AccessCountries | AccessKeyExchanges | AccessTransports},
		{name: "a mode and a key exchange that no request has together", facts: map[string]string{"keyExchange": "mlkem1024-p384", "transport": "https"}, bad: true},
		{name: "attested TLS without its key exchange", facts: map[string]string{"keyExchange": "x25519mlkem768", "transport": "attested_tls"}, bad: true},
		{name: "a region", facts: map[string]string{"clientCountry": "eu"}, bad: true},
		{name: "the list of places", facts: map[string]string{"clientWithin": "eu"}, bad: true},
		{name: "an empty value", facts: map[string]string{"transport": ""}, bad: true},
		{name: "a field that is no fact of an arrival", facts: map[string]string{"interface": "responses"}, bad: true},
		{name: "a network", facts: map[string]string{"network": "203.0.113.0/24"}, bad: true},
	} {
		arrival, lists, possible := own.Stating(test.facts)
		if possible == test.bad || possible && (arrival != test.want || lists != test.lists) {
			t.Errorf("%s: %+v, lists %b, %v", test.name, arrival, lists, possible)
		}
	}
	// Each key exchange that a list can name belongs to a connection mode, or stating it would
	// find none.
	for _, keyExchange := range keyExchanges {
		arrival, _, possible := Arrival{}.Stating(map[string]string{"keyExchange": keyExchange})
		if !possible || arrival.Transport == "" {
			t.Errorf("no connection mode has %s", keyExchange)
		}
	}
}

// The origin of a refusal is a policy that sets the list which the error names, also when a
// broader policy refuses the same request with another list.
func TestRefusalOriginSetsTheListThatTheErrorNames(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, `{"access":{"transports":{"allow":["e2ee"]}}}`)},
		{Scope: FolderScope, Value: ruleSource(t, `{"access":{"countries":{"deny":["asia"]}}}`)},
		{Scope: KeyScope, Value: ruleSource(t, `{"access":{"countries":{"deny":["JP"]}}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		arrival Arrival
		lists   Permission
		list    Permission
		source  int
	}{
		{"two lists of two policies", Arrival{Client: Client{Country: "JP"}, Transport: TransportHTTPS}, AccessLists, AccessCountries, 1},
		{"the list that remains", Arrival{Client: Client{Country: "JP"}, Transport: TransportHTTPS}, AccessTransports, AccessTransports, 0},
		{"an admitted request", Arrival{Client: Client{Country: "DE"}, Transport: TransportE2EE}, AccessLists, 0, -1},
		{"lists that nobody asked about", Arrival{Client: Client{Country: "JP"}, Transport: TransportHTTPS}, AccessNetworks | AccessAuthentication, 0, -1},
	} {
		list, _ := config.Refuses(test.arrival, test.lists)
		origin, found := config.RefusalOrigin(test.arrival, test.lists)
		if list != test.list || found != (test.source >= 0) || found && origin.Source != test.source {
			t.Errorf("%s: list %b, origin %+v, %v", test.name, list, origin, found)
		}
	}
}

// Every candidate of a request arrived the same way, so a condition on the arrival runs once.
func TestConditionsOnTheArrivalRunOnceForARequest(t *testing.T) {
	values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
		"request.authentication": {Type: "string", String: AuthenticationSecret}, "request.clientCountry": {Type: "string", String: "DE"},
		"request.clientWithin": {Type: "string_list", Strings: Client{Country: "DE"}.Within()},
		"request.keyExchange":  {Type: "string", String: KeyExchangeSecP384r1}, "request.transport": {Type: "string", String: TransportHTTPS},
		"request.bodyBytes": {Type: "integer", Integer: big.NewInt(64)}, "provider.id": {Type: "string", String: "openai"},
	}}
	for source, shared := range map[string]bool{
		`'eu' in request.clientWithin && request.transport == 'https'`:                             true,
		`request.clientCountry == 'DE' && request.keyExchange == 'secp384r1'`:                      true,
		`request.authentication == 'secret' && request.bodyBytes < 100`:                            true,
		`request.clientWithin.exists(place, place == 'europe') && provider.id in ['openai','aws']`: false,
	} {
		condition, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		if condition.shared != shared {
			t.Errorf("%s: shared = %v", source, condition.shared)
		}
		if known, matched, _, err := condition.Evaluate(values, time.Time{}); err != nil || !known || !matched {
			t.Errorf("%s: known %v, matched %v, %v", source, known, matched, err)
		}
	}
}
