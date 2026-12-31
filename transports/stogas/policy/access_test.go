package policy

import (
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/location"
)

// The tests of each access list ask about that list alone.

func (c *Config) ClientRefusal(client Client) Refusal {
	_, refusal := c.refusing(func(all, one *Access) { one.Networks, one.Countries = all.Networks, all.Countries }, Arrival{Client: client})
	return refusal
}

func (c *Config) TransportDenied(transport string) bool {
	list, _ := c.refusing(func(all, one *Access) { one.Transports = all.Transports }, Arrival{Transport: transport})
	return list == AccessTransports
}

func (c *Config) KeyExchangeDenied(keyExchange string) bool {
	list, _ := c.refusing(func(all, one *Access) { one.KeyExchanges = all.KeyExchanges }, Arrival{KeyExchange: keyExchange})
	return list == AccessKeyExchanges
}

func (c *Config) AuthenticationDenied(authentication string) bool {
	list, _ := c.refusing(func(all, one *Access) { one.Authentication = all.Authentication }, Arrival{Authentication: authentication})
	return list == AccessAuthentication
}

func (c *Config) WorkloadIssuerDenied(issuer string) bool {
	list, _ := c.refusing(func(all, one *Access) { one.WorkloadIssuers = all.WorkloadIssuers }, Arrival{Authentication: AuthenticationWorkload, WorkloadIssuer: issuer})
	return list == AccessWorkloadIssuers
}

func (c *Config) refusing(pick func(all, one *Access), arrival Arrival) (Permission, Refusal) {
	if c == nil || c.Access == nil {
		return c.Refuses(arrival)
	}
	one := &Access{}
	pick(c.Access, one)
	return (&Config{Access: one}).Refuses(arrival)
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
		`request.clientCountry == 'de'`:                                    "request.clientCountry is never 'de'. Use 'DE'",
		`request.clientCountry == 'eu'`:                                    "request.clientCountry is never 'eu'. Use an uppercase ISO country code",
		`request.clientCountry == 'US-CA'`:                                 "request.clientCountry is never 'US-CA'",
		`'EU' in request.clientWithin`:                                     "request.clientWithin is never 'EU'. Use 'eu'",
		`'de' in request.clientWithin`:                                     "request.clientWithin is never 'de'. Use 'DE'",
		`'emea' in request.clientWithin`:                                   "request.clientWithin is never 'emea'. Use a country or a region of the catalog",
		`request.transport == 'tls'`:                                       "request.transport is never 'tls'. Use 'https' | 'attested_tls' | 'e2ee'",
		`request.keyExchange == 'x448'`:                                    "request.keyExchange is never 'x448'. Use 'secp384r1mlkem1024' | 'x25519mlkem768'",
		`request.authentication == 'api_key'`:                              "request.authentication is never 'api_key'. Use 'secret' | 'workload' | 'dashboard'",
		`request.clientAddress == '203.0.113.5'`:                           "clientAddress",
		`request.networks.exists(network, network == '203.0.113.0')`:       "networks",
		`request.workloadIssuer == 'https://gitlab.example.com'`:           "workloadIssuer",
		`request.clientWithin == 'eu'`:                                     "request.clientWithin is a list. Write 'eu' in request.clientWithin",
		`request.metadata['plan'] == 'free' && request.store`:              "metadata",
		`request.headers['x-plan'] == 'free' || request.storedInput`:       "headers",
		`request.keyExchange.startsWith('secp') && request.systemMessages`: "",
	} {
		_, err := compileCEL(source)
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
		condition, err := compileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		if (condition.reads == readsRequest) != shared {
			t.Errorf("%s: shared = %v", source, !shared)
		}
		if known, matched, _, err := condition.Evaluate(values); err != nil || !known || !matched {
			t.Errorf("%s: known %v, matched %v, %v", source, known, matched, err)
		}
	}
}
