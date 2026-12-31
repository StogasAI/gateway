package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// at is a client at an address that the gateway's lists know nothing about.
func at(address string) Client {
	return Client{Address: netip.MustParseAddr(address)}
}

var onionClient = Client{Onion: true}

func TestNetworksTakeAddressesAndRangesThatStartAtTheirFirstAddress(t *testing.T) {
	source := ruleSource(t, `{"access":{"networks":{"allow":["203.0.113.5","198.51.100.0/24","2001:db8::/32","2001:db8:ffff::7"]}}}`)
	for address, allowed := range map[string]bool{
		"203.0.113.5": true, "203.0.113.6": false, "198.51.100.255": true, "198.51.101.0": false,
		"2001:db8:1::1": true, "2001:db9::1": false,
	} {
		if refusal := source.Config.ClientRefusal(at(address)); (refusal == Admitted) != allowed || !allowed && refusal != RefusedAddress {
			t.Errorf("%s: %v", address, refusal)
		}
	}
	// A client whose address the gateway could not read passes no list.
	for raw, allowed := range map[string]bool{
		`{}`:                                  true,
		`{"access":{"networks":{"deny":[]}}}`: true,
		`{"access":{"networks":{"allow":["0.0.0.0/0","::/0"]}}}`: false,
		`{"access":{"networks":{"deny":["hosting"]}}}`:           false,
	} {
		if refusal := ruleSource(t, raw).Config.ClientRefusal(Client{}); (refusal == Admitted) != allowed {
			t.Errorf("%s: unknown client %v", raw, refusal)
		}
	}

	const networkForms = `Use an IP address, a CIDR range such as "203.0.113.0/24", an AS number such as "AS64496", or "onion" | "tor" | "vpn" | "hosting"`
	const countryForms = `Use a two-letter country code such as "US" or a region such as "eu"`
	for raw, message := range map[string]string{
		`{"access":{}}`:                                            `access: Add at least one of "schedule" | "networks" | "countries" | "transports" | "keyExchanges" | "authentication" | "workloadIssuers"`,
		`{"access":{"schedule":{}}}`:                               `access.schedule: Add "allow", "deny" or both`,
		`{"access":{"schedule":{"allow":[]}}}`:                     "access.schedule.allow: Add at least one entry",
		`{"access":{"networks":{}}}`:                               `access.networks: Add "allow", "deny" or both`,
		`{"access":{"networks":["10.0.0.0/8"]}}`:                   "access.networks: Use an object",
		`{"access":{"networks":{"deny":["10.0.0.1/8"]}}}`:          `access.networks.deny.0: Start the range at its first address, as in "10.0.0.0/8"`,
		`{"access":{"networks":{"deny":["10.0.0.1","10.0.0.1"]}}}`: "access.networks.deny.1: This entry is already in the list",
		// A deny list that leaves no allowed address is a mistake, which enabled states plainly.
		`{"access":{"networks":{"allow":["10.0.0.0/8","192.0.2.7"],"deny":["192.0.2.0/24","0.0.0.0/5","8.0.0.0/5"]}}}`: `access.networks.deny: "deny" covers everything in "allow", so nothing is allowed`,
		`{"access":{"networks":{"allow":["onion"],"deny":["onion"]}}}`:                                                 `access.networks.deny: "deny" covers everything in "allow", so nothing is allowed`,
		`{"access":{"networks":{"allow":[]}}}`:                                                                         "access.networks.allow: Add at least one entry",
		`{"access":{"networks":{"allow":["10.0.0.1/8"]}}}`:                                                             `access.networks.allow.0: Start the range at its first address, as in "10.0.0.0/8"`,
		`{"access":{"networks":{"allow":["::ffff:10.0.0.0/104"]}}}`:                                                    `access.networks.allow.0: Write this as the IPv4 address "10.0.0.0"`,
		`{"access":{"networks":{"allow":["fe80::1%eth0"]}}}`:                                                           `access.networks.allow.0: ` + networkForms,
		`{"access":{"networks":{"allow":["AS64496","hosting"],"deny":["hosting","AS64496","AS64497"]}}}`:               `access.networks.deny: "deny" covers everything in "allow", so nothing is allowed`,
		`{"access":{"networks":{"allow":["10.0.0.0/33"]}}}`:                                                            `access.networks.allow.0: ` + networkForms,
		`{"access":{"networks":{"allow":["example.com"]}}}`:                                                            `access.networks.allow.0: ` + networkForms,
		`{"access":{"networks":{"allow":["10.0.0.1","10.0.0.1/32"]}}}`:                                                 "access.networks.allow.1: This entry is already in the list",
		`{"access":{"networks":{"allow":["AS64496","AS64496"]}}}`:                                                      "access.networks.allow.1: This entry is already in the list",
		`{"access":{"networks":{"deny":["AS0"]}}}`:                                                                     `access.networks.deny.0: ` + networkForms,
		`{"access":{"networks":{"deny":["AS064496"]}}}`:                                                                `access.networks.deny.0: ` + networkForms,
		`{"access":{"networks":{"deny":["as64496"]}}}`:                                                                 `access.networks.deny.0: ` + networkForms,
		`{"access":{"networks":{"deny":["AS4294967296"]}}}`:                                                            `access.networks.deny.0: ` + networkForms,
		`{"access":{"networks":{"deny":["Tor"]}}}`:                                                                     `access.networks.deny.0: ` + networkForms,
		`{"access":{"networks":{"deny":["AS64496","AS64496"]}}}`:                                                       "access.networks.deny.1: This entry is already in the list",
		`{"access":{"networks":{"deny":["vpn","vpn"]}}}`:                                                               "access.networks.deny.1: This entry is already in the list",
		`{"access":{"countries":{}}}`:                                                                                  `access.countries: Add "allow", "deny" or both`,
		`{"access":{"countries":{"allow":[]}}}`:                                                                        "access.countries.allow: Add at least one entry",
		`{"access":{"countries":{"allow":["UK"]}}}`:                                                                    "access.countries.allow.0: " + countryForms,
		`{"access":{"countries":{"deny":["us"]}}}`:                                                                     "access.countries.deny.0: " + countryForms,
		`{"access":{"countries":{"deny":["DE","DE"]}}}`:                                                                "access.countries.deny.1: This entry is already in the list",
		`{"access":{"countries":{"allow":["DE"],"deny":["DE"]}}}`:                                                      `access.countries.deny: "deny" covers everything in "allow", so nothing is allowed`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || err.Error() != message {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
	for _, raw := range []string{
		`{"access":{"networks":{"deny":["AS1","AS4294967295","tor","vpn","hosting","onion","192.0.2.0/24"]}}}`,
		`{"access":{"networks":{"allow":["onion","10.0.0.0/8"],"deny":["onion"]}}}`,
		`{"access":{"networks":{"allow":["AS1","AS4294967295","tor","vpn","hosting","onion","192.0.2.0/24"]}}}`,
		// Hosting providers can hold the AS, which only the gateway's tables tell.
		`{"access":{"networks":{"allow":["AS64496"],"deny":["hosting"]}}}`,
		`{"access":{"countries":{"allow":["XK","AQ"],"deny":[]}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestDenyListsRefuseByWhatTheGatewaysListsSay(t *testing.T) {
	config := ruleSource(t, `{"access":{"networks":{"deny":["AS64496","tor","vpn","hosting"]}}}`).Config
	for name, test := range map[string]struct {
		client Client
		want   Refusal
	}{
		"other":   {at("203.0.113.5"), Admitted},
		"AS":      {Client{Address: netip.MustParseAddr("203.0.113.5"), AS: 64496}, RefusedAS},
		"Tor":     {Client{Address: netip.MustParseAddr("203.0.113.5"), AS: 64497, TorExit: true}, RefusedTorExit},
		"VPN":     {Client{Address: netip.MustParseAddr("203.0.113.5"), AS: 64497, VPN: true}, RefusedVPN},
		"hosting": {Client{Address: netip.MustParseAddr("203.0.113.5"), AS: 64497, Hosting: true}, RefusedHosting},
		// A Tor exit in a denied AS is named as a Tor exit, the narrower fact.
		"Tor in a denied AS": {Client{Address: netip.MustParseAddr("203.0.113.5"), AS: 64496, TorExit: true}, RefusedTorExit},
		"onion":              {onionClient, Admitted},
	} {
		if got := config.ClientRefusal(test.client); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}

func TestOnionClientsMatchOnlyOnion(t *testing.T) {
	for raw, allowed := range map[string]bool{
		`{"access":{"networks":{"deny":["192.0.2.0/24","tor","AS64496"]}}}`:        true,
		`{"access":{"networks":{"deny":["onion"]}}}`:                               false,
		`{"access":{"networks":{"allow":["0.0.0.0/0","::/0"]}}}`:                   false,
		`{"access":{"networks":{"allow":["onion"]}}}`:                              true,
		`{"access":{"networks":{"allow":["10.0.0.0/8","onion"]}}}`:                 true,
		`{"access":{"countries":{"deny":["RU"]}}}`:                                 true,
		`{"access":{"countries":{"allow":["US"]}}}`:                                false,
		`{"access":{"networks":{"allow":["onion"]},"countries":{"allow":["US"]}}}`: false,
	} {
		refusal := ruleSource(t, raw).Config.ClientRefusal(onionClient)
		if (refusal == Admitted) != allowed {
			t.Errorf("%s: onion client %v", raw, refusal)
		}
	}
	// Only onion clients pass an allow list of onion alone.
	if got := ruleSource(t, `{"access":{"networks":{"allow":["onion"]}}}`).Config.ClientRefusal(at("203.0.113.5")); got != RefusedAddress {
		t.Fatalf("an address passed an onion allow list: %v", got)
	}
}

func TestCountriesAdmitTheirCountries(t *testing.T) {
	config := ruleSource(t, `{"access":{"countries":{"allow":["US","CA","DE"],"deny":["DE"]}}}`).Config
	in := func(country string) Client {
		return Client{Address: netip.MustParseAddr("203.0.113.5"), Country: country}
	}
	for name, test := range map[string]struct {
		client Client
		want   Refusal
	}{
		"allowed":     {in("US"), Admitted},
		"not allowed": {in("FR"), RefusedCountry},
		"denied":      {in("DE"), RefusedCountry},
		// An address in no known country is outside every allow list.
		"no country": {in(""), RefusedCountry},
	} {
		if got := config.ClientRefusal(test.client); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
	deny := ruleSource(t, `{"access":{"countries":{"deny":["RU"]}}}`).Config
	if got := deny.ClientRefusal(in("")); got != Admitted {
		t.Fatalf("a deny list refused an address in no country: %v", got)
	}
}

func TestEveryPolicysNetworksApply(t *testing.T) {
	compose := func(org, key string) *Config {
		t.Helper()
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, org)}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	// Two ranges of the key's list sit inside the organization's range, with a gap between them.
	config := compose(`{"access":{"networks":{"allow":["10.0.0.0/8","192.0.2.0/24","onion"],"deny":["AS64497","tor"]}}}`, `{"access":{"networks":{"allow":["10.255.0.0/16","10.0.0.0/16","198.51.100.0/24"],"deny":["hosting","AS64496","AS64497"]}}}`)
	if allow := config.Access.Networks.Effective().Allow; len(allow) != 1 || !slices.Equal(allow[0], []string{"10.0.0.0/16", "10.255.0.0/16"}) {
		t.Fatalf("combined allow %q", allow)
	}
	if want := []string{"AS64496", "AS64497", "tor", "hosting"}; !slices.Equal(config.Access.Networks.Deny, want) {
		t.Fatalf("combined deny %q, want %q", config.Access.Networks.Deny, want)
	}
	for address, allowed := range map[string]bool{"10.0.0.1": true, "10.255.0.1": true, "10.128.0.1": false, "192.0.2.1": false, "198.51.100.1": false} {
		if (config.ClientRefusal(at(address)) == Admitted) != allowed {
			t.Errorf("%s: allowed=%v", address, !allowed)
		}
	}
	// One allow list leaves out onion, so onion clients pass neither.
	if got := config.ClientRefusal(onionClient); got != RefusedOnion {
		t.Fatalf("onion client %v", got)
	}
	if got := config.ClientRefusal(Client{Address: netip.MustParseAddr("10.0.0.1"), AS: 64496}); got != RefusedAS {
		t.Fatalf("AS of the key's deny list %v", got)
	}

	// Lists that share no address allow no client.
	none := compose(`{"access":{"networks":{"allow":["10.0.0.0/8"]}}}`, `{"access":{"networks":{"allow":["2001:db8::/32"]}}}`)
	if none.ClientRefusal(at("10.0.0.1")) != RefusedAddress {
		t.Fatalf("disjoint lists allowed a client: %+v", none.Access)
	}
	raw, err := json.Marshal(none.Access.Networks.Effective())
	if err != nil || string(raw) != `{"allow":[[]]}` {
		t.Fatalf("combined networks %s %v", raw, err)
	}

	countries := compose(`{"access":{"countries":{"allow":["US","DE","FR"],"deny":["RU"]}}}`, `{"access":{"countries":{"allow":["FR","US"],"deny":["CN","RU"]}}}`)
	raw, err = json.Marshal(countries.Access)
	if err != nil || string(raw) != `{"countries":{"allow":["FR","US"],"deny":["CN","RU"]}}` {
		t.Fatalf("combined countries %s %v", raw, err)
	}
	disjoint := compose(`{"access":{"countries":{"allow":["US"]}}}`, `{"access":{"countries":{"allow":["CA"]}}}`)
	if raw, _ := json.Marshal(disjoint.Access); string(raw) != `{"countries":{"allow":[]}}` {
		t.Fatalf("disjoint countries %s", raw)
	}
}

func TestDefaultNetworksYieldOnlyToRequiredNetworks(t *testing.T) {
	org := ruleSource(t, `{"rules":{"office":{"mode":"default","access":{"networks":{"allow":["10.0.0.0/8"]}}}}}`)
	for key, allowed := range map[string][3]bool{
		// A deny period is another setting, so the default networks still apply.
		`{"access":{"schedule":{"deny":[{"days":["sun"],"start":"00:00","end":"01:00","timeZone":"UTC"}]}}}`: {true, false, false},
		`{"access":{"networks":{"allow":["192.0.2.0/24"]}}}`:                                                 {false, true, false},
		// An empty deny list replaces the default without a restriction of its own.
		`{"access":{"networks":{"deny":[]}}}`: {true, true, true},
		// A deny list replaces the default too, because networks are one setting.
		`{"access":{"networks":{"deny":["192.0.2.0/24"]}}}`: {true, false, true},
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		for index, client := range []Client{at("10.0.0.1"), at("192.0.2.1"), onionClient} {
			if (active.ClientRefusal(client) == Admitted) != allowed[index] {
				t.Errorf("%s: %+v allowed=%v", key, client, !allowed[index])
			}
		}
	}
	// Countries are a setting of their own, with the same neutral value.
	org = ruleSource(t, `{"rules":{"home":{"mode":"default","access":{"countries":{"allow":["US"]}}}}}`)
	for key, allowed := range map[string]bool{
		`{"access":{"networks":{"deny":[]}}}`:  false,
		`{"access":{"countries":{"deny":[]}}}`: true,
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if (active.ClientRefusal(Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "DE"}) == Admitted) != allowed {
			t.Errorf("%s: allowed=%v", key, !allowed)
		}
	}
}

func TestAccessSettingsAreDelegatedApart(t *testing.T) {
	parent := json.RawMessage(`{"delegation":{"keys":{"allow":["access.schedule"]}}}`)
	edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
	for key, allowed := range map[string]bool{
		`{"access":{"schedule":{"deny":[{"days":["sun"],"start":"00:00","end":"01:00","timeZone":"UTC"}]}}}`: true,
		`{"access":{"networks":{"allow":["10.0.0.0/8"]}}}`:                                                   false,
		`{"access":{"countries":{"deny":["RU"]}}}`:                                                           false,
		`{"access":{"transports":{"deny":["https"]}}}`:                                                       false,
		`{"access":{"authentication":{"deny":["secret"]}}}`:                                                  false,
		`{"access":{"workloadIssuers":{"allow":["https://token.actions.githubusercontent.com"]}}}`:           false,
	} {
		_, err := InspectSources([]InspectionSource{{Scope: OrganizationScope, Config: parent}, {Scope: KeyScope, Config: json.RawMessage(key)}}, edit)
		if allowed != (err == nil) || !allowed && !errors.Is(err, ErrPolicyEditForbidden) {
			t.Errorf("%s: %v", key, err)
		}
	}
	// The whole section still names every setting.
	var permission Permission
	if err := json.Unmarshal([]byte(`{"allow":["access"]}`), &permission); err != nil || permission != permissionSchedule|permissionNetworks|permissionCountries|permissionTransports|permissionKeyExchanges|permissionAuthentication|permissionWorkloadIssuers {
		t.Fatalf("access section %b %v", permission, err)
	}
	if raw, _ := json.Marshal(permission | permissionASCIIOnly | permissionMediaTypes); string(raw) != `{"allow":["access.authentication","access.countries","access.keyExchanges","access.networks","access.schedule","access.transports","access.workloadIssuers","input.asciiOnly","input.mediaTypes"]}` {
		t.Fatalf("access permission names %s", raw)
	}
}

func TestAllowListsTakeEveryKindOfNetwork(t *testing.T) {
	address := netip.MustParseAddr("203.0.113.5")
	config := ruleSource(t, `{"access":{"networks":{"allow":["10.0.0.0/8","AS64496","hosting"]}}}`).Config
	for name, test := range map[string]struct {
		client Client
		want   Refusal
	}{
		"range":   {at("10.1.2.3"), Admitted},
		"AS":      {Client{Address: address, AS: 64496}, Admitted},
		"hosting": {Client{Address: address, AS: 64497, Hosting: true}, Admitted},
		"other":   {Client{Address: address, AS: 64497}, RefusedAddress},
		"onion":   {onionClient, RefusedOnion},
	} {
		if got := config.ClientRefusal(test.client); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
	tor := ruleSource(t, `{"access":{"networks":{"allow":["tor"]}}}`).Config
	if tor.ClientRefusal(Client{Address: address, TorExit: true}) != Admitted || tor.ClientRefusal(at("203.0.113.5")) != RefusedAddress {
		t.Fatal("an allow list of tor admitted the wrong clients")
	}

	// A client must be in a network of every policy's list. Lists of only
	// addresses intersect; a list that names hosting stays apart.
	sources := []ScopedSource{}
	for _, raw := range []string{
		`{"access":{"networks":{"allow":["hosting"]}}}`,
		`{"access":{"networks":{"allow":["10.0.0.0/8","192.0.2.0/24"]}}}`,
		`{"access":{"networks":{"allow":["10.0.0.0/16","onion"]}}}`,
		`{"access":{"networks":{"allow":["hosting"],"deny":["AS64497"]}}}`,
	} {
		sources = append(sources, ScopedSource{Scope: OrganizationScope, Value: ruleSource(t, raw)})
	}
	sources[1].Scope, sources[2].Scope, sources[3].Scope = FolderScope, FolderScope, KeyScope
	composed, err := ComposeSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(composed.Access.Networks.Effective()); string(raw) != `{"allow":[["10.0.0.0/16"],["hosting"]],"deny":["AS64497"]}` {
		t.Fatalf("effective networks %s", raw)
	}
	for name, test := range map[string]struct {
		client Client
		want   Refusal
	}{
		"both":         {Client{Address: netip.MustParseAddr("10.0.0.1"), AS: 64496, Hosting: true}, Admitted},
		"range only":   {Client{Address: netip.MustParseAddr("10.0.0.1"), AS: 64496}, RefusedAddress},
		"hosting only": {Client{Address: address, AS: 64496, Hosting: true}, RefusedAddress},
		"denied AS":    {Client{Address: netip.MustParseAddr("10.0.0.1"), AS: 64497, Hosting: true}, RefusedAS},
	} {
		if got := composed.ClientRefusal(test.client); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}

func TestRecordsNameOnlyCountriesOfTheCatalog(t *testing.T) {
	for name, test := range map[string]struct {
		client Client
		want   string
	}{
		"a country":              {Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "DE"}, "DE"},
		"Kosovo":                 {Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "XK"}, "XK"},
		"an address in none":     {Client{Address: netip.MustParseAddr("203.0.113.5")}, "unknown"},
		"an onion client":        {onionClient, "unknown"},
		"no address":             {Client{}, "unknown"},
		"a code of no country":   {Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "EU"}, "unknown"},
		"a code in another case": {Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "de"}, "unknown"},
	} {
		if got := test.client.RecordedCountry(); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
