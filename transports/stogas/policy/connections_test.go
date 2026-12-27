package policy

import (
	"slices"
	"testing"
)

// What a key's client can offer: what every policy of the chain accepts from every request.
func TestConnectionsAreWhatEveryPolicyAccepts(t *testing.T) {
	sessions := []string{KeyExchangeMLKEM1024, KeyExchangeMLKEM1024P384, KeyExchangeMLKEM1024X448SNTRUP1277}
	for name, test := range map[string]struct {
		org, key         string
		modes, exchanges []string
	}{
		"no lists": {`{}`, `{}`, transports, keyExchanges},
		"both policies narrow": {
			`{"access":{"transports":{"deny":["https"]},"keyExchanges":{"deny":["secp384r1","x25519","secp256r1","x25519mlkem768","secp256r1mlkem768","secp384r1mlkem1024"]}}}`,
			`{"access":{"transports":{"allow":["https","e2ee"]},"keyExchanges":{"deny":["mlkem1024"]}}}`,
			[]string{TransportE2EE}, sessions[1:],
		},
		"lists that share nothing": {
			`{"access":{"keyExchanges":{"allow":["mlkem1024"]}}}`, `{"access":{"keyExchanges":{"allow":["mlkem1024-p384"]}}}`,
			transports, []string{},
		},
		"a rule without a condition": {
			`{"rules":{"sealed":{"access":{"transports":{"allow":["e2ee"]}}}}}`, `{}`,
			[]string{TransportE2EE}, keyExchanges,
		},
		"a default that the key replaces": {
			`{"rules":{"sealed":{"mode":"default","access":{"transports":{"allow":["e2ee"]}}}}}`, `{"access":{"transports":{"allow":["https"]}}}`,
			[]string{TransportHTTPS}, keyExchanges,
		},
		// Only a request can tell whether the condition matches, and nothing refuses by a report.
		"rules that a request decides": {
			`{"rules":{"large":{"when":"request.interface == 'responses'","access":{"transports":{"allow":["e2ee"]}}},"trial":{"mode":"report_only","access":{"transports":{"allow":["e2ee"]}}}},"limits":{"day":{"requests":5,"window":"day"}}}`, `{}`,
			transports, keyExchanges,
		},
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, test.org)}, {Scope: KeyScope, Value: ruleSource(t, test.key)}})
		if err != nil {
			t.Fatal(name, err)
		}
		modes, exchanges, err := config.Connections()
		if err != nil || !slices.Equal(modes, test.modes) || !slices.Equal(exchanges, test.exchanges) || modes == nil || exchanges == nil {
			t.Errorf("%s: %v %v %v", name, modes, exchanges, err)
		}
	}
	if modes, exchanges, err := (*Config)(nil).Connections(); err != nil || !slices.Equal(modes, transports) || !slices.Equal(exchanges, keyExchanges) {
		t.Errorf("no policy: %v %v %v", modes, exchanges, err)
	}
}
