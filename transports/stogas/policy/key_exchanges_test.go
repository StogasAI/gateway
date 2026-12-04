package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestKeyExchangeListsAdmitOnlyTheirKeyExchanges(t *testing.T) {
	classical := []string{KeyExchangeX25519, KeyExchangeSecP256r1, KeyExchangeSecP384r1}
	for raw, admits := range map[string]func(string) bool{
		// The common intent: no request that only a classical key exchange protects.
		`{"access":{"keyExchanges":{"deny":["x25519","secp256r1","secp384r1"]}}}`: func(name string) bool { return !slices.Contains(classical, name) },
		`{"access":{"keyExchanges":{"allow":["x-wing-frodokem-1344","secp384r1mlkem1024"]}}}`: func(name string) bool {
			return name == KeyExchangeXWingFrodoKEM1344 || name == KeyExchangeSecP384r1MLKEM1024
		},
		`{"access":{"keyExchanges":{"allow":["x-wing","x25519mlkem768"],"deny":["x-wing"]}}}`: func(name string) bool { return name == KeyExchangeX25519MLKEM768 },
		`{"access":{"keyExchanges":{"deny":[]}}}`:                                             func(string) bool { return true },
	} {
		source := ruleSource(t, raw)
		for _, name := range keyExchanges {
			if source.Config.KeyExchangeDenied(name) == admits(name) {
				t.Errorf("%s: %s admitted=%v", raw, name, !admits(name))
			}
		}
		// A connection without TLS, which only a local gateway accepts, has no key exchange, and
		// only an allow list refuses it.
		if denied := source.Config.KeyExchangeDenied(""); denied != (source.Config.Access.KeyExchanges.Allow != nil) {
			t.Errorf("%s: no key exchange denied=%v", raw, denied)
		}
	}
	for raw, message := range map[string]string{
		`{"access":{"keyExchanges":{}}}`:                                     "allow or deny",
		`{"access":{"keyExchanges":["x-wing"]}}`:                             "cannot unmarshal",
		`{"access":{"keyExchanges":{"allow":["X25519MLKEM768"]}}}`:           `access.keyExchanges.allow has "X25519MLKEM768", which is not x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024, x25519, secp256r1, secp384r1, x-wing or x-wing-frodokem-1344`,
		`{"access":{"keyExchanges":{"deny":["x-wing","x-wing"]}}}`:           "access.keyExchanges.deny lists x-wing twice",
		`{"access":{"keyExchanges":{"allow":[]}}}`:                           "allow requires at least one key exchange",
		`{"access":{"keyExchanges":{"allow":["x-wing"],"deny":["x-wing"]}}}`: "deny holds every key exchange that allow lists",
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
}

func TestEveryPolicysKeyExchangesApply(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, `{"access":{"keyExchanges":{"deny":["x25519","secp256r1","secp384r1"]}}}`)},
		{Scope: KeyScope, Value: ruleSource(t, `{"access":{"keyExchanges":{"allow":["x25519","x25519mlkem768","x-wing"]}}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range keyExchanges {
		admitted := name == KeyExchangeX25519MLKEM768 || name == KeyExchangeXWing
		if config.KeyExchangeDenied(name) == admitted {
			t.Errorf("%s admitted=%v", name, !admitted)
		}
	}
	// The list is its own setting: a connection mode list leaves it alone, and a nearer empty
	// deny list replaces a default one.
	org := ruleSource(t, `{"rules":{"post-quantum":{"mode":"default","access":{"keyExchanges":{"deny":["x25519","secp256r1","secp384r1"]}}}}}`)
	for key, admitted := range map[string]bool{
		`{"access":{"transports":{"deny":["e2ee"]}}}`:      false,
		`{"access":{"keyExchanges":{"deny":[]}}}`:          true,
		`{"access":{"keyExchanges":{"allow":["x25519"]}}}`: true,
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if active.KeyExchangeDenied(KeyExchangeX25519) == admitted {
			t.Errorf("%s: x25519 admitted=%v", key, !admitted)
		}
	}
}
