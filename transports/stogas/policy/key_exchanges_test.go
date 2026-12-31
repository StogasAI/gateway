package policy

import (
	"slices"
	"testing"
)

func TestKeyExchangeListsAdmitOnlyTheirKeyExchanges(t *testing.T) {
	classical := []string{KeyExchangeSecP384r1, KeyExchangeX25519, KeyExchangeSecP256r1}
	for raw, admits := range map[string]func(string) bool{
		// The common intent: no request that only a classical key exchange protects.
		`{"access":{"keyExchanges":{"deny":["secp384r1","x25519","secp256r1"]}}}`: func(name string) bool { return !slices.Contains(classical, name) },
		`{"access":{"keyExchanges":{"allow":["mlkem1024-x448-sntrup1277","secp384r1mlkem1024"]}}}`: func(name string) bool {
			return name == KeyExchangeMLKEM1024X448SNTRUP1277 || name == KeyExchangeSecP384r1MLKEM1024
		},
		// CNSA 2.0: ML-KEM-1024 alone, in TLS and in encrypted sessions.
		`{"access":{"keyExchanges":{"allow":["mlkem1024"]}}}`:                                                 func(name string) bool { return name == KeyExchangeMLKEM1024 },
		`{"access":{"keyExchanges":{"allow":["mlkem1024-p384","x25519mlkem768"],"deny":["mlkem1024-p384"]}}}`: func(name string) bool { return name == KeyExchangeX25519MLKEM768 },
		`{"access":{"keyExchanges":{"deny":[]}}}`:                                                             func(string) bool { return true },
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
		`{"access":{"keyExchanges":{}}}`:                                                     `access.keyExchanges: Add "allow", "deny" or both`,
		`{"access":{"keyExchanges":["mlkem1024-p384"]}}`:                                     "access.keyExchanges: Use an object",
		`{"access":{"keyExchanges":{"allow":["X25519MLKEM768"]}}}`:                           `access.keyExchanges.allow.0: Use "secp384r1mlkem1024" | "x25519mlkem768" | "secp256r1mlkem768" | "secp384r1" | "x25519" | "secp256r1" | "mlkem1024" | "mlkem1024-p384" | "mlkem1024-x448-sntrup1277"`,
		`{"access":{"keyExchanges":{"deny":["mlkem1024-p384","mlkem1024-p384"]}}}`:           "access.keyExchanges.deny.1: This entry is already in the list",
		`{"access":{"keyExchanges":{"allow":[]}}}`:                                           "access.keyExchanges.allow: Add at least one entry",
		`{"access":{"keyExchanges":{"allow":["mlkem1024-p384"],"deny":["mlkem1024-p384"]}}}`: `access.keyExchanges.deny: "deny" covers everything in "allow", so nothing is allowed`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || err.Error() != message {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
}

func TestEveryPolicysKeyExchangesApply(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, `{"access":{"keyExchanges":{"deny":["secp384r1"]}}}`)},
		{Scope: KeyScope, Value: ruleSource(t, `{"access":{"keyExchanges":{"allow":["secp384r1","x25519mlkem768","mlkem1024-p384"]}}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range keyExchanges {
		admitted := name == KeyExchangeX25519MLKEM768 || name == KeyExchangeMLKEM1024P384
		if config.KeyExchangeDenied(name) == admitted {
			t.Errorf("%s admitted=%v", name, !admitted)
		}
	}
	// The list is its own setting: a connection mode list leaves it alone, and a nearer empty
	// deny list replaces a default one.
	org := ruleSource(t, `{"rules":{"post-quantum":{"mode":"default","access":{"keyExchanges":{"deny":["secp384r1"]}}}}}`)
	for key, admitted := range map[string]bool{
		`{"access":{"transports":{"deny":["e2ee"]}}}`:         false,
		`{"access":{"keyExchanges":{"deny":[]}}}`:             true,
		`{"access":{"keyExchanges":{"allow":["secp384r1"]}}}`: true,
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if active.KeyExchangeDenied(KeyExchangeSecP384r1) == admitted {
			t.Errorf("%s: secp384r1 admitted=%v", key, !admitted)
		}
	}
}
