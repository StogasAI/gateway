package billing

import (
	"strings"
	"testing"
)

func TestByokCipherOpensTheStoredFormat(t *testing.T) {
	byok, err := newByokCipher("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatalf("newByokCipher returned error: %v", err)
	}

	plaintext, err := byok.decrypt(
		"v1.AAECAwQFBgcICQoL.XPi2mGK0ozGAt6aSno3MV5agc_ect5VRipyp9lhsPZJSnkpNCflU",
		"0198f4cc-6c25-7000-8000-000000000001",
		"org-test",
		"openai",
	)
	if err != nil {
		t.Fatalf("decrypt returned error: %v", err)
	}
	if plaintext != "sk-upstream-test-secret" {
		t.Fatalf("decrypted secret = %q", plaintext)
	}
}

func TestByokCipherBindsEveryScopeField(t *testing.T) {
	byok, err := newByokCipher("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatalf("newByokCipher returned error: %v", err)
	}
	ciphertext := "v1.AAECAwQFBgcICQoL.XPi2mGK0ozGAt6aSno3MV5agc_ect5VRipyp9lhsPZJSnkpNCflU"

	for _, tc := range []struct {
		name           string
		byokID         string
		organizationID string
		provider       string
	}{
		{
			name:           "byok",
			byokID:         "0198f4cc-6c25-7000-8000-000000000002",
			organizationID: "org-test",
			provider:       "openai",
		},
		{
			name:           "organization",
			byokID:         "0198f4cc-6c25-7000-8000-000000000001",
			organizationID: "org-other",
			provider:       "openai",
		},
		{
			name:           "provider",
			byokID:         "0198f4cc-6c25-7000-8000-000000000001",
			organizationID: "org-test",
			provider:       "anthropic",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := byok.decrypt(
				ciphertext,
				tc.byokID,
				tc.organizationID,
				tc.provider,
			)
			if err == nil || !strings.Contains(err.Error(), "authentication failed") {
				t.Fatalf("decrypt error = %v, want authenticated-scope failure", err)
			}
		})
	}
}

func TestByokCipherRejectsMalformedInputAndShortMasterSecret(t *testing.T) {
	if _, err := newByokCipher("too-short"); err == nil {
		t.Fatalf("short master secret was accepted")
	}
	byok, err := newByokCipher("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatalf("newByokCipher returned error: %v", err)
	}
	for _, ciphertext := range []string{
		"",
		"v2.AAECAwQFBgcICQoL.body",
		"v1.invalid.body",
		"v1.AAECAwQFBgcICQoL.invalid",
	} {
		if _, err := byok.decrypt(
			ciphertext,
			"0198f4cc-6c25-7000-8000-000000000001",
			"org-test",
			"openai",
		); err == nil {
			t.Fatalf("malformed ciphertext %q was accepted", ciphertext)
		}
	}
}

// What a gateway seals only the same credential opens, and no two envelopes of a secret are alike.
func TestByokCipherSealsWhatItOpens(t *testing.T) {
	byok, err := newByokCipher("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatal(err)
	}
	const id, organization, provider = "0198f4cc-6c25-7000-8000-000000000001", "org-test", "openai"
	seen := map[string]bool{}
	for range 3 {
		envelope, err := byok.encrypt("sk-new", id, organization, provider)
		if err != nil || seen[envelope] || strings.Contains(envelope, "sk-new") {
			t.Fatalf("envelope %q: %v", envelope, err)
		}
		seen[envelope] = true
		if secret, err := byok.decrypt(envelope, id, organization, provider); err != nil || secret != "sk-new" {
			t.Fatalf("secret = %q, %v", secret, err)
		}
		if _, err := byok.decrypt(envelope, id, "org-other", provider); err == nil {
			t.Fatal("another organization opened the secret")
		}
	}
	for _, secret := range []string{"", " \n"} {
		if _, err := byok.encrypt(secret, id, organization, provider); err == nil {
			t.Fatalf("sealed the empty secret %q", secret)
		}
	}
	if _, err := (*byokCipher)(nil).encrypt("sk-new", id, organization, provider); err == nil {
		t.Fatal("sealed without a key")
	}
}
