package billing

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func storedByokTestClaims(t *testing.T, now time.Time) storedByokGrantClaims {
	t.Helper()
	return storedByokGrantClaims{
		tokenTerms:   testTerms(storedByokGrantAudience, StoredByokProbe, now, time.Minute),
		Byok:         mustUUIDV7(t),
		Organization: mustUUIDV7(t),
		Provider:     "openai",
	}
}

func TestParseStoredByokGrant(t *testing.T) {
	key := newInferenceTokenTestKey(t)
	now := time.Date(2026, time.November, 3, 12, 0, 0, 0, time.UTC)
	claims := storedByokTestClaims(t, now)
	grant, err := parseStoredByokGrant(storedByokGrantPrefix+signDashboardToken(t, key, claims), key.public, now)
	if err != nil {
		t.Fatal(err)
	}
	if *grant != (StoredByokGrant{OrganizationID: claims.Organization, ByokID: claims.Byok, Provider: "openai", Scope: StoredByokProbe}) {
		t.Fatalf("grant = %#v", grant)
	}
	// Within the clock skew a grant that Control issued a moment ahead still verifies.
	if _, err := parseStoredByokGrant(storedByokGrantPrefix+signDashboardToken(t, key, claims), key.public, now.Add(-20*time.Second)); err != nil {
		t.Fatalf("grant issued within the clock skew: %v", err)
	}
	for _, scope := range []string{StoredByokCheck, StoredByokDeployments, StoredByokReach} {
		use := claims
		use.Scope = scope
		if grant, err := parseStoredByokGrant(storedByokGrantPrefix+signDashboardToken(t, key, use), key.public, now); err != nil || grant.Scope != scope {
			t.Fatalf("%s grant = %#v, %v", scope, grant, err)
		}
	}

	for name, change := range map[string]func(*storedByokGrantClaims){
		"another audience":     func(c *storedByokGrantClaims) { c.Audience = byokCheckGrantAudience },
		"another scope":        func(c *storedByokGrantClaims) { c.Scope = byokCheckGrantScope },
		"a removed scope":      func(c *storedByokGrantClaims) { c.Scope = "azure-accounts" },
		"unknown provider":     func(c *storedByokGrantClaims) { c.Provider = "mistral" },
		"uppercase provider":   func(c *storedByokGrantClaims) { c.Provider = "OpenAI" },
		"another issuer":       func(c *storedByokGrantClaims) { c.Issuer = "https://example.com" },
		"expired":              func(c *storedByokGrantClaims) { c.ExpiresAt = now.Unix() },
		"longer than a minute": func(c *storedByokGrantClaims) { c.ExpiresAt = now.Add(time.Minute + time.Second).Unix() },
		"issued in the future": func(c *storedByokGrantClaims) {
			c.IssuedAt = now.Add(time.Minute).Unix()
			c.ExpiresAt = now.Add(90 * time.Second).Unix()
		},
		"ending before it starts": func(c *storedByokGrantClaims) { c.ExpiresAt = c.IssuedAt },
		"credential not UUIDv7":   func(c *storedByokGrantClaims) { c.Byok = uuid.NewString() },
		"uppercase credential":    func(c *storedByokGrantClaims) { c.Byok = strings.ToUpper(c.Byok) },
		"uppercase organization":  func(c *storedByokGrantClaims) { c.Organization = strings.ToUpper(c.Organization) },
		"nil organization":        func(c *storedByokGrantClaims) { c.Organization = uuid.Nil.String() },
		"missing token ID":        func(c *storedByokGrantClaims) { c.JWTID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := claims
			change(&changed)
			raw := storedByokGrantPrefix + signDashboardToken(t, key, changed)
			if _, err := parseStoredByokGrant(raw, key.public, now); !errors.Is(err, ErrStoredByokGrant) {
				t.Fatalf("err = %v, want ErrStoredByokGrant", err)
			}
		})
	}

	t.Run("unknown claim", func(t *testing.T) {
		withExtra := map[string]any{}
		encoded, _ := json.Marshal(claims)
		_ = json.Unmarshal(encoded, &withExtra)
		withExtra["sub"] = mustUUIDV7(t)
		if _, err := parseStoredByokGrant(storedByokGrantPrefix+signDashboardToken(t, key, withExtra), key.public, now); err == nil {
			t.Fatal("a grant with an unknown claim verified")
		}
	})
	t.Run("another signer", func(t *testing.T) {
		raw := storedByokGrantPrefix + signDashboardToken(t, newInferenceTokenTestKey(t), claims)
		if _, err := parseStoredByokGrant(raw, key.public, now); err == nil {
			t.Fatal("a grant from another signer verified")
		}
	})
	// Each grant works only as itself: a member's check of a customer-encrypted credential never
	// opens a stored one, and Control's grant never checks a member's credential or makes a request.
	t.Run("other tokens", func(t *testing.T) {
		member := signDashboardToken(t, key, byokCheckTestClaims(t, now))
		if _, err := parseStoredByokGrant(storedByokGrantPrefix+member, key.public, now); err == nil {
			t.Fatal("a member's check grant worked as a stored credential grant")
		}
		stored := signDashboardToken(t, key, claims)
		if _, err := parseByokCheckGrant(byokCheckGrantPrefix+stored, key.public, now); err == nil {
			t.Fatal("a stored credential grant worked as a member's check grant")
		}
		if _, err := parsePolicyCheckGrant(policyCheckGrantPrefix+stored, key.public, now); err == nil {
			t.Fatal("a stored credential grant worked as a policy check grant")
		}
		if _, err := parseDashboardCredential(dashboardCredentialPrefix+mustUUIDV7(t)+"."+stored, key.public, now); err == nil {
			t.Fatal("a stored credential grant worked as a dashboard credential")
		}
		if _, err := parseStoredByokGrant(byokCheckGrantPrefix+stored, key.public, now); err == nil {
			t.Fatal("a stored credential grant verified under another prefix")
		}
	})
	t.Run("without prefix", func(t *testing.T) {
		if _, err := parseStoredByokGrant(signDashboardToken(t, key, claims), key.public, now); err == nil {
			t.Fatal("a grant without its prefix verified")
		}
	})
}

// sealStoredTestSecret seals whatever plaintext as a gateway seals a credential's secret, also one
// that a gateway refuses to seal.
func sealStoredTestSecret(t *testing.T, masterSecret, byokID, organizationID, provider, plaintext string) string {
	t.Helper()
	byok, err := newByokCipher(masterSecret)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, byok.aead.NonceSize())
	return strings.Join([]string{
		byokCiphertextVersion,
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(byok.aead.Seal(nil, nonce, []byte(plaintext), byokContext(byokID, organizationID, provider))),
	}, ".")
}

func TestSealStoredByokSealsForTheGrantsCredential(t *testing.T) {
	byok, err := newByokCipher("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{byok: byok}
	grant := &StoredByokGrant{OrganizationID: mustUUIDV7(t), ByokID: mustUUIDV7(t), Provider: "openai", Scope: StoredByokProbe}
	envelope, err := service.SealStoredByok(grant, "sk-new")
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := service.OpenStoredByok(grant, envelope); err != nil || secret != "sk-new" {
		t.Fatalf("secret = %q, %v", secret, err)
	}
	other := *grant
	other.ByokID = mustUUIDV7(t)
	if _, err := service.OpenStoredByok(&other, envelope); !errors.Is(err, ErrStoredByokSecret) {
		t.Fatalf("another credential: %v", err)
	}
	// What a gateway seals, the database holds and every gateway opens, so the largest envelope counts.
	overhead := len(envelope) - base64.RawURLEncoding.EncodedLen(len("sk-new")+byok.aead.Overhead())
	largest := base64.RawURLEncoding.DecodedLen(storedByokMaxEnvelope-overhead) - byok.aead.Overhead()
	if envelope, err := service.SealStoredByok(grant, strings.Repeat("s", largest)); err != nil || len(envelope) > storedByokMaxEnvelope {
		t.Fatalf("the largest secret: %d characters, %v", len(envelope), err)
	}
	for name, secret := range map[string]string{"empty": "", "blank": " ", "one byte too large": strings.Repeat("s", largest+1)} {
		if envelope, err := service.SealStoredByok(grant, secret); envelope != "" || !errors.Is(err, ErrStoredByokRequest) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, unavailable := range map[string]*Service{"no service": nil, "no cipher": {}} {
		if _, err := unavailable.SealStoredByok(grant, "sk-new"); !errors.Is(err, ErrGatewayUnavailable) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := service.SealStoredByok(nil, "sk-new"); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("no grant: %v", err)
	}
}

func TestOpenStoredByokOpensOnlyTheGrantsCredential(t *testing.T) {
	const master = "test-master-secret-0123456789-abcdef"
	byok, err := newByokCipher(master)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{byok: byok}
	grant := &StoredByokGrant{OrganizationID: mustUUIDV7(t), ByokID: mustUUIDV7(t), Provider: "openai", Scope: StoredByokProbe}
	sealed := sealStoredTestSecret(t, master, grant.ByokID, grant.OrganizationID, grant.Provider, "sk-stored")
	if secret, err := service.OpenStoredByok(grant, sealed); err != nil || secret != "sk-stored" {
		t.Fatalf("secret = %q, %v", secret, err)
	}

	// A secret sealed for another credential, organization or provider, or with another key, stays
	// closed, so a grant opens only the secret of the credential that it names.
	for name, envelope := range map[string]string{
		"another credential":   sealStoredTestSecret(t, master, mustUUIDV7(t), grant.OrganizationID, grant.Provider, "sk-other"),
		"another organization": sealStoredTestSecret(t, master, grant.ByokID, mustUUIDV7(t), grant.Provider, "sk-other"),
		"another provider":     sealStoredTestSecret(t, master, grant.ByokID, grant.OrganizationID, "anthropic", "sk-other"),
		"another key":          sealStoredTestSecret(t, master+"-rotated", grant.ByokID, grant.OrganizationID, grant.Provider, "sk-other"),
		"an empty secret":      sealStoredTestSecret(t, master, grant.ByokID, grant.OrganizationID, grant.Provider, "  "),
		"no envelope":          "",
		"over 8 KiB":           sealStoredTestSecret(t, master, grant.ByokID, grant.OrganizationID, grant.Provider, strings.Repeat("s", storedByokMaxEnvelope)),
	} {
		if _, err := service.OpenStoredByok(grant, envelope); !errors.Is(err, ErrStoredByokSecret) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The largest secret that Control takes still opens.
	largest := strings.Repeat("s", 6_000)
	if secret, err := service.OpenStoredByok(grant, sealStoredTestSecret(t, master, grant.ByokID, grant.OrganizationID, grant.Provider, largest)); err != nil || secret != largest {
		t.Fatalf("a 6,000-byte secret: %v", err)
	}

	for name, unavailable := range map[string]*Service{"no service": nil, "no cipher": {}} {
		if _, err := unavailable.OpenStoredByok(grant, sealed); !errors.Is(err, ErrGatewayUnavailable) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := service.OpenStoredByok(nil, sealed); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("no grant: %v", err)
	}
}
