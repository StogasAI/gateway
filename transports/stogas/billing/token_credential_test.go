package billing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/recent"
)

func TestParseDashboardCredential(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	keyID := mustUUIDV7(t)
	claims := dashboardTestClaims(t, now)
	token := signDashboardToken(t, privateKey, claims)

	credential, err := parseDashboardCredential(
		dashboardCredentialPrefix+keyID+"."+token,
		publicKey,
		now,
	)
	if err != nil {
		t.Fatalf("parseDashboardCredential returned error: %v", err)
	}
	if credential.KeyID != keyID ||
		credential.ActorUserID != claims.Subject ||
		credential.SessionID != claims.SessionID {
		t.Fatalf("unexpected credential: %#v", credential)
	}
}

func TestParseDashboardCredentialRejectsExpiredAndWrongSignature(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	otherPublicKey := newInferenceTokenTestKey(t).public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	token := signDashboardToken(t, privateKey, dashboardTestClaims(t, now.Add(-15*time.Minute-time.Second)))
	raw := dashboardCredentialPrefix + mustUUIDV7(t) + "." + token

	if _, err := parseDashboardCredential(raw, publicKey, now); err == nil {
		t.Fatal("expired credential was accepted")
	}
	if _, err := parseDashboardCredential(raw, otherPublicKey, now.Add(-2*time.Second)); err == nil {
		t.Fatal("credential with the wrong signing key was accepted")
	}
}

func TestADashboardCredentialNamesItsKeyMemberAndSession(t *testing.T) {
	control := newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	keyID, claims := mustUUIDV7(t), dashboardTestClaims(t, now)
	credential := func(keyID string, change func(*dashboardTokenClaims)) string {
		changed := claims
		change(&changed)
		return dashboardCredentialPrefix + keyID + "." + signDashboardToken(t, control, changed)
	}
	same := func(*dashboardTokenClaims) {}
	if _, err := parseTokenCredential(credential(keyID, same), control.public, now); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"no key":             credential("", same),
		"a key that is none": credential(uuid.NewString(), same),
		"an uppercase key":   credential(strings.ToUpper(keyID), same),
		"only a key":         dashboardCredentialPrefix + keyID,
		"another audience":   credential(keyID, func(c *dashboardTokenClaims) { c.Audience = workloadTokenAudience }),
		"another scope":      credential(keyID, func(c *dashboardTokenClaims) { c.Scope = byokCheckGrantScope }),
		"another issuer":     credential(keyID, func(c *dashboardTokenClaims) { c.Issuer = "https://example.com" }),
		"a longer life":      credential(keyID, func(c *dashboardTokenClaims) { c.ExpiresAt += 1 }),
		"no member":          credential(keyID, func(c *dashboardTokenClaims) { c.Subject = uuid.Nil.String() }),
		"no session":         credential(keyID, func(c *dashboardTokenClaims) { c.SessionID = "" }),
	} {
		if _, err := parseTokenCredential(raw, control.public, now); !errors.Is(err, ErrInvalidAPIKey) {
			t.Errorf("a credential with %s: %v", name, err)
		}
	}
}

// Whoever broke one of the three algorithms, or stole the key that gateways hold as well, still has
// to forge the other two.
func TestATokenNeedsEveryPart(t *testing.T) {
	control, attacker := newInferenceTokenTestKey(t), newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	claims := dashboardTestClaims(t, now)
	token := signDashboardToken(t, control, claims)
	parts := strings.Split(token, ".")
	part := func(number int, change func([]byte) []byte) string {
		raw, err := base64.RawURLEncoding.DecodeString(parts[number])
		if err != nil {
			t.Fatal(err)
		}
		forged := slices.Clone(parts)
		forged[number] = base64.RawURLEncoding.EncodeToString(change(raw))
		return strings.Join(forged, ".")
	}
	of := func(change func(*inferenceTokenTestKey)) string {
		key := control
		change(&key)
		return signDashboardToken(t, key, claims)
	}
	other := claims
	other.Subject = mustUUIDV7(t)
	forged := map[string]string{
		"claims of another token":            strings.Join([]string{parts[0], strings.Split(signDashboardToken(t, attacker, other), ".")[1], parts[2], parts[3], parts[4]}, "."),
		"an ML-DSA-87 signature of others":   of(func(k *inferenceTokenTestKey) { k.mldsa = attacker.mldsa }),
		"an ES384 signature of others":       of(func(k *inferenceTokenTestKey) { k.ecdsa = attacker.ecdsa }),
		"no MAC":                             strings.Join(parts[:4], "."),
		"an empty MAC":                       strings.Join(parts[:4], ".") + ".",
		"no ES384 signature":                 strings.Join(append(parts[:3:3], parts[4]), "."),
		"no signature":                       strings.Join(parts[:2], ".") + "...",
		"only a MAC":                         control.seal(""),
		"its signatures in reverse":          strings.Join([]string{parts[0], parts[1], parts[3], parts[2], parts[4]}, "."),
		"a sixth part":                       token + "." + parts[3],
		"another header":                     part(0, func([]byte) []byte { return []byte(`{"alg":"ES384","typ":"JWT"}`) }),
		"claims with a changed first letter": part(1, func(raw []byte) []byte { raw[2] ^= 1; return raw }),
	}
	for number, name := range map[int]string{2: "an ML-DSA-87 signature", 3: "an ES384 signature", 4: "a MAC"} {
		forged[name+" with a changed bit"] = part(number, func(raw []byte) []byte { raw[len(raw)/3] ^= 1; return raw })
		forged[name+" without its last byte"] = part(number, func(raw []byte) []byte { return raw[:len(raw)-1] })
		forged[name+" of zeros"] = part(number, func(raw []byte) []byte { return make([]byte, len(raw)) })
	}
	// The same tokens with the right MAC over them, from someone who has its key.
	for name, token := range maps.Clone(forged) {
		if signed := token[:strings.LastIndexByte(token, '.')]; signed != strings.Join(parts[:4], ".") {
			forged[name+", and the right MAC"] = control.seal(signed)
		}
	}
	forged["a MAC of others"] = of(func(k *inferenceTokenTestKey) { k.mac = attacker.mac })
	forged["a MAC without a key"] = of(func(k *inferenceTokenTestKey) { k.mac = nil })
	// A forged token stays refused after the genuine one was accepted.
	for _, moment := range []string{"before", "after"} {
		for name, forged := range forged {
			if _, err := verifyDashboardToken(forged, control.public, now); !errors.Is(err, ErrInvalidAPIKey) {
				t.Errorf("a token with %s, %s the genuine one: %v", name, moment, err)
			}
		}
		if _, err := verifyDashboardToken(token, control.public, now); err != nil {
			t.Fatalf("valid token was rejected: %v", err)
		}
	}
}

// Anybody can send tokens that Control never signed. Such a token must not cost the gateway a check of
// its signatures, which takes a hundred times as long as the MAC's.
func TestOnlyAGenuineTokenReachesTheSignatures(t *testing.T) {
	control := newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	token := signDashboardToken(t, control, dashboardTestClaims(t, now))
	parts := strings.Split(token, ".")
	forged := []string{signDashboardToken(t, newInferenceTokenTestKey(t), dashboardTestClaims(t, now))}
	for part, value := range parts {
		changed := slices.Clone(parts)
		changed[part] = value[:4] + string(value[4]^1) + value[5:]
		forged = append(forged, strings.Join(changed, "."))
	}
	// Without its public keys, a gateway that checked a signature would crash.
	lattice, curve := control.public.mldsa, control.public.ecdsa
	withKeys := func(present bool) {
		control.public.mldsa, control.public.ecdsa = nil, nil
		if present {
			control.public.mldsa, control.public.ecdsa = lattice, curve
		}
	}
	accept := func(token string) {
		t.Helper()
		if _, err := verifyDashboardToken(token, control.public, now); err != nil {
			t.Fatal(err)
		}
	}
	withKeys(false)
	for part, token := range forged {
		if _, err := verifyDashboardToken(token, control.public, now); !errors.Is(err, ErrInvalidAPIKey) {
			t.Errorf("forged token %d: %v", part, err)
		}
	}

	// The signatures of a genuine one are checked once. Its end counts all the same.
	withKeys(true)
	accept(token)
	withKeys(false)
	accept(token)
	if _, err := verifyDashboardToken(token, control.public, now.Add(15*time.Minute)); !errors.Is(err, ErrInvalidAPIKey) {
		t.Fatalf("a known token after its end: %v", err)
	}
	// A token in use stays known, however many others come between its uses.
	control.public.genuine = recent.NewMap[tokenMAC, bool](2)
	withKeys(true)
	accept(token)
	for range 6 {
		withKeys(true)
		accept(signDashboardToken(t, control, dashboardTestClaims(t, now)))
		withKeys(false)
		accept(token)
	}
}

func BenchmarkOpenToken(b *testing.B) {
	control := newInferenceTokenTestKey(b)
	now := time.Now()
	token := signDashboardToken(b, control, dashboardTestClaims(b, now))
	parts := strings.Split(token, ".")
	parts[3] = base64.RawURLEncoding.EncodeToString(make([]byte, p384SignatureSize))
	for name, input := range map[string]struct {
		token string
		size  int
	}{"known": {token, 1}, "unknown": {token, 0}, "forged": {strings.Join(parts, "."), 1}} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if input.size == 0 {
					control.public.genuine = recent.NewMap[tokenMAC, bool](1)
				}
				if _, err := verifyDashboardToken(input.token, control.public, now); (err == nil) == (name == "forged") {
					b.Fatal(err)
				}
			}
		})
	}
}

// testTerms are the terms of a token as Control writes them.
func testTerms(audience, scope string, issuedAt time.Time, lifetime time.Duration) tokenTerms {
	return tokenTerms{
		Audience: audience, ExpiresAt: issuedAt.Add(lifetime).Unix(), IssuedAt: issuedAt.Unix(),
		Issuer: inferenceTokenIssuer, JWTID: uuid.NewString(), Scope: scope,
	}
}

func dashboardTestClaims(t testing.TB, now time.Time) dashboardTokenClaims {
	t.Helper()
	return dashboardTokenClaims{
		tokenTerms: testTerms(inferenceTokenAudience, inferenceTokenScope, now, 15*time.Minute),
		SessionID:  mustUUIDV7(t),
		Subject:    mustUUIDV7(t),
	}
}

func TestDashboardAdmissionUsesSignedPrincipalInsteadOfKeyPrefix(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	token := signDashboardToken(t, privateKey, dashboardTestClaims(t, now))

	first, err := parseDashboardCredential(
		dashboardCredentialPrefix+mustUUIDV7(t)+"."+token,
		publicKey,
		now,
	)
	if err != nil {
		t.Fatalf("parse first dashboard credential: %v", err)
	}
	second, err := parseDashboardCredential(
		dashboardCredentialPrefix+mustUUIDV7(t)+"."+token,
		publicKey,
		now,
	)
	if err != nil {
		t.Fatalf("parse second dashboard credential: %v", err)
	}
	if first.KeyID == second.KeyID {
		t.Fatal("test credentials unexpectedly used the same key ID")
	}
	firstAdmissionKey := tokenAdmissionKey(first)
	secondAdmissionKey := tokenAdmissionKey(second)
	if firstAdmissionKey != secondAdmissionKey {
		t.Fatalf("rotated key prefix changed admission identity: %q != %q", firstAdmissionKey, secondAdmissionKey)
	}
	otherSession := *first
	otherSession.SessionID = mustUUIDV7(t)
	if tokenAdmissionKey(&otherSession) == firstAdmissionKey {
		t.Fatal("different signed sessions shared an admission identity")
	}
	otherActor := *first
	otherActor.ActorUserID = mustUUIDV7(t)
	if tokenAdmissionKey(&otherActor) == firstAdmissionKey {
		t.Fatal("different signed actors shared an admission identity")
	}

	var requests localRequestLimiter
	for index := 0; index < int(credentialRequestLimit(defaultPlatformRequestsPerSecond).burst); index++ {
		if retryAfter := requests.allow(firstAdmissionKey, now, credentialRequestLimit(defaultPlatformRequestsPerSecond)); retryAfter != 0 {
			t.Fatalf("request %d was rejected for %s", index+1, retryAfter)
		}
	}
	if retryAfter := requests.allow(secondAdmissionKey, now, credentialRequestLimit(defaultPlatformRequestsPerSecond)); retryAfter <= 0 {
		t.Fatal("rotated key prefix received a fresh request burst")
	}
}

// A workload's token names its key and identity in its signed claims, and lasts at most an hour.
func TestParseWorkloadCredential(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	keyID, identityID := mustUUIDV7(t), mustUUIDV7(t)
	signedBy := func(signer inferenceTokenTestKey, change func(*workloadTokenClaims)) string {
		value := workloadTokenClaims{
			tokenTerms:     testTerms(workloadTokenAudience, inferenceTokenScope, now, time.Hour),
			Identity:       identityID,
			IdentityIssuer: "https://token.actions.githubusercontent.com",
			Subject:        keyID,
		}
		if change != nil {
			change(&value)
		}
		return workloadCredentialPrefix + signDashboardToken(t, signer, value)
	}
	claims := func(change func(*workloadTokenClaims)) string { return signedBy(privateKey, change) }

	credential, err := parseTokenCredential(claims(nil), privateKey.public, now)
	if err != nil {
		t.Fatalf("valid workload credential was rejected: %v", err)
	}
	if credential.KeyID != keyID || credential.WorkloadIdentityID != identityID ||
		credential.WorkloadIssuer != "https://token.actions.githubusercontent.com" ||
		credential.ActorUserID != "" || credential.SessionID != "" || credential.Authentication() != "workload" {
		t.Fatalf("unexpected credential: %#v", credential)
	}
	if !IsTokenCredential(claims(nil)) || !IsTokenCredential(dashboardCredentialPrefix) || IsTokenCredential("stogas_") {
		t.Fatal("the prefixes do not name the signed tokens")
	}
	// The longest issuer gives the longest credential that a request sends.
	longest := claims(func(c *workloadTokenClaims) { c.IdentityIssuer = "https://" + strings.Repeat("a", 504) })
	t.Logf("longest workload credential: %d bytes", len(longest))
	if len(longest) > MaxCredentialLength {
		t.Fatalf("the longest workload credential has %d bytes", len(longest))
	}

	session := dashboardTestClaims(t, now)
	session.Audience, session.Subject = workloadTokenAudience, keyID
	refused := map[string]string{
		"expired":            claims(func(c *workloadTokenClaims) { c.ExpiresAt = now.Unix() }),
		"longer than a day":  claims(func(c *workloadTokenClaims) { c.ExpiresAt = now.Add(24*time.Hour + time.Second).Unix() }),
		"issued later":       claims(func(c *workloadTokenClaims) { c.IssuedAt = now.Add(time.Minute).Unix() }),
		"dashboard audience": claims(func(c *workloadTokenClaims) { c.Audience = inferenceTokenAudience }),
		"another scope":      claims(func(c *workloadTokenClaims) { c.Scope = "byok-check" }),
		"identity not v7":    claims(func(c *workloadTokenClaims) { c.Identity = uuid.NewString() }),
		"key not v7":         claims(func(c *workloadTokenClaims) { c.Subject = uuid.NewString() }),
		// Policies can limit workloads by the issuer, so a token names it.
		"no issuer":      claims(func(c *workloadTokenClaims) { c.IdentityIssuer = "" }),
		"another signer": signedBy(newInferenceTokenTestKey(t), nil),
		// A dashboard token's claims carry a session, which a workload's never do.
		"dashboard claims": workloadCredentialPrefix + signDashboardToken(t, privateKey, session),
		// The dashboard prefix takes a key ID and a session token, never a workload's token.
		"dashboard prefix": dashboardCredentialPrefix + keyID + "." + strings.TrimPrefix(claims(nil), workloadCredentialPrefix),
	}
	for name, raw := range refused {
		if _, err := parseTokenCredential(raw, privateKey.public, now); err == nil {
			t.Errorf("%s: credential was accepted", name)
		}
	}

	// Each identity has its own admission and cached configuration, apart from dashboard sessions.
	other := *credential
	other.WorkloadIdentityID = mustUUIDV7(t)
	dashboard := &TokenCredential{KeyID: keyID, ActorUserID: identityID, SessionID: identityID}
	for _, key := range []func(*TokenCredential) string{tokenAdmissionKey, tokenConfigCacheKey} {
		if key(credential) == key(&other) || key(credential) == key(dashboard) {
			t.Fatal("two credentials share an admission or cache key")
		}
	}
}

type inferenceTokenTestKey struct {
	mldsa  *mldsa.PrivateKey
	ecdsa  *ecdsa.PrivateKey
	mac    []byte
	public *inferenceTokenKey
}

func newInferenceTokenTestKey(t testing.TB) inferenceTokenTestKey {
	t.Helper()
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ecdsaKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	mac := make([]byte, sha512.Size)
	rand.Read(mac)
	public, err := parseInferenceTokenKey(
		base64.RawURLEncoding.EncodeToString(slices.Concat(mldsaKey.PublicKey().Bytes(), point, mac)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return inferenceTokenTestKey{mldsa: mldsaKey, ecdsa: ecdsaKey, mac: mac, public: public}
}

// signDashboardToken signs claims as Control signs every token it gives the gateway.
func signDashboardToken(t testing.TB, privateKey inferenceTokenTestKey, claims any) string {
	t.Helper()
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	signed := encode(signedTokenHeader{Algorithm: inferenceTokenAlgorithm, Type: "JWT"}) + "." + encode(claims)
	mldsaSignature, err := privateKey.mldsa.Sign(nil, []byte(signed), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, privateKey.ecdsa, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	ecdsaSignature := make([]byte, p384SignatureSize)
	r.FillBytes(ecdsaSignature[:p384SignatureSize/2])
	s.FillBytes(ecdsaSignature[p384SignatureSize/2:])
	for _, signature := range [][]byte{mldsaSignature, ecdsaSignature} {
		signed += "." + base64.RawURLEncoding.EncodeToString(signature)
	}
	return privateKey.seal(signed)
}

// seal adds the MAC to what comes before it, as whoever has its key can.
func (k inferenceTokenTestKey) seal(signed string) string {
	mac := hmac.New(sha512.New, k.mac)
	mac.Write([]byte(signed))
	return signed + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func mustUUIDV7(t testing.TB) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}
