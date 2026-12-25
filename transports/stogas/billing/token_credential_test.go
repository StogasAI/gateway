package billing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestParseDashboardCredential(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	keyID := mustUUIDV7(t)
	userID := mustUUIDV7(t)
	sessionID := mustUUIDV7(t)
	token := signDashboardToken(t, privateKey, dashboardTokenClaims{
		Audience:  inferenceTokenAudience,
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
		IssuedAt:  now.Unix(),
		Issuer:    inferenceTokenIssuer,
		JWTID:     mustUUIDV7(t),
		Scope:     inferenceTokenScope,
		SessionID: sessionID,
		Subject:   userID,
	})

	credential, err := parseDashboardCredential(
		dashboardCredentialPrefix+keyID+"."+token,
		publicKey,
		now,
	)
	if err != nil {
		t.Fatalf("parseDashboardCredential returned error: %v", err)
	}
	if credential.KeyID != keyID ||
		credential.ActorUserID != userID ||
		credential.SessionID != sessionID {
		t.Fatalf("unexpected credential: %#v", credential)
	}
}

func TestParseDashboardCredentialRejectsExpiredAndWrongSignature(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	otherPublicKey := newInferenceTokenTestKey(t).public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	token := signDashboardToken(t, privateKey, dashboardTokenClaims{
		Audience:  inferenceTokenAudience,
		ExpiresAt: now.Add(-time.Second).Unix(),
		IssuedAt:  now.Add(-time.Minute).Unix(),
		Issuer:    inferenceTokenIssuer,
		JWTID:     mustUUIDV7(t),
		Scope:     inferenceTokenScope,
		SessionID: mustUUIDV7(t),
		Subject:   mustUUIDV7(t),
	})
	raw := dashboardCredentialPrefix + mustUUIDV7(t) + "." + token

	if _, err := parseDashboardCredential(raw, publicKey, now); err == nil {
		t.Fatal("expired credential was accepted")
	}
	if _, err := parseDashboardCredential(raw, otherPublicKey, now.Add(-2*time.Second)); err == nil {
		t.Fatal("credential with the wrong signing key was accepted")
	}
}

func TestATokenNeedsBothSignatures(t *testing.T) {
	control, attacker := newInferenceTokenTestKey(t), newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	claims := dashboardTokenClaims{
		Audience:  inferenceTokenAudience,
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
		IssuedAt:  now.Unix(),
		Issuer:    inferenceTokenIssuer,
		JWTID:     mustUUIDV7(t),
		Scope:     inferenceTokenScope,
		SessionID: mustUUIDV7(t),
		Subject:   mustUUIDV7(t),
	}
	token := signDashboardToken(t, control, claims)
	if _, err := verifyDashboardToken(token, control.public, now); err != nil {
		t.Fatalf("valid token was rejected: %v", err)
	}
	parts := strings.Split(token, ".")
	changed := func(part int) string {
		raw, err := base64.RawURLEncoding.DecodeString(parts[part])
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/3] ^= 1
		forged := slices.Clone(parts)
		forged[part] = base64.RawURLEncoding.EncodeToString(raw)
		return strings.Join(forged, ".")
	}
	other := claims
	other.Subject = mustUUIDV7(t)
	for name, forged := range map[string]string{
		"claims of another token":          strings.Join([]string{parts[0], strings.Split(signDashboardToken(t, attacker, other), ".")[1], parts[2], parts[3]}, "."),
		"a changed ML-DSA-87 signature":    changed(2),
		"a changed ES384 signature":        changed(3),
		"an ML-DSA-87 signature of others": signDashboardToken(t, inferenceTokenTestKey{mldsa: attacker.mldsa, ecdsa: control.ecdsa}, claims),
		"an ES384 signature of others":     signDashboardToken(t, inferenceTokenTestKey{mldsa: control.mldsa, ecdsa: attacker.ecdsa}, claims),
		"no ES384 signature":               strings.Join(parts[:3], "."),
		"an empty ES384 signature":         strings.Join(parts[:3], ".") + ".",
		"no ML-DSA-87 signature":           strings.Join([]string{parts[0], parts[1], parts[3]}, "."),
		"its signatures in reverse":        strings.Join([]string{parts[0], parts[1], parts[3], parts[2]}, "."),
		"a fifth part":                     token + "." + parts[3],
	} {
		if _, err := verifyDashboardToken(forged, control.public, now); err == nil {
			t.Errorf("a token with %s was accepted", name)
		}
	}
}

func TestDashboardAdmissionUsesSignedPrincipalInsteadOfKeyPrefix(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	publicKey := privateKey.public
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	token := signDashboardToken(t, privateKey, dashboardTokenClaims{
		Audience:  inferenceTokenAudience,
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
		IssuedAt:  now.Unix(),
		Issuer:    inferenceTokenIssuer,
		JWTID:     mustUUIDV7(t),
		Scope:     inferenceTokenScope,
		SessionID: mustUUIDV7(t),
		Subject:   mustUUIDV7(t),
	})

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

	var refusals refusalCache
	refusals.record(firstAdmissionKey, nil, refusalHoldBack, now)
	if refusals.get(secondAdmissionKey, now) == nil {
		t.Fatal("rotated key prefix bypassed the refusal")
	}

}

// A workload's token names its key and identity in its signed claims, and lasts at most an hour.
func TestParseWorkloadCredential(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	keyID, identityID := mustUUIDV7(t), mustUUIDV7(t)
	claims := func(change func(*workloadTokenClaims)) string {
		value := workloadTokenClaims{
			Audience:       workloadTokenAudience,
			ExpiresAt:      now.Add(time.Hour).Unix(),
			IssuedAt:       now.Unix(),
			Identity:       identityID,
			IdentityIssuer: "https://token.actions.githubusercontent.com",
			Issuer:         inferenceTokenIssuer,
			JWTID:          mustUUIDV7(t),
			Scope:          inferenceTokenScope,
			Subject:        keyID,
		}
		if change != nil {
			change(&value)
		}
		return workloadCredentialPrefix + signDashboardToken(t, privateKey, value)
	}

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
		"another signer": workloadCredentialPrefix + signDashboardToken(t, newInferenceTokenTestKey(t), workloadTokenClaims{Audience: workloadTokenAudience, ExpiresAt: now.Add(time.Hour).Unix(), IssuedAt: now.Unix(), Identity: identityID, IdentityIssuer: "https://gitlab.com", Issuer: inferenceTokenIssuer, JWTID: mustUUIDV7(t), Scope: inferenceTokenScope, Subject: keyID}),
		// A dashboard token's claims carry a session, which a workload's never do.
		"dashboard claims": workloadCredentialPrefix + signDashboardToken(t, privateKey, dashboardTokenClaims{Audience: workloadTokenAudience, ExpiresAt: now.Add(time.Hour).Unix(), IssuedAt: now.Unix(), Issuer: inferenceTokenIssuer, JWTID: mustUUIDV7(t), Scope: inferenceTokenScope, SessionID: mustUUIDV7(t), Subject: keyID}),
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
	public *inferenceTokenKey
}

func newInferenceTokenTestKey(t *testing.T) inferenceTokenTestKey {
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
	public, err := parseInferenceTokenPublicKey(
		base64.RawURLEncoding.EncodeToString(append(mldsaKey.PublicKey().Bytes(), point...)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return inferenceTokenTestKey{mldsa: mldsaKey, ecdsa: ecdsaKey, public: public}
}

// signDashboardToken signs claims as Control signs every token it gives the gateway.
func signDashboardToken(t *testing.T, privateKey inferenceTokenTestKey, claims any) string {
	t.Helper()
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	signed := encode(dashboardTokenHeader{Algorithm: inferenceTokenAlgorithm, Type: "JWT"}) + "." + encode(claims)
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
	return signed + "." + base64.RawURLEncoding.EncodeToString(mldsaSignature) + "." +
		base64.RawURLEncoding.EncodeToString(ecdsaSignature)
}

func mustUUIDV7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}
