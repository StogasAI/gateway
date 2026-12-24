package billing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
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

func TestDashboardTokenRequiresBothSignatureComponents(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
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
	cut := strings.LastIndexByte(token, '.')
	signature, err := base64.RawURLEncoding.DecodeString(token[cut+1:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyDashboardToken(token, privateKey.public, now); err != nil {
		t.Fatalf("valid token was rejected: %v", err)
	}
	refused := func(name string, changed []byte) {
		t.Helper()
		forged := token[:cut+1] + base64.RawURLEncoding.EncodeToString(changed)
		if _, err := verifyDashboardToken(forged, privateKey.public, now); err == nil {
			t.Fatalf("token with %s was accepted", name)
		}
	}
	// One changed byte in either component.
	for _, index := range []int{0, len(signature) - 1} {
		changed := bytes.Clone(signature)
		changed[index] ^= 1
		refused("a changed signature byte", changed)
	}
	// The other s value of the same ECDSA signature verifies under the curve, and so does a
	// longer encoding of the same numbers. Neither is the token's one signature.
	var parts struct{ R, S *big.Int }
	der := signature[mldsa.MLDSA87SignatureSize:]
	if _, err := asn1.Unmarshal(der, &parts); err != nil {
		t.Fatal(err)
	}
	parts.S.Sub(elliptic.P384().Params().N, parts.S)
	higher, err := asn1.Marshal(parts)
	if err != nil {
		t.Fatal(err)
	}
	refused("the higher s", append(bytes.Clone(signature[:mldsa.MLDSA87SignatureSize]), higher...))
	long := append([]byte{0x30, 0x81, der[1]}, der[2:]...)
	refused("a long length", append(bytes.Clone(signature[:mldsa.MLDSA87SignatureSize]), long...))
	refused("no ECDSA part", signature[:mldsa.MLDSA87SignatureSize])
}

// A signature whose last character differs only in its unused low bits decodes to the same
// bytes, so the gateway refuses it to keep one spelling for each token.
func TestSignedTokenRefusesAnotherSpelling(t *testing.T) {
	privateKey := newInferenceTokenTestKey(t)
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
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, token[len(token)-1])
	respelled := token[:len(token)-1] + string(alphabet[last^1])
	cut := strings.LastIndexByte(token, '.')
	original, _ := base64.RawURLEncoding.DecodeString(token[cut+1:])
	lenient, err := base64.RawURLEncoding.DecodeString(respelled[cut+1:])
	if err != nil || !bytes.Equal(lenient, original) {
		t.Fatal("the respelled signature must decode to the same bytes")
	}
	if _, err := verifyDashboardToken(token, privateKey.public, now); err != nil {
		t.Fatalf("valid token was rejected: %v", err)
	}
	if _, err := verifyDashboardToken(respelled, privateKey.public, now); err == nil {
		t.Fatal("a respelled token was accepted")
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
	header := dashboardTokenHeader{Algorithm: inferenceTokenAlgorithm, Type: "JWT"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha512.Sum512([]byte(unsigned))
	representative := append([]byte(compositePrefix+compositeLabel+"\x00"), digest[:]...)
	signature, err := privateKey.mldsa.Sign(nil, representative, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		t.Fatal(err)
	}
	hashed := sha512.Sum384(representative)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey.ecdsa, hashed[:])
	if err != nil {
		t.Fatal(err)
	}
	order := elliptic.P384().Params().N
	if s.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		s.Sub(order, s)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	signature = append(signature, der...)
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func mustUUIDV7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}
