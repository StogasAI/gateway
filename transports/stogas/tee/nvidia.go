package tee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"

	"github.com/maximhq/bifrost/transports/stogas/http2health"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

const (
	nrasIssuer       = "https://nras.attestation.nvidia.com"
	nrasEndpoint     = nrasIssuer + "/v4/attest/gpu"
	nrasJWKSEndpoint = nrasIssuer + "/.well-known/jwks.json"
	// Read again after 30 to 60 minutes, at a random point, so gateways do not ask together.
	nrasKeyTTL = time.Hour
	// Keys that cannot be read again stay in use this long. The tokens they check arrive over
	// TLS from NVIDIA's own host, so the signature adds a check that a receipt can repeat.
	nrasKeyStaleFor = 24 * time.Hour
	// A token whose key ID the cached keys lack reads them again at most once a minute.
	nrasUnknownKeyWait = time.Minute
	// NVIDIA's attestation SDK allows 60 seconds of clock difference.
	nrasClockLeeway = time.Minute
	// A result stops serving this long before NVIDIA's expiry, so a gateway clock that runs
	// behind never serves an expired one.
	nrasExpiryMargin = 30 * time.Second
	// How long evidence goes without a service key that NVIDIA refused, before the key is sent again.
	nrasServiceKeyHold = time.Hour
	nrasTimeout        = 30 * time.Second
	maxJWTSize         = 512 << 10
	maxVerifierBody    = 16 << 20
)

var (
	gpuLabelPattern          = regexp.MustCompile(`^GPU-([0-9]+)$`)
	requiredGPUBooleanClaims = []string{
		"x-nvidia-gpu-driver-rim-schema-validated",
		"x-nvidia-gpu-attestation-report-cert-chain-validated",
		"x-nvidia-gpu-vbios-rim-signature-verified",
		"x-nvidia-gpu-vbios-rim-fetched",
		"x-nvidia-gpu-attestation-report-nonce-match",
		"x-nvidia-gpu-vbios-index-no-conflict",
		"x-nvidia-gpu-vbios-rim-cert-validated",
		"x-nvidia-gpu-attestation-report-parsed",
		"x-nvidia-gpu-driver-rim-signature-verified",
		"x-nvidia-gpu-arch-check",
		"x-nvidia-gpu-driver-rim-measurements-available",
		"x-nvidia-gpu-attestation-report-signature-verified",
		"x-nvidia-gpu-driver-rim-fetched",
		"x-nvidia-gpu-vbios-rim-schema-validated",
		"x-nvidia-gpu-driver-rim-cert-validated",
		"x-nvidia-gpu-vbios-rim-measurements-available",
	}
)

// ErrGPU is GPU evidence that NVIDIA's verifier or this package refuses.
var ErrGPU = errors.New("failed NVIDIA GPU verification")

// ErrNVIDIAUnavailable is GPU evidence that could not be checked because NVIDIA's verifier did not
// answer. It says nothing about the GPUs.
var ErrNVIDIAUnavailable = errors.New("NVIDIA attestation is unavailable")

// acceptedGPUFamilies are the GPU types whose confidential computing mode we
// accept.
var acceptedGPUFamilies = map[string]struct{}{
	"b200":     {},
	"b300":     {},
	"h200":     {},
	"pro_6000": {},
}

// AcceptedGPUFamily reports whether a provider's policy may name the family.
func AcceptedGPUFamily(family string) bool {
	_, accepted := acceptedGPUFamilies[family]
	return accepted
}

// NVIDIA verifies GPU evidence through NVIDIA's Remote Attestation Service
// and checks the tokens that it signs. One serves every provider.
type NVIDIA struct {
	client       *http.Client
	endpoint     string
	jwksEndpoint string
	ctx          context.Context
	cancel       context.CancelFunc
	now          func() time.Time
	mu           sync.RWMutex
	keys         map[string]*ecdsa.PublicKey
	keysUntil    time.Time
	keysReadAt   time.Time
	keysStale    bool
	flight       singleflight.Group
	// serviceKey names the caller to NVIDIA, which may throttle evidence sent without one.
	serviceKey             string
	serviceKeyRefusedUntil atomic.Int64
	observe                CallObserver
	observeKeys            CallObserver
}

type nrasJWKSet struct {
	Keys []struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		Kid string `json:"kid"`
		X   string `json:"x"`
		Y   string `json:"y"`
	} `json:"keys"`
}

// NewNVIDIA takes NVIDIA's attestation service key, or "" to send evidence without one, and
// observers of the calls that send evidence and of the reads of NVIDIA's signing keys, or nil.
func NewNVIDIA(serviceKey string, observe, observeKeys CallObserver) *NVIDIA {
	ctx, cancel := context.WithCancel(context.Background())
	return &NVIDIA{
		serviceKey:  serviceKey,
		observe:     observe,
		observeKeys: observeKeys,
		ctx:         ctx,
		cancel:      cancel,
		now:         time.Now,
		client: &http.Client{
			Transport: &http.Transport{
				ForceAttemptHTTP2:      true,
				MaxIdleConns:           16,
				MaxIdleConnsPerHost:    8,
				IdleConnTimeout:        30 * time.Second,
				TLSHandshakeTimeout:    10 * time.Second,
				MaxResponseHeaderBytes: 64 << 10,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13},
				HTTP2:                  http2health.Config(),
			},
			Timeout: nrasTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("NVIDIA attestation redirects are not permitted")
			},
		},
		endpoint:     nrasEndpoint,
		jwksEndpoint: nrasJWKSEndpoint,
		keys:         make(map[string]*ecdsa.PublicKey),
	}
}

func (v *NVIDIA) Close() {
	if v == nil || v.client == nil {
		return
	}
	v.cancel()
	if transport, ok := v.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

// Verify sends the evidence of a TD's GPUs to NVIDIA's remote verifier and
// checks its signed answer: every GPU is one that count and families allow, in
// production mode with secure boot and measurements that NVIDIA accepts, and
// each token carries the nonce. It returns when NVIDIA answered, and when the
// result stops serving: 30 seconds before the first of the tokens expires,
// which ends the time NVIDIA vouches for the result. A verifier that cannot be
// reached fails with ErrNVIDIAUnavailable instead of ErrGPU.
func (v *NVIDIA) Verify(
	ctx context.Context,
	evidence []map[string]any,
	expectedNonce string,
	expectedGPUCount int,
	expectedGPUFamilies []string,
) (checkedAt, validUntil time.Time, err error) {
	if len(evidence) != expectedGPUCount || expectedGPUCount < 1 {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: GPU count does not match the provider's policy", ErrGPU)
	}
	allowedFamilies := make(map[string]struct{}, len(expectedGPUFamilies))
	for _, family := range expectedGPUFamilies {
		if _, accepted := acceptedGPUFamilies[family]; !accepted {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: GPU family is not accepted", ErrGPU)
		}
		allowedFamilies[family] = struct{}{}
	}
	if len(allowedFamilies) == 0 {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: GPU family policy is empty", ErrGPU)
	}
	arch := ""
	items := make([]map[string]string, 0, len(evidence))
	for _, raw := range evidence {
		itemArch, ok := raw["arch"].(string)
		itemArch = strings.ToUpper(strings.TrimSpace(itemArch))
		if !ok || (itemArch != "BLACKWELL" && itemArch != "HOPPER") || (arch != "" && arch != itemArch) {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: inconsistent GPU architecture", ErrGPU)
		}
		arch = itemArch
		report, reportOK := raw["evidence"].(string)
		certificate, certificateOK := raw["certificate"].(string)
		if !reportOK || !certificateOK || report == "" || certificate == "" || len(report) > 4<<20 || len(certificate) > 1<<20 {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: malformed GPU evidence", ErrGPU)
		}
		items = append(items, map[string]string{"evidence": report, "certificate": certificate})
	}
	payload, err := json.Marshal(map[string]any{
		"nonce":          expectedNonce,
		"evidence_list":  items,
		"arch":           arch,
		"claims_version": "2.0",
	})
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	body, err := v.attest(ctx, payload)
	if err != nil {
		// NVIDIA answers evidence that it cannot read with a client error. Its limits, outages and
		// a refusal of the gateway itself say nothing about the GPUs.
		var status *retry.StatusError
		if errors.As(err, &status) && status.StatusCode >= 400 && status.StatusCode < 500 && !slices.Contains(
			[]int{http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests},
			status.StatusCode,
		) {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA refused the evidence: %w", ErrGPU, err)
		}
		return time.Time{}, time.Time{}, fmt.Errorf("%w: %w", ErrNVIDIAUnavailable, err)
	}
	// NVIDIA signs its tokens during the call, so their times are checked against its end.
	now := v.now()
	var envelope []json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil || len(envelope) != 2 {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: malformed NVIDIA token envelope", ErrGPU)
	}
	var overallEnvelope []string
	var detachedTokens map[string]string
	if err := json.Unmarshal(envelope[0], &overallEnvelope); err != nil || len(overallEnvelope) != 2 || overallEnvelope[0] != "JWT" || len(overallEnvelope[1]) > maxJWTSize {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: malformed NVIDIA overall token", ErrGPU)
	}
	if err := json.Unmarshal(envelope[1], &detachedTokens); err != nil || len(detachedTokens) != expectedGPUCount {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: malformed NVIDIA detached tokens", ErrGPU)
	}

	overall, err := v.parseToken(ctx, overallEnvelope[1], now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if subject, _ := overall.GetSubject(); subject != "NVIDIA-PLATFORM-ATTESTATION" ||
		claimString(overall, "x-nvidia-ver") != "2.0" ||
		!claimBool(overall, "x-nvidia-overall-att-result") ||
		!constantTimeStringEqual(claimString(overall, "eat_nonce"), expectedNonce) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid NVIDIA overall claims", ErrGPU)
	}
	validUntil, err = validateTokenTimes(overall, now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	submods, ok := overall["submods"].(map[string]any)
	if !ok || len(submods) != expectedGPUCount {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid NVIDIA submodule claims", ErrGPU)
	}
	if err := validateGPULabels(submods, expectedGPUCount); err != nil {
		return time.Time{}, time.Time{}, err
	}

	labels := make([]string, 0, len(detachedTokens))
	for label := range detachedTokens {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	uniqueIDs := make(map[string]struct{}, len(labels))
	for _, label := range labels {
		tokenString := detachedTokens[label]
		if len(tokenString) == 0 || len(tokenString) > maxJWTSize {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid NVIDIA detached token size", ErrGPU)
		}
		digestClaim, exists := submods[label]
		if !exists || !validSubmoduleDigest(digestClaim, tokenString) {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA detached token digest mismatch", ErrGPU)
		}
		claims, err := v.parseToken(ctx, tokenString, now)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		hardwareModel := claimString(claims, "hwmodel")
		family, exactFamily := gpuFamilyForHardwareModel(hardwareModel)
		if !constantTimeStringEqual(claimString(claims, "eat_nonce"), expectedNonce) {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA detached nonce mismatch", ErrGPU)
		}
		if claimString(claims, "dbgstat") != "disabled" {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU debug mode is not disabled", ErrGPU)
		}
		if claimString(claims, "measres") != "success" {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU measurements failed", ErrGPU)
		}
		if !claimBool(claims, "secboot") {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU secure boot is not enabled", ErrGPU)
		}
		if exactFamily {
			if _, allowed := allowedFamilies[family]; !allowed {
				return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU family is not allowed by the TEE policy", ErrGPU)
			}
			if !gpuFamilyMatchesArchitecture(family, arch) {
				return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU family and architecture disagree", ErrGPU)
			}
		} else {
			hardwareArchitecture, known := gpuArchitectureForHardwareModel(hardwareModel)
			if !known {
				return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU hardware model %q is unknown", ErrGPU, hardwareModel)
			}
			if hardwareArchitecture != arch || !gpuPolicyAllowsArchitecture(allowedFamilies, arch) {
				return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU hardware architecture does not match the TEE policy", ErrGPU)
			}
		}
		if claimString(claims, "x-nvidia-gpu-driver-version") == "" || claimString(claims, "x-nvidia-gpu-vbios-version") == "" {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU firmware identity is missing", ErrGPU)
		}
		for _, name := range requiredGPUBooleanClaims {
			if !claimBool(claims, name) {
				return time.Time{}, time.Time{}, fmt.Errorf("%w: required NVIDIA claim is false", ErrGPU)
			}
		}
		if warning, exists := claims["x-nvidia-attestation-warning"]; exists && !emptyAttestationWarning(warning) {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA attestation warning is present", ErrGPU)
		}
		// NVIDIA signs each token on its own, so their times can differ by a second.
		tokenValidUntil, err := validateTokenTimes(claims, now)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		if tokenValidUntil.Before(validUntil) {
			validUntil = tokenValidUntil
		}
		uniqueID := claimString(claims, "ueid")
		if uniqueID == "" {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: NVIDIA GPU identity is missing", ErrGPU)
		}
		if _, duplicate := uniqueIDs[uniqueID]; duplicate {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: duplicate NVIDIA GPU identity", ErrGPU)
		}
		uniqueIDs[uniqueID] = struct{}{}
	}
	return now, validUntil, nil
}

func (v *NVIDIA) parseToken(ctx context.Context, tokenString string, now time.Time) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES384"}),
		jwt.WithJSONNumber(),
		jwt.WithIssuer(nrasIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(nrasClockLeeway),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	token, err := parser.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != "ES384" {
			return nil, errors.New("unexpected NVIDIA JWT algorithm")
		}
		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("NVIDIA JWT key ID is missing")
		}
		return v.key(ctx, kid)
	})
	if errors.Is(err, ErrNVIDIAUnavailable) {
		return nil, err
	}
	if err != nil || token == nil || !token.Valid {
		return nil, fmt.Errorf("%w: NVIDIA JWT verification failed", ErrGPU)
	}
	return claims, nil
}

func (v *NVIDIA) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	now := v.now()
	v.mu.RLock()
	key := v.keys[kid]
	fresh := now.Before(v.keysUntil)
	usable := now.Before(v.keysUntil.Add(nrasKeyStaleFor))
	readRecently := now.Sub(v.keysReadAt) < nrasUnknownKeyWait
	v.mu.RUnlock()
	switch {
	case key != nil && (fresh || usable && readRecently):
		// A key that NVIDIA listed keeps checking tokens while its keys cannot be read, and the
		// next read waits a minute, so that tokens do not each wait for a service that is down.
		return key, nil
	case key == nil && fresh && readRecently:
		return nil, errors.New("NVIDIA JWT key ID is unknown")
	case key == nil && !fresh && readRecently:
		return nil, fmt.Errorf("%w: NVIDIA JWKS could not be read", ErrNVIDIAUnavailable)
	}
	if err := v.refreshKeys(ctx); err != nil {
		if key != nil && usable {
			return key, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrNVIDIAUnavailable, err)
	}
	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()
	if key == nil {
		return nil, errors.New("NVIDIA JWT key ID is unknown")
	}
	return key, nil
}

// KeysStale reports whether the last read of NVIDIA's signing keys failed. The keys are read only
// when a token needs them, so this state, unlike the time of the last failed read, lasts until a
// read succeeds.
func (v *NVIDIA) KeysStale() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keysStale
}

// refreshKeys reads NVIDIA's signing keys once for every caller that waits, and the read goes on
// when the caller that started it gives up. A key set that cannot be used counts as a failed read
// for the alert, because NVIDIA answering 200 with it helps no token.
func (v *NVIDIA) refreshKeys(ctx context.Context) error {
	result := v.flight.DoChan("jwks", func() (any, error) {
		readContext, cancel := context.WithTimeout(v.ctx, nrasTimeout)
		defer cancel()
		var keys map[string]*ecdsa.PublicKey
		_, err := v.request(readContext, http.MethodGet, v.jwksEndpoint, nil, "", v.observeKeys, func(body []byte) (err error) {
			keys, err = parseNVIDIAKeys(body)
			return err
		})
		now := v.now()
		v.mu.Lock()
		defer v.mu.Unlock()
		v.keysReadAt = now
		v.keysStale = err != nil
		if err != nil {
			return nil, fmt.Errorf("fetch NVIDIA JWKS: %w", err)
		}
		v.keys = keys
		v.keysUntil = now.Add(retry.Jitter(nrasKeyTTL))
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case outcome := <-result:
		return outcome.Err
	}
}

// parseNVIDIAKeys reads the P-384 keys of a key set. It passes over keys of other types, as
// RFC 7517 section 5 asks, so that a new kind of key beside them does not stop the checks.
func parseNVIDIAKeys(body []byte) (map[string]*ecdsa.PublicKey, error) {
	var set nrasJWKSet
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) > 256 {
		return nil, errors.New("invalid NVIDIA JWKS")
	}
	keys := make(map[string]*ecdsa.PublicKey, len(set.Keys))
	for _, item := range set.Keys {
		if item.Kty != "EC" || item.Crv != "P-384" {
			continue
		}
		if item.Kid == "" || len(item.Kid) > 256 {
			return nil, errors.New("invalid NVIDIA JWK")
		}
		xBytes, xErr := base64.RawURLEncoding.Strict().DecodeString(item.X)
		yBytes, yErr := base64.RawURLEncoding.Strict().DecodeString(item.Y)
		if xErr != nil || yErr != nil || len(xBytes) != 48 || len(yBytes) != 48 {
			return nil, errors.New("invalid NVIDIA JWK coordinates")
		}
		encodedKey := make([]byte, 1+len(xBytes)+len(yBytes))
		encodedKey[0] = 4
		copy(encodedKey[1:], xBytes)
		copy(encodedKey[1+len(xBytes):], yBytes)
		key, keyErr := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), encodedKey)
		if keyErr != nil {
			return nil, errors.New("NVIDIA JWK is not on P-384")
		}
		if _, duplicate := keys[item.Kid]; duplicate {
			return nil, errors.New("duplicate NVIDIA JWK key ID")
		}
		keys[item.Kid] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("NVIDIA JWKS has no P-384 key")
	}
	return keys, nil
}

// attest sends evidence with the service key. NVIDIA answers evidence that has no key, so a key
// that it refuses, such as an expired one, is left out for an hour instead of failing every check.
func (v *NVIDIA) attest(ctx context.Context, payload []byte) ([]byte, error) {
	if v.serviceKey != "" && !v.ServiceKeyRefused() {
		body, err := v.request(ctx, http.MethodPost, v.endpoint, payload, v.serviceKey, v.observe, nil)
		var status *retry.StatusError
		if !errors.As(err, &status) ||
			(status.StatusCode != http.StatusUnauthorized && status.StatusCode != http.StatusForbidden) {
			return body, err
		}
		v.serviceKeyRefusedUntil.Store(time.Now().Add(nrasServiceKeyHold).Unix())
	}
	return v.request(ctx, http.MethodPost, v.endpoint, payload, "", v.observe, nil)
}

// ServiceKeyRefused reports whether NVIDIA refused the service key within the last hour.
func (v *NVIDIA) ServiceKeyRefused() bool {
	return time.Now().Unix() < v.serviceKeyRefusedUntil.Load()
}

// request returns the body of a 200 answer. accept, when set, checks that body inside the observed
// call, so an answer that it refuses counts as a failed call.
func (v *NVIDIA) request(
	ctx context.Context,
	method, endpoint string,
	payload []byte,
	serviceKey string,
	observe CallObserver,
	accept func([]byte) error,
) ([]byte, error) {
	var body []byte
	err := retry.Read(ctx, false, 2*time.Second, func() (err error) {
		status, started := 0, time.Now()
		if observe != nil {
			defer func() { observe(status, time.Since(started), err) }()
		}
		var requestBody io.Reader
		if payload != nil {
			requestBody = bytes.NewReader(payload)
		}
		request, err := http.NewRequestWithContext(ctx, method, endpoint, requestBody)
		if err != nil {
			return err
		}
		request.Header.Set("Accept", "application/json")
		if payload != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if serviceKey != "" {
			request.Header.Set("Authorization", "Bearer "+serviceKey)
		}
		response, err := v.client.Do(request)
		if err != nil {
			return err
		}
		status = response.StatusCode
		candidate, readErr := io.ReadAll(io.LimitReader(response.Body, maxVerifierBody+1))
		closeErr := response.Body.Close()
		switch {
		case readErr != nil:
			return readErr
		case closeErr != nil:
			return closeErr
		case len(candidate) > maxVerifierBody:
			return errors.New("NVIDIA response is too large")
		case response.StatusCode == http.StatusOK:
			if accept != nil {
				if err := accept(candidate); err != nil {
					return err
				}
			}
			body = candidate
			return nil
		default:
			return &retry.StatusError{
				Operation:  method + " NVIDIA attestation",
				StatusCode: response.StatusCode,
				RetryAfter: retryAfter(response),
			}
		}
	})
	return body, err
}

// validateTokenTimes checks a token that NVIDIA signed during a call that ended at now, and
// returns when its result stops serving.
func validateTokenTimes(claims jwt.MapClaims, now time.Time) (time.Time, error) {
	issuedAt, issuedErr := claims.GetIssuedAt()
	notBefore, notBeforeErr := claims.GetNotBefore()
	expiresAt, expiresErr := claims.GetExpirationTime()
	if issuedErr != nil || notBeforeErr != nil || expiresErr != nil || issuedAt == nil || notBefore == nil || expiresAt == nil {
		return time.Time{}, fmt.Errorf("%w: NVIDIA token times are missing", ErrGPU)
	}
	validUntil := expiresAt.Add(-nrasExpiryMargin)
	if issuedAt.After(now.Add(nrasClockLeeway)) || issuedAt.Before(now.Add(-5*time.Minute)) ||
		notBefore.After(now.Add(nrasClockLeeway)) || !validUntil.After(now) ||
		expiresAt.Sub(issuedAt.Time) <= 0 || expiresAt.Sub(issuedAt.Time) > 2*time.Hour {
		return time.Time{}, fmt.Errorf("%w: NVIDIA token freshness is invalid", ErrGPU)
	}
	return validUntil, nil
}

func validateGPULabels(submods map[string]any, expected int) error {
	indices := make([]int, 0, len(submods))
	for label := range submods {
		matches := gpuLabelPattern.FindStringSubmatch(label)
		if len(matches) != 2 {
			return fmt.Errorf("%w: invalid NVIDIA GPU label", ErrGPU)
		}
		var index int
		if _, err := fmt.Sscanf(matches[1], "%d", &index); err != nil {
			return fmt.Errorf("%w: invalid NVIDIA GPU index", ErrGPU)
		}
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for index, value := range indices {
		if value != index || index >= expected {
			return fmt.Errorf("%w: non-contiguous NVIDIA GPU labels", ErrGPU)
		}
	}
	return nil
}

func validSubmoduleDigest(claim any, token string) bool {
	outer, ok := claim.([]any)
	if !ok || len(outer) != 2 || outer[0] != "DIGEST" {
		return false
	}
	inner, ok := outer[1].([]any)
	if !ok || len(inner) != 2 || inner[0] != "SHA-256" {
		return false
	}
	expectedHex, ok := inner[1].(string)
	if !ok {
		return false
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	actual := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(expected, actual[:]) == 1
}

func claimString(claims jwt.MapClaims, name string) string {
	value, _ := claims[name].(string)
	return value
}

func claimBool(claims jwt.MapClaims, name string) bool {
	value, _ := claims[name].(bool)
	return value
}

func emptyAttestationWarning(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(typed) == ""
	case []any:
		return len(typed) == 0
	default:
		return false
	}
}

func constantTimeStringEqual(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func gpuFamilyForHardwareModel(model string) (string, bool) {
	normalized := strings.ToLower(strings.NewReplacer("_", " ", "-", " ").Replace(strings.TrimSpace(model)))
	switch {
	case normalized == "gb110":
		return "b300", true
	case strings.Contains(normalized, "b300"):
		return "b300", true
	case strings.Contains(normalized, "b200"):
		return "b200", true
	case strings.Contains(normalized, "h200"):
		return "h200", true
	case strings.Contains(normalized, "pro 6000"):
		return "pro_6000", true
	default:
		return "", false
	}
}

func gpuFamilyMatchesArchitecture(family, architecture string) bool {
	switch family {
	case "h200":
		return architecture == "HOPPER"
	case "b200", "b300", "pro_6000":
		return architecture == "BLACKWELL"
	default:
		return false
	}
}

func gpuArchitectureForHardwareModel(model string) (string, bool) {
	if family, ok := gpuFamilyForHardwareModel(model); ok {
		if gpuFamilyMatchesArchitecture(family, "HOPPER") {
			return "HOPPER", true
		}
		if gpuFamilyMatchesArchitecture(family, "BLACKWELL") {
			return "BLACKWELL", true
		}
	}
	switch strings.ToUpper(strings.TrimSpace(model)) {
	case "GB20X", "GB100", "GB200", "GB300":
		return "BLACKWELL", true
	case "GH100":
		return "HOPPER", true
	default:
		return "", false
	}
}

func gpuPolicyAllowsArchitecture(families map[string]struct{}, architecture string) bool {
	for family := range families {
		if gpuFamilyMatchesArchitecture(family, architecture) {
			return true
		}
	}
	return false
}
