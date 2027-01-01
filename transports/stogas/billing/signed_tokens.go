package billing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/recent"
)

// A token that Control signs is a JWT with ML-DSA-87 (RFC 9964). An ES384 signature over the same
// bytes follows it, and then an HS512 MAC over all of that (both RFC 7518), whose key derives from
// the pepper of API keys, which only Control and its gateways hold. A gateway requires the three, so
// a forgery must break all of them.
const (
	inferenceTokenAlgorithm = "ML-DSA-87"
	inferenceTokenIssuer    = "https://control.stogas.ai"
	inferenceTokenClockSkew = 30 * time.Second
	// An uncompressed P-384 point, and an ES384 signature: r and s, 48 bytes each.
	p384PointSize     = 97
	p384SignatureSize = 96
	// inferenceTokenMAC is what the MAC's key is for, in HKDF's info.
	inferenceTokenMAC = "stogas:inference-token:hmac-sha512"
	// rememberedTokens is how many genuine tokens a gateway remembers at least, in about 5 MB.
	rememberedTokens = 16_384
)

// inferenceTokenKey checks the tokens that Control signs. The signatures take a millisecond, so they
// are checked once for each token, which comes again with every request of its session or workload.
// The MAC comes first and takes a hundredth of that, so a forged token costs next to nothing. What a
// token says, and when it ends, is read each time.
type inferenceTokenKey struct {
	mldsa *mldsa.PublicKey
	ecdsa *ecdsa.PublicKey
	mac   []byte

	mu sync.Mutex
	// By their MACs.
	genuine *recent.Map[tokenMAC, bool]
}

type tokenMAC = [sha512.Size]byte

// tokenTerms are the claims that every kind of token holds: whom it is for, and from when until when.
type tokenTerms struct {
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	Issuer    string `json:"iss"`
	JWTID     string `json:"jti"`
	Scope     string `json:"scope"`
}

// hold reports whether the terms are those of a token for the audience that lasts at most lifetime,
// and which now is within it.
func (t *tokenTerms) hold(audience string, lifetime time.Duration, now time.Time) bool {
	issuedAt, expiresAt := time.Unix(t.IssuedAt, 0), time.Unix(t.ExpiresAt, 0)
	return t.Issuer == inferenceTokenIssuer && t.Audience == audience && isUUID(t.JWTID) &&
		expiresAt.After(issuedAt) && expiresAt.Sub(issuedAt) <= lifetime &&
		now.Before(expiresAt) && !issuedAt.After(now.Add(inferenceTokenClockSkew))
}

// isUUID reports whether value is an ID as Control writes it.
func isUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

// isUUIDv7 reports whether value is the ID of one of Control's records.
func isUUIDv7(value string) bool { return isUUID(value) && uuid.MustParse(value).Version() == 7 }

type signedTokenHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

// signedToken holds what is signed, as it was sent, and each part of the token.
type signedToken struct {
	message              string
	claims, mldsa, ecdsa []byte
}

func readSignedToken(raw string) (token signedToken, ok bool) {
	encoded := strings.Split(raw, ".")
	if len(encoded) != 4 {
		return signedToken{}, false
	}
	var header []byte
	for i, part := range []*[]byte{&header, &token.claims, &token.mldsa, &token.ecdsa} {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded[i])
		if err != nil {
			return signedToken{}, false
		}
		*part = decoded
	}
	token.message = encoded[0] + "." + encoded[1]
	var names signedTokenHeader
	return token, decodeStrictJSON(header, &names) == nil && names.Algorithm == inferenceTokenAlgorithm && names.Type == "JWT" &&
		len(token.mldsa) == mldsa.MLDSA87SignatureSize && len(token.ecdsa) == p384SignatureSize
}

// newInferenceTokenKey reads Control's public keys, the ML-DSA-87 key and the uncompressed P-384
// point, and derives the MAC's key as Control does.
func newInferenceTokenKey(publicKeys, apiKeyPepper string) (*inferenceTokenKey, error) {
	invalid := errors.New("invalid inference-token key")
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(publicKeys))
	if err != nil || len(decoded) != mldsa.MLDSA87PublicKeySize+p384PointSize || apiKeyPepper == "" {
		return nil, invalid
	}
	mldsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded[:mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return nil, invalid
	}
	ecdsaKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), decoded[mldsa.MLDSA87PublicKeySize:])
	if err != nil {
		return nil, invalid
	}
	mac, err := hkdf.Key(sha512.New, []byte(apiKeyPepper), nil, inferenceTokenMAC, sha512.Size)
	if err != nil {
		return nil, invalid
	}
	return &inferenceTokenKey{
		mldsa: mldsaKey, ecdsa: ecdsaKey, mac: mac,
		genuine: recent.NewMap[tokenMAC, bool](rememberedTokens),
	}, nil
}

// readToken returns the claims of a token that Control signed, which may hold no other claim than
// those of their type. For any other token it returns invalid.
func readToken[Claims any](key *inferenceTokenKey, raw string, invalid error) (claims Claims, err error) {
	payload, ok := key.open(raw)
	if !ok || decodeStrictJSON(payload, &claims) != nil {
		err = invalid
	}
	return claims, err
}

// open returns the JSON of the claims of a token that Control signed.
func (k *inferenceTokenKey) open(raw string) (claims []byte, ok bool) {
	if k == nil {
		return nil, false
	}
	end := strings.LastIndexByte(raw, '.')
	if end < 0 {
		return nil, false
	}
	mac := k.sum(raw[:end])
	sent, err := base64.RawURLEncoding.DecodeString(raw[end+1:])
	if err != nil || !hmac.Equal(sent, mac[:]) {
		return nil, false
	}
	token, ok := readSignedToken(raw[:end])
	if !ok || !k.known(mac) && !k.signed(token) {
		return nil, false
	}
	k.remember(mac)
	return token.claims, true
}

func (k *inferenceTokenKey) sum(signed string) (sum tokenMAC) {
	mac := hmac.New(sha512.New, k.mac)
	io.WriteString(mac, signed)
	mac.Sum(sum[:0])
	return sum
}

func (k *inferenceTokenKey) known(mac tokenMAC) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.genuine.Get(mac)
}

func (k *inferenceTokenKey) remember(mac tokenMAC) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.genuine.Put(mac, true)
}

// signed requires both signatures.
func (k *inferenceTokenKey) signed(token signedToken) bool {
	message := []byte(token.message)
	if mldsa.Verify(k.mldsa, message, token.mldsa, nil) != nil {
		return false
	}
	digest := sha512.Sum384(message)
	r, s := new(big.Int).SetBytes(token.ecdsa[:p384SignatureSize/2]), new(big.Int).SetBytes(token.ecdsa[p384SignatureSize/2:])
	return ecdsa.Verify(k.ecdsa, digest[:], r, s)
}

func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrInvalidAPIKey
	}
	return nil
}
