package billing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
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

// A token that Control signs is a JWT with ML-DSA-87 (RFC 9964), and an ES384 signature (RFC 7518)
// over the same bytes follows it. A gateway requires both, so a forgery must break both algorithms.
const (
	inferenceTokenAlgorithm = "ML-DSA-87"
	inferenceTokenIssuer    = "https://control.stogas.ai"
	inferenceTokenClockSkew = 30 * time.Second
	// An uncompressed P-384 point, and an ES384 signature: r and s, 48 bytes each.
	p384PointSize     = 97
	p384SignatureSize = 96
	// rememberedTokens is how many genuine tokens a gateway remembers at least, in about 5 MB.
	rememberedTokens = 16_384
)

// Turn runs work that anybody can ask for once it is the client's turn, or returns why it is not. Nil
// runs it at once.
type Turn func(do func()) error

func (t Turn) run(do func()) error {
	if t == nil {
		do()
		return nil
	}
	return t(do)
}

// inferenceTokenKey checks the tokens that Control signs. It checks the signatures of each one once,
// which takes a millisecond, because a token comes again with every request of its session or
// workload. What a token says, and when it ends, is read each time.
type inferenceTokenKey struct {
	mldsa *mldsa.PublicKey
	ecdsa *ecdsa.PublicKey

	mu      sync.Mutex
	genuine *recent.Map[[sha512.Size]byte, bool]
}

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

// parseInferenceTokenPublicKey reads the ML-DSA-87 public key and the uncompressed P-384 point.
func parseInferenceTokenPublicKey(raw string) (*inferenceTokenKey, error) {
	invalid := errors.New("invalid inference-token public key")
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != mldsa.MLDSA87PublicKeySize+p384PointSize {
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
	return &inferenceTokenKey{
		mldsa: mldsaKey, ecdsa: ecdsaKey,
		genuine: recent.NewMap[[sha512.Size]byte, bool](rememberedTokens),
	}, nil
}

// readToken returns the claims of a token that Control signed, which may hold no other claim than
// those of their type. For any other token it returns invalid.
func readToken[Claims any](key *inferenceTokenKey, raw string, turn Turn, invalid error) (claims Claims, err error) {
	if key == nil {
		return claims, invalid
	}
	payload, err := key.open(raw, turn, invalid)
	if err == nil && decodeStrictJSON(payload, &claims) != nil {
		err = invalid
	}
	return claims, err
}

// open returns the JSON of the claims of a token that Control signed. For any other token it returns
// invalid. Anybody can send forged tokens, so the check of an unknown one waits for its turn.
func (k *inferenceTokenKey) open(raw string, turn Turn, invalid error) ([]byte, error) {
	token, ok := readSignedToken(raw)
	if !ok {
		return nil, invalid
	}
	name := sha512.Sum512([]byte(raw))
	genuine := k.known(name)
	if !genuine {
		if err := turn.run(func() {
			// Another request may have brought the same token while this one waited.
			if genuine = k.known(name); !genuine && k.signed(token) {
				genuine = true
				k.remember(name)
			}
		}); err != nil {
			return nil, err
		}
	}
	if !genuine {
		return nil, invalid
	}
	return token.claims, nil
}

func (k *inferenceTokenKey) known(name [sha512.Size]byte) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.genuine.Get(name)
}

func (k *inferenceTokenKey) remember(name [sha512.Size]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.genuine.Put(name, true)
}

// signed requires both signatures. The quicker check comes first, because a forged token fails there.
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
