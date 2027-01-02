// Package webhook owns the rules for a receiver that a policy names: the URL, the headers and the
// signing secrets of a service outside the gateway that gets JSON from it. The policy
// compiler runs these rules too, so the package does not import net/http, which would add 1.4 MB
// to the compiler's WebAssembly.
package webhook

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"hash"
	"maps"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"golang.org/x/net/http/httpguts"
)

// MaxReceivers bounds the receivers of one section in one policy, counting its rules. The policies
// of a request combine without a total of their own, as GitHub bounds the webhooks of an
// organization and of a repository and delivers to both.
const MaxReceivers = 8

const (
	maxURLBytes    = 2048
	maxHeaders     = 32
	maxHeaderBytes = 8 << 10
)

// SigningSecretPrefix starts a signing secret, as the Standard Webhooks specification writes one:
// the prefix, then the Base64 of 24 to 64 random bytes.
const SigningSecretPrefix = "whsec_"

// Validate checks what a policy sets of a receiver. Its headers and its signing secrets authenticate
// the gateway to it, and never authenticate inference. Exports and screenings name the settings alike.
func Validate(address string, headers map[string]string, signingSecret, previousSigningSecret string) error {
	return cmp.Or(
		setting.Within("url", validateURL(address)),
		setting.Within("headers", validateHeaders(headers)),
		validateSecrets(signingSecret, previousSigningSecret),
	)
}

// validateURL takes a complete URL, to which nothing is appended. Plain HTTP on a loopback address is
// for local receivers: the runtime permits it only in local development, and a hosted gateway needs
// public HTTPS. Its network lets it reach port 443 and those that need no privileges, such as 8443,
// and not the ports of mail or SSH.
func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" || u.Scheme != "https" && u.Scheme != "http" {
		return errNoURL
	}
	if u.Scheme == "http" {
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
			return errNoURL
		}
	} else if port, err := strconv.ParseUint(cmp.Or(u.Port(), "443"), 10, 16); err != nil || port != 443 && port < 1024 {
		return setting.At("", "Use port 443, or one from 1024 to 65535")
	}
	switch {
	case u.User != nil:
		return setting.At("", "Send credentials in a header, not in the URL")
	case u.Fragment != "":
		return setting.At("", "Remove the part of the URL after #")
	}
	return setting.Bytes("", raw, maxURLBytes)
}

var errNoURL = setting.At("", "Use a complete URL that starts with https://")

func validateHeaders(headers map[string]string) error {
	if len(headers) > maxHeaders {
		return setting.At("", "Use at most %d headers", maxHeaders)
	}
	size := 0
	seen := make(map[string]string, len(headers))
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		key, value := strings.ToLower(name), headers[name]
		previous, again := seen[key]
		switch {
		case !httpguts.ValidHeaderFieldName(name):
			return setting.At(name, `Use a header name without spaces, such as "X-Api-Key"`)
		case !httpguts.ValidHeaderFieldValue(value):
			return setting.At(name, "Remove line breaks and other control characters")
		case again:
			return setting.At(name, `This header is already here as "%s". Header names ignore case`, previous)
		case reserved[key]:
			return setting.At(name, `"%s" is already set automatically`, name)
		}
		seen[key] = name
		size += len(name) + len(value)
	}
	if size > maxHeaderBytes {
		return setting.At("", "Use at most %s bytes of header names and values", setting.Number(maxHeaderBytes))
	}
	return nil
}

// reserved are the headers that the connection or the gateway writes.
var reserved = map[string]bool{
	"host": true, "connection": true, "content-length": true, "content-type": true, "content-encoding": true,
	"transfer-encoding": true, "trailer": true, "te": true, "upgrade": true, "proxy-authorization": true,
	"proxy-connection": true, "accept-encoding": true, "idempotency-key": true,
	headerID: true, headerTimestamp: true, headerSignature: true,
}

// CanonicalHeaders returns the headers with their names as Go writes them, which makes two
// spellings of one header equal.
func CanonicalHeaders(headers map[string]string) map[string]string {
	result := make(map[string]string, len(headers))
	for name, value := range headers {
		// http.CanonicalHeaderKey calls this.
		result[textproto.CanonicalMIMEHeaderKey(name)] = value
	}
	return result
}

// validateSecrets takes no secret, the current one, or the current one and another that it replaces.
func validateSecrets(current, previous string) error {
	const form = "Use whsec_ followed by the Base64 of 24 to 64 random bytes, as Standard Webhooks writes a secret"
	switch {
	case current != "" && signingKey(current) == nil:
		return setting.At("signingSecret", form)
	case previous == "":
		return nil
	case signingKey(previous) == nil:
		return setting.At("previousSigningSecret", form)
	case current == "":
		return setting.At("previousSigningSecret", `Add "signingSecret" with the new secret`)
	case current == previous:
		return setting.At("previousSigningSecret", `Use the old secret here and the new one in "signingSecret"`)
	}
	return nil
}

// SigningKeys are the keys that sign each message: the current secret's, then the previous one's
// while receivers move to a new secret, as the specification has a sender sign with the current
// and an old key during a rotation. None without a current secret or for secrets that
// Validate refuses.
func SigningKeys(current, previous string) [][]byte {
	key := signingKey(current)
	if key == nil {
		return nil
	}
	if old := signingKey(previous); old != nil {
		return [][]byte{key, old}
	}
	return [][]byte{key}
}

// signingKey is the key that a signing secret writes, nil for no secret or one that is not
// `whsec_` and the Base64 of 24 to 64 bytes.
func signingKey(secret string) []byte {
	encoded, ok := strings.CutPrefix(secret, SigningSecretPrefix)
	if !ok {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) < 24 || len(key) > 64 {
		return nil
	}
	return key
}

// The headers of a signed message. The specification names them in lower case, which HTTP/2 sends
// anyway.
const (
	headerID        = "webhook-id"
	headerTimestamp = "webhook-timestamp"
	headerSignature = "webhook-signature"
)

// Sign returns the Standard Webhooks headers of one message (Signature).
func Sign(keys [][]byte, id string, at time.Time, body ...[]byte) map[string][]string {
	signature := NewSignature(keys, id, at)
	for _, part := range body {
		_, _ = signature.Write(part)
	}
	return signature.Headers()
}

// Signature signs the body that is written to it: with each key the HMAC-SHA256 of the message's ID, the time of the
// attempt, and the body as sent. A second attempt signs again, so that its receiver's check of the time passes.
type Signature struct {
	id, timestamp string
	macs          []hash.Hash
}

func NewSignature(keys [][]byte, id string, at time.Time) *Signature {
	s := &Signature{id: id, timestamp: strconv.FormatInt(at.Unix(), 10), macs: make([]hash.Hash, len(keys))}
	for i, key := range keys {
		s.macs[i] = hmac.New(sha256.New, key)
	}
	_, _ = s.Write([]byte(s.id + "." + s.timestamp + "."))
	return s
}

func (s *Signature) Write(body []byte) (int, error) {
	for _, mac := range s.macs {
		mac.Write(body)
	}
	return len(body), nil
}

// Headers are those of the message. The specification separates the signatures of several secrets with spaces.
func (s *Signature) Headers() map[string][]string {
	signatures := make([]string, len(s.macs))
	for i, mac := range s.macs {
		signatures[i] = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return map[string][]string{headerID: {s.id}, headerTimestamp: {s.timestamp}, headerSignature: {strings.Join(signatures, " ")}}
}
