// Package webhook owns the rules for a receiver that a policy names: the URL, the headers and the
// signing secrets of a service outside the gateway that a plugin sends JSON to. The policy
// compiler runs these rules too, so the package does not import net/http, which would add 1.4 MB
// to the compiler's WebAssembly.
package webhook

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// MaxReceivers bounds the receivers of one plugin in one policy, counting its rules. The policies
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

// ParseURL returns a receiver's complete URL, to which nothing is appended, and false for one that
// no receiver may have. The schema takes plain HTTP on a loopback address for local receivers. The
// runtime permits it only in local development, and a hosted gateway needs public HTTPS. Its network
// lets it reach port 443 and those that need no privileges, such as 8443, and not the ports of mail or
// SSH.
func ParseURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > maxURLBytes || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, false
	}
	switch u.Scheme {
	case "https":
		port, err := strconv.ParseUint(cmp.Or(u.Port(), "443"), 10, 16)
		return u, err == nil && (port == 443 || port >= 1024)
	case "http":
		ip, err := netip.ParseAddr(u.Hostname())
		return u, err == nil && ip.IsLoopback()
	}
	return nil, false
}

// ValidHeaders reports whether a receiver may have the headers, which authenticate the gateway to
// it and never authenticate inference.
func ValidHeaders(headers map[string]string) bool {
	size := 0
	seen := make(map[string]bool, len(headers))
	for name, value := range headers {
		key := strings.ToLower(name)
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) || seen[key] || reserved[key] {
			return false
		}
		seen[key] = true
		size += len(name) + len(value)
	}
	return size <= maxHeaderBytes && len(headers) <= maxHeaders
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

// ValidSigningSecrets reports whether a receiver may have the two secrets: none, the current one,
// or the current one and another that it replaces.
func ValidSigningSecrets(current, previous string) bool {
	if current != "" && signingKey(current) == nil {
		return false
	}
	return previous == "" || current != "" && previous != current && signingKey(previous) != nil
}

// SigningKeys are the keys that sign each message: the current secret's, then the previous one's
// while receivers move to a new secret, as the specification has a sender sign with the current
// and an old key during a rotation. None without a current secret or for secrets that
// ValidSigningSecrets refuses.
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

// Sign returns the Standard Webhooks headers of one message: its ID, the time of the attempt, and
// for each key the HMAC-SHA256 of both and the body as sent. A second attempt signs again, so that
// its receiver's check of the time passes.
func Sign(keys [][]byte, id string, at time.Time, body ...[]byte) map[string][]string {
	timestamp := strconv.FormatInt(at.Unix(), 10)
	signatures := make([]string, len(keys))
	for i, key := range keys {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + timestamp + "."))
		for _, part := range body {
			mac.Write(part)
		}
		signatures[i] = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	// The specification separates the signatures of several secrets with spaces.
	return map[string][]string{headerID: {id}, headerTimestamp: {timestamp}, headerSignature: {strings.Join(signatures, " ")}}
}
