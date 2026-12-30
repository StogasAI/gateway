package webhook

import (
	"strings"
	"testing"
	"time"
)

// The message and its signature are the example that the Standard Webhooks libraries test.
func TestSignMatchesTheSpecification(t *testing.T) {
	const (
		secret    = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
		id        = "msg_p5jXN8AQM9LWM0D4loKWxJek"
		signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	)
	at := time.Unix(1614265330, 0)
	headers := Sign(SigningKeys(secret, ""), id, at, []byte(`{"test": `), []byte(`2432232314}`))
	for name, want := range map[string]string{"webhook-id": id, "webhook-timestamp": "1614265330", "webhook-signature": signature} {
		if got := strings.Join(headers[name], ","); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	// During a rotation the new secret signs first and the one that it replaces after it.
	const next = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	rotating := Sign(SigningKeys(next, secret), id, at, []byte(`{"test": 2432232314}`))["webhook-signature"][0]
	if first, second, ok := strings.Cut(rotating, " "); !ok || second != signature || first == signature || !strings.HasPrefix(first, "v1,") {
		t.Errorf("signatures of a rotation: %q", rotating)
	}
}
