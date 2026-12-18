// Package screeningconfig owns the settings of the screening plugin.
package screeningconfig

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook"
)

// MaxServices bounds one policy, counting its rules.
const MaxServices = webhook.MaxReceivers

// What a service gets of a request's content.
const (
	// ContentAll is the request with its files, so that a service can judge all that the model
	// reads. It is the default, because a check is worth no more than what it sees.
	ContentAll = "all"
	// ContentText is the request with each inline file replaced by its media type, size and hash, as
	// an export writes it.
	ContentText = "text"
	// ContentNone is only what the request record states, for a check of who asks for which model.
	ContentNone = "none"
)

// What follows when a service gives no answer.
const (
	FailureRefuse = "refuse"
	FailureAllow  = "allow"
)

const (
	// A check by a small model answers within a few seconds. A request waits for its services before
	// its provider starts, so a longer default would hold every request of a service that is down.
	// Kubernetes bounds its admission webhooks at the same 30 seconds, and Stripe gives a card
	// authorization 2.
	defaultTimeout    = 5 * time.Second
	MaxTimeoutSeconds = 30
)

var ErrConfig = errors.New("invalid screening configuration")

// Config holds an empty list for a policy that asks no service, which replaces the defaults'
// services.
type Config struct {
	Services []Service `json:"services"`
}

// Service is asked before each request goes to a provider, and answers yes or no. It is immutable
// after validation. URL is complete: nothing is appended. Headers and the signing secrets
// authenticate the gateway to it.
type Service struct {
	URL                   string            `json:"url"`
	Headers               map[string]string `json:"headers,omitempty"`
	SigningSecret         string            `json:"signingSecret,omitempty"`
	PreviousSigningSecret string            `json:"previousSigningSecret,omitempty"`
	Content               string            `json:"content,omitempty"`
	TimeoutSeconds        *int              `json:"timeoutSeconds,omitempty"`
	OnFailure             string            `json:"onFailure,omitempty"`
}

// Timeout bounds one question whole: connecting, sending the request and reading the answer.
func (s Service) Timeout() time.Duration {
	if s.TimeoutSeconds == nil {
		return defaultTimeout
	}
	return time.Duration(*s.TimeoutSeconds) * time.Second
}

// SendsContent reports whether the service gets the request's content, and whether it gets the
// files in it.
func (s Service) SendsContent() (content, files bool) {
	return s.Content != ContentNone, s.Content == "" || s.Content == ContentAll
}

// AllowsFailure reports whether a request goes on when the service gives no answer.
func (s Service) AllowsFailure() bool { return s.OnFailure == FailureAllow }

// Identity names a service by all of its settings. Two services that differ in any of them are two
// checks, each with its own answer, so that no policy can weaken another's by naming its URL again.
func (s Service) Identity() [32]byte {
	seconds := int(s.Timeout() / time.Second)
	s.Headers, s.TimeoutSeconds = webhook.CanonicalHeaders(s.Headers), &seconds
	if s.Content == "" {
		s.Content = ContentAll
	}
	if s.OnFailure == "" {
		s.OnFailure = FailureRefuse
	}
	encoded, _ := json.Marshal(s)
	return sha256.Sum256(encoded)
}

func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.Services == nil || len(c.Services) > MaxServices {
		return ErrConfig
	}
	for _, service := range c.Services {
		if !service.valid() {
			return ErrConfig
		}
	}
	return nil
}

func (s Service) valid() bool {
	if _, ok := webhook.ParseURL(s.URL); !ok || !webhook.ValidHeaders(s.Headers) || !webhook.ValidSigningSecrets(s.SigningSecret, s.PreviousSigningSecret) {
		return false
	}
	switch s.Content {
	case "", ContentAll, ContentText, ContentNone:
	default:
		return false
	}
	switch s.OnFailure {
	case "", FailureRefuse, FailureAllow:
	default:
		return false
	}
	return s.TimeoutSeconds == nil || *s.TimeoutSeconds >= 1 && *s.TimeoutSeconds <= MaxTimeoutSeconds
}

// Combine returns the services of every configuration, each once. All of them must allow a request,
// so a policy can add a service and never take away another policy's. The union has no bound of its
// own: MaxServices bounds each policy.
func Combine(configs ...*Config) (*Config, error) {
	result := &Config{Services: []Service{}}
	seen := map[[32]byte]bool{}
	for _, c := range configs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if c == nil {
			continue
		}
		for _, service := range c.Services {
			if id := service.Identity(); !seen[id] {
				seen[id] = true
				result.Services = append(result.Services, service)
			}
		}
	}
	return result, nil
}
