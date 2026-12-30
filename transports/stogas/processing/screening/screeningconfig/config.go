// Package screeningconfig owns the settings of the screening plugin.
package screeningconfig

import (
	"crypto/sha512"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
)

// MaxServices bounds one policy, counting its rules.
const MaxServices = webhook.MaxReceivers

// What a service checks.
const (
	// CheckRequest asks before a request goes to a provider, so one that is refused costs nothing.
	CheckRequest = "request"
	// CheckResponse asks before the client gets anything of a response. The provider has run the
	// request by then, so one that is refused is billed.
	CheckResponse = "response"
)

// What a service gets of the content: of the request, and for a check of the response of both.
const (
	// ContentAll is the content with its files, so that a service can judge all that the model
	// reads. It is the default, because a check is worth no more than what it sees.
	ContentAll = "all"
	// ContentText is the content with each inline file replaced by its media type, size and hash, as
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

// Service answers yes or no to what Checks names, which is the request when nothing does. It is
// immutable after validation. URL is complete: nothing is appended. Headers and the signing secrets
// authenticate the gateway to it.
type Service struct {
	URL                   string            `json:"url"`
	Headers               map[string]string `json:"headers,omitempty"`
	SigningSecret         string            `json:"signingSecret,omitempty"`
	PreviousSigningSecret string            `json:"previousSigningSecret,omitempty"`
	Checks                []string          `json:"checks,omitempty"`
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

// AllowsFailure reports whether the request goes on when the service gives no answer.
func (s Service) AllowsFailure() bool { return s.OnFailure == FailureAllow }

// Performs reports whether the service makes a check.
func (s Service) Performs(check string) bool {
	return slices.Contains(s.Checks, check) || s.Checks == nil && check == CheckRequest
}

// Performs reports whether any of the services makes a check.
func (c *Config) Performs(check string) bool {
	return c != nil && slices.ContainsFunc(c.Services, func(service Service) bool { return service.Performs(check) })
}

// Identity names a check of a service by all of the service's other settings. Two services that
// differ in any of them make checks of their own, each with its own answer, so that no policy can
// weaken another's by naming its URL again.
func (s Service) Identity(check string) [64]byte {
	seconds := int(s.Timeout() / time.Second)
	s.Headers, s.TimeoutSeconds, s.Checks = webhook.CanonicalHeaders(s.Headers), &seconds, []string{check}
	if s.Content == "" {
		s.Content = ContentAll
	}
	if s.OnFailure == "" {
		s.OnFailure = FailureRefuse
	}
	encoded, _ := json.Marshal(s)
	return sha512.Sum512(encoded)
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
	if s.Checks != nil && !validChecks(s.Checks) {
		return false
	}
	switch s.Content {
	case "", ContentAll, ContentText:
	case ContentNone:
		// What the record states is the same before and after the reply, so there is nothing to check.
		if s.Performs(CheckResponse) {
			return false
		}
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

// validChecks reports a list that names one check or both, each once.
func validChecks(checks []string) bool {
	for i, check := range checks {
		if check != CheckRequest && check != CheckResponse || slices.Contains(checks[:i], check) {
			return false
		}
	}
	return len(checks) > 0
}

// Combine returns the services of every configuration. All of them must allow what they check, so a
// policy can add a service or a check and never take away another policy's. A service that several
// policies name with the same settings is one, which makes the checks of each. The union has no bound
// of its own: MaxServices bounds each policy.
func Combine(configs ...*Config) (*Config, error) {
	result := &Config{Services: []Service{}}
	places := map[[64]byte]int{}
	for _, c := range configs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if c == nil {
			continue
		}
		for _, service := range c.Services {
			id := service.Identity("")
			place, named := places[id]
			if !named {
				places[id] = len(result.Services)
				result.Services = append(result.Services, service)
				continue
			}
			if one := &result.Services[place]; one.Performs(CheckRequest) != service.Performs(CheckRequest) || one.Performs(CheckResponse) != service.Performs(CheckResponse) {
				one.Checks = []string{CheckRequest, CheckResponse}
			}
		}
	}
	return result, nil
}
