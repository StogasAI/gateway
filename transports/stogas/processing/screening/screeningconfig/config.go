// Package screeningconfig owns the settings of a policy's screening.
package screeningconfig

import (
	"cmp"
	"crypto/sha512"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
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

// When the client gets a stream whose response a service checks.
const (
	// StreamsBuffered gives the client a stream once it is complete and allowed, so that it never gets
	// anything of one that is blocked. It is the default.
	StreamsBuffered = "buffered"
	// StreamsChunked asks about the response so far while it arrives, and gives the client each chunk of
	// it that was allowed.
	StreamsChunked = "chunked"
)

// What follows when a service gives no answer.
const (
	FailureBlock = "block"
	FailureAllow = "allow"
)

const (
	// A check by a small model answers within a few seconds. A request waits for its services before
	// its provider starts, so a longer default would hold every request of a service that is down.
	// Kubernetes bounds its admission webhooks at the same 30 seconds, and Stripe gives a card
	// authorization 2.
	defaultTimeout    = 5 * time.Second
	MaxTimeoutSeconds = 30
)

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
	Streams               string            `json:"streams,omitempty"`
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

// StreamsInParts reports whether the client gets a stream in the parts that its services have allowed. One
// service that checks streams whole holds all of it.
func (c *Config) StreamsInParts() bool {
	return c.Performs(CheckResponse) && !slices.ContainsFunc(c.Services, func(service Service) bool {
		return service.Performs(CheckResponse) && service.Streams != StreamsChunked
	})
}

// Identity names a check of a service by all of the service's other settings that change what it is asked or
// what its answer means. Two services that differ in any of them make checks of their own, each with its own
// answer, so that no policy can weaken another's by naming its URL again.
func (s Service) Identity(check string) [64]byte {
	seconds := int(s.Timeout() / time.Second)
	s.Headers, s.TimeoutSeconds, s.Checks, s.Streams = webhook.CanonicalHeaders(s.Headers), &seconds, []string{check}, ""
	if s.Content == "" {
		s.Content = ContentAll
	}
	if s.OnFailure == "" {
		s.OnFailure = FailureBlock
	}
	encoded, _ := json.Marshal(s)
	return sha512.Sum512(encoded)
}

func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.Services == nil {
		return setting.At("services", `Add "services" with the services to ask`)
	}
	if len(c.Services) > MaxServices {
		return setting.At("services", "List at most %d services", MaxServices)
	}
	for index, service := range c.Services {
		if err := service.validate(); err != nil {
			return setting.Within("services."+strconv.Itoa(index), err)
		}
	}
	return nil
}

func (s Service) validate() error {
	err := cmp.Or(
		webhook.Validate(s.URL, s.Headers, s.SigningSecret, s.PreviousSigningSecret),
		setting.Within("checks", setting.OneOf(CheckRequest, CheckResponse).CheckSome(s.Checks)),
		setting.Choice("streams", s.Streams, StreamsBuffered, StreamsChunked),
		setting.Choice("content", s.Content, ContentAll, ContentText, ContentNone),
		setting.Range("timeoutSeconds", s.TimeoutSeconds, 1, MaxTimeoutSeconds),
		setting.Choice("onFailure", s.OnFailure, FailureBlock, FailureAllow),
	)
	switch checks := s.Performs(CheckResponse); {
	case err != nil:
		return err
	// What the record states is the same before and after the reply, so there is nothing to check.
	case checks && s.Content == ContentNone:
		return setting.At("content", "Use %s. A service that checks responses needs their content", setting.Values([]string{ContentAll, ContentText}))
	case !checks && s.Streams != "":
		return setting.At("streams", `This service does not check responses. Add "response" to "checks", or remove this`)
	}
	return nil
}

// Combine returns the services of every configuration. All of them must allow what they check, so a
// policy can add a service or a check and never take away another policy's. A service that several
// policies name with the same settings is one, which makes the checks of each, and checks streams whole
// when one of them says so. The union has no bound of its own: MaxServices bounds each policy.
func Combine(configs ...*Config) *Config {
	result := &Config{Services: []Service{}}
	places := map[[64]byte]int{}
	for _, c := range configs {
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
			one := &result.Services[place]
			if service.Performs(CheckResponse) && (service.Streams != StreamsChunked || !one.Performs(CheckResponse)) {
				one.Streams = service.Streams
			}
			if one.Performs(CheckRequest) != service.Performs(CheckRequest) || one.Performs(CheckResponse) != service.Performs(CheckResponse) {
				one.Checks = []string{CheckRequest, CheckResponse}
			}
		}
	}
	return result
}
