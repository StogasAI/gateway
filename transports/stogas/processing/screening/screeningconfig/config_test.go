package screeningconfig

import (
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

// A service that differs in any setting makes checks of its own, so each setting takes part in their
// identity, and settings that mean the same are one. The other checks of a service take no part, and neither does
// when the client gets a stream, because the service is asked the same about the whole of it.
func TestIdentityNamesEverySetting(t *testing.T) {
	service := Service{URL: "https://check.example/"}
	both := Service{URL: service.URL, Checks: []string{CheckResponse, CheckRequest}, Streams: StreamsChunked}
	changed := map[string]Service{
		"URL":                   {URL: "https://other.example/"},
		"Headers":               {URL: service.URL, Headers: map[string]string{"X-Key": "a"}},
		"SigningSecret":         {URL: service.URL, SigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"PreviousSigningSecret": {URL: service.URL, PreviousSigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"Content":               {URL: service.URL, Content: ContentText},
		"TimeoutSeconds":        {URL: service.URL, TimeoutSeconds: new(6)},
		"OnFailure":             {URL: service.URL, OnFailure: FailureAllow},
	}
	for field := range reflect.TypeFor[Service]().Fields() {
		name := field.Name
		other, ok := changed[name]
		switch {
		case name == "Checks" || name == "Streams":
			if both.Identity(CheckRequest) != service.Identity(CheckRequest) || both.Identity(CheckResponse) == service.Identity(CheckRequest) {
				t.Errorf("%s takes part in the identity of a check", name)
			}
		case !ok:
			t.Errorf("no case changes %s", name)
		case other.Identity(CheckRequest) == service.Identity(CheckRequest):
			t.Errorf("%s takes no part in the identity", name)
		}
	}
	// The defaults written out, and a header in another spelling, name the same service.
	if written := (Service{URL: service.URL, Content: ContentAll, TimeoutSeconds: new(5), OnFailure: FailureBlock}); written.Identity(CheckRequest) != service.Identity(CheckRequest) {
		t.Error("the defaults written out are another service")
	}
	if spelled := (Service{URL: service.URL, Headers: map[string]string{"x-key": "a"}}); spelled.Identity(CheckRequest) != changed["Headers"].Identity(CheckRequest) {
		t.Error("a header in another spelling is another service")
	}
	// What a service gets without any setting but its URL.
	if !service.Performs(CheckRequest) || service.Performs(CheckResponse) {
		t.Error("a service checks something else than the request by default")
	}
	if content, files := service.SendsContent(); !content || !files || service.AllowsFailure() || service.Timeout() != 5*time.Second {
		t.Errorf("defaults: content %v, files %v, allows a failure %v, timeout %s", content, files, service.AllowsFailure(), service.Timeout())
	}
}

// A policy adds a check to a service that another one names, and takes none away. The service stays one
// for its bound, and one with another setting makes checks of its own.
func TestCombineJoinsTheChecksOfAService(t *testing.T) {
	requests, responses := Service{URL: "https://check.example/"}, Service{URL: "https://check.example/", Checks: []string{CheckResponse}}
	written := Service{URL: requests.URL, Checks: []string{CheckRequest}, Content: ContentAll}
	patient := Service{URL: requests.URL, Checks: []string{CheckResponse}, TimeoutSeconds: new(30)}
	of := func(services ...Service) *Config { return &Config{Services: append([]Service{}, services...)} }
	for name, tc := range map[string]struct {
		configs            []*Config
		requests, response int
		services           int
	}{
		"the same check twice":    {[]*Config{of(requests), nil, of(written)}, 1, 0, 1},
		"a check that one adds":   {[]*Config{of(requests), of(responses), of(requests)}, 1, 1, 1},
		"in the other order":      {[]*Config{of(responses), of(written)}, 1, 1, 1},
		"another setting":         {[]*Config{of(requests, responses), of(patient)}, 1, 2, 2},
		"no service of a default": {[]*Config{of(), of(responses)}, 0, 1, 1},
	} {
		combined := Combine(tc.configs...)
		requests, responses := 0, 0
		for _, service := range combined.Services {
			if service.Performs(CheckRequest) {
				requests++
			}
			if service.Performs(CheckResponse) {
				responses++
			}
		}
		if len(combined.Services) != tc.services || requests != tc.requests || responses != tc.response || combined.Performs(CheckResponse) != (responses > 0) {
			t.Errorf("%s: %+v", name, combined.Services)
		}
	}
	// The bound is that of one policy, and a fallback combines what the request before it combined.
	var first, second Config
	for n := range MaxServices {
		first.Services = append(first.Services, Service{URL: "https://check.example/" + strconv.Itoa(n)})
		second.Services = append(second.Services, Service{URL: "https://other.example/" + strconv.Itoa(n)})
	}
	if every := Combine(&first, &second); len(every.Services) != 2*MaxServices || len(Combine(every, &first).Services) != 2*MaxServices {
		t.Errorf("two policies with %d services each ask %d", MaxServices, len(every.Services))
	}
	// The configurations stay as they were, because later requests combine them again.
	if requests.Checks != nil || len(responses.Checks) != 1 || (*Config)(nil).Performs(CheckRequest) {
		t.Error("combining changed a configuration")
	}
}

// A stream goes out in parts only when every policy that has it checked says so, in whatever order they apply. A policy
// whose services check no response has no say.
func TestEveryCheckOfAStreamDecidesWhetherItGoesOutInParts(t *testing.T) {
	const url, other = "https://check.example/", "https://other.example/"
	requests := Service{URL: url}
	unsaid := Service{URL: url, Checks: []string{CheckResponse}}
	whole := Service{URL: url, Checks: []string{CheckRequest, CheckResponse}, Streams: StreamsBuffered}
	parts := Service{URL: url, Checks: []string{CheckResponse}, Streams: StreamsChunked}
	another := Service{URL: other, Checks: []string{CheckResponse}, Streams: StreamsChunked}
	for name, tc := range map[string]struct {
		services []Service
		parts    bool
	}{
		"no service":                      {nil, false},
		"a check of requests":             {[]Service{requests}, false},
		"one that says nothing":           {[]Service{unsaid}, false},
		"whole":                           {[]Service{whole}, false},
		"parts":                           {[]Service{parts}, true},
		"parts twice":                     {[]Service{parts, parts}, true},
		"parts beside one that is silent": {[]Service{parts, unsaid}, false},
		"parts beside whole":              {[]Service{parts, whole}, false},
		"parts beside requests":           {[]Service{parts, requests}, true},
		"two services in parts":           {[]Service{parts, another}, true},
		"one of two whole":                {[]Service{whole, another}, false},
		"all of them":                     {[]Service{requests, parts, unsaid, another}, false},
	} {
		for _, order := range []bool{false, true} {
			services := slices.Clone(tc.services)
			if order {
				slices.Reverse(services)
			}
			var configs []*Config
			for _, service := range services {
				configs = append(configs, &Config{Services: []Service{service}})
			}
			combined := Combine(configs...)
			if combined.StreamsInParts() != tc.parts {
				t.Errorf("%s: %+v goes out in parts: %t", name, combined.Services, !tc.parts)
			}
			if err := combined.Validate(); err != nil {
				t.Errorf("%s: %+v: %v", name, combined.Services, err)
			}
		}
	}
	if (*Config)(nil).StreamsInParts() {
		t.Error("no configuration checks a stream in parts")
	}
}
