package screeningconfig

import (
	"reflect"
	"testing"
	"time"
)

// A service that differs in any setting makes checks of its own, so each setting takes part in their
// identity, and settings that mean the same are one. The other checks of a service take no part.
func TestIdentityNamesEverySetting(t *testing.T) {
	service := Service{URL: "https://check.example/"}
	both := Service{URL: service.URL, Checks: []string{CheckResponse, CheckRequest}}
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
		case name == "Checks":
			if both.Identity(CheckRequest) != service.Identity(CheckRequest) || both.Identity(CheckResponse) == service.Identity(CheckRequest) {
				t.Error("another check of the service takes part in the identity of one")
			}
		case !ok:
			t.Errorf("no case changes %s", name)
		case other.Identity(CheckRequest) == service.Identity(CheckRequest):
			t.Errorf("%s takes no part in the identity", name)
		}
	}
	// The defaults written out, and a header in another spelling, name the same service.
	if written := (Service{URL: service.URL, Content: ContentAll, TimeoutSeconds: new(5), OnFailure: FailureRefuse}); written.Identity(CheckRequest) != service.Identity(CheckRequest) {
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

// A list names one check or both. What the record states is the same before and after the reply, so a
// service that gets nothing else has no response to check.
func TestWhatAServiceCanCheck(t *testing.T) {
	const url = "https://check.example/"
	for _, tc := range []struct {
		checks  []string
		content string
		valid   bool
	}{
		{nil, ContentNone, true},
		{[]string{CheckRequest}, ContentNone, true},
		{[]string{CheckResponse}, "", true},
		{[]string{CheckResponse}, ContentText, true},
		{[]string{CheckResponse, CheckRequest}, ContentAll, true},
		{[]string{}, "", false},
		{[]string{"stream"}, "", false},
		{[]string{CheckRequest, CheckRequest}, "", false},
		{[]string{CheckResponse}, ContentNone, false},
		{[]string{CheckRequest, CheckResponse}, ContentNone, false},
	} {
		config := &Config{Services: []Service{{URL: url, Checks: tc.checks, Content: tc.content}}}
		if err := config.Validate(); (err == nil) != tc.valid {
			t.Errorf("checks %q with content %q: %v", tc.checks, tc.content, err)
		}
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
		combined, err := Combine(tc.configs...)
		if err != nil {
			t.Fatal(err)
		}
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
	// The configurations stay as they were, because later requests combine them again.
	if requests.Checks != nil || len(responses.Checks) != 1 || (*Config)(nil).Performs(CheckRequest) {
		t.Error("combining changed a configuration")
	}
	if _, err := Combine(of(Service{URL: "https://check.example/", Checks: []string{}})); err != ErrConfig {
		t.Errorf("an invalid configuration: %v", err)
	}
}
