package screeningconfig

import (
	"reflect"
	"testing"
	"time"
)

// A service that differs in any setting is a check of its own, so each setting takes part in its
// identity, and settings that mean the same are one.
func TestIdentityNamesEverySetting(t *testing.T) {
	service := Service{URL: "https://check.example/"}
	changed := map[string]Service{
		"URL":                   {URL: "https://other.example/"},
		"Headers":               {URL: service.URL, Headers: map[string]string{"X-Key": "a"}},
		"SigningSecret":         {URL: service.URL, SigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"PreviousSigningSecret": {URL: service.URL, PreviousSigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"Content":               {URL: service.URL, Content: ContentText},
		"TimeoutSeconds":        {URL: service.URL, TimeoutSeconds: new(6)},
		"OnFailure":             {URL: service.URL, OnFailure: FailureAllow},
	}
	for i := range reflect.TypeFor[Service]().NumField() {
		name := reflect.TypeFor[Service]().Field(i).Name
		other, ok := changed[name]
		if !ok {
			t.Errorf("no case changes %s", name)
		} else if other.Identity() == service.Identity() {
			t.Errorf("%s takes no part in the identity", name)
		}
	}
	// The defaults written out, and a header in another spelling, name the same service.
	if written := (Service{URL: service.URL, Content: ContentAll, TimeoutSeconds: new(5), OnFailure: FailureRefuse}); written.Identity() != service.Identity() {
		t.Error("the defaults written out are another service")
	}
	if spelled := (Service{URL: service.URL, Headers: map[string]string{"x-key": "a"}}); spelled.Identity() != changed["Headers"].Identity() {
		t.Error("a header in another spelling is another service")
	}
	// What a service gets without any setting but its URL.
	if content, files := service.SendsContent(); !content || !files || service.AllowsFailure() || service.Timeout() != 5*time.Second {
		t.Errorf("defaults: content %v, files %v, allows a failure %v, timeout %s", content, files, service.AllowsFailure(), service.Timeout())
	}
}
